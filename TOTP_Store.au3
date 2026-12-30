#include-once
#include "TOTP.au3"

; #INDEX# ===================================================================
; Title .........: TOTP_Store
; UDF Version ...: 1.0
; AutoIt Version : 3.3.18.0
; Description ...: Persistent layer on top of TOTP.au3.
;                  Verifier      - enrollment, login check, anti-replay,
;                                  lockout and one-time recovery codes.
;                  Authenticator - otpauth:// import and code generation.
; Author ........: Numeric1
; Remarks .......: Each record is encrypted with Windows DPAPI: only the same
;                  Windows account on the same machine can read it. Run a
;                  server under a dedicated account and plan its recovery.
;                  Use separate files for the verifier and the authenticator.
;                  Account IDs: 1-64 characters among A-Z a-z 0-9 . _ @ -
; ===========================================================================

; #CURRENT# ==================================================================
; _TOTP_Verifier_Enroll      ($sFile, $sId, $sIssuer)     -> provisioning URI
; _TOTP_Verifier_Confirm     ($sFile, $sId, $sCode)       -> recovery codes array
; _TOTP_Verifier_Check       ($sFile, $sId, $sCode)       -> True / False
; _TOTP_Verifier_UseRecovery ($sFile, $sId, $sCode)       -> True / False
; _TOTP_Auth_Import          ($sFile, $sId, $sURI)        -> True / False
; _TOTP_Auth_GetCode         ($sFile, $sId)               -> code, @extended = seconds left
; _TOTP_Store_Remove         ($sFile, $sId)               -> True / False
; _TOTP_Store_SelfTest       ()                           -> True / False
; A False result with @error = 0 means "code rejected".
; ============================================================================

Global Const $TOTP_STORE_ERR_PARAMETER = 1
Global Const $TOTP_STORE_ERR_STORAGE = 2
Global Const $TOTP_STORE_ERR_PROTECTION = 3
Global Const $TOTP_STORE_ERR_NOT_FOUND = 4
Global Const $TOTP_STORE_ERR_EXISTS = 5
Global Const $TOTP_STORE_ERR_LOCKED = 6 ; @extended = seconds to wait
Global Const $TOTP_STORE_ERR_STATE = 7
Global Const $TOTP_STORE_ERR_CRYPTO = 8

Global Const $TOTP_STORE_MAX_FAILURES = 5
Global Const $TOTP_STORE_LOCK_SECONDS = 300 ; doubles at each new lockout
Global Const $TOTP_STORE_RECOVERY_COUNT = 10

; #VERIFIER# =================================================================

; Creates a pending account. An active account must be removed first.
Func _TOTP_Verifier_Enroll($sFile, $sId, $sIssuer)
    Local $hLock = __TOTP_Lock()
    If @error Then Return SetError($TOTP_STORE_ERR_STORAGE, 0, "")
    Local $sResult = __TOTP_Enroll($sFile, $sId, $sIssuer)
    Local $iError = @error, $iExtended = @extended
    __TOTP_Unlock($hLock)
    Return SetError($iError, $iExtended, $sResult)
EndFunc   ;==>_TOTP_Verifier_Enroll

; Activates a pending account. Show the returned recovery codes only once.
Func _TOTP_Verifier_Confirm($sFile, $sId, $sCode, $iNow = Default)
    Local $hLock = __TOTP_Lock()
    If @error Then Return SetError($TOTP_STORE_ERR_STORAGE, 0, False)
    Local $vResult = __TOTP_Check($sFile, $sId, $sCode, $iNow, False)
    Local $iError = @error, $iExtended = @extended
    __TOTP_Unlock($hLock)
    Return SetError($iError, $iExtended, $vResult)
EndFunc   ;==>_TOTP_Verifier_Confirm

; Login check for an active account.
Func _TOTP_Verifier_Check($sFile, $sId, $sCode, $iNow = Default)
    Local $hLock = __TOTP_Lock()
    If @error Then Return SetError($TOTP_STORE_ERR_STORAGE, 0, False)
    Local $bResult = __TOTP_Check($sFile, $sId, $sCode, $iNow, True)
    Local $iError = @error, $iExtended = @extended
    __TOTP_Unlock($hLock)
    Return SetError($iError, $iExtended, $bResult)
EndFunc   ;==>_TOTP_Verifier_Check

; Consumes a recovery code. Shares the lockout counter with TOTP codes.
Func _TOTP_Verifier_UseRecovery($sFile, $sId, $sCode, $iNow = Default)
    Local $hLock = __TOTP_Lock()
    If @error Then Return SetError($TOTP_STORE_ERR_STORAGE, 0, False)
    Local $bResult = __TOTP_Recover($sFile, $sId, $sCode, $iNow)
    Local $iError = @error, $iExtended = @extended
    __TOTP_Unlock($hLock)
    Return SetError($iError, $iExtended, $bResult)
EndFunc   ;==>_TOTP_Verifier_UseRecovery

; The caller must authorize this operation.
Func _TOTP_Store_Remove($sFile, $sId)
    If Not __TOTP_IsId($sId) Then Return SetError($TOTP_STORE_ERR_PARAMETER, 0, False)
    Local $hLock = __TOTP_Lock()
    If @error Then Return SetError($TOTP_STORE_ERR_STORAGE, 0, False)
    Local $bDone = (IniDelete($sFile, $sId) = 1)
    __TOTP_Unlock($hLock)
    If Not $bDone Then Return SetError($TOTP_STORE_ERR_STORAGE, 0, False)
    Return True
EndFunc   ;==>_TOTP_Store_Remove

; #AUTHENTICATOR# ============================================================

Func _TOTP_Auth_Import($sFile, $sId, $sURI)
    If Not __TOTP_IsId($sId) Or Not IsString($sURI) Then Return SetError($TOTP_STORE_ERR_PARAMETER, 0, False)

    Local $aURI = StringRegExp(StringStripWS($sURI, 3), "^(?i)otpauth://totp/([^?]*)\?(.+)\z", 1)
    If @error Then Return SetError($TOTP_STORE_ERR_PARAMETER, 1, False)

    Local $sSecret = "", $iDigits = 6, $iPeriod = 30, $sAlgo = "SHA1", $aPair
    Local $aQuery = StringSplit($aURI[1], "&", 2)

    For $i = 0 To UBound($aQuery) - 1
        $aPair = StringSplit($aQuery[$i], "=", 2)
        If UBound($aPair) < 2 Then ContinueLoop
        Switch StringLower($aPair[0])
            Case "secret"
                $sSecret = StringRegExpReplace(StringUpper(__TOTP_URIDecode($aPair[1])), "[\s=-]", "")
            Case "digits"
                $iDigits = Int(Number($aPair[1]))
            Case "period"
                $iPeriod = Int(Number($aPair[1]))
            Case "algorithm"
                $sAlgo = StringUpper($aPair[1])
        EndSwitch
    Next

    ; A test generation validates every parameter at once.
    _TOTP_Generate($sSecret, $iDigits, $iPeriod, 0, $sAlgo)
    If @error Then Return SetError($TOTP_STORE_ERR_PARAMETER, 2, False)

    Local $sLabel = Hex(StringToBinary(__TOTP_URIDecode($aURI[0]), 4))
    Local $sRecord = "A|" & $sSecret & "|" & $iDigits & "|" & $iPeriod & "|" & $sAlgo & "|" & $sLabel

    Local $hLock = __TOTP_Lock()
    If @error Then Return SetError($TOTP_STORE_ERR_STORAGE, 0, False)
    Local $bResult = False, $iError = $TOTP_STORE_ERR_EXISTS
    If IniRead($sFile, $sId, "data", "") = "" Then
        $bResult = __TOTP_Save($sFile, $sId, $sRecord)
        $iError = @error
    EndIf
    __TOTP_Unlock($hLock)
    Return SetError($iError, 0, $bResult)
EndFunc   ;==>_TOTP_Auth_Import

Func _TOTP_Auth_GetCode($sFile, $sId)
    Local $aRec = __TOTP_Load($sFile, $sId, "A", 6)
    If @error Then Return SetError(@error, 0, "")

    Local $iNow = _TOTP_GetUnixTime()
    If @error Then Return SetError($TOTP_STORE_ERR_STATE, 0, "")

    Local $sCode = _TOTP_Generate($aRec[1], Int($aRec[2]), Int($aRec[3]), $iNow, $aRec[4])
    If @error Then Return SetError($TOTP_STORE_ERR_CRYPTO, @error, "")

    Return SetError(0, _TOTP_GetRemainingSeconds(Int($aRec[3]), $iNow), $sCode)
EndFunc   ;==>_TOTP_Auth_GetCode

; #INTERNAL_USE_ONLY# ========================================================

Func __TOTP_Enroll($sFile, $sId, $sIssuer)
    If Not __TOTP_IsId($sId) Then Return SetError($TOTP_STORE_ERR_PARAMETER, 0, "")

    Local $aRec = __TOTP_Load($sFile, $sId, "V", 7)
    Local $iError = @error
    If $iError = 0 Then
        If $aRec[5] = "1" Then Return SetError($TOTP_STORE_ERR_EXISTS, 0, "")
    ElseIf $iError <> $TOTP_STORE_ERR_NOT_FOUND Then
        Return SetError($iError, 0, "")
    EndIf

    Local $sSecret = _TOTP_GenerateSecret()
    If @error Then Return SetError($TOTP_STORE_ERR_CRYPTO, @error, "")

    Local $sURI = _TOTP_CreateProvisioningURI($sSecret, $sId, $sIssuer)
    If @error Then Return SetError($TOTP_STORE_ERR_PARAMETER, @error, "")

    __TOTP_Save($sFile, $sId, "V|" & $sSecret & "|-1|0|0|0|")
    If @error Then Return SetError(@error, 0, "")

    Return $sURI
EndFunc   ;==>__TOTP_Enroll

Func __TOTP_Check($sFile, $sId, $sCode, $iNow, $bActive)
    Local $aRec = __TOTP_Open($sFile, $sId, $iNow, $bActive)
    If @error Then Return SetError(@error, @extended, False)
    $iNow = @extended

    Local $bValid = _TOTP_Verify($aRec[1], $sCode, 1, 6, 30, $iNow)
    Local $iError = @error, $iStep = @extended
    If $iError = $TOTP_ERROR_INVALID_PARAMETER Then Return SetError(0, 0, False) ; not 6 digits
    If $iError Then Return SetError($TOTP_STORE_ERR_CRYPTO, $iError, False)

    If Not $bValid Then
        __TOTP_Fail($sFile, $sId, $aRec, $iNow)
        Return SetError(@error, 0, False)
    EndIf

    ; Anti-replay: a time step is accepted only once.
    If $iStep <= Number($aRec[2]) Then Return SetError(0, 0, False)

    $aRec[2] = $iStep
    $aRec[3] = 0
    $aRec[4] = 0

    Local $aCodes[$TOTP_STORE_RECOVERY_COUNT], $sRandom
    If Not $bActive Then
        $aRec[5] = "1"
        $aRec[6] = ""
        For $i = 0 To $TOTP_STORE_RECOVERY_COUNT - 1
            $sRandom = _TOTP_GenerateSecret()
            If @error Then Return SetError($TOTP_STORE_ERR_CRYPTO, 0, False)
            $aCodes[$i] = StringLeft($sRandom, 10) ; 50 random bits
            $aRec[6] &= __TOTP_Hash($sId, $aCodes[$i]) & ","
            If @error Then Return SetError($TOTP_STORE_ERR_CRYPTO, 0, False)
        Next
    EndIf

    __TOTP_Save($sFile, $sId, __TOTP_Join($aRec))
    If @error Then Return SetError(@error, 0, False)

    If $bActive Then Return SetError(0, 0, True)
    Return SetError(0, 0, $aCodes)
EndFunc   ;==>__TOTP_Check

Func __TOTP_Recover($sFile, $sId, $sCode, $iNow)
    Local $aRec = __TOTP_Open($sFile, $sId, $iNow, True)
    If @error Then Return SetError(@error, @extended, False)
    $iNow = @extended

    $sCode = StringUpper(StringRegExpReplace($sCode, "[\s-]", ""))
    Local $sHash = __TOTP_Hash($sId, $sCode)
    If @error Then Return SetError($TOTP_STORE_ERR_CRYPTO, 0, False)

    If Not StringInStr("," & $aRec[6], "," & $sHash & ",") Then
        __TOTP_Fail($sFile, $sId, $aRec, $iNow)
        Return SetError(@error, 0, False)
    EndIf

    $aRec[6] = StringReplace($aRec[6], $sHash & ",", "")
    $aRec[3] = 0
    $aRec[4] = 0
    __TOTP_Save($sFile, $sId, __TOTP_Join($aRec))
    If @error Then Return SetError(@error, 0, False)
    Return True
EndFunc   ;==>__TOTP_Recover

; Loads a verifier record and checks state and lockout. @extended = current time.
Func __TOTP_Open($sFile, $sId, $iNow, $bActive)
    Local $aRec = __TOTP_Load($sFile, $sId, "V", 7)
    If @error Then Return SetError(@error, 0, 0)

    If ($aRec[5] = "1") <> $bActive Then Return SetError($TOTP_STORE_ERR_STATE, 0, 0)

    If IsKeyword($iNow) = 1 Then
        $iNow = _TOTP_GetUnixTime()
        If @error Then Return SetError($TOTP_STORE_ERR_STATE, 0, 0)
    EndIf

    If $iNow < Number($aRec[4]) Then Return SetError($TOTP_STORE_ERR_LOCKED, Number($aRec[4]) - $iNow, 0)

    Return SetError(0, $iNow, $aRec)
EndFunc   ;==>__TOTP_Open

Func __TOTP_Fail($sFile, $sId, $aRec, $iNow)
    $aRec[3] = Number($aRec[3]) + 1

    If Mod($aRec[3], $TOTP_STORE_MAX_FAILURES) = 0 Then
        Local $iDelay = $TOTP_STORE_LOCK_SECONDS * 2 ^ (Int($aRec[3] / $TOTP_STORE_MAX_FAILURES) - 1)
        If $iDelay > 86400 Then $iDelay = 86400
        $aRec[4] = $iNow + Int($iDelay)
    EndIf

    __TOTP_Save($sFile, $sId, __TOTP_Join($aRec))
    Return SetError(@error, 0, 0)
EndFunc   ;==>__TOTP_Fail

Func __TOTP_Join(Const ByRef $aRec)
    Local $sRecord = $aRec[0]
    For $i = 1 To UBound($aRec) - 1
        $sRecord &= "|" & $aRec[$i]
    Next
    Return $sRecord
EndFunc   ;==>__TOTP_Join

Func __TOTP_IsId($sId)
    Return IsString($sId) And StringRegExp($sId, "^[A-Za-z0-9._@-]{1,64}\z")
EndFunc   ;==>__TOTP_IsId

Func __TOTP_Hash($sId, $sCode)
    Local $bHash = _Crypt_HashData(StringToBinary(StringLower($sId) & ":" & $sCode, 4), $CALG_SHA_256)
    If @error Then Return SetError(1, 0, "")
    Return Hex($bHash)
EndFunc   ;==>__TOTP_Hash

Func __TOTP_Load($sFile, $sId, $sKind, $iFields)
    If Not __TOTP_IsId($sId) Then Return SetError($TOTP_STORE_ERR_PARAMETER, 0, 0)

    Local $sData = IniRead($sFile, $sId, "data", "")
    If $sData = "" Then Return SetError($TOTP_STORE_ERR_NOT_FOUND, 0, 0)

    Local $bPlain = __TOTP_DPAPI(Binary("0x" & $sData), False)
    If @error Then Return SetError($TOTP_STORE_ERR_PROTECTION, 0, 0)

    ; The ID is stored inside the record so that records cannot be swapped.
    Local $aParts = StringSplit(BinaryToString($bPlain, 4), "#", 2)
    If UBound($aParts) <> 2 Or $aParts[0] <> StringLower($sId) Then Return SetError($TOTP_STORE_ERR_STORAGE, 0, 0)

    Local $aRec = StringSplit($aParts[1], "|", 2)
    If UBound($aRec) <> $iFields Or $aRec[0] <> $sKind Then Return SetError($TOTP_STORE_ERR_STORAGE, 0, 0)

    Return SetError(0, 0, $aRec)
EndFunc   ;==>__TOTP_Load

Func __TOTP_Save($sFile, $sId, $sRecord)
    Local $bCipher = __TOTP_DPAPI(StringToBinary(StringLower($sId) & "#" & $sRecord, 4), True)
    If @error Then Return SetError($TOTP_STORE_ERR_PROTECTION, 0, False)

    If Not IniWrite($sFile, $sId, "data", Hex($bCipher)) Then Return SetError($TOTP_STORE_ERR_STORAGE, 0, False)

    Return True
EndFunc   ;==>__TOTP_Save

Func __TOTP_DPAPI($bInput, $bProtect)
    Local $tData = DllStructCreate("byte[" & BinaryLen($bInput) & "]")
    DllStructSetData($tData, 1, $bInput)

    Local $tIn = DllStructCreate("dword Size;ptr Data")
    Local $tOut = DllStructCreate("dword Size;ptr Data")
    $tIn.Size = BinaryLen($bInput)
    $tIn.Data = DllStructGetPtr($tData)

    Local $sFunction = $bProtect ? "CryptProtectData" : "CryptUnprotectData"
    ; 1 = CRYPTPROTECT_UI_FORBIDDEN
    Local $aCall = DllCall("crypt32.dll", "bool", $sFunction, "struct*", $tIn, "ptr", 0, "ptr", 0, _
            "ptr", 0, "ptr", 0, "dword", 1, "struct*", $tOut)
    If @error Then Return SetError(1, 0, 0)
    If Not $aCall[0] Then Return SetError(2, 0, 0)

    Local $tResult = DllStructCreate("byte[" & $tOut.Size & "]", $tOut.Data)
    Local $bResult = DllStructGetData($tResult, 1)
    DllCall("kernel32.dll", "handle", "LocalFree", "handle", $tOut.Data)

    Return $bResult
EndFunc   ;==>__TOTP_DPAPI

; Serializes read-modify-write operations between processes.
Func __TOTP_Lock()
    Local $aMutex = DllCall("kernel32.dll", "handle", "CreateMutexW", "ptr", 0, "bool", False, "wstr", "Global\TOTP_Store")
    If @error Or Not $aMutex[0] Then Return SetError(1, 0, 0)

    Local $aWait = DllCall("kernel32.dll", "dword", "WaitForSingleObject", "handle", $aMutex[0], "dword", 5000)
    If @error Or ($aWait[0] <> 0 And $aWait[0] <> 0x80) Then
        DllCall("kernel32.dll", "bool", "CloseHandle", "handle", $aMutex[0])
        Return SetError(2, 0, 0)
    EndIf

    Return $aMutex[0]
EndFunc   ;==>__TOTP_Lock

Func __TOTP_Unlock($hMutex)
    DllCall("kernel32.dll", "bool", "ReleaseMutex", "handle", $hMutex)
    DllCall("kernel32.dll", "bool", "CloseHandle", "handle", $hMutex)
EndFunc   ;==>__TOTP_Unlock

; #SELF TEST# ================================================================

; @extended = number of the first failed step.
Func _TOTP_Store_SelfTest()
    Local $sFile = @TempDir & "\totp_selftest_" & @AutoItPID & ".ini"
    Local $iStep = __TOTP_RunStoreTest($sFile)
    FileDelete($sFile)
    If $iStep Then Return SetError(1, $iStep, False)
    Return True
EndFunc   ;==>_TOTP_Store_SelfTest

Func __TOTP_RunStoreTest($sFile)
    Local Const $T = 1000000000

    Local $sURI = _TOTP_Verifier_Enroll($sFile, "alice", "Test")
    If @error Then Return 1

    Local $aSecret = StringRegExp($sURI, "secret=([A-Z2-7]+)", 1)
    If @error Then Return 2

    Local $sCode = _TOTP_Generate($aSecret[0], 6, 30, $T)
    Local $aCodes = _TOTP_Verifier_Confirm($sFile, "alice", $sCode, $T)
    If Not IsArray($aCodes) Then Return 3

    ; Replay of the confirmation code.
    Local $bOk = _TOTP_Verifier_Check($sFile, "alice", $sCode, $T)
    If @error Or $bOk Then Return 4

    $bOk = _TOTP_Verifier_Check($sFile, "alice", _TOTP_Generate($aSecret[0], 6, 30, $T + 30), $T + 30)
    If Not $bOk Then Return 5

    $bOk = _TOTP_Verifier_UseRecovery($sFile, "alice", $aCodes[0], $T + 60)
    If Not $bOk Then Return 6
    $bOk = _TOTP_Verifier_UseRecovery($sFile, "alice", $aCodes[0], $T + 60)
    If @error Or $bOk Then Return 7

    ; One failure already counted: four more trigger the lockout.
    Local $sBad = (_TOTP_Generate($aSecret[0], 6, 30, $T + 600) == "000000") ? "111111" : "000000"
    For $i = 1 To 4
        _TOTP_Verifier_Check($sFile, "alice", $sBad, $T + 600)
    Next
    _TOTP_Verifier_Check($sFile, "alice", $sBad, $T + 600)
    If @error <> $TOTP_STORE_ERR_LOCKED Then Return 8

    If Not _TOTP_Auth_Import($sFile, "phone", $sURI) Then Return 9
    $sCode = _TOTP_Auth_GetCode($sFile, "phone")
    If @error Or StringLen($sCode) <> 6 Then Return 10

    Return 0
EndFunc   ;==>__TOTP_RunStoreTest

Func __TOTP_URIDecode($sText)
    Local $sHex = "", $i = 1
    While $i <= StringLen($sText)
        If StringRegExp(StringMid($sText, $i, 3), "^%[0-9A-Fa-f]{2}") Then
            $sHex &= StringMid($sText, $i + 1, 2)
            $i += 3
        Else
            $sHex &= Hex(StringToBinary(StringMid($sText, $i, 1), 4))
            $i += 1
        EndIf
    WEnd
    Return BinaryToString(Binary("0x" & $sHex), 4)
EndFunc   ;==>__TOTP_URIDecode
