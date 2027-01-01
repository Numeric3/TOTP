#include-once
#include "TOTP.au3"

; #INDEX# ===================================================================
; Title .........: TOTP_Store
; UDF Version ...: 3.0
; AutoIt Version : 3.3.18.0
; Description ...: Persistent layer on top of TOTP.au3.
;                  Verifier      - enrollment, login check, anti-replay,
;                                  lockout, status/unlock and one-time
;                                  recovery codes.
;                  Authenticator - otpauth://totp/ import, account info,
;                                  code generation, otpauth URI export,
;                                  JSON export/import and Google
;                                  Authenticator migration URI import. The
;                                  issuer is stored explicitly; legacy
;                                  records without it still fall back to
;                                  the label prefix.
;                  Vault         - atomic file replacement, cross-session
;                                  mutex and optional master password
;                                  (PBKDF2-HMAC-SHA256 + DPAPI entropy).
; Author ........: Numeric1
; Remarks .......: Each record is encrypted with Windows DPAPI: only the same
;                  Windows account on the same machine can read it. Run a
;                  server under a dedicated account and plan its recovery.
;                  Use separate files for the verifier and the authenticator.
;                  Account IDs: 1-64 characters among A-Z a-z 0-9 . _ @ -
;                  Recovery codes: 10 one-time codes of 12 Base32 characters
;                  (60 bits), stored as a random salt and 128 SHA-256 rounds.
;                  Legacy v1.0 (unsalted) recovery hashes are still accepted.
;                  Vault writes go to a temporary copy in the same folder and
;                  replace the original only after the whole update succeeds.
; ===========================================================================

; #CURRENT# ==================================================================
; _TOTP_Verifier_Enroll            ($sFile, $sId, $sIssuer)        -> provisioning URI
; _TOTP_Verifier_Confirm           ($sFile, $sId, $sCode)          -> recovery codes array
; _TOTP_Verifier_Check             ($sFile, $sId, $sCode)          -> True / False
; _TOTP_Verifier_UseRecovery       ($sFile, $sId, $sCode)          -> True / False
; _TOTP_Verifier_GetStatus         ($sFile, $sId)                  -> status array
; _TOTP_Verifier_Unlock            ($sFile, $sId)                  -> True / False (admin)
; _TOTP_Verifier_RegenerateRecovery($sFile, $sId, $sCode)          -> new recovery codes array
; _TOTP_Auth_Import                ($sFile, $sId, $sURI)           -> True / False
; _TOTP_Auth_GetCode               ($sFile, $sId)                  -> code, @extended = seconds left
; _TOTP_Auth_GetInfo               ($sFile, $sId)                  -> account info array
; _TOTP_Auth_ExportURI             ($sFile, $sId)                  -> otpauth URI string
; _TOTP_Auth_ExportJSON            ($sFile)                        -> JSON string
; _TOTP_Auth_ImportJSON            ($sFile, $sJSON)                -> imported IDs array
; _TOTP_Auth_ImportMigration       ($sFile, $sURI)                 -> imported IDs array
; _TOTP_Store_List                 ($sFile [, $sKind = ""])        -> account IDs array
; _TOTP_Store_Remove               ($sFile, $sId)                  -> True / False
; _TOTP_Store_IsProtected          ($sFile)                        -> True / False
; _TOTP_Store_Unlock               ($sFile, $sPassword)            -> True / False
; _TOTP_Store_Lock                 ($sFile)                        -> True
; _TOTP_Store_SetPassword          ($sFile, $sOld, $sNew)          -> True / False
; _TOTP_Store_SelfTest             ()                              -> True / False
; A False result with @error = 0 means "code rejected".
; The optional $iNow parameter of verifier functions is a clock override for
; tests and deterministic replay; production code must leave it at Default.
; ============================================================================

Global Const $TOTP_STORE_VERSION = "3.0.0"

Global Const $TOTP_STORE_ERR_PARAMETER = 1
Global Const $TOTP_STORE_ERR_STORAGE = 2
Global Const $TOTP_STORE_ERR_PROTECTION = 3
Global Const $TOTP_STORE_ERR_NOT_FOUND = 4
Global Const $TOTP_STORE_ERR_EXISTS = 5
Global Const $TOTP_STORE_ERR_LOCKED = 6 ; @extended = seconds to wait
Global Const $TOTP_STORE_ERR_STATE = 7
Global Const $TOTP_STORE_ERR_CRYPTO = 8
Global Const $TOTP_STORE_ERR_PASSWORD = 9 ; @extended: 1 = required/locked, 2 = wrong, 3 = state

Global Const $TOTP_STORE_MAX_FAILURES = 5
Global Const $TOTP_STORE_LOCK_SECONDS = 300 ; doubles at each new lockout
Global Const $TOTP_STORE_RECOVERY_COUNT = 10
Global Const $TOTP_STORE_RECOVERY_LENGTH = 12 ; Base32 characters = 60 bits
Global Const $TOTP_STORE_RECOVERY_ROUNDS = 128 ; iterated SHA-256 rounds

Global Const $TOTP_STORE_META_SECTION = "totp-store:meta"
Global Const $TOTP_STORE_META_VERSION = "1"
Global Const $TOTP_STORE_KDF = "PBKDF2-HMAC-SHA256"
Global Const $TOTP_STORE_PBKDF2_ITERATIONS = 210000
Global Const $TOTP_STORE_PASSWORD_MIN = 8
Global Const $TOTP_STORE_PASSWORD_MAX = 256

; In-process cache of unlocked master-password keys, keyed by vault path.
Global $g_aTOTPStoreCachePaths[0]
Global $g_aTOTPStoreCacheKeys[0]

; #VERIFIER# =================================================================

; Creates a pending account. An active account must be removed first.
Func _TOTP_Verifier_Enroll($sFile, $sId, $sIssuer)
    Local $hLock = __TOTP_Lock($sFile)
    If @error Then Return SetError($TOTP_STORE_ERR_STORAGE, 0, "")
    Local $sResult = __TOTP_Enroll($sFile, $sId, $sIssuer)
    Local $iError = @error, $iExtended = @extended
    __TOTP_Unlock($hLock)
    Return SetError($iError, $iExtended, $sResult)
EndFunc   ;==>_TOTP_Verifier_Enroll

; Activates a pending account. Show the returned recovery codes only once.
Func _TOTP_Verifier_Confirm($sFile, $sId, $sCode, $iNow = Default)
    Local $hLock = __TOTP_Lock($sFile)
    If @error Then Return SetError($TOTP_STORE_ERR_STORAGE, 0, False)
    Local $vResult = __TOTP_Check($sFile, $sId, $sCode, $iNow, False)
    Local $iError = @error, $iExtended = @extended
    __TOTP_Unlock($hLock)
    Return SetError($iError, $iExtended, $vResult)
EndFunc   ;==>_TOTP_Verifier_Confirm

; Login check for an active account.
Func _TOTP_Verifier_Check($sFile, $sId, $sCode, $iNow = Default)
    Local $hLock = __TOTP_Lock($sFile)
    If @error Then Return SetError($TOTP_STORE_ERR_STORAGE, 0, False)
    Local $bResult = __TOTP_Check($sFile, $sId, $sCode, $iNow, True)
    Local $iError = @error, $iExtended = @extended
    __TOTP_Unlock($hLock)
    Return SetError($iError, $iExtended, $bResult)
EndFunc   ;==>_TOTP_Verifier_Check

; Consumes a recovery code. Shares the lockout counter with TOTP codes.
Func _TOTP_Verifier_UseRecovery($sFile, $sId, $sCode, $iNow = Default)
    Local $hLock = __TOTP_Lock($sFile)
    If @error Then Return SetError($TOTP_STORE_ERR_STORAGE, 0, False)
    Local $bResult = __TOTP_Recover($sFile, $sId, $sCode, $iNow)
    Local $iError = @error, $iExtended = @extended
    __TOTP_Unlock($hLock)
    Return SetError($iError, $iExtended, $bResult)
EndFunc   ;==>_TOTP_Verifier_UseRecovery

; Returns the state of a verifier account without modifying it.
; Result (0-based, 6 elements):
;   [0] "pending" or "active"
;   [1] last accepted time step (-1 before confirmation)
;   [2] consecutive failed attempts
;   [3] lockout end timestamp (Unix, 0 when not locked)
;   [4] seconds remaining before the lockout expires (0 when not locked)
;   [5] remaining recovery codes
Func _TOTP_Verifier_GetStatus($sFile, $sId, $iNow = Default)
    If Not __TOTP_IsId($sId) Then Return SetError($TOTP_STORE_ERR_PARAMETER, 0, 0)
    Local $hLock = __TOTP_Lock($sFile)
    If @error Then Return SetError($TOTP_STORE_ERR_STORAGE, 0, 0)
    Local $aResult = __TOTP_Status($sFile, $sId, $iNow)
    Local $iError = @error, $iExtended = @extended
    __TOTP_Unlock($hLock)
    Return SetError($iError, $iExtended, $aResult)
EndFunc   ;==>_TOTP_Verifier_GetStatus

; Clears the failure counter and the lockout of an account.
; The caller must authorize this administrative operation.
Func _TOTP_Verifier_Unlock($sFile, $sId)
    If Not __TOTP_IsId($sId) Then Return SetError($TOTP_STORE_ERR_PARAMETER, 0, False)
    Local $hLock = __TOTP_Lock($sFile)
    If @error Then Return SetError($TOTP_STORE_ERR_STORAGE, 0, False)
    Local $bResult = __TOTP_UnlockRecord($sFile, $sId)
    Local $iError = @error, $iExtended = @extended
    __TOTP_Unlock($hLock)
    Return SetError($iError, $iExtended, $bResult)
EndFunc   ;==>_TOTP_Verifier_Unlock

; Replaces all recovery codes of an active account after a valid TOTP code.
; The submitted TOTP code is consumed like a login (anti-replay applies) and
; wrong codes count as failed attempts. Previous recovery codes stop working.
Func _TOTP_Verifier_RegenerateRecovery($sFile, $sId, $sCode, $iNow = Default)
    If Not __TOTP_IsId($sId) Then Return SetError($TOTP_STORE_ERR_PARAMETER, 0, False)
    Local $hLock = __TOTP_Lock($sFile)
    If @error Then Return SetError($TOTP_STORE_ERR_STORAGE, 0, False)
    Local $vResult = __TOTP_Regenerate($sFile, $sId, $sCode, $iNow)
    Local $iError = @error, $iExtended = @extended
    __TOTP_Unlock($hLock)
    Return SetError($iError, $iExtended, $vResult)
EndFunc   ;==>_TOTP_Verifier_RegenerateRecovery

; The caller must authorize this operation.
; IniDelete() reports success even when the section does not exist, so the
; record is checked before deletion and the result is verified afterwards.
Func _TOTP_Store_Remove($sFile, $sId)
    If Not __TOTP_IsId($sId) Then Return SetError($TOTP_STORE_ERR_PARAMETER, 0, False)
    Local $hLock = __TOTP_Lock($sFile)
    If @error Then Return SetError($TOTP_STORE_ERR_STORAGE, 0, False)

    __TOTP_GetEntropy($sFile)
    If @error Then
        Local $iErr = @error, $iExt = @extended
        __TOTP_Unlock($hLock)
        Return SetError($iErr, $iExt, False)
    EndIf

    Local $sTemp = __TOTP_CopyForUpdate($sFile)
    If @error Then
        __TOTP_Unlock($hLock)
        Return SetError($TOTP_STORE_ERR_STORAGE, 0, False)
    EndIf

    Local $bExisted = (IniRead($sTemp, $sId, "data", "") <> "")
    If $bExisted Then IniDelete($sTemp, $sId)
    Local $bGone = (IniRead($sTemp, $sId, "data", "") = "")

    If Not $bExisted Or Not $bGone Then
        FileDelete($sTemp)
        __TOTP_Unlock($hLock)
        If Not $bExisted Then Return SetError($TOTP_STORE_ERR_NOT_FOUND, 0, False)
        Return SetError($TOTP_STORE_ERR_STORAGE, 0, False)
    EndIf

    __TOTP_Commit($sFile, $sTemp)
    Local $iCommitErr = @error
    __TOTP_Unlock($hLock)

    If $iCommitErr Then Return SetError($TOTP_STORE_ERR_STORAGE, 0, False)
    Return True
EndFunc   ;==>_TOTP_Store_Remove

; Lists account IDs stored in $sFile. $sKind filters "V" (verifier) or "A"
; (authenticator); empty lists every syntactically valid ID. Validation of a
; kind decrypts each candidate record, so corrupt records are skipped.
; Returns a 0-based array (possibly empty).
Func _TOTP_Store_List($sFile, $sKind = "")
    If Not IsString($sKind) Or ($sKind <> "" And $sKind <> "V" And $sKind <> "A") Then _
            Return SetError($TOTP_STORE_ERR_PARAMETER, 0, 0)

    Local $aResult[0]
    __TOTP_GetEntropy($sFile)
    If @error Then Return SetError(@error, @extended, $aResult)
    Local $aNames = IniReadSectionNames($sFile)
    If @error Then Return SetError(0, 0, $aResult)

    For $i = 1 To $aNames[0]

        Local $sId = $aNames[$i]
        If Not __TOTP_IsId($sId) Then ContinueLoop

        If $sKind = "V" Then
            __TOTP_Load($sFile, $sId, "V", 7)
            If @error Then ContinueLoop
        ElseIf $sKind = "A" Then
            __TOTP_Load($sFile, $sId, "A", 7)
            If @error Then ContinueLoop
        EndIf

        ReDim $aResult[UBound($aResult) + 1]
        $aResult[UBound($aResult) - 1] = $sId

    Next

    Return SetError(0, 0, $aResult)
EndFunc   ;==>_TOTP_Store_List

; #AUTHENTICATOR# ============================================================

; Imports an otpauth://totp/ URI. The label, issuer and query parameters are
; percent-decoded and validated by _TOTP_ParseProvisioningURI.
; HOTP URIs are rejected: this vault only generates time-based codes.
; @extended on failure: 1 = malformed URI or unsupported parameters,
;                        2 = invalid secret or algorithm,
;                        3 = provisioning URI is not TOTP.
Func _TOTP_Auth_Import($sFile, $sId, $sURI)
    If Not __TOTP_IsId($sId) Or Not IsString($sURI) Then Return SetError($TOTP_STORE_ERR_PARAMETER, 0, False)

    Local $aParsed = _TOTP_ParseProvisioningURI($sURI)
    If @error Then
        Local $iReason = (@error = $TOTP_ERROR_INVALID_PARAMETER) ? 1 : 2
        Return SetError($TOTP_STORE_ERR_PARAMETER, $iReason, False)
    EndIf

    If $aParsed[0] <> "totp" Then Return SetError($TOTP_STORE_ERR_PARAMETER, 3, False)

    Local $sRecord = __TOTP_RecordFromParsed($aParsed)

    Local $hLock = __TOTP_Lock($sFile)
    If @error Then Return SetError($TOTP_STORE_ERR_STORAGE, 0, False)

    __TOTP_GetEntropy($sFile)
    If @error Then
        Local $iPwdErr = @error, $iPwdExt = @extended
        __TOTP_Unlock($hLock)
        Return SetError($iPwdErr, $iPwdExt, False)
    EndIf

    Local $bResult = False, $iError = $TOTP_STORE_ERR_EXISTS, $iErrorExt = 0
    If IniRead($sFile, $sId, "data", "") = "" Then
        $bResult = __TOTP_Save($sFile, $sId, $sRecord)
        $iError = @error
        $iErrorExt = @extended
    EndIf
    __TOTP_Unlock($hLock)
    Return SetError($iError, $iErrorExt, $bResult)
EndFunc   ;==>_TOTP_Auth_Import

; Generates the current code. @extended = seconds left before it expires.
Func _TOTP_Auth_GetCode($sFile, $sId)
    If Not __TOTP_IsId($sId) Then Return SetError($TOTP_STORE_ERR_PARAMETER, 0, "")
    Local $aRec = __TOTP_Load($sFile, $sId, "A", 7)
    If @error Then Return SetError(@error, @extended, "")

    Local $iNow = __TOTP_GetUnixTime()
    If @error Then Return SetError($TOTP_STORE_ERR_STATE, 0, "")

    Local $sCode = _TOTP_Generate($aRec[1], Int($aRec[2]), Int($aRec[3]), $iNow, $aRec[4])
    If @error Then Return SetError($TOTP_STORE_ERR_CRYPTO, @error, "")

    Return SetError(0, _TOTP_GetRemainingSeconds(Int($aRec[3]), $iNow), $sCode)
EndFunc   ;==>_TOTP_Auth_GetCode

; Returns the public information of an authenticator account (no secret).
; Result (0-based, 6 elements):
;   [0] label   - decoded label, e.g. "ACME Co:alice@example.com"
;   [1] issuer  - stored issuer parameter, or label prefix for legacy records
;   [2] account - account name part of the label
;   [3] digits  - 6-8
;   [4] period  - seconds
;   [5] algorithm - "SHA1", "SHA256" or "SHA512"
Func _TOTP_Auth_GetInfo($sFile, $sId)
    If Not __TOTP_IsId($sId) Then Return SetError($TOTP_STORE_ERR_PARAMETER, 0, 0)
    Local $aRec = __TOTP_Load($sFile, $sId, "A", 7)
    If @error Then Return SetError(@error, @extended, 0)

    Local $sLabel = ""
    If $aRec[5] <> "" Then $sLabel = BinaryToString(Binary("0x" & $aRec[5]), 4)

    Local $sIssuerStored = ""
    If $aRec[6] <> "" Then $sIssuerStored = BinaryToString(Binary("0x" & $aRec[6]), 4)

    Local $aResult[6]
    $aResult[0] = $sLabel

    Local $iColon = StringInStr($sLabel, ":")
    Local $sLabelIssuer = ""
    If $iColon Then
        $sLabelIssuer = StringStripWS(StringLeft($sLabel, $iColon - 1), 3)
        $aResult[2] = StringStripWS(StringMid($sLabel, $iColon + 1), 3)
    Else
        $aResult[2] = StringStripWS($sLabel, 3)
    EndIf

    $aResult[1] = StringStripWS($sIssuerStored, 3)
    If $aResult[1] = "" Then $aResult[1] = $sLabelIssuer

    $aResult[3] = Number($aRec[2])
    $aResult[4] = Number($aRec[3])
    $aResult[5] = $aRec[4]

    Return SetError(0, 0, $aResult)
EndFunc   ;==>_TOTP_Auth_GetInfo

; Rebuilds a canonical otpauth://totp/ URI with the original label, stored
; issuer (or legacy label prefix), digits, period and algorithm.
; The returned URI contains the secret: treat it as sensitive data.
; @extended on failure: parser error for corrupt records.
Func _TOTP_Auth_ExportURI($sFile, $sId)
    If Not __TOTP_IsId($sId) Then Return SetError($TOTP_STORE_ERR_PARAMETER, 0, "")
    Local $aRec = __TOTP_Load($sFile, $sId, "A", 7)
    If @error Then Return SetError(@error, @extended, "")

    Local $sLabel = ""
    If $aRec[5] <> "" Then $sLabel = BinaryToString(Binary("0x" & $aRec[5]), 4)

    Local $sIssuer = ""
    If $aRec[6] <> "" Then $sIssuer = BinaryToString(Binary("0x" & $aRec[6]), 4)
    $sIssuer = StringStripWS($sIssuer, 3)

    ; Legacy records without a stored issuer use the label prefix.
    Local $iColon = StringInStr($sLabel, ":")
    If $sIssuer = "" And $iColon Then $sIssuer = StringStripWS(StringLeft($sLabel, $iColon - 1), 3)

    Local $sEncodedLabel = _TOTP_URIEncode($sLabel)
    If @error Then Return SetError($TOTP_STORE_ERR_CRYPTO, @error, "")
    Local $sEncodedIssuer = ""
    If $sIssuer <> "" Then
        $sEncodedIssuer = _TOTP_URIEncode($sIssuer)
        If @error Then Return SetError($TOTP_STORE_ERR_CRYPTO, @error, "")
    EndIf

    Local $sURI = "otpauth://totp/" & $sEncodedLabel & "?secret=" & $aRec[1]
    If $sEncodedIssuer <> "" Then $sURI &= "&issuer=" & $sEncodedIssuer
    $sURI &= "&algorithm=" & $aRec[4] & "&digits=" & $aRec[2] & "&period=" & $aRec[3]

    ; Validate the rebuilt URI so corrupt records are not exported.
    _TOTP_ParseProvisioningURI($sURI)
    If @error Then Return SetError($TOTP_STORE_ERR_STORAGE, @error, "")

    Return SetError(0, 0, $sURI)
EndFunc   ;==>_TOTP_Auth_ExportURI

; Exports every readable authenticator account as JSON:
;   { "format": "totp-authenticator", "version": 1, "accounts": [
;       { "id": "phone", "uri": "otpauth://totp/..." } ] }
; The result contains the account secrets: treat it as sensitive data.
; @extended on failure: index of the account whose URI could not be exported.
Func _TOTP_Auth_ExportJSON($sFile)
    Local $aIds = _TOTP_Store_List($sFile, "A")
    If @error Then Return SetError(@error, @extended, "")

    Local $sJSON = "{" & @CRLF & _
            "  " & Chr(34) & "format" & Chr(34) & ": " & Chr(34) & "totp-authenticator" & Chr(34) & "," & @CRLF & _
            "  " & Chr(34) & "version" & Chr(34) & ": 1," & @CRLF & _
            "  " & Chr(34) & "accounts" & Chr(34) & ": ["
    Local $iCount = UBound($aIds)

    For $i = 0 To $iCount - 1
        Local $sURI = _TOTP_Auth_ExportURI($sFile, $aIds[$i])
        If @error Then Return SetError(@error, $i, "")
        If $i > 0 Then $sJSON &= ","
        $sJSON &= @CRLF & "    {" & @CRLF & _
                "      " & Chr(34) & "id" & Chr(34) & ": " & Chr(34) & __TOTP_JsonEscape($aIds[$i]) & Chr(34) & "," & @CRLF & _
                "      " & Chr(34) & "uri" & Chr(34) & ": " & Chr(34) & __TOTP_JsonEscape($sURI) & Chr(34) & @CRLF & _
                "    }"
    Next

    If $iCount > 0 Then $sJSON &= @CRLF & "  "
    $sJSON &= "]" & @CRLF & "}" & @CRLF

    Return SetError(0, 0, $sJSON)
EndFunc   ;==>_TOTP_Auth_ExportJSON

; Imports accounts from JSON produced by _TOTP_Auth_ExportJSON(). Every entry
; is validated before the first write; existing account IDs are skipped.
; Returns a 0-based array of imported account IDs; @extended = skipped count.
; Failure: 0 and @error / @extended:
;   $TOTP_STORE_ERR_PARAMETER - 1 empty input, 2 malformed JSON/format,
;                              3 invalid or duplicate ID in the file,
;                              4 invalid or non-TOTP provisioning URI
;   storage/protection errors are propagated from _TOTP_Auth_Import.
Func _TOTP_Auth_ImportJSON($sFile, $sJSON)
    If Not IsString($sJSON) Then Return SetError($TOTP_STORE_ERR_PARAMETER, 1, 0)

    Local $sTrim = StringRegExpReplace($sJSON, "^\s+|\s+\z", "")
    If $sTrim = "" Then Return SetError($TOTP_STORE_ERR_PARAMETER, 1, 0)

    Local $aTop = StringRegExp($sTrim, _
            '(?s)^\{\s*"format"\s*:\s*"totp-authenticator"\s*,\s*"version"\s*:\s*1\s*,\s*"accounts"\s*:\s*\[(.*)\]\s*\}\z', 1)
    If @error Or Not IsArray($aTop) Or UBound($aTop) <> 1 Then _
            Return SetError($TOTP_STORE_ERR_PARAMETER, 2, 0)

    Local $aIds[0], $aURIs[0]
    Local $sBody = StringRegExpReplace($aTop[0], "^\s+|\s+\z", "")

    If $sBody <> "" Then

        Local $aObjects = StringRegExp($sBody, "\{[^{}]*\}", 3)
        If @error Or Not IsArray($aObjects) Or UBound($aObjects) = 0 Then _
                Return SetError($TOTP_STORE_ERR_PARAMETER, 2, 0)

        ; Only object separators (commas and whitespace) may remain.
        Local $sRest = StringRegExpReplace($sBody, "\{[^{}]*\}", "#")
        $sRest = StringRegExpReplace($sRest, "^\s+|\s+\z", "")
        If Not StringRegExp($sRest, "^#(\s*,\s*#)*\z") Then _
                Return SetError($TOTP_STORE_ERR_PARAMETER, 2, 0)

        Local $sSeen = "|"

        For $i = 0 To UBound($aObjects) - 1

            Local $aFields = StringRegExp($aObjects[$i], _
                    '(?s)^\{\s*"id"\s*:\s*"((?:[^"\\]|\\.)*)"\s*,\s*"uri"\s*:\s*"((?:[^"\\]|\\.)*)"\s*\}\z', 1)
            If @error Or Not IsArray($aFields) Or UBound($aFields) <> 2 Then _
                    Return SetError($TOTP_STORE_ERR_PARAMETER, 2, 0)

            Local $sId = __TOTP_JsonUnescape($aFields[0])
            If @error Then Return SetError($TOTP_STORE_ERR_PARAMETER, 2, 0)
            Local $sURI = __TOTP_JsonUnescape($aFields[1])
            If @error Then Return SetError($TOTP_STORE_ERR_PARAMETER, 2, 0)

            If Not __TOTP_IsId($sId) Then Return SetError($TOTP_STORE_ERR_PARAMETER, 3, 0)
            If StringInStr($sSeen, "|" & $sId & "|") Then Return SetError($TOTP_STORE_ERR_PARAMETER, 3, 0)

            Local $aParsed = _TOTP_ParseProvisioningURI($sURI)
            If @error Or $aParsed[0] <> "totp" Then Return SetError($TOTP_STORE_ERR_PARAMETER, 4, 0)

            $sSeen &= $sId & "|"
            ReDim $aIds[UBound($aIds) + 1]
            $aIds[UBound($aIds) - 1] = $sId
            ReDim $aURIs[UBound($aURIs) + 1]
            $aURIs[UBound($aURIs) - 1] = $sURI

        Next

    EndIf

    Local $aImported[0], $iSkipped = 0
    If UBound($aIds) = 0 Then Return SetError(0, 0, $aImported)

    Local $hLock = __TOTP_Lock($sFile)
    If @error Then Return SetError($TOTP_STORE_ERR_STORAGE, 0, 0)

    Local $bEntropy = __TOTP_GetEntropy($sFile)
    If @error Then
        Local $iPwdErr = @error, $iPwdExt = @extended
        __TOTP_Unlock($hLock)
        Return SetError($iPwdErr, $iPwdExt, 0)
    EndIf

    Local $sTemp = __TOTP_CopyForUpdate($sFile)
    If @error Then
        __TOTP_Unlock($hLock)
        Return SetError($TOTP_STORE_ERR_STORAGE, 0, 0)
    EndIf

    Local $iWriteErr = 0
    For $i = 0 To UBound($aIds) - 1
        If IniRead($sTemp, $aIds[$i], "data", "") <> "" Then
            $iSkipped += 1
            ContinueLoop
        EndIf

        Local $aParsed = _TOTP_ParseProvisioningURI($aURIs[$i])
        If @error Or $aParsed[0] <> "totp" Then
            $iWriteErr = $TOTP_STORE_ERR_PARAMETER
            ExitLoop
        EndIf

        Local $sRecord = __TOTP_RecordFromParsed($aParsed)
        Local $bCipher = __TOTP_DPAPI(StringToBinary(StringLower($aIds[$i]) & "#" & $sRecord, 4), True, $bEntropy)
        If @error Then
            $iWriteErr = $TOTP_STORE_ERR_PROTECTION
            ExitLoop
        EndIf
        If Not IniWrite($sTemp, $aIds[$i], "data", Hex($bCipher)) Then
            $iWriteErr = $TOTP_STORE_ERR_STORAGE
            ExitLoop
        EndIf

        ReDim $aImported[UBound($aImported) + 1]
        $aImported[UBound($aImported) - 1] = $aIds[$i]
    Next

    If $iWriteErr Then
        FileDelete($sTemp)
        __TOTP_Unlock($hLock)
        Return SetError($iWriteErr, 0, 0)
    EndIf

    If UBound($aImported) = 0 Then
        FileDelete($sTemp)
    Else
        __TOTP_Commit($sFile, $sTemp)
        If @error Then
            __TOTP_Unlock($hLock)
            Return SetError($TOTP_STORE_ERR_STORAGE, 0, 0)
        EndIf
    EndIf

    __TOTP_Unlock($hLock)
    Return SetError(0, $iSkipped, $aImported)
EndFunc   ;==>_TOTP_Auth_ImportJSON

; Imports a Google Authenticator migration URI
;   otpauth-migration://offline?data=<Base64 protobuf>
; Every entry is validated before the first write; the whole batch is written
; through one atomic vault replacement. Only TOTP entries with SHA1, SHA256
; or SHA512 and 6 or 8 digits are accepted. Period is fixed at 30 seconds
; (the migration format has no period field).
; Generated vault IDs are derived from the entry label. Existing accounts
; with the same ID and identical configuration are skipped and counted in
; @extended; other ID collisions get a -2, -3... suffix.
; Returns a 0-based array of imported account IDs.
; Failure: 0 and @error / @extended:
;   $TOTP_STORE_ERR_PARAMETER - 1 malformed migration URI, 2 malformed
;                              Base64/protobuf payload or no entries,
;                              3 unprotected entry (HOTP, bad algorithm,
;                              digits, secret or label), 4 ID space exhausted
;   $TOTP_STORE_ERR_PASSWORD  - vault is locked or password required
;   storage/protection/crypto errors are propagated.
Func _TOTP_Auth_ImportMigration($sFile, $sMigrationURI)
    If Not IsString($sFile) Or StringStripWS($sFile, 3) = "" Or Not IsString($sMigrationURI) Then _
            Return SetError($TOTP_STORE_ERR_PARAMETER, 1, 0)

    Local $aEntries = __TOTP_ParseMigrationURI($sMigrationURI)
    If @error Then Return SetError(@error, @extended, 0)

    Local $hLock = __TOTP_Lock($sFile)
    If @error Then Return SetError($TOTP_STORE_ERR_STORAGE, 0, 0)

    Local $bEntropy = __TOTP_GetEntropy($sFile)
    If @error Then
        Local $iErr = @error, $iExt = @extended
        __TOTP_Unlock($hLock)
        Return SetError($iErr, $iExt, 0)
    EndIf

    Local $sUsed = "|"
    Local $aNames = IniReadSectionNames($sFile)
    If IsArray($aNames) Then
        For $i = 1 To $aNames[0]
            Local $sExistingName = $aNames[$i]
            If $sExistingName <> "" Then $sUsed &= StringLower($sExistingName) & "|"
        Next
    EndIf

    Local $aNewIds[0], $aNewData[0], $iSkipped = 0

    For $i = 0 To UBound($aEntries) - 1

        Local $aEntry[5]
        For $j = 0 To 4
            $aEntry[$j] = $aEntries[$i][$j]
        Next
        Local $bDuplicate = False
        Local $sId = __TOTP_MigrationResolveId($sFile, $aEntry, $sUsed, $bDuplicate)
        If @error Then
            __TOTP_Unlock($hLock)
            Return SetError($TOTP_STORE_ERR_PARAMETER, 4, 0)
        EndIf
        If $bDuplicate Then
            $iSkipped += 1
            ContinueLoop
        EndIf

        $sUsed &= StringLower($sId) & "|"

        Local $sRecord = "A|" & $aEntry[0] & "|" & $aEntry[3] & "|30|" & $aEntry[4] & "|" & _
                Hex(StringToBinary($aEntry[1], 4)) & "|" & Hex(StringToBinary($aEntry[2], 4))
        Local $bCipher = __TOTP_DPAPI(StringToBinary(StringLower($sId) & "#" & $sRecord, 4), True, $bEntropy)
        If @error Then
            __TOTP_Unlock($hLock)
            Return SetError($TOTP_STORE_ERR_PROTECTION, 0, 0)
        EndIf

        ReDim $aNewIds[UBound($aNewIds) + 1]
        $aNewIds[UBound($aNewIds) - 1] = $sId
        ReDim $aNewData[UBound($aNewData) + 1]
        $aNewData[UBound($aNewData) - 1] = Hex($bCipher)

    Next

    If UBound($aNewIds) = 0 Then
        __TOTP_Unlock($hLock)
        Return SetError(0, $iSkipped, $aNewIds)
    EndIf

    Local $sTemp = __TOTP_CopyForUpdate($sFile)
    If @error Then
        __TOTP_Unlock($hLock)
        Return SetError($TOTP_STORE_ERR_STORAGE, 0, 0)
    EndIf

    For $i = 0 To UBound($aNewIds) - 1
        If Not IniWrite($sTemp, $aNewIds[$i], "data", $aNewData[$i]) Then
            FileDelete($sTemp)
            __TOTP_Unlock($hLock)
            Return SetError($TOTP_STORE_ERR_STORAGE, 0, 0)
        EndIf
    Next

    __TOTP_Commit($sFile, $sTemp)
    If @error Then
        __TOTP_Unlock($hLock)
        Return SetError($TOTP_STORE_ERR_STORAGE, 0, 0)
    EndIf

    __TOTP_Unlock($hLock)
    Return SetError(0, $iSkipped, $aNewIds)
EndFunc   ;==>_TOTP_Auth_ImportMigration

; #PASSWORD# =================================================================

; Returns True when the vault carries a master-password metadata section.
; A malformed metadata section still counts as protected and sets @error.
Func _TOTP_Store_IsProtected($sFile)
    If Not IsString($sFile) Or StringStripWS($sFile, 3) = "" Then _
            Return SetError($TOTP_STORE_ERR_PARAMETER, 0, False)
    Local $aMeta = __TOTP_ReadMeta($sFile)
    If @error Then Return SetError(@error, @extended, True)
    Return IsArray($aMeta)
EndFunc   ;==>_TOTP_Store_IsProtected

; Verifies the master password and caches its derived key for this process.
; An unprotected vault succeeds with an empty password. Already unlocked
; vaults stay unlocked if a wrong password is supplied.
; Failure: False and @error / @extended:
;   $TOTP_STORE_ERR_PARAMETER - invalid argument
;   $TOTP_STORE_ERR_STORAGE   - malformed vault metadata
;   $TOTP_STORE_ERR_CRYPTO    - PBKDF2/hash failure
;   $TOTP_STORE_ERR_PASSWORD  - 2 wrong password, 3 vault not protected
Func _TOTP_Store_Unlock($sFile, $sPassword)
    If Not IsString($sFile) Or StringStripWS($sFile, 3) = "" Or Not IsString($sPassword) Then _
            Return SetError($TOTP_STORE_ERR_PARAMETER, 0, False)

    Local $hLock = __TOTP_Lock($sFile)
    If @error Then Return SetError($TOTP_STORE_ERR_STORAGE, 0, False)

    Local $aMeta = __TOTP_ReadMeta($sFile)
    If @error Then
        __TOTP_Unlock($hLock)
        Return SetError($TOTP_STORE_ERR_STORAGE, 0, False)
    EndIf

    If Not IsArray($aMeta) Then
        __TOTP_Unlock($hLock)
        If $sPassword <> "" Then Return SetError($TOTP_STORE_ERR_PASSWORD, 3, False)
        Return True
    EndIf

    If $sPassword = "" Then
        __TOTP_Unlock($hLock)
        Return SetError($TOTP_STORE_ERR_PASSWORD, 2, False)
    EndIf

    Local $bKey = __TOTP_DeriveKey($sPassword, $aMeta[1], $aMeta[0])
    If @error Then
        __TOTP_Unlock($hLock)
        Return SetError($TOTP_STORE_ERR_CRYPTO, @error, False)
    EndIf

    If Not __TOTP_CheckKey($bKey, $aMeta) Then
        __TOTP_Unlock($hLock)
        Return SetError($TOTP_STORE_ERR_PASSWORD, 2, False)
    EndIf

    __TOTP_CacheSet($sFile, $bKey)
    __TOTP_Unlock($hLock)
    Return SetError(0, 0, True)
EndFunc   ;==>_TOTP_Store_Unlock

; Forgets the cached master-password key of this process for $sFile.
Func _TOTP_Store_Lock($sFile)
    If Not IsString($sFile) Or StringStripWS($sFile, 3) = "" Then _
            Return SetError($TOTP_STORE_ERR_PARAMETER, 0, False)
    __TOTP_CacheClear($sFile)
    Return True
EndFunc   ;==>_TOTP_Store_Lock

; Sets, changes or removes the vault master password.
;   Set:    current = "", new = password (8-256 chars)
;   Change: current = old password, new = new password
;   Remove: current = old password, new = ""
; Every record is re-encrypted through DPAPI entropy and the file is replaced
; atomically. On success the new key is cached (or the cache cleared when the
; password is removed).
; Failure: False and @error / @extended:
;   $TOTP_STORE_ERR_PARAMETER - 1 invalid argument, 2 invalid new password
;                              (policy or empty while unprotected)
;   $TOTP_STORE_ERR_PASSWORD  - 2 wrong current password, 3 state mismatch
;   $TOTP_STORE_ERR_STORAGE / PROTECTION / CRYPTO propagated.
Func _TOTP_Store_SetPassword($sFile, $sCurrentPassword, $sNewPassword)
    If Not IsString($sFile) Or StringStripWS($sFile, 3) = "" Or _
            Not IsString($sCurrentPassword) Or Not IsString($sNewPassword) Then _
            Return SetError($TOTP_STORE_ERR_PARAMETER, 1, False)

    If $sNewPassword <> "" And Not __TOTP_IsValidPassword($sNewPassword) Then _
            Return SetError($TOTP_STORE_ERR_PARAMETER, 2, False)

    Local $hLock = __TOTP_Lock($sFile)
    If @error Then Return SetError($TOTP_STORE_ERR_STORAGE, 0, False)

    Local $aMeta = __TOTP_ReadMeta($sFile)
    If @error Then
        __TOTP_Unlock($hLock)
        Return SetError($TOTP_STORE_ERR_STORAGE, 0, False)
    EndIf

    Local $bWasProtected = IsArray($aMeta)
    Local $bOldKey = Binary("")

    If $bWasProtected Then
        If $sCurrentPassword = "" Then
            __TOTP_Unlock($hLock)
            Return SetError($TOTP_STORE_ERR_PASSWORD, 2, False)
        EndIf
        $bOldKey = __TOTP_DeriveKey($sCurrentPassword, $aMeta[1], $aMeta[0])
        If @error Then
            __TOTP_Unlock($hLock)
            Return SetError($TOTP_STORE_ERR_CRYPTO, @error, False)
        EndIf
        If Not __TOTP_CheckKey($bOldKey, $aMeta) Then
            __TOTP_Unlock($hLock)
            Return SetError($TOTP_STORE_ERR_PASSWORD, 2, False)
        EndIf
    Else
        If $sCurrentPassword <> "" Then
            __TOTP_Unlock($hLock)
            Return SetError($TOTP_STORE_ERR_PASSWORD, 3, False)
        EndIf
        If $sNewPassword = "" Then
            __TOTP_Unlock($hLock)
            Return SetError($TOTP_STORE_ERR_PARAMETER, 2, False)
        EndIf
    EndIf

    Local $bNewKey = Binary(""), $aNewMeta[3]
    If $sNewPassword <> "" Then
        $bNewKey = __TOTP_CreatePasswordKey($sNewPassword, $aNewMeta)
        If @error Then
            __TOTP_Unlock($hLock)
            Return SetError($TOTP_STORE_ERR_CRYPTO, @error, False)
        EndIf
    EndIf

    __TOTP_RekeyVault($sFile, $bOldKey, $bNewKey, ($sNewPassword <> ""), $aNewMeta)
    If @error Then
        Local $iErr = @error, $iExt = @extended
        __TOTP_Unlock($hLock)
        Return SetError($iErr, $iExt, False)
    EndIf

    If $sNewPassword <> "" Then
        __TOTP_CacheSet($sFile, $bNewKey)
    Else
        __TOTP_CacheClear($sFile)
    EndIf

    __TOTP_Unlock($hLock)
    Return SetError(0, 0, True)
EndFunc   ;==>_TOTP_Store_SetPassword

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
    If @error Then Return SetError(@error, @extended, "")

    Return $sURI
EndFunc   ;==>__TOTP_Enroll

Func __TOTP_Check($sFile, $sId, $sCode, $iNow, $bActive)
    Local $aRec = __TOTP_Open($sFile, $sId, $iNow, $bActive)
    If @error Then Return SetError(@error, @extended, False)
    $iNow = @extended

    Local $bValid = _TOTP_Verify($aRec[1], $sCode, 1, 6, 30, $iNow)
    Local $iError = @error, $iStep = @extended
    If $iError = $TOTP_ERROR_INVALID_PARAMETER Then Return SetError(0, 0, False) ; malformed code
    If $iError Then Return SetError($TOTP_STORE_ERR_CRYPTO, $iError, False)

    If Not $bValid Then
        __TOTP_Fail($sFile, $sId, $aRec, $iNow)
        Return SetError(@error, @extended, False)
    EndIf

    ; Anti-replay: a time step is accepted only once.
    If $iStep <= Number($aRec[2]) Then Return SetError(0, 0, False)

    $aRec[2] = $iStep
    $aRec[3] = 0
    $aRec[4] = 0

    Local $aCodes[0]
    If Not $bActive Then
        $aRec[5] = "1"
        $aCodes = __TOTP_NewRecovery($sId, $aRec)
        If @error Then Return SetError(@error, @extended, False)
    EndIf

    __TOTP_Save($sFile, $sId, __TOTP_Join($aRec))
    If @error Then Return SetError(@error, @extended, False)

    If $bActive Then Return SetError(0, 0, True)
    Return SetError(0, 0, $aCodes)
EndFunc   ;==>__TOTP_Check

Func __TOTP_Recover($sFile, $sId, $sCode, $iNow)
    Local $aRec = __TOTP_Open($sFile, $sId, $iNow, True)
    If @error Then Return SetError(@error, @extended, False)
    $iNow = @extended

    $sCode = StringUpper(StringRegExpReplace($sCode, "[\s-]", ""))

    Local $iMatch = -1
    Local $sEntries = $aRec[6]
    If StringRight($sEntries, 1) = "," Then $sEntries = StringLeft($sEntries, StringLen($sEntries) - 1)

    Local $aEntries[0]
    If $sEntries <> "" Then

        $aEntries = StringSplit($sEntries, ",", 2)

        For $i = 0 To UBound($aEntries) - 1

            Local $sEntry = $aEntries[$i]
            Local $iColon = StringInStr($sEntry, ":")

            If $iColon Then
                ; Current format: salt:iterated-hash.
                Local $sSalt = StringLeft($sEntry, $iColon - 1)
                Local $sHash = __TOTP_HashRecovery($sId, $sCode, $sSalt)
                If @error Then Return SetError($TOTP_STORE_ERR_CRYPTO, 0, False)
                If _TOTP_Equals($sHash, StringMid($sEntry, $iColon + 1)) Then $iMatch = $i
            Else
                ; Legacy v1.0 format: unsalted SHA-256 of "id:code".
                Local $sLegacy = __TOTP_Hash($sId, $sCode)
                If @error Then Return SetError($TOTP_STORE_ERR_CRYPTO, 0, False)
                If _TOTP_Equals($sLegacy, $sEntry) Then $iMatch = $i
            EndIf

        Next

    EndIf

    If $iMatch < 0 Then
        __TOTP_Fail($sFile, $sId, $aRec, $iNow)
        Return SetError(@error, @extended, False)
    EndIf

    ; Remove the consumed code and clear the failure state.
    Local $sRemaining = ""
    For $i = 0 To UBound($aEntries) - 1
        If $i <> $iMatch Then $sRemaining &= $aEntries[$i] & ","
    Next
    $aRec[6] = $sRemaining
    $aRec[3] = 0
    $aRec[4] = 0

    __TOTP_Save($sFile, $sId, __TOTP_Join($aRec))
    If @error Then Return SetError(@error, @extended, False)

    Return SetError(0, 0, True)
EndFunc   ;==>__TOTP_Recover

Func __TOTP_Status($sFile, $sId, $iNow)
    Local $aRec = __TOTP_Load($sFile, $sId, "V", 7)
    If @error Then Return SetError(@error, @extended, 0)

    $iNow = __TOTP_NormalizeTime($iNow)
    If @error Then Return SetError(@error, @extended, 0)

    Local $aResult[6]
    $aResult[0] = ($aRec[5] = "1") ? "active" : "pending"
    $aResult[1] = Number($aRec[2])
    $aResult[2] = Number($aRec[3])
    $aResult[3] = Number($aRec[4])
    $aResult[4] = ($iNow < $aResult[3]) ? $aResult[3] - $iNow : 0
    $aResult[5] = __TOTP_CountRecovery($aRec[6])

    Return SetError(0, 0, $aResult)
EndFunc   ;==>__TOTP_Status

Func __TOTP_UnlockRecord($sFile, $sId)
    Local $aRec = __TOTP_Load($sFile, $sId, "V", 7)
    If @error Then Return SetError(@error, @extended, False)

    $aRec[3] = 0
    $aRec[4] = 0

    __TOTP_Save($sFile, $sId, __TOTP_Join($aRec))
    If @error Then Return SetError(@error, @extended, False)

    Return SetError(0, 0, True)
EndFunc   ;==>__TOTP_UnlockRecord

Func __TOTP_Regenerate($sFile, $sId, $sCode, $iNow)
    ; A valid code is verified, consumed and resets the failure state.
    Local $bOk = __TOTP_Check($sFile, $sId, $sCode, $iNow, True)
    If @error Then Return SetError(@error, @extended, False)
    If Not $bOk Then Return SetError(0, 0, False)

    Local $aRec = __TOTP_Load($sFile, $sId, "V", 7)
    If @error Then Return SetError(@error, @extended, False)

    Local $aCodes = __TOTP_NewRecovery($sId, $aRec)
    If @error Then Return SetError(@error, @extended, False)

    __TOTP_Save($sFile, $sId, __TOTP_Join($aRec))
    If @error Then Return SetError(@error, @extended, False)

    Return SetError(0, 0, $aCodes)
EndFunc   ;==>__TOTP_Regenerate

; Generates a fresh set of recovery codes and stores their salted hashes in
; $aRec[6] as "salt:hash," entries. Returns the clear-text codes once.
Func __TOTP_NewRecovery($sId, ByRef $aRec)
    Local $aCodes[$TOTP_STORE_RECOVERY_COUNT]
    Local $sRandom, $sSalt, $sHash

    $aRec[6] = ""

    For $i = 0 To $TOTP_STORE_RECOVERY_COUNT - 1

        $sRandom = _TOTP_GenerateSecret()
        If @error Then Return SetError($TOTP_STORE_ERR_CRYPTO, 0, 0)
        $aCodes[$i] = StringLeft($sRandom, $TOTP_STORE_RECOVERY_LENGTH)

        $sSalt = _TOTP_GenerateSecret()
        If @error Then Return SetError($TOTP_STORE_ERR_CRYPTO, 0, 0)

        $sHash = __TOTP_HashRecovery($sId, $aCodes[$i], $sSalt)
        If @error Then Return SetError($TOTP_STORE_ERR_CRYPTO, 0, 0)

        $aRec[6] &= $sSalt & ":" & $sHash & ","

    Next

    Return SetError(0, 0, $aCodes)
EndFunc   ;==>__TOTP_NewRecovery

Func __TOTP_CountRecovery($sList)
    If $sList = "" Then Return 0
    Local $sClean = StringRegExpReplace($sList, ",+\z", "")
    If $sClean = "" Then Return 0
    Local $aEntries = StringSplit($sClean, ",", 2)
    Return UBound($aEntries)
EndFunc   ;==>__TOTP_CountRecovery

; Loads a verifier record and checks state and lockout. @extended = current time.
Func __TOTP_Open($sFile, $sId, $iNow, $bActive)
    Local $aRec = __TOTP_Load($sFile, $sId, "V", 7)
    If @error Then Return SetError(@error, @extended, 0)

    If ($aRec[5] = "1") <> $bActive Then Return SetError($TOTP_STORE_ERR_STATE, 0, 0)

    $iNow = __TOTP_NormalizeTime($iNow)
    If @error Then Return SetError(@error, @extended, 0)

    If $iNow < Number($aRec[4]) Then Return SetError($TOTP_STORE_ERR_LOCKED, Number($aRec[4]) - $iNow, 0)

    Return SetError(0, $iNow, $aRec)
EndFunc   ;==>__TOTP_Open

; Resolves Default to the current Unix time and rejects any other non-integer
; or negative override, so a caller cannot coerce an invalid value to 0.
Func __TOTP_NormalizeTime($iNow)
    If IsKeyword($iNow) = 1 Then
        $iNow = __TOTP_GetUnixTime()
        If @error Then Return SetError($TOTP_STORE_ERR_STATE, 0, 0)
    ElseIf Not IsInt($iNow) Or $iNow < 0 Then
        Return SetError($TOTP_STORE_ERR_PARAMETER, 0, 0)
    EndIf
    Return SetError(0, 0, $iNow)
EndFunc   ;==>__TOTP_NormalizeTime

Func __TOTP_Fail($sFile, $sId, $aRec, $iNow)
    $aRec[3] = Number($aRec[3]) + 1

    If Mod($aRec[3], $TOTP_STORE_MAX_FAILURES) = 0 Then
        Local $iTier = Int($aRec[3] / $TOTP_STORE_MAX_FAILURES)
        Local $iDelay = 86400
        ; 300 * 2^8 = 76800 <= 86400, so tier 9 and above are capped.
        If $iTier <= 9 Then $iDelay = $TOTP_STORE_LOCK_SECONDS * 2 ^ ($iTier - 1)
        If $iDelay > 86400 Then $iDelay = 86400
        $aRec[4] = $iNow + Int($iDelay)
    EndIf

    __TOTP_Save($sFile, $sId, __TOTP_Join($aRec))
    Return SetError(@error, @extended, 0)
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

; Legacy v1.0 recovery hash, kept to verify codes issued by older versions.
Func __TOTP_Hash($sId, $sCode)
    Local $bHash = _Crypt_HashData(StringToBinary(StringLower($sId) & ":" & $sCode, 4), $CALG_SHA_256)
    If @error Then Return SetError(1, 0, "")
    Return Hex($bHash)
EndFunc   ;==>__TOTP_Hash

; Salted iterated SHA-256 recovery hash (v2.0 format).
Func __TOTP_HashRecovery($sId, $sCode, $sSalt)
    Local $bHash = StringToBinary(StringLower($sId) & ":" & $sCode & ":" & $sSalt, 4)
    For $i = 1 To $TOTP_STORE_RECOVERY_ROUNDS
        $bHash = _Crypt_HashData($bHash, $CALG_SHA_256)
        If @error Then Return SetError(1, 0, "")
    Next
    Return Hex($bHash)
EndFunc   ;==>__TOTP_HashRecovery

Func __TOTP_Load($sFile, $sId, $sKind, $iFields)
    If Not __TOTP_IsId($sId) Then Return SetError($TOTP_STORE_ERR_PARAMETER, 0, 0)

    Local $bEntropy = __TOTP_GetEntropy($sFile)
    If @error Then Return SetError(@error, @extended, 0)

    Local $sData = IniRead($sFile, $sId, "data", "")
    If $sData = "" Then Return SetError($TOTP_STORE_ERR_NOT_FOUND, 0, 0)

    Local $bPlain = __TOTP_DPAPI(Binary("0x" & $sData), False, $bEntropy)
    If @error Then Return SetError($TOTP_STORE_ERR_PROTECTION, 0, 0)

    ; The ID is stored inside the record so that records cannot be swapped.
    Local $aParts = StringSplit(BinaryToString($bPlain, 4), "#", 2)
    If UBound($aParts) <> 2 Or $aParts[0] <> StringLower($sId) Then Return SetError($TOTP_STORE_ERR_STORAGE, 0, 0)

    Local $aRec = StringSplit($aParts[1], "|", 2)

    ; v2.0 authenticator records had 6 fields and no stored issuer. Add an
    ; empty field so old vaults remain readable and fall back to the label.
    If $sKind = "A" And UBound($aRec) = 6 Then
        ReDim $aRec[7]
        $aRec[6] = ""
    EndIf

    If UBound($aRec) <> $iFields Or $aRec[0] <> $sKind Then Return SetError($TOTP_STORE_ERR_STORAGE, 0, 0)

    Return SetError(0, 0, $aRec)
EndFunc   ;==>__TOTP_Load

Func __TOTP_Save($sFile, $sId, $sRecord)
    Local $bEntropy = __TOTP_GetEntropy($sFile)
    If @error Then Return SetError(@error, @extended, False)

    Local $bCipher = __TOTP_DPAPI(StringToBinary(StringLower($sId) & "#" & $sRecord, 4), True, $bEntropy)
    If @error Then Return SetError($TOTP_STORE_ERR_PROTECTION, 0, False)

    Local $sTemp = __TOTP_CopyForUpdate($sFile)
    If @error Then Return SetError($TOTP_STORE_ERR_STORAGE, 0, False)

    If Not IniWrite($sTemp, $sId, "data", Hex($bCipher)) Then
        FileDelete($sTemp)
        Return SetError($TOTP_STORE_ERR_STORAGE, 0, False)
    EndIf

    __TOTP_Commit($sFile, $sTemp)
    If @error Then Return SetError($TOTP_STORE_ERR_STORAGE, 0, False)

    Return True
EndFunc   ;==>__TOTP_Save

Func __TOTP_DPAPI($bInput, $bProtect, $bEntropy = 0)
    If Not IsBinary($bInput) Or BinaryLen($bInput) = 0 Then Return SetError(1, 0, 0)

    Local $tData = DllStructCreate("byte[" & BinaryLen($bInput) & "]")
    DllStructSetData($tData, 1, $bInput)

    Local $tIn = DllStructCreate("dword Size;ptr Data")
    Local $tOut = DllStructCreate("dword Size;ptr Data")
    $tIn.Size = BinaryLen($bInput)
    $tIn.Data = DllStructGetPtr($tData)

    Local $tEntropy = 0, $tEntropyData = 0, $pEntropy = 0
    If IsBinary($bEntropy) And BinaryLen($bEntropy) > 0 Then
        $tEntropyData = DllStructCreate("byte[" & BinaryLen($bEntropy) & "]")
        DllStructSetData($tEntropyData, 1, $bEntropy)
        $tEntropy = DllStructCreate("dword Size;ptr Data")
        $tEntropy.Size = BinaryLen($bEntropy)
        $tEntropy.Data = DllStructGetPtr($tEntropyData)
        $pEntropy = DllStructGetPtr($tEntropy)
    EndIf

    Local $sFunction = $bProtect ? "CryptProtectData" : "CryptUnprotectData"
    ; 1 = CRYPTPROTECT_UI_FORBIDDEN
    Local $aCall = DllCall("crypt32.dll", "bool", $sFunction, "struct*", $tIn, "ptr", 0, _
            "ptr", $pEntropy, "ptr", 0, "ptr", 0, "dword", 1, "struct*", $tOut)
    If @error Then Return SetError(1, 0, 0)
    If Not $aCall[0] Then Return SetError(2, 0, 0)

    Local $tResult = DllStructCreate("byte[" & $tOut.Size & "]", $tOut.Data)
    Local $bResult = DllStructGetData($tResult, 1)
    DllCall("kernel32.dll", "handle", "LocalFree", "handle", $tOut.Data)

    Return $bResult
EndFunc   ;==>__TOTP_DPAPI

; Serializes read-modify-write operations on one vault file across processes
; and Windows sessions of the same user. The mutex name is derived from the
; user name and normalized file path in the Global namespace, so unrelated
; vaults and other users' vaults do not block each other.
Func __TOTP_Lock($sFile)
    Local $sName = __TOTP_LockName($sFile)

    Local $aMutex = DllCall("kernel32.dll", "handle", "CreateMutexW", "ptr", 0, "bool", False, "wstr", $sName)
    If @error Or Not $aMutex[0] Then Return SetError(1, 0, 0)

    Local $aWait = DllCall("kernel32.dll", "dword", "WaitForSingleObject", "handle", $aMutex[0], "dword", 5000)
    If @error Or ($aWait[0] <> 0 And $aWait[0] <> 0x80) Then
        DllCall("kernel32.dll", "bool", "CloseHandle", "handle", $aMutex[0])
        Return SetError(2, 0, 0)
    EndIf

    Return $aMutex[0]
EndFunc   ;==>__TOTP_Lock

Func __TOTP_LockName($sFile)
    Local $sPath = __TOTP_NormalizePath($sFile)
    Local $sKey = StringLower(@UserName) & "|" & $sPath
    Local $bHash = _Crypt_HashData(StringToBinary($sKey, 4), $CALG_SHA_256)
    If @error Then Return "Global\TOTP_Store"
    Return "Global\TOTP_Store_" & StringLeft(Hex($bHash), 32)
EndFunc   ;==>__TOTP_LockName

Func __TOTP_NormalizePath($sFile)
    Local $sPath = StringStripWS($sFile, 3)
    If Not StringRegExp($sPath, "^(?i)([a-z]:\\|\\\\)") Then $sPath = @WorkingDir & "\" & $sPath
    Return StringLower(StringReplace($sPath, "/", "\"))
EndFunc   ;==>__TOTP_NormalizePath

Func __TOTP_Unlock($hMutex)
    DllCall("kernel32.dll", "bool", "ReleaseMutex", "handle", $hMutex)
    DllCall("kernel32.dll", "bool", "CloseHandle", "handle", $hMutex)
EndFunc   ;==>__TOTP_Unlock

Func __TOTP_RecordFromParsed(Const ByRef $aParsed)
    Return "A|" & $aParsed[4] & "|" & $aParsed[5] & "|" & $aParsed[6] & "|" & _
            $aParsed[7] & "|" & Hex(StringToBinary($aParsed[1], 4)) & "|" & _
            Hex(StringToBinary($aParsed[2], 4))
EndFunc   ;==>__TOTP_RecordFromParsed

Func __TOTP_CopyForUpdate($sFile)
    Local $sTemp = $sFile & ".tmp." & @AutoItPID & "." & Random(100000000, 999999999, 1)
    If FileExists($sTemp) Then FileDelete($sTemp)
    If FileExists($sFile) Then
        Local $bCopied = False
        For $i = 1 To 10
            If FileCopy($sFile, $sTemp, 1) Then
                $bCopied = True
                ExitLoop
            EndIf
            Sleep(20)
        Next
        If Not $bCopied Then Return SetError($TOTP_STORE_ERR_STORAGE, 0, "")
    EndIf
    Return SetError(0, 0, $sTemp)
EndFunc   ;==>__TOTP_CopyForUpdate

Func __TOTP_Commit($sFile, $sTemp)
    For $i = 1 To 10
        Local $aCall = DllCall("kernel32.dll", "bool", "MoveFileExW", "wstr", $sTemp, "wstr", $sFile, "dword", 0x9)
        If Not @error And $aCall[0] Then Return SetError(0, 0, True)
        Sleep(20)
    Next
    FileDelete($sTemp)
    Return SetError($TOTP_STORE_ERR_STORAGE, 0, False)
EndFunc   ;==>__TOTP_Commit

Func __TOTP_IsValidPassword($sPassword)
    If Not IsString($sPassword) Then Return False
    Local $iLen = StringLen($sPassword)
    If $iLen < $TOTP_STORE_PASSWORD_MIN Or $iLen > $TOTP_STORE_PASSWORD_MAX Then Return False
    If StringRegExp($sPassword, "[\x00-\x1F\x7F]") Then Return False
    Return True
EndFunc   ;==>__TOTP_IsValidPassword

Func __TOTP_ReadMeta($sFile)
    Local $aSection = IniReadSection($sFile, $TOTP_STORE_META_SECTION)
    If @error Or Not IsArray($aSection) Then Return SetError(0, 0, 0)

    Local $sVersion = IniRead($sFile, $TOTP_STORE_META_SECTION, "version", "")
    Local $sKdf = IniRead($sFile, $TOTP_STORE_META_SECTION, "kdf", "")
    Local $sIterations = IniRead($sFile, $TOTP_STORE_META_SECTION, "iterations", "")
    Local $sSalt = IniRead($sFile, $TOTP_STORE_META_SECTION, "salt", "")
    Local $sVerifier = IniRead($sFile, $TOTP_STORE_META_SECTION, "verifier", "")

    If $sVersion <> $TOTP_STORE_META_VERSION Or $sKdf <> $TOTP_STORE_KDF Then _
            Return SetError($TOTP_STORE_ERR_STORAGE, 0, 0)
    If Not StringRegExp($sIterations, "^\d{1,9}\z") Then _
            Return SetError($TOTP_STORE_ERR_STORAGE, 0, 0)
    If Not StringRegExp($sSalt, "^[0-9A-Fa-f]{32}\z") Then _
            Return SetError($TOTP_STORE_ERR_STORAGE, 0, 0)
    If Not StringRegExp($sVerifier, "^[0-9A-Fa-f]{64}\z") Then _
            Return SetError($TOTP_STORE_ERR_STORAGE, 0, 0)

    Local $iIterations = Int(Number($sIterations))
    If $iIterations < 1000 Or $iIterations > 10000000 Then _
            Return SetError($TOTP_STORE_ERR_STORAGE, 0, 0)

    Local $aMeta[3]
    $aMeta[0] = $iIterations
    $aMeta[1] = Binary("0x" & $sSalt)
    $aMeta[2] = Binary("0x" & $sVerifier)
    Return SetError(0, 0, $aMeta)
EndFunc   ;==>__TOTP_ReadMeta

Func __TOTP_DeriveKey($sPassword, $bSalt, $iIterations)
    If Not IsString($sPassword) Or $sPassword = "" Then Return SetError(1, 0, Binary(""))
    If Not IsBinary($bSalt) Or BinaryLen($bSalt) = 0 Then Return SetError(1, 0, Binary(""))
    If Not IsInt($iIterations) Or $iIterations < 1 Then Return SetError(1, 0, Binary(""))

    Local $aOpen = DllCall("bcrypt.dll", "long", "BCryptOpenAlgorithmProvider", _
            "handle*", 0, "wstr", "SHA256", "ptr", 0, "dword", 0x8)
    If @error Or $aOpen[0] <> 0 Then Return SetError(2, 0, Binary(""))
    Local $hAlg = $aOpen[1]

    Local $bPassword = StringToBinary($sPassword, 4)
    Local $tPassword = DllStructCreate("byte[" & BinaryLen($bPassword) & "]")
    DllStructSetData($tPassword, 1, $bPassword)
    Local $tSalt = DllStructCreate("byte[" & BinaryLen($bSalt) & "]")
    DllStructSetData($tSalt, 1, $bSalt)
    Local $tOut = DllStructCreate("byte[32]")

    Local $aCall = DllCall("bcrypt.dll", "long", "BCryptDeriveKeyPBKDF2", _
            "handle", $hAlg, _
            "ptr", DllStructGetPtr($tPassword), "ulong", BinaryLen($bPassword), _
            "ptr", DllStructGetPtr($tSalt), "ulong", BinaryLen($bSalt), _
            "uint64", $iIterations, _
            "ptr", DllStructGetPtr($tOut), "ulong", 32, "ulong", 0)
    Local $iCallErr = @error
    Local $iStatus = ($iCallErr ? -1 : $aCall[0])
    DllCall("bcrypt.dll", "long", "BCryptCloseAlgorithmProvider", "handle", $hAlg, "ulong", 0)

    If $iCallErr Or $iStatus <> 0 Then Return SetError(3, $iCallErr, Binary(""))
    Return SetError(0, 0, DllStructGetData($tOut, 1))
EndFunc   ;==>__TOTP_DeriveKey

Func __TOTP_MakeVerifier($bKey, $bSalt)
    Local $sData = Hex($bKey) & Hex($bSalt) & Hex(StringToBinary("TOTP_Store_MasterPassword_v1", 4))
    Local $bHash = _Crypt_HashData(Binary("0x" & $sData), $CALG_SHA_256)
    If @error Then Return SetError(1, 0, Binary(""))
    Return SetError(0, 0, $bHash)
EndFunc   ;==>__TOTP_MakeVerifier

Func __TOTP_CheckKey($bKey, Const ByRef $aMeta)
    Local $bVerifier = __TOTP_MakeVerifier($bKey, $aMeta[1])
    If @error Then Return False
    Return _TOTP_Equals(Hex($bVerifier), Hex($aMeta[2]))
EndFunc   ;==>__TOTP_CheckKey

Func __TOTP_CreatePasswordKey($sPassword, ByRef $aMeta)
    Local $sRandom = _TOTP_GenerateSecret(16)
    If @error Then Return SetError(1, 0, Binary(""))
    Local $bSalt = __TOTP_Base32Decode($sRandom)
    If @error Or BinaryLen($bSalt) <> 16 Then Return SetError(2, 0, Binary(""))

    Local $bKey = __TOTP_DeriveKey($sPassword, $bSalt, $TOTP_STORE_PBKDF2_ITERATIONS)
    If @error Then Return SetError(@error, @extended, Binary(""))

    Local $bVerifier = __TOTP_MakeVerifier($bKey, $bSalt)
    If @error Then Return SetError(4, 0, Binary(""))

    $aMeta[0] = $TOTP_STORE_PBKDF2_ITERATIONS
    $aMeta[1] = $bSalt
    $aMeta[2] = $bVerifier
    Return SetError(0, 0, $bKey)
EndFunc   ;==>__TOTP_CreatePasswordKey

Func __TOTP_WriteMeta($sFile, Const ByRef $aMeta)
    If Not IniWrite($sFile, $TOTP_STORE_META_SECTION, "version", $TOTP_STORE_META_VERSION) Then _
            Return SetError($TOTP_STORE_ERR_STORAGE, 0, False)
    If Not IniWrite($sFile, $TOTP_STORE_META_SECTION, "kdf", $TOTP_STORE_KDF) Then _
            Return SetError($TOTP_STORE_ERR_STORAGE, 0, False)
    If Not IniWrite($sFile, $TOTP_STORE_META_SECTION, "iterations", String($aMeta[0])) Then _
            Return SetError($TOTP_STORE_ERR_STORAGE, 0, False)
    If Not IniWrite($sFile, $TOTP_STORE_META_SECTION, "salt", Hex($aMeta[1])) Then _
            Return SetError($TOTP_STORE_ERR_STORAGE, 0, False)
    If Not IniWrite($sFile, $TOTP_STORE_META_SECTION, "verifier", Hex($aMeta[2])) Then _
            Return SetError($TOTP_STORE_ERR_STORAGE, 0, False)
    Return SetError(0, 0, True)
EndFunc   ;==>__TOTP_WriteMeta

Func __TOTP_CacheSet($sFile, $bKey)
    Local $sPath = __TOTP_NormalizePath($sFile)
    For $i = 0 To UBound($g_aTOTPStoreCachePaths) - 1
        If $g_aTOTPStoreCachePaths[$i] = $sPath Then
            $g_aTOTPStoreCacheKeys[$i] = $bKey
            Return True
        EndIf
    Next
    Local $iCount = UBound($g_aTOTPStoreCachePaths)
    ReDim $g_aTOTPStoreCachePaths[$iCount + 1]
    ReDim $g_aTOTPStoreCacheKeys[$iCount + 1]
    $g_aTOTPStoreCachePaths[$iCount] = $sPath
    $g_aTOTPStoreCacheKeys[$iCount] = $bKey
    Return True
EndFunc   ;==>__TOTP_CacheSet

Func __TOTP_CacheGet($sFile)
    Local $sPath = __TOTP_NormalizePath($sFile)
    For $i = 0 To UBound($g_aTOTPStoreCachePaths) - 1
        If $g_aTOTPStoreCachePaths[$i] = $sPath Then
            If IsBinary($g_aTOTPStoreCacheKeys[$i]) And BinaryLen($g_aTOTPStoreCacheKeys[$i]) > 0 Then _
                    Return SetError(0, 0, $g_aTOTPStoreCacheKeys[$i])
            ExitLoop
        EndIf
    Next
    Return SetError(1, 0, Binary(""))
EndFunc   ;==>__TOTP_CacheGet

Func __TOTP_CacheClear($sFile)
    Local $sPath = __TOTP_NormalizePath($sFile)
    For $i = 0 To UBound($g_aTOTPStoreCachePaths) - 1
        If $g_aTOTPStoreCachePaths[$i] = $sPath Then
            $g_aTOTPStoreCacheKeys[$i] = Binary("")
        EndIf
    Next
    Return True
EndFunc   ;==>__TOTP_CacheClear

Func __TOTP_GetEntropy($sFile)
    Local $aMeta = __TOTP_ReadMeta($sFile)
    If @error Then Return SetError(@error, @extended, Binary(""))
    If Not IsArray($aMeta) Then Return SetError(0, 0, Binary(""))

    Local $bKey = __TOTP_CacheGet($sFile)
    If @error Or Not IsBinary($bKey) Or BinaryLen($bKey) = 0 Then _
            Return SetError($TOTP_STORE_ERR_PASSWORD, 1, Binary(""))
    If Not __TOTP_CheckKey($bKey, $aMeta) Then
        __TOTP_CacheClear($sFile)
        Return SetError($TOTP_STORE_ERR_PASSWORD, 1, Binary(""))
    EndIf
    Return SetError(0, 0, $bKey)
EndFunc   ;==>__TOTP_GetEntropy

Func __TOTP_RekeyVault($sFile, $bOldKey, $bNewKey, $bProtectNew, Const ByRef $aNewMeta)
    Local $sTemp = __TOTP_CopyForUpdate($sFile)
    If @error Then Return SetError($TOTP_STORE_ERR_STORAGE, 0, False)

    Local $aNames = IniReadSectionNames($sFile)
    If IsArray($aNames) Then
        For $i = 1 To $aNames[0]
            Local $sId = $aNames[$i]
            If Not __TOTP_IsId($sId) Then ContinueLoop

            Local $sData = IniRead($sFile, $sId, "data", "")
            If $sData = "" Then ContinueLoop

            Local $bPlain = __TOTP_DPAPI(Binary("0x" & $sData), False, $bOldKey)
            If @error Then
                FileDelete($sTemp)
                Return SetError($TOTP_STORE_ERR_PROTECTION, 0, False)
            EndIf

            Local $sPlain = BinaryToString($bPlain, 4)
            Local $sPrefix = StringLower($sId) & "#"
            If StringLeft($sPlain, StringLen($sPrefix)) <> $sPrefix Then
                FileDelete($sTemp)
                Return SetError($TOTP_STORE_ERR_STORAGE, 0, False)
            EndIf

            Local $bCipher = __TOTP_DPAPI(StringToBinary($sPlain, 4), True, $bNewKey)
            If @error Then
                FileDelete($sTemp)
                Return SetError($TOTP_STORE_ERR_PROTECTION, 0, False)
            EndIf

            If Not IniWrite($sTemp, $sId, "data", Hex($bCipher)) Then
                FileDelete($sTemp)
                Return SetError($TOTP_STORE_ERR_STORAGE, 0, False)
            EndIf
        Next
    EndIf

    If $bProtectNew Then
        __TOTP_WriteMeta($sTemp, $aNewMeta)
        If @error Then
            FileDelete($sTemp)
            Return SetError($TOTP_STORE_ERR_STORAGE, 0, False)
        EndIf
    Else
        IniDelete($sTemp, $TOTP_STORE_META_SECTION)
    EndIf

    __TOTP_Commit($sFile, $sTemp)
    If @error Then Return SetError($TOTP_STORE_ERR_STORAGE, 0, False)
    Return SetError(0, 0, True)
EndFunc   ;==>__TOTP_RekeyVault

Func __TOTP_MigrationIdBase($sLabel)
    Local $sBase = StringStripWS($sLabel, 3)
    If $sBase = "" Then $sBase = "account"
    $sBase = StringRegExpReplace($sBase, "[^A-Za-z0-9._@-]+", "-")
    $sBase = StringRegExpReplace($sBase, "^-+|-+\z", "")
    If $sBase = "" Then $sBase = "account"
    If StringLen($sBase) > 56 Then $sBase = StringLeft($sBase, 56)
    $sBase = StringRegExpReplace($sBase, "[-.]+\z", "")
    If $sBase = "" Then $sBase = "account"
    Return $sBase
EndFunc   ;==>__TOTP_MigrationIdBase

Func __TOTP_MigrationResolveId($sFile, Const ByRef $aEntry, $sUsed, ByRef $bDuplicate)
    $bDuplicate = False
    Local $sBase = __TOTP_MigrationIdBase($aEntry[1])
    Local $iSuffix = 1

    While $iSuffix <= 9999
        Local $sCandidate = $sBase
        If $iSuffix > 1 Then
            Local $sTail = "-" & $iSuffix
            Local $iKeep = 64 - StringLen($sTail)
            $sCandidate = StringLeft($sBase, $iKeep) & $sTail
        EndIf

        If Not StringInStr($sUsed, "|" & StringLower($sCandidate) & "|") Then Return $sCandidate

        If IniRead($sFile, $sCandidate, "data", "") <> "" Then
            Local $aRec = __TOTP_Load($sFile, $sCandidate, "A", 7)
            If Not @error Then
                If $aRec[1] = $aEntry[0] And Number($aRec[2]) = $aEntry[3] And _
                        Number($aRec[3]) = 30 And $aRec[4] = $aEntry[4] And _
                        $aRec[5] = Hex(StringToBinary($aEntry[1], 4)) And _
                        $aRec[6] = Hex(StringToBinary($aEntry[2], 4)) Then
                    $bDuplicate = True
                    Return ""
                EndIf
            EndIf
        EndIf

        $iSuffix += 1
    WEnd

    Return SetError(1, 0, "")
EndFunc   ;==>__TOTP_MigrationResolveId

Func __TOTP_Base64Value($sChar)
    If StringLen($sChar) <> 1 Then Return -1
    Local $iCode = Asc($sChar)
    If $iCode >= 65 And $iCode <= 90 Then Return $iCode - 65
    If $iCode >= 97 And $iCode <= 122 Then Return $iCode - 97 + 26
    If $iCode >= 48 And $iCode <= 57 Then Return $iCode - 48 + 52
    If $iCode = 43 Then Return 62
    If $iCode = 47 Then Return 63
    Return -1
EndFunc   ;==>__TOTP_Base64Value

Func __TOTP_Base64Decode($sInput)
    If Not IsString($sInput) Then Return SetError(1, 0, Binary(""))
    Local $sClean = StringRegExpReplace($sInput, "\s", "")
    If $sClean = "" Then Return SetError(1, 0, Binary(""))
    $sClean = StringReplace(StringReplace($sClean, "-", "+"), "_", "/")

    Local $iPadPos = StringInStr($sClean, "=")
    Local $sBody = $sClean
    If $iPadPos Then
        $sBody = StringLeft($sClean, $iPadPos - 1)
        Local $sPad = StringMid($sClean, $iPadPos)
        If Not StringRegExp($sPad, "^={1,2}\z") Then Return SetError(2, 0, Binary(""))
        If Mod(StringLen($sClean), 4) <> 0 Then Return SetError(2, 0, Binary(""))
        If StringLen($sPad) = 1 And Mod(StringLen($sBody), 4) <> 3 Then Return SetError(2, 0, Binary(""))
        If StringLen($sPad) = 2 And Mod(StringLen($sBody), 4) <> 2 Then Return SetError(2, 0, Binary(""))
    Else
        If Mod(StringLen($sBody), 4) = 1 Then Return SetError(2, 0, Binary(""))
    EndIf

    If $sBody = "" Then Return SetError(1, 0, Binary(""))
    If Not StringRegExp($sBody, "^[A-Za-z0-9+/]+\z") Then Return SetError(2, 0, Binary(""))

    Local $sHex = "", $iLen = StringLen($sBody), $i = 1
    While $i <= $iLen
        Local $iRemain = $iLen - $i + 1
        Local $iCount = ($iRemain >= 4) ? 4 : $iRemain
        Local $sChunk = StringMid($sBody, $i, $iCount)
        Local $aVals[4] = [0, 0, 0, 0]
        For $j = 1 To $iCount
            Local $iVal = __TOTP_Base64Value(StringMid($sChunk, $j, 1))
            If $iVal < 0 Then Return SetError(2, 0, Binary(""))
            $aVals[$j - 1] = $iVal
        Next

        If $iCount = 4 Then
            $sHex &= Hex(BitOR(BitShift($aVals[0], -2), BitShift($aVals[1], 4)), 2)
            $sHex &= Hex(BitOR(BitAND(BitShift($aVals[1], -4), 0xF0), BitShift($aVals[2], 2)), 2)
            $sHex &= Hex(BitOR(BitAND(BitShift($aVals[2], -6), 0xC0), $aVals[3]), 2)
        ElseIf $iCount = 3 Then
            If BitAND($aVals[2], 0x03) <> 0 Then Return SetError(2, 0, Binary(""))
            $sHex &= Hex(BitOR(BitShift($aVals[0], -2), BitShift($aVals[1], 4)), 2)
            $sHex &= Hex(BitOR(BitAND(BitShift($aVals[1], -4), 0xF0), BitShift($aVals[2], 2)), 2)
        ElseIf $iCount = 2 Then
            If BitAND($aVals[1], 0x0F) <> 0 Then Return SetError(2, 0, Binary(""))
            $sHex &= Hex(BitOR(BitShift($aVals[0], -2), BitShift($aVals[1], 4)), 2)
        Else
            Return SetError(2, 0, Binary(""))
        EndIf

        $i += $iCount
    WEnd

    If $sHex = "" Then Return SetError(2, 0, Binary(""))
    Return SetError(0, 0, Binary("0x" & $sHex))
EndFunc   ;==>__TOTP_Base64Decode

Func __TOTP_ProtoReadVarint($bData, ByRef $iPos, ByRef $vValue)
    Local $iLen = BinaryLen($bData)
    Local $iShift = 0, $iCount = 0, $vResult = 0, $bHigh = False, $iByte = 0

    While $iPos <= $iLen
        $iByte = Number(BinaryMid($bData, $iPos, 1))
        $iPos += 1
        $iCount += 1
        If $iCount > 10 Then Return SetError(1, 0, False)

        If $iCount <= 4 Then
            $vResult = BitOR($vResult, BitShift(BitAND($iByte, 0x7F), -$iShift))
        ElseIf $iCount = 5 Then
            If BitAND($iByte, 0x70) <> 0 Then $bHigh = True
            $vResult = BitOR($vResult, BitShift(BitAND($iByte, 0x0F), -28))
        Else
            $bHigh = True
        EndIf

        If BitAND($iByte, 0x80) = 0 Then
            $vValue = $vResult
            If $bHigh Then Return SetError(0, 1, True)
            Return SetError(0, 0, True)
        EndIf
        $iShift += 7
    WEnd

    Return SetError(1, 0, False)
EndFunc   ;==>__TOTP_ProtoReadVarint

Func __TOTP_ParseMigrationEntry($bData)
    Local $iPos = 1, $iLen = BinaryLen($bData)
    Local $bSecret = Binary(""), $sName = "", $sIssuer = ""
    Local $iAlgorithm = 0, $iDigits = 0, $iType = 0

    While $iPos <= $iLen
        Local $iTag = 0
        __TOTP_ProtoReadVarint($bData, $iPos, $iTag)
        If @error Or @extended Or $iTag <= 0 Then Return SetError($TOTP_STORE_ERR_PARAMETER, 2, 0)
        Local $iField = BitShift($iTag, 3)
        Local $iWire = BitAND($iTag, 7)
        If $iField <= 0 Then Return SetError($TOTP_STORE_ERR_PARAMETER, 2, 0)

        Switch $iWire
            Case 0
                Local $vValue = 0
                __TOTP_ProtoReadVarint($bData, $iPos, $vValue)
                Local $iReadErr = @error, $iReadExt = @extended
                If $iReadErr Then Return SetError($TOTP_STORE_ERR_PARAMETER, 2, 0)
                If $iField = 4 Or $iField = 5 Or $iField = 6 Then
                    If $iReadExt Then Return SetError($TOTP_STORE_ERR_PARAMETER, 3, 0)
                    If $iField = 4 Then
                        $iAlgorithm = $vValue
                    ElseIf $iField = 5 Then
                        $iDigits = $vValue
                    Else
                        $iType = $vValue
                    EndIf
                EndIf
            Case 1
                If $iPos + 7 > $iLen Then Return SetError($TOTP_STORE_ERR_PARAMETER, 2, 0)
                $iPos += 8
            Case 2
                Local $iSubLen = 0
                __TOTP_ProtoReadVarint($bData, $iPos, $iSubLen)
                If @error Or @extended Then Return SetError($TOTP_STORE_ERR_PARAMETER, 2, 0)
                If $iSubLen < 0 Or $iSubLen > $iLen - $iPos + 1 Then _
                        Return SetError($TOTP_STORE_ERR_PARAMETER, 2, 0)
                Local $bSub = Binary("")
                If $iSubLen > 0 Then $bSub = BinaryMid($bData, $iPos, $iSubLen)
                $iPos += $iSubLen
                If $iField = 1 Then
                    $bSecret = $bSub
                ElseIf $iField = 2 Then
                    $sName = BinaryToString($bSub, 4)
                ElseIf $iField = 3 Then
                    $sIssuer = BinaryToString($bSub, 4)
                EndIf
            Case 5
                If $iPos + 3 > $iLen Then Return SetError($TOTP_STORE_ERR_PARAMETER, 2, 0)
                $iPos += 4
            Case Else
                Return SetError($TOTP_STORE_ERR_PARAMETER, 2, 0)
        EndSwitch
    WEnd

    If BinaryLen($bSecret) = 0 Or BinaryLen($bSecret) > 64 Then _
            Return SetError($TOTP_STORE_ERR_PARAMETER, 3, 0)

    $sName = StringStripWS($sName, 3)
    $sIssuer = StringStripWS($sIssuer, 3)
    If StringLen($sName) > 512 Or StringLen($sIssuer) > 512 Then _
            Return SetError($TOTP_STORE_ERR_PARAMETER, 3, 0)
    If StringRegExp($sName, "[\x00-\x1F\x7F]") Or StringRegExp($sIssuer, "[\x00-\x1F\x7F]") Then _
            Return SetError($TOTP_STORE_ERR_PARAMETER, 3, 0)
    If $sName = "" Then
        If $sIssuer = "" Then Return SetError($TOTP_STORE_ERR_PARAMETER, 3, 0)
        $sName = "account"
    EndIf

    If $iType <> 2 Then Return SetError($TOTP_STORE_ERR_PARAMETER, 3, 0)

    Local $sAlgorithm
    Switch $iAlgorithm
        Case 0, 1
            $sAlgorithm = "SHA1"
        Case 2
            $sAlgorithm = "SHA256"
        Case 3
            $sAlgorithm = "SHA512"
        Case Else
            Return SetError($TOTP_STORE_ERR_PARAMETER, 3, 0)
    EndSwitch

    Local $iDigitCount
    Switch $iDigits
        Case 0, 1
            $iDigitCount = 6
        Case 2
            $iDigitCount = 8
        Case Else
            Return SetError($TOTP_STORE_ERR_PARAMETER, 3, 0)
    EndSwitch

    Local $sSecret = __TOTP_Base32Encode($bSecret)
    If @error Or $sSecret = "" Then Return SetError($TOTP_STORE_ERR_PARAMETER, 3, 0)

    Local $aResult[5]
    $aResult[0] = $sSecret
    $aResult[1] = $sName
    $aResult[2] = $sIssuer
    $aResult[3] = $iDigitCount
    $aResult[4] = $sAlgorithm
    Return SetError(0, 0, $aResult)
EndFunc   ;==>__TOTP_ParseMigrationEntry

Func __TOTP_ParseMigrationPayload($bData)
    Local $iPos = 1, $iLen = BinaryLen($bData)
    Local $aParams[0]
    Local $iVersion = 0, $bVersionSeen = False, $iBatchSize = 0, $iBatchIndex = 0

    While $iPos <= $iLen
        Local $iTag = 0
        __TOTP_ProtoReadVarint($bData, $iPos, $iTag)
        If @error Or @extended Or $iTag <= 0 Then Return SetError($TOTP_STORE_ERR_PARAMETER, 2, 0)
        Local $iField = BitShift($iTag, 3)
        Local $iWire = BitAND($iTag, 7)
        If $iField <= 0 Then Return SetError($TOTP_STORE_ERR_PARAMETER, 2, 0)

        Switch $iWire
            Case 0
                Local $vValue = 0
                __TOTP_ProtoReadVarint($bData, $iPos, $vValue)
                Local $iReadErr = @error, $iReadExt = @extended
                If $iReadErr Then Return SetError($TOTP_STORE_ERR_PARAMETER, 2, 0)
                If $iField = 2 Or $iField = 3 Or $iField = 4 Then
                    If $iReadExt Then Return SetError($TOTP_STORE_ERR_PARAMETER, 2, 0)
                    If $iField = 2 Then
                        $iVersion = $vValue
                        $bVersionSeen = True
                    ElseIf $iField = 3 Then
                        $iBatchSize = $vValue
                    Else
                        $iBatchIndex = $vValue
                    EndIf
                EndIf
            Case 1
                If $iPos + 7 > $iLen Then Return SetError($TOTP_STORE_ERR_PARAMETER, 2, 0)
                $iPos += 8
            Case 2
                Local $iSubLen = 0
                __TOTP_ProtoReadVarint($bData, $iPos, $iSubLen)
                If @error Or @extended Then Return SetError($TOTP_STORE_ERR_PARAMETER, 2, 0)
                If $iSubLen < 0 Or $iSubLen > $iLen - $iPos + 1 Then _
                        Return SetError($TOTP_STORE_ERR_PARAMETER, 2, 0)
                Local $bSub = Binary("")
                If $iSubLen > 0 Then $bSub = BinaryMid($bData, $iPos, $iSubLen)
                $iPos += $iSubLen
                If $iField = 1 Then
                    If BinaryLen($bSub) = 0 Then Return SetError($TOTP_STORE_ERR_PARAMETER, 2, 0)
                    ReDim $aParams[UBound($aParams) + 1]
                    $aParams[UBound($aParams) - 1] = $bSub
                EndIf
            Case 5
                If $iPos + 3 > $iLen Then Return SetError($TOTP_STORE_ERR_PARAMETER, 2, 0)
                $iPos += 4
            Case Else
                Return SetError($TOTP_STORE_ERR_PARAMETER, 2, 0)
        EndSwitch
    WEnd

    If $bVersionSeen And $iVersion <> 1 Then Return SetError($TOTP_STORE_ERR_PARAMETER, 2, 0)
    If $iBatchSize > 0 And $iBatchIndex >= $iBatchSize Then Return SetError($TOTP_STORE_ERR_PARAMETER, 2, 0)
    If UBound($aParams) = 0 Then Return SetError($TOTP_STORE_ERR_PARAMETER, 2, 0)

    Local $aEntries[UBound($aParams)][5]
    For $i = 0 To UBound($aParams) - 1
        Local $aEntry = __TOTP_ParseMigrationEntry($aParams[$i])
        If @error Then Return SetError($TOTP_STORE_ERR_PARAMETER, @extended, 0)
        For $j = 0 To 4
            $aEntries[$i][$j] = $aEntry[$j]
        Next
    Next

    Return SetError(0, 0, $aEntries)
EndFunc   ;==>__TOTP_ParseMigrationPayload

Func __TOTP_ParseMigrationURI($sURI)
    If Not IsString($sURI) Or StringStripWS($sURI, 3) = "" Then _
            Return SetError($TOTP_STORE_ERR_PARAMETER, 1, 0)

    Local $aMatch = StringRegExp(StringStripWS($sURI, 3), _
            "^(?i)otpauth-migration://offline\?([^#]*)\z", 1)
    If @error Or Not IsArray($aMatch) Or UBound($aMatch) <> 1 Then _
            Return SetError($TOTP_STORE_ERR_PARAMETER, 1, 0)

    Local $sData = "", $bFound = False
    If $aMatch[0] <> "" Then
        Local $aQuery = StringSplit($aMatch[0], "&", 2)
        For $i = 0 To UBound($aQuery) - 1
            If $aQuery[$i] = "" Then ContinueLoop
            Local $iSep = StringInStr($aQuery[$i], "=")
            Local $sRawKey, $sRawValue
            If $iSep Then
                $sRawKey = StringLeft($aQuery[$i], $iSep - 1)
                $sRawValue = StringMid($aQuery[$i], $iSep + 1)
            Else
                $sRawKey = $aQuery[$i]
                $sRawValue = ""
            EndIf
            Local $sKey = _TOTP_URIDecode($sRawKey)
            If @error Then Return SetError($TOTP_STORE_ERR_PARAMETER, 1, 0)
            Local $sValue = _TOTP_URIDecode($sRawValue)
            If @error Then Return SetError($TOTP_STORE_ERR_PARAMETER, 1, 0)
            If StringLower(StringStripWS($sKey, 3)) = "data" Then
                $sData = $sValue
                $bFound = True
            EndIf
        Next
    EndIf

    If Not $bFound Or $sData = "" Then Return SetError($TOTP_STORE_ERR_PARAMETER, 1, 0)

    Local $bPayload = __TOTP_Base64Decode($sData)
    If @error Or Not IsBinary($bPayload) Or BinaryLen($bPayload) = 0 Then _
            Return SetError($TOTP_STORE_ERR_PARAMETER, 2, 0)

    Local $aEntries = __TOTP_ParseMigrationPayload($bPayload)
    If @error Then Return SetError($TOTP_STORE_ERR_PARAMETER, @extended, 0)
    Return SetError(0, 0, $aEntries)
EndFunc   ;==>__TOTP_ParseMigrationURI

; Legacy helper kept for callers of v1.0; delegates to TOTP.au3.
Func __TOTP_URIDecode($sText)
    Return _TOTP_URIDecode($sText)
EndFunc   ;==>__TOTP_URIDecode

Func __TOTP_JsonEscape($sText)
    If Not IsString($sText) Then Return ""
    $sText = StringReplace($sText, Chr(92), Chr(92) & Chr(92))
    $sText = StringReplace($sText, Chr(34), Chr(92) & Chr(34))
    $sText = StringReplace($sText, Chr(13), Chr(92) & "r")
    $sText = StringReplace($sText, Chr(10), Chr(92) & "n")
    $sText = StringReplace($sText, Chr(9), Chr(92) & "t")
    Return $sText
EndFunc   ;==>__TOTP_JsonEscape

Func __TOTP_JsonUnescape($sText)
    Local $sResult = "", $i = 1, $iLen = StringLen($sText), $sChar, $sNext, $sHex

    While $i <= $iLen
        $sChar = StringMid($sText, $i, 1)
        If $sChar = Chr(92) Then
            $i += 1
            If $i > $iLen Then Return SetError(1, 0, "")
            $sNext = StringMid($sText, $i, 1)
            Switch $sNext
                Case Chr(92)
                    $sResult &= Chr(92)
                Case Chr(34)
                    $sResult &= Chr(34)
                Case "/"
                    $sResult &= "/"
                Case "b"
                    $sResult &= Chr(8)
                Case "f"
                    $sResult &= Chr(12)
                Case "n"
                    $sResult &= Chr(10)
                Case "r"
                    $sResult &= Chr(13)
                Case "t"
                    $sResult &= Chr(9)
                Case "u"
                    $sHex = StringMid($sText, $i + 1, 4)
                    If Not StringRegExp($sHex, "^[0-9A-Fa-f]{4}\z") Then Return SetError(1, 0, "")
                    $sResult &= ChrW(Dec($sHex))
                    $i += 4
                Case Else
                    Return SetError(1, 0, "")
            EndSwitch
        Else
            $sResult &= $sChar
        EndIf
        $i += 1
    WEnd

    Return SetError(0, 0, $sResult)
EndFunc   ;==>__TOTP_JsonUnescape

; #SELF TEST# ================================================================

; @extended = number of the first failed step.
Func _TOTP_Store_SelfTest()
    Local $sFile = @TempDir & "\totp_selftest_" & @AutoItPID & ".ini"
    FileDelete($sFile)
    Local $iStep = __TOTP_RunStoreTest($sFile)
    FileDelete($sFile)
    If $iStep Then Return SetError(1, $iStep, False)
    Return True
EndFunc   ;==>_TOTP_Store_SelfTest

Func __TOTP_RunStoreTest($sFile)
    Local Const $T = 1000000000

    ; --- Enrollment and confirmation -------------------------------------
    Local $sURI = _TOTP_Verifier_Enroll($sFile, "alice", "Test")
    If @error Then Return 1

    Local $aSecret = StringRegExp($sURI, "secret=([A-Z2-7]+)", 1)
    If @error Then Return 2

    Local $sCode = _TOTP_Generate($aSecret[0], 6, 30, $T)
    Local $aCodes = _TOTP_Verifier_Confirm($sFile, "alice", $sCode, $T)
    If Not IsArray($aCodes) Or UBound($aCodes) <> $TOTP_STORE_RECOVERY_COUNT Then Return 3

    If StringLen($aCodes[0]) <> $TOTP_STORE_RECOVERY_LENGTH Then Return 4

    ; --- Anti-replay ------------------------------------------------------
    Local $bOk = _TOTP_Verifier_Check($sFile, "alice", $sCode, $T)
    If @error Or $bOk Then Return 5

    $bOk = _TOTP_Verifier_Check($sFile, "alice", _TOTP_Generate($aSecret[0], 6, 30, $T + 30), $T + 30)
    If @error Or Not $bOk Then Return 6

    ; --- Recovery codes ---------------------------------------------------
    $bOk = _TOTP_Verifier_UseRecovery($sFile, "alice", $aCodes[0], $T + 60)
    If @error Or Not $bOk Then Return 7

    $bOk = _TOTP_Verifier_UseRecovery($sFile, "alice", $aCodes[0], $T + 60)
    If @error Or $bOk Then Return 8

    ; Status: active, one failure (the reused code), nine recovery codes left.
    Local $aStatus = _TOTP_Verifier_GetStatus($sFile, "alice", $T + 60)
    If @error Or $aStatus[0] <> "active" Or $aStatus[2] <> 1 Or _
            $aStatus[5] <> $TOTP_STORE_RECOVERY_COUNT - 1 Then Return 9

    ; Stored recovery hashes use the salted format.
    Local $aRec = __TOTP_Load($sFile, "alice", "V", 7)
    If @error Or Not StringRegExp($aRec[6], "^[A-Z2-7]{32}:[0-9A-F]{64}(,[A-Z2-7]{32}:[0-9A-F]{64})*,\z") Then Return 10

    ; --- Lockout ----------------------------------------------------------
    ; One failure already counted: four more reach the threshold of five.
    Local $sBad = (_TOTP_Generate($aSecret[0], 6, 30, $T + 600) == "000000") ? "111111" : "000000"
    For $i = 1 To 4
        _TOTP_Verifier_Check($sFile, "alice", $sBad, $T + 600)
    Next
    _TOTP_Verifier_Check($sFile, "alice", $sBad, $T + 600)
    If @error <> $TOTP_STORE_ERR_LOCKED Then Return 11

    $aStatus = _TOTP_Verifier_GetStatus($sFile, "alice", $T + 660)
    If @error Or $aStatus[2] <> 5 Or $aStatus[3] <> $T + 900 Or $aStatus[4] <> 240 Then Return 12

    $bOk = _TOTP_Verifier_Check($sFile, "alice", _TOTP_Generate($aSecret[0], 6, 30, $T + 660), $T + 660)
    If @error <> $TOTP_STORE_ERR_LOCKED Or $bOk Then Return 13

    ; --- Administrative unlock -------------------------------------------
    If Not _TOTP_Verifier_Unlock($sFile, "alice") Then Return 14

    $aStatus = _TOTP_Verifier_GetStatus($sFile, "alice", $T + 660)
    If @error Or $aStatus[2] <> 0 Or $aStatus[3] <> 0 Or _
            $aStatus[5] <> $TOTP_STORE_RECOVERY_COUNT - 1 Then Return 15

    $bOk = _TOTP_Verifier_Check($sFile, "alice", _TOTP_Generate($aSecret[0], 6, 30, $T + 660), $T + 660)
    If @error Or Not $bOk Then Return 16

    ; --- Recovery codes regeneration -------------------------------------
    Local $aNew = _TOTP_Verifier_RegenerateRecovery($sFile, "alice", _
            _TOTP_Generate($aSecret[0], 6, 30, $T + 690), $T + 690)
    If @error Or Not IsArray($aNew) Or UBound($aNew) <> $TOTP_STORE_RECOVERY_COUNT Then Return 17

    ; Old codes are invalidated, new codes work.
    $bOk = _TOTP_Verifier_UseRecovery($sFile, "alice", $aCodes[1], $T + 720)
    If @error Or $bOk Then Return 18

    $bOk = _TOTP_Verifier_UseRecovery($sFile, "alice", $aNew[0], $T + 750)
    If @error Or Not $bOk Then Return 19

    ; --- Legacy v1.0 recovery hash compatibility -------------------------
    Local $aRecLegacy = __TOTP_Load($sFile, "alice", "V", 7)
    If @error Then Return 20

    $aRecLegacy[6] = __TOTP_Hash("alice", "LEGACYCODE") & ","
    __TOTP_Save($sFile, "alice", __TOTP_Join($aRecLegacy))
    If @error Then Return 21

    ; Input is normalized (lowercase and hyphen removed).
    $bOk = _TOTP_Verifier_UseRecovery($sFile, "alice", "legacy-code", $T + 780)
    If @error Or Not $bOk Then Return 22

    ; --- Integrity and input validation ----------------------------------
    Local $sSavedData = IniRead($sFile, "alice", "data", "")
    IniWrite($sFile, "alice", "data", "00")
    _TOTP_Verifier_GetStatus($sFile, "alice", $T + 800)
    If @error <> $TOTP_STORE_ERR_PROTECTION Then Return 23
    IniWrite($sFile, "alice", "data", $sSavedData)

    _TOTP_Verifier_GetStatus($sFile, "alice", "not-a-number")
    If @error <> $TOTP_STORE_ERR_PARAMETER Then Return 24

    _TOTP_Verifier_Check($sFile, "alice", "123456", -1)
    If @error <> $TOTP_STORE_ERR_PARAMETER Then Return 25

    ; --- Authenticator ---------------------------------------------------
    If Not _TOTP_Auth_Import($sFile, "phone", $sURI) Then Return 26

    $sCode = _TOTP_Auth_GetCode($sFile, "phone")
    If @error Or StringLen($sCode) <> 6 Or Not StringIsDigit($sCode) Then Return 27

    ; Percent-encoded label, issuer and digits are decoded and validated.
    Local $sEncodedURI = "otpauth://totp/ACME%20Co%3Ajo%40example.com?secret=" & $aSecret[0] & _
            "&digits=%36&period=60&algorithm=sha1&issuer=ACME%20Co"
    If Not _TOTP_Auth_Import($sFile, "encoded", $sEncodedURI) Then Return 28

    Local $aInfo = _TOTP_Auth_GetInfo($sFile, "encoded")
    If @error Or $aInfo[0] <> "ACME Co:jo@example.com" Or $aInfo[1] <> "ACME Co" Or _
            $aInfo[2] <> "jo@example.com" Or $aInfo[3] <> 6 Or $aInfo[4] <> 60 Or _
            $aInfo[5] <> "SHA1" Then Return 29

    ; Duplicate import is refused.
    Local $bImported = _TOTP_Auth_Import($sFile, "encoded", $sEncodedURI)
    If $bImported Or @error <> $TOTP_STORE_ERR_EXISTS Then Return 30

    ; URI without a secret is refused.
    $bImported = _TOTP_Auth_Import($sFile, "bad", "otpauth://totp/bad?digits=6")
    If $bImported Or @error <> $TOTP_STORE_ERR_PARAMETER Then Return 31

    ; --- Listing and removal ---------------------------------------------
    Local $aIds = _TOTP_Store_List($sFile, "V")
    If @error Or UBound($aIds) <> 1 Or $aIds[0] <> "alice" Then Return 32

    $aIds = _TOTP_Store_List($sFile, "A")
    If @error Or UBound($aIds) <> 2 Then Return 33
    Local $sJoined = "|" & $aIds[0] & "|" & $aIds[1] & "|"
    If Not StringInStr($sJoined, "|phone|") Or Not StringInStr($sJoined, "|encoded|") Then Return 34

    If Not _TOTP_Store_Remove($sFile, "encoded") Then Return 35

    _TOTP_Verifier_GetStatus($sFile, "encoded", $T + 900)
    If @error <> $TOTP_STORE_ERR_NOT_FOUND Then Return 36

    ; Removing an unknown account must not report success.
    Local $bRemoved = _TOTP_Store_Remove($sFile, "encoded")
    If $bRemoved Or @error <> $TOTP_STORE_ERR_NOT_FOUND Then Return 37

    ; --- Version and issuer persistence ----------------------------------
    If Not IsString($TOTP_STORE_VERSION) Or $TOTP_STORE_VERSION = "" Then Return 38

    ; Issuer parameter must be kept even when it is not the label prefix.
    Local $sIssuerOnlyURI = "otpauth://totp/alice?secret=" & $aSecret[0] & "&issuer=ACME"
    If Not _TOTP_Auth_Import($sFile, "issueronly", $sIssuerOnlyURI) Then Return 39

    Local $aIssuerInfo = _TOTP_Auth_GetInfo($sFile, "issueronly")
    If @error Or $aIssuerInfo[0] <> "alice" Or $aIssuerInfo[1] <> "ACME" Or _
            $aIssuerInfo[2] <> "alice" Then Return 40

    ; A literal "=" inside the issuer value must survive import.
    Local $sEqualsIssuerURI = "otpauth://totp/LabelPrefix:alice?secret=" & $aSecret[0] & "&issuer=A=B"
    If Not _TOTP_Auth_Import($sFile, "equalsissuer", $sEqualsIssuerURI) Then Return 41

    $aIssuerInfo = _TOTP_Auth_GetInfo($sFile, "equalsissuer")
    If @error Or $aIssuerInfo[0] <> "LabelPrefix:alice" Or $aIssuerInfo[1] <> "A=B" Or _
            $aIssuerInfo[2] <> "alice" Then Return 42

    ; HOTP provisioning URIs are not accepted by the TOTP authenticator vault.
    Local $bHotpImported = _TOTP_Auth_Import($sFile, "hotp", _
            _TOTP_CreateHOTPProvisioningURI($aSecret[0], "alice", "Test", 0))
    If $bHotpImported Or @error <> $TOTP_STORE_ERR_PARAMETER Or @extended <> 3 Then Return 43

    ; Legacy v2.0 records (6 fields, no stored issuer) remain readable.
    Local $sLegacyAuthRecord = "A|" & $aSecret[0] & "|6|30|SHA1|" & _
            Hex(StringToBinary("Old:alice", 4))
    __TOTP_Save($sFile, "legacyauth", $sLegacyAuthRecord)
    If @error Then Return 44

    Local $aOldInfo = _TOTP_Auth_GetInfo($sFile, "legacyauth")
    If @error Or $aOldInfo[0] <> "Old:alice" Or $aOldInfo[1] <> "Old" Or _
            $aOldInfo[2] <> "alice" Then Return 45

    Local $aAllIds = _TOTP_Store_List($sFile, "A")
    If @error Or UBound($aAllIds) <> 4 Then Return 46

    $sCode = _TOTP_Auth_GetCode($sFile, "legacyauth")
    If @error Or StringLen($sCode) <> 6 Or Not StringIsDigit($sCode) Then Return 47

    ; --- URI and JSON export/import ---------------------------------------
    ; Export preserves the full label, the stored issuer and the configuration.
    Local $sExportURI = _TOTP_Auth_ExportURI($sFile, "equalsissuer")
    If @error Or $sExportURI = "" Then Return 48

    Local $aExport = _TOTP_ParseProvisioningURI($sExportURI)
    If @error Or UBound($aExport) <> 9 Or $aExport[0] <> "totp" Or _
            $aExport[1] <> "LabelPrefix:alice" Or $aExport[2] <> "A=B" Or _
            $aExport[3] <> "alice" Or $aExport[4] <> $aSecret[0] Or _
            $aExport[5] <> 6 Or $aExport[6] <> 30 Or $aExport[7] <> "SHA1" Then Return 49

    ; A legacy record with no stored issuer falls back to the label prefix.
    $sExportURI = _TOTP_Auth_ExportURI($sFile, "legacyauth")
    If @error Then Return 50
    $aExport = _TOTP_ParseProvisioningURI($sExportURI)
    If @error Or $aExport[1] <> "Old:alice" Or $aExport[2] <> "Old" Or _
            $aExport[3] <> "alice" Then Return 51

    _TOTP_Auth_ExportURI($sFile, "missingid")
    If @error <> $TOTP_STORE_ERR_NOT_FOUND Then Return 52

    Local $sJSON = _TOTP_Auth_ExportJSON($sFile)
    If @error Or $sJSON = "" Then Return 53
    If Not StringInStr($sJSON, '"format": "totp-authenticator"') Or _
            Not StringInStr($sJSON, '"id": "legacyauth"') Then Return 54

    Local $sFile2 = $sFile & "_json.ini"
    FileDelete($sFile2)
    Local $aImported = _TOTP_Auth_ImportJSON($sFile2, $sJSON)
    Local $iErr = @error, $iExt = @extended
    If $iErr Or Not IsArray($aImported) Or UBound($aImported) <> 4 Or $iExt <> 0 Then Return 55

    $aExport = _TOTP_Auth_GetInfo($sFile2, "equalsissuer")
    If @error Or $aExport[0] <> "LabelPrefix:alice" Or $aExport[1] <> "A=B" Or _
            $aExport[2] <> "alice" Then Return 56

    ; Importing the same JSON again skips every existing account.
    $aImported = _TOTP_Auth_ImportJSON($sFile2, $sJSON)
    $iErr = @error
    $iExt = @extended
    If $iErr Or Not IsArray($aImported) Or UBound($aImported) <> 0 Or $iExt <> 4 Then Return 57

    ; Malformed JSON and invalid entries are rejected before any write.
    Local $vBad = _TOTP_Auth_ImportJSON($sFile2, '{"format":"totp-authenticator"}')
    $iErr = @error
    $iExt = @extended
    If IsArray($vBad) Or $iErr <> $TOTP_STORE_ERR_PARAMETER Or $iExt <> 2 Then Return 58

    Local $sHotpJSON = '{"format":"totp-authenticator","version":1,"accounts":[{"id":"hotp1","uri":"' & _
            _TOTP_CreateHOTPProvisioningURI($aSecret[0], "alice", "Test", 0) & '"}]}'
    $vBad = _TOTP_Auth_ImportJSON($sFile2, $sHotpJSON)
    $iErr = @error
    $iExt = @extended
    If IsArray($vBad) Or $iErr <> $TOTP_STORE_ERR_PARAMETER Or $iExt <> 4 Then Return 59

    Local $sDupJSON = '{"format":"totp-authenticator","version":1,"accounts":[{"id":"dup","uri":"' & _
            $sEncodedURI & '"},{"id":"dup","uri":"' & $sEncodedURI & '"}]}'
    $vBad = _TOTP_Auth_ImportJSON($sFile2, $sDupJSON)
    $iErr = @error
    $iExt = @extended
    If IsArray($vBad) Or $iErr <> $TOTP_STORE_ERR_PARAMETER Or $iExt <> 3 Then Return 60

    ; None of the rejected imports created a record.
    Local $aIds2 = _TOTP_Store_List($sFile2, "A")
    If @error Or UBound($aIds2) <> 4 Then Return 61

    FileDelete($sFile2)
    If FileExists($sFile2) Then Return 62

    ; --- Cross-session mutex and atomic temp files -----------------------
    Local $sLockA = __TOTP_LockName($sFile)
    Local $sLockB = __TOTP_LockName($sFile & "x")
    If StringLeft($sLockA, 7) <> "Global\" Or StringLen($sLockA) <= 7 Or _
            $sLockA <> __TOTP_LockName($sFile) Or $sLockA = $sLockB Then Return 63

    ; --- Google Authenticator migration import ---------------------------
    Local $sMigOne = "otpauth-migration://offline?data=" & _
            "CjoKCkhlbGxvId6tvu8SEWFsaWNlQGV4YW1wbGUuY29tGgRBQ01FIAEoATACOACaBgdpZ25vcmVkkAYqCiwKFAABAgMEBQYHCAkKCwwNDg8QERITEgNCb2IaB0V4YW1wbGUgAigCMAI4ABABGAEgACi5YA%3D%3D"
    Local $sMigDup = "otpauth-migration://offline?data=" & _
            "CjoKCkhlbGxvId6tvu8SEWFsaWNlQGV4YW1wbGUuY29tGgRBQ01FIAEoATACOACaBgdpZ25vcmVkkAYqCi0KCjEyMzQ1Njc4OTASEWFsaWNlQGV4YW1wbGUuY29tGgRBQ01FIAEoATACOAAQARgBIAAoYw%3D%3D"
    Local $sMigHotp = "otpauth-migration://offline?data=" & _
            "CjoKCkhlbGxvId6tvu8SEWFsaWNlQGV4YW1wbGUuY29tGgRBQ01FIAEoATACOACaBgdpZ25vcmVkkAYqCiwKCkhlbGxvId6tvu8SEGhvdHBAZXhhbXBsZS5jb20aBEFDTUUgASgBMAE4BRABGAEgACgH"
    Local $sMigMd5 = "otpauth-migration://offline?data=" & _
            "CisKCkhlbGxvId6tvu8SD21kNUBleGFtcGxlLmNvbRoEQUNNRSAEKAEwAjgAEAEYASAAKAg%3D"
    Local $sMigNoType = "otpauth-migration://offline?data=" & _
            "Ci4KCkhlbGxvId6tvu8SEm5vdHlwZUBleGFtcGxlLmNvbRoEQUNNRSABKAEwADgAEAEYASAAKAk%3D"

    Local $aMig = _TOTP_Auth_ImportMigration($sFile, $sMigOne)
    Local $iMigErr = @error, $iMigExt = @extended
    If $iMigErr Or Not IsArray($aMig) Or UBound($aMig) <> 2 Or $iMigExt <> 0 Then Return 64
    If $aMig[0] <> "alice@example.com" Or $aMig[1] <> "Bob" Then Return 65

    Local $aMigInfo = _TOTP_Auth_GetInfo($sFile, "alice@example.com")
    If @error Or $aMigInfo[0] <> "alice@example.com" Or $aMigInfo[1] <> "ACME" Or _
            $aMigInfo[2] <> "alice@example.com" Or $aMigInfo[3] <> 6 Or _
            $aMigInfo[4] <> 30 Or $aMigInfo[5] <> "SHA1" Then Return 66

    Local $sMigExport = _TOTP_Auth_ExportURI($sFile, "alice@example.com")
    Local $aMigParsed = _TOTP_ParseProvisioningURI($sMigExport)
    If @error Or $aMigParsed[4] <> "JBSWY3DPEHPK3PXP" Or _
            $aMigParsed[1] <> "alice@example.com" Or $aMigParsed[2] <> "ACME" Then Return 67

    $aMigInfo = _TOTP_Auth_GetInfo($sFile, "Bob")
    If @error Or $aMigInfo[0] <> "Bob" Or $aMigInfo[1] <> "Example" Or _
            $aMigInfo[3] <> 8 Or $aMigInfo[4] <> 30 Or $aMigInfo[5] <> "SHA256" Then Return 68

    $sMigExport = _TOTP_Auth_ExportURI($sFile, "Bob")
    $aMigParsed = _TOTP_ParseProvisioningURI($sMigExport)
    If @error Or $aMigParsed[4] <> "AAAQEAYEAUDAOCAJBIFQYDIOB4IBCEQT" Then Return 69

    ; Re-importing the same payload skips identical existing accounts.
    $aMig = _TOTP_Auth_ImportMigration($sFile, $sMigOne)
    $iMigErr = @error
    $iMigExt = @extended
    If $iMigErr Or Not IsArray($aMig) Or UBound($aMig) <> 0 Or $iMigExt <> 2 Then Return 70

    ; Same label with a different secret: the first is skipped, the second
    ; gets a -2 suffix.
    $aMig = _TOTP_Auth_ImportMigration($sFile, $sMigDup)
    $iMigErr = @error
    $iMigExt = @extended
    If $iMigErr Or Not IsArray($aMig) Or UBound($aMig) <> 1 Or $iMigExt <> 1 Then Return 71
    If $aMig[0] <> "alice@example.com-2" Then Return 72
    $aMigInfo = _TOTP_Auth_GetInfo($sFile, "alice@example.com-2")
    If @error Or $aMigInfo[0] <> "alice@example.com" Or $aMigInfo[1] <> "ACME" Then Return 73
    $aMigParsed = _TOTP_ParseProvisioningURI(_TOTP_Auth_ExportURI($sFile, "alice@example.com-2"))
    If @error Or $aMigParsed[4] <> "GEZDGNBVGY3TQOJQ" Then Return 74

    ; Unsupported entries reject the whole batch.
    Local $aMigIds = _TOTP_Store_List($sFile, "A")
    If @error Or UBound($aMigIds) <> 7 Then Return 75

    Local $vMigBad = _TOTP_Auth_ImportMigration($sFile, $sMigHotp)
    $iMigErr = @error
    $iMigExt = @extended
    If IsArray($vMigBad) Or $iMigErr <> $TOTP_STORE_ERR_PARAMETER Or $iMigExt <> 3 Then Return 76

    $vMigBad = _TOTP_Auth_ImportMigration($sFile, $sMigMd5)
    $iMigErr = @error
    $iMigExt = @extended
    If IsArray($vMigBad) Or $iMigErr <> $TOTP_STORE_ERR_PARAMETER Or $iMigExt <> 3 Then Return 77

    $vMigBad = _TOTP_Auth_ImportMigration($sFile, $sMigNoType)
    $iMigErr = @error
    $iMigExt = @extended
    If IsArray($vMigBad) Or $iMigErr <> $TOTP_STORE_ERR_PARAMETER Or $iMigExt <> 3 Then Return 78

    $aMigIds = _TOTP_Store_List($sFile, "A")
    If @error Or UBound($aMigIds) <> 7 Then Return 79

    ; Malformed migration URIs, Base64 and protobuf payloads.
    $vMigBad = _TOTP_Auth_ImportMigration($sFile, $sURI)
    $iMigErr = @error
    $iMigExt = @extended
    If IsArray($vMigBad) Or $iMigErr <> $TOTP_STORE_ERR_PARAMETER Or $iMigExt <> 1 Then Return 80

    $vMigBad = _TOTP_Auth_ImportMigration($sFile, "otpauth-migration://offline?data=!!!!")
    $iMigErr = @error
    $iMigExt = @extended
    If IsArray($vMigBad) Or $iMigErr <> $TOTP_STORE_ERR_PARAMETER Or $iMigExt <> 2 Then Return 81

    $vMigBad = _TOTP_Auth_ImportMigration($sFile, "otpauth-migration://offline?data=AAAA")
    $iMigErr = @error
    $iMigExt = @extended
    If IsArray($vMigBad) Or $iMigErr <> $TOTP_STORE_ERR_PARAMETER Or $iMigExt <> 2 Then Return 82

    Local $hTempFind = FileFindFirstFile($sFile & ".tmp.*")
    If $hTempFind <> -1 Then
        FileClose($hTempFind)
        Return 83
    EndIf

    ; --- Optional master password ----------------------------------------
    If _TOTP_Store_IsProtected($sFile) Or @error Then Return 84

    Local $bPwdOk = _TOTP_Store_SetPassword($sFile, "", "short")
    If $bPwdOk Or @error <> $TOTP_STORE_ERR_PARAMETER Or @extended <> 2 Then Return 85

    $bPwdOk = _TOTP_Store_SetPassword($sFile, "unexpected", "correct horse battery staple")
    If $bPwdOk Or @error <> $TOTP_STORE_ERR_PASSWORD Or @extended <> 3 Then Return 86

    If Not _TOTP_Store_SetPassword($sFile, "", "correct horse battery staple") Then Return 87
    If Not _TOTP_Store_IsProtected($sFile) Or @error Then Return 88

    ; SetPassword caches the new key, so records stay readable.
    $aMigInfo = _TOTP_Auth_GetInfo($sFile, "Bob")
    If @error Or $aMigInfo[5] <> "SHA256" Then Return 89

    If Not _TOTP_Store_Lock($sFile) Then Return 90

    _TOTP_Auth_GetInfo($sFile, "Bob")
    If @error <> $TOTP_STORE_ERR_PASSWORD Or @extended <> 1 Then Return 91

    _TOTP_Store_List($sFile, "A")
    If @error <> $TOTP_STORE_ERR_PASSWORD Or @extended <> 1 Then Return 92

    $bPwdOk = _TOTP_Auth_Import($sFile, "lockedadd", $sEncodedURI)
    If $bPwdOk Or @error <> $TOTP_STORE_ERR_PASSWORD Or @extended <> 1 Then Return 93

    $bPwdOk = _TOTP_Store_Remove($sFile, "Bob")
    If $bPwdOk Or @error <> $TOTP_STORE_ERR_PASSWORD Or @extended <> 1 Then Return 94

    $vMigBad = _TOTP_Auth_ImportMigration($sFile, $sMigOne)
    $iMigErr = @error
    $iMigExt = @extended
    If IsArray($vMigBad) Or $iMigErr <> $TOTP_STORE_ERR_PASSWORD Or $iMigExt <> 1 Then Return 95

    $bPwdOk = _TOTP_Store_Unlock($sFile, "wrong password")
    If $bPwdOk Or @error <> $TOTP_STORE_ERR_PASSWORD Or @extended <> 2 Then Return 96

    _TOTP_Auth_GetInfo($sFile, "Bob")
    If @error <> $TOTP_STORE_ERR_PASSWORD Or @extended <> 1 Then Return 97

    $bPwdOk = _TOTP_Store_Unlock($sFile, "")
    If $bPwdOk Or @error <> $TOTP_STORE_ERR_PASSWORD Or @extended <> 2 Then Return 98

    If Not _TOTP_Store_Unlock($sFile, "correct horse battery staple") Then Return 99
    $aMigInfo = _TOTP_Auth_GetInfo($sFile, "Bob")
    If @error Or $aMigInfo[5] <> "SHA256" Then Return 100
    Local $aPwdStatus = _TOTP_Verifier_GetStatus($sFile, "alice", $T + 1000)
    If @error Or Not IsArray($aPwdStatus) Or $aPwdStatus[0] <> "active" Then Return 101

    ; Wrong current password on change leaves the vault untouched.
    $bPwdOk = _TOTP_Store_SetPassword($sFile, "wrong password", "new password 123")
    If $bPwdOk Or @error <> $TOTP_STORE_ERR_PASSWORD Or @extended <> 2 Then Return 102
    $aMigInfo = _TOTP_Auth_GetInfo($sFile, "Bob")
    If @error Or $aMigInfo[5] <> "SHA256" Then Return 103

    If Not _TOTP_Store_SetPassword($sFile, "correct horse battery staple", "new password 123") Then Return 104
    _TOTP_Store_Lock($sFile)

    $bPwdOk = _TOTP_Store_Unlock($sFile, "correct horse battery staple")
    If $bPwdOk Or @error <> $TOTP_STORE_ERR_PASSWORD Or @extended <> 2 Then Return 105
    If Not _TOTP_Store_Unlock($sFile, "new password 123") Then Return 106
    $aMigInfo = _TOTP_Auth_GetInfo($sFile, "Bob")
    If @error Or $aMigInfo[5] <> "SHA256" Then Return 107

    ; Removal requires the current password and restores a plain vault.
    $bPwdOk = _TOTP_Store_SetPassword($sFile, "wrong password", "")
    If $bPwdOk Or @error <> $TOTP_STORE_ERR_PASSWORD Or @extended <> 2 Then Return 108

    If Not _TOTP_Store_SetPassword($sFile, "new password 123", "") Then Return 109
    If _TOTP_Store_IsProtected($sFile) Or @error Then Return 110

    $aMigInfo = _TOTP_Auth_GetInfo($sFile, "Bob")
    If @error Or $aMigInfo[5] <> "SHA256" Then Return 111

    Local $aMetaSection = IniReadSection($sFile, $TOTP_STORE_META_SECTION)
    If @error = 0 Or IsArray($aMetaSection) Then Return 112

    $bPwdOk = _TOTP_Store_Unlock($sFile, "anything")
    If $bPwdOk Or @error <> $TOTP_STORE_ERR_PASSWORD Or @extended <> 3 Then Return 113
    If Not _TOTP_Store_Unlock($sFile, "") Then Return 114

    $hTempFind = FileFindFirstFile($sFile & ".tmp.*")
    If $hTempFind <> -1 Then
        FileClose($hTempFind)
        Return 115
    EndIf

    Return 0
EndFunc   ;==>__TOTP_RunStoreTest
