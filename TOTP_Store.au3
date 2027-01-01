#include-once
#include "TOTP.au3"

; #INDEX# ===================================================================
; Title .........: TOTP_Store
; UDF Version ...: 2.2
; AutoIt Version : 3.3.18.0
; Description ...: Persistent layer on top of TOTP.au3.
;                  Verifier      - enrollment, login check, anti-replay,
;                                  lockout, status/unlock and one-time
;                                  recovery codes.
;                  Authenticator - otpauth://totp/ import, account info,
;                                  code generation, otpauth URI export,
;                                  JSON export and JSON import. The issuer
;                                  is stored explicitly; legacy records
;                                  without it still fall back to the label
;                                  prefix.
; Author ........: Numeric1
; Remarks .......: Each record is encrypted with Windows DPAPI: only the same
;                  Windows account on the same machine can read it. Run a
;                  server under a dedicated account and plan its recovery.
;                  Use separate files for the verifier and the authenticator.
;                  Account IDs: 1-64 characters among A-Z a-z 0-9 . _ @ -
;                  Recovery codes: 10 one-time codes of 12 Base32 characters
;                  (60 bits), stored as a random salt and 128 SHA-256 rounds.
;                  Legacy v1.0 (unsalted) recovery hashes are still accepted.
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
; _TOTP_Store_List                 ($sFile [, $sKind = ""])        -> account IDs array
; _TOTP_Store_Remove               ($sFile, $sId)                  -> True / False
; _TOTP_Store_SelfTest             ()                              -> True / False
; A False result with @error = 0 means "code rejected".
; The optional $iNow parameter of verifier functions is a clock override for
; tests and deterministic replay; production code must leave it at Default.
; ============================================================================

Global Const $TOTP_STORE_VERSION = "2.2.0"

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
Global Const $TOTP_STORE_RECOVERY_LENGTH = 12 ; Base32 characters = 60 bits
Global Const $TOTP_STORE_RECOVERY_ROUNDS = 128 ; iterated SHA-256 rounds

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

    Local $bExisted = (IniRead($sFile, $sId, "data", "") <> "")
    If $bExisted Then IniDelete($sFile, $sId)
    Local $bGone = (IniRead($sFile, $sId, "data", "") = "")

    __TOTP_Unlock($hLock)

    If Not $bExisted Then Return SetError($TOTP_STORE_ERR_NOT_FOUND, 0, False)
    If Not $bGone Then Return SetError($TOTP_STORE_ERR_STORAGE, 0, False)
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

    Local $sRecord = "A|" & $aParsed[4] & "|" & $aParsed[5] & "|" & $aParsed[6] & "|" & _
            $aParsed[7] & "|" & Hex(StringToBinary($aParsed[1], 4)) & "|" & _
            Hex(StringToBinary($aParsed[2], 4))

    Local $hLock = __TOTP_Lock($sFile)
    If @error Then Return SetError($TOTP_STORE_ERR_STORAGE, 0, False)
    Local $bResult = False, $iError = $TOTP_STORE_ERR_EXISTS
    If IniRead($sFile, $sId, "data", "") = "" Then
        $bResult = __TOTP_Save($sFile, $sId, $sRecord)
        $iError = @error
    EndIf
    __TOTP_Unlock($hLock)
    Return SetError($iError, 0, $bResult)
EndFunc   ;==>_TOTP_Auth_Import

; Generates the current code. @extended = seconds left before it expires.
Func _TOTP_Auth_GetCode($sFile, $sId)
    If Not __TOTP_IsId($sId) Then Return SetError($TOTP_STORE_ERR_PARAMETER, 0, "")
    Local $aRec = __TOTP_Load($sFile, $sId, "A", 7)
    If @error Then Return SetError(@error, 0, "")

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
    If @error Then Return SetError(@error, 0, 0)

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
    If @error Then Return SetError(@error, 0, "")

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

    For $i = 0 To UBound($aIds) - 1
        If _TOTP_Auth_Import($sFile, $aIds[$i], $aURIs[$i]) Then
            ReDim $aImported[UBound($aImported) + 1]
            $aImported[UBound($aImported) - 1] = $aIds[$i]
        Else
            Local $iError = @error
            If $iError <> $TOTP_STORE_ERR_EXISTS Then Return SetError($iError, 0, 0)
            $iSkipped += 1
        EndIf
    Next

    Return SetError(0, $iSkipped, $aImported)
EndFunc   ;==>_TOTP_Auth_ImportJSON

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
    If $iError = $TOTP_ERROR_INVALID_PARAMETER Then Return SetError(0, 0, False) ; malformed code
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

    Local $aCodes[0]
    If Not $bActive Then
        $aRec[5] = "1"
        $aCodes = __TOTP_NewRecovery($sId, $aRec)
        If @error Then Return SetError(@error, 0, False)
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
        Return SetError(@error, 0, False)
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
    If @error Then Return SetError(@error, 0, False)

    Return SetError(0, 0, True)
EndFunc   ;==>__TOTP_Recover

Func __TOTP_Status($sFile, $sId, $iNow)
    Local $aRec = __TOTP_Load($sFile, $sId, "V", 7)
    If @error Then Return SetError(@error, 0, 0)

    $iNow = __TOTP_NormalizeTime($iNow)
    If @error Then Return SetError(@error, 0, 0)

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
    If @error Then Return SetError(@error, 0, False)

    $aRec[3] = 0
    $aRec[4] = 0

    __TOTP_Save($sFile, $sId, __TOTP_Join($aRec))
    If @error Then Return SetError(@error, 0, False)

    Return SetError(0, 0, True)
EndFunc   ;==>__TOTP_UnlockRecord

Func __TOTP_Regenerate($sFile, $sId, $sCode, $iNow)
    ; A valid code is verified, consumed and resets the failure state.
    Local $bOk = __TOTP_Check($sFile, $sId, $sCode, $iNow, True)
    If @error Then Return SetError(@error, @extended, False)
    If Not $bOk Then Return SetError(0, 0, False)

    Local $aRec = __TOTP_Load($sFile, $sId, "V", 7)
    If @error Then Return SetError(@error, 0, False)

    Local $aCodes = __TOTP_NewRecovery($sId, $aRec)
    If @error Then Return SetError(@error, 0, False)

    __TOTP_Save($sFile, $sId, __TOTP_Join($aRec))
    If @error Then Return SetError(@error, 0, False)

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
    If @error Then Return SetError(@error, 0, 0)

    If ($aRec[5] = "1") <> $bActive Then Return SetError($TOTP_STORE_ERR_STATE, 0, 0)

    $iNow = __TOTP_NormalizeTime($iNow)
    If @error Then Return SetError(@error, 0, 0)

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

    Local $sData = IniRead($sFile, $sId, "data", "")
    If $sData = "" Then Return SetError($TOTP_STORE_ERR_NOT_FOUND, 0, 0)

    Local $bPlain = __TOTP_DPAPI(Binary("0x" & $sData), False)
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
    Local $bCipher = __TOTP_DPAPI(StringToBinary(StringLower($sId) & "#" & $sRecord, 4), True)
    If @error Then Return SetError($TOTP_STORE_ERR_PROTECTION, 0, False)

    If Not IniWrite($sFile, $sId, "data", Hex($bCipher)) Then Return SetError($TOTP_STORE_ERR_STORAGE, 0, False)

    Return True
EndFunc   ;==>__TOTP_Save

Func __TOTP_DPAPI($bInput, $bProtect)
    If Not IsBinary($bInput) Or BinaryLen($bInput) = 0 Then Return SetError(1, 0, 0)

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

; Serializes read-modify-write operations on one vault file between processes
; of the same session. The mutex name is derived from the normalized file path
; and lives in the session-local namespace, so unrelated vaults never block
; each other and another user cannot squat the name.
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
    Local $sPath = StringStripWS($sFile, 3)
    If Not StringRegExp($sPath, "^(?i)([a-z]:\\|\\\\)") Then $sPath = @WorkingDir & "\" & $sPath
    $sPath = StringLower(StringReplace($sPath, "/", "\"))
    Local $bHash = _Crypt_HashData(StringToBinary($sPath, 4), $CALG_SHA_256)
    If @error Then Return "Local\TOTP_Store"
    Return "Local\TOTP_Store_" & StringLeft(Hex($bHash), 32)
EndFunc   ;==>__TOTP_LockName

Func __TOTP_Unlock($hMutex)
    DllCall("kernel32.dll", "bool", "ReleaseMutex", "handle", $hMutex)
    DllCall("kernel32.dll", "bool", "CloseHandle", "handle", $hMutex)
EndFunc   ;==>__TOTP_Unlock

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

    Return 0
EndFunc   ;==>__TOTP_RunStoreTest
