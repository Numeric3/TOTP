#include-once

#include <Date.au3>
#include <Crypt.au3>

; #INDEX# ===================================================================
; Title .........: TOTP
; UDF Version ...: 6.0
; AutoIt Version : 3.3.18.0
; Language ......: English
; Description ...: Time-based one-time passwords (RFC 6238 / RFC 4226):
;                  secret generation, code generation and verification,
;                  otpauth:// provisioning URIs (build and parse).
; Author(s) .....: Numeric1
; Dll(s) ........: Advapi32.dll (through Crypt.au3)
; Remarks .......: Typical workflow:
;                    1. _TOTP_GenerateSecret()         once per account
;                    2. _TOTP_CreateProvisioningURI()  show it as a local QR code
;                    3. _TOTP_Verify()                 check the code typed by the user
;                  Authenticator workflow:
;                    1. _TOTP_ParseProvisioningURI()   validate an imported URI
;                    2. _TOTP_Generate()               produce the current code
;                  Security notes:
;                    - Store secrets encrypted, never log them or the URI.
;                    - Verifiers must reject an already used time step and
;                      limit the number of failed attempts.
;                    - The system clock must be accurate.
; ===========================================================================

; #CURRENT# ==================================================================
; _TOTP_CreateProvisioningURI
; _TOTP_Equals
; _TOTP_FormatCode
; _TOTP_Generate
; _TOTP_GenerateSecret
; _TOTP_GetRemainingSeconds
; _TOTP_ParseProvisioningURI
; _TOTP_SelfTest
; _TOTP_URIDecode
; _TOTP_URIEncode
; _TOTP_Verify
; ============================================================================

; #HELPERS# (used internally) ================================================
; _TOTP_Base32Decode
; _TOTP_Base32Encode
; _TOTP_GetAlgorithmID
; _TOTP_GetUnixTime
; _TOTP_HMAC
; ============================================================================

; #CONSTANTS# ================================================================

Global Const $TOTP_ALGORITHM_SHA1 = "SHA1"
Global Const $TOTP_ALGORITHM_SHA256 = "SHA256"
Global Const $TOTP_ALGORITHM_SHA512 = "SHA512"

Global Const $TOTP_ERROR_INVALID_SECRET = 1
Global Const $TOTP_ERROR_INVALID_PARAMETER = 2
Global Const $TOTP_ERROR_CRYPTO_STARTUP = 3
Global Const $TOTP_ERROR_HASH_FAILURE = 4
Global Const $TOTP_ERROR_INVALID_TIME = 5
Global Const $TOTP_ERROR_INVALID_ALGORITHM = 6
Global Const $TOTP_ERROR_INTERNAL = 7

; #FUNCTION# =================================================================
; Name ..........: _TOTP_Generate
; Description ...: Generates a time-based one-time password.
; Syntax ........: _TOTP_Generate($sSecret, [$iDigits = 6],
;                  [$iPeriod = 30], [$iUnixTime = Default],
;                  [$sAlgorithm = "SHA1"])
; Parameters ....: $sSecret    - Base32-encoded shared secret.
;                  $iDigits    - Number of output digits (6-8).
;                  $iPeriod    - Time step in seconds.
;                  $iUnixTime  - Unix timestamp or Default for current UTC.
;                  $sAlgorithm - SHA1, SHA256 or SHA512.
; Return values .: Success - Zero-padded OTP string.
;                  Failure - Empty string and @error set.
; Author ........: Numeric1
; Remarks .......: Implements RFC 6238 using HMAC-based HOTP.
;                  The returned OTP is not stored or copied automatically.
; ===========================================================================

Func _TOTP_Generate($sSecret, $iDigits = 6, $iPeriod = 30, $iUnixTime = Default, $sAlgorithm = "SHA1")

    ; Validate public parameters.
    If Not IsString($sSecret) Or $sSecret = "" Then _
            Return SetError($TOTP_ERROR_INVALID_SECRET, 0, "")

    If Not IsInt($iDigits) Or $iDigits < 6 Or $iDigits > 8 Then _
            Return SetError($TOTP_ERROR_INVALID_PARAMETER, 1, "")

    If Not IsInt($iPeriod) Or $iPeriod < 1 Or $iPeriod > 86400 Then _
            Return SetError($TOTP_ERROR_INVALID_PARAMETER, 2, "")

    ; IsKeyword() returns 1 for Default. Comparing with "<> Default" is unsafe
    ; because the valid timestamp 0 could be mistaken for it.
    If IsKeyword($iUnixTime) = 1 Then
        $iUnixTime = _TOTP_GetUnixTime()
        If @error Then Return SetError($TOTP_ERROR_INVALID_TIME, @error, "")
    ElseIf Not IsInt($iUnixTime) Or $iUnixTime < 0 Then
        Return SetError($TOTP_ERROR_INVALID_TIME, 0, "")
    EndIf

    Local $iAlgID = _TOTP_GetAlgorithmID($sAlgorithm)
    If @error Then Return SetError($TOTP_ERROR_INVALID_ALGORITHM, 0, "")

    ; Decode the shared secret.
    Local $bKey = _TOTP_Base32Decode($sSecret)
    If @error Then Return SetError($TOTP_ERROR_INVALID_SECRET, @extended, "")

    ; Calculate the moving factor.
    Local $iCounter = Int($iUnixTime / $iPeriod, 2)

    ; Encode the counter as an unsigned 64-bit big-endian value.
    Local $bCounter = Binary("0x" & Hex($iCounter, 16))

    ; Calculate HMAC.
    Local $bHash = _TOTP_HMAC($bKey, $bCounter, $iAlgID)
    If @error Then Return SetError(@error, @extended, "")

    ; Perform RFC 4226 dynamic truncation.
    Local $iHashLength = BinaryLen($bHash)
    If $iHashLength < 20 Then Return SetError($TOTP_ERROR_INTERNAL, 0, "")

    Local $iOffset = BitAND(Number(BinaryMid($bHash, $iHashLength, 1)), 0x0F) + 1

    If $iOffset + 3 > $iHashLength Then _
            Return SetError($TOTP_ERROR_INTERNAL, 0, "")

    Local $iBinaryCode = BitOR( _
            BitShift(BitAND(Number(BinaryMid($bHash, $iOffset, 1)), 0x7F), -24), _
            BitShift(Number(BinaryMid($bHash, $iOffset + 1, 1)), -16), _
            BitShift(Number(BinaryMid($bHash, $iOffset + 2, 1)), -8), _
            Number(BinaryMid($bHash, $iOffset + 3, 1)))

    ; Generate the requested decimal OTP.
    Local $iModulus = 10 ^ $iDigits
    Local $iOTP = Mod($iBinaryCode, $iModulus)

    Return SetError(0, 0, StringFormat("%0" & $iDigits & "d", $iOTP))

EndFunc   ;==>_TOTP_Generate


; #FUNCTION# =================================================================
; Name ..........: _TOTP_GenerateSecret
; Description ...: Generates a cryptographically random Base32 secret.
; Syntax ........: _TOTP_GenerateSecret([$iBytes = 20])
; Parameters ....: $iBytes - Secret size in bytes (16-64). 20 bytes (160 bits)
;                            is the size recommended by RFC 4226.
; Return values .: Success - Base32 string without padding.
;                  Failure - Empty string and @error set.
; Author ........: Numeric1
; Remarks .......: Uses the Windows CryptoAPI random generator.
; Example .......: Local $sSecret = _TOTP_GenerateSecret()
; ===========================================================================

Func _TOTP_GenerateSecret($iBytes = 20)

    If Not IsInt($iBytes) Or $iBytes < 16 Or $iBytes > 64 Then _
            Return SetError($TOTP_ERROR_INVALID_PARAMETER, 1, "")

    Local $tRandom = DllStructCreate("byte[" & $iBytes & "]")

    If Not _Crypt_GenRandom($tRandom, $iBytes) Then _
            Return SetError($TOTP_ERROR_INTERNAL, @error, "")

    Local $sSecret = _TOTP_Base32Encode(DllStructGetData($tRandom, 1))
    If @error Then Return SetError($TOTP_ERROR_INTERNAL, @error, "")

    Return SetError(0, 0, $sSecret)

EndFunc   ;==>_TOTP_GenerateSecret


; #FUNCTION# =================================================================
; Name ..........: _TOTP_Verify
; Description ...: Checks a code against the current and adjacent time steps.
; Syntax ........: _TOTP_Verify($sSecret, $sCode, [$iWindow = 1],
;                  [$iDigits = 6], [$iPeriod = 30], [$iUnixTime = Default],
;                  [$sAlgorithm = "SHA1"])
; Parameters ....: $sSecret    - Base32-encoded shared secret.
;                  $sCode      - Code typed by the user, as a string.
;                  $iWindow    - Accepted steps before and after (0-10).
;                  $iDigits    - Number of digits (6-8).
;                  $iPeriod    - Time step in seconds.
;                  $iUnixTime  - Unix timestamp or Default for current UTC.
;                  $sAlgorithm - SHA1, SHA256 or SHA512.
; Return values .: Match    - True, @extended = matched time step.
;                  No match - False, @error = 0.
;                  Failure  - False and @error set.
; Author ........: Numeric1
; Remarks .......: To prevent replay, store the returned time step for each
;                  account and reject any step lower than or equal to it.
; Example .......: If _TOTP_Verify($sSecret, "123456") Then ...
; ===========================================================================

Func _TOTP_Verify($sSecret, $sCode, $iWindow = 1, $iDigits = 6, $iPeriod = 30, _
        $iUnixTime = Default, $sAlgorithm = "SHA1")

    If Not IsInt($iDigits) Or $iDigits < 6 Or $iDigits > 8 Then _
            Return SetError($TOTP_ERROR_INVALID_PARAMETER, 1, False)

    If Not IsInt($iPeriod) Or $iPeriod < 1 Or $iPeriod > 86400 Then _
            Return SetError($TOTP_ERROR_INVALID_PARAMETER, 2, False)

    If Not IsInt($iWindow) Or $iWindow < 0 Or $iWindow > 10 Then _
            Return SetError($TOTP_ERROR_INVALID_PARAMETER, 3, False)

    If Not IsString($sCode) Or StringLen($sCode) <> $iDigits Or Not StringIsDigit($sCode) Then _
            Return SetError($TOTP_ERROR_INVALID_PARAMETER, 4, False)

    If IsKeyword($iUnixTime) = 1 Then
        $iUnixTime = _TOTP_GetUnixTime()
        If @error Then Return SetError($TOTP_ERROR_INVALID_TIME, @error, False)
    ElseIf Not IsInt($iUnixTime) Or $iUnixTime < 0 Then
        Return SetError($TOTP_ERROR_INVALID_TIME, 0, False)
    EndIf

    Local $iTime = 0, $sExpected = "", $iMatch = -1

    For $i = -$iWindow To $iWindow

        $iTime = $iUnixTime + $i * $iPeriod
        If $iTime < 0 Then ContinueLoop

        $sExpected = _TOTP_Generate($sSecret, $iDigits, $iPeriod, Int($iTime, 2), $sAlgorithm)
        If @error Then Return SetError(@error, @extended, False)

        ; Keep the most recent match; compare in constant time.
        If _TOTP_Equals($sExpected, $sCode) Then $iMatch = Int($iTime / $iPeriod, 2)

    Next

    If $iMatch < 0 Then Return SetError(0, 0, False)

    Return SetError(0, $iMatch, True)

EndFunc   ;==>_TOTP_Verify


; #FUNCTION# =================================================================
; Name ..........: _TOTP_GetRemainingSeconds
; Description ...: Returns the seconds left before the current code expires.
; Syntax ........: _TOTP_GetRemainingSeconds([$iPeriod = 30],
;                  [$iUnixTime = Default])
; Parameters ....: $iPeriod   - Time step in seconds.
;                  $iUnixTime - Unix timestamp or Default for current UTC.
; Return values .: Success - Value from 1 to $iPeriod.
;                  Failure - 0 and @error set.
; Author ........: Numeric1
; ===========================================================================

Func _TOTP_GetRemainingSeconds($iPeriod = 30, $iUnixTime = Default)

    If Not IsInt($iPeriod) Or $iPeriod < 1 Or $iPeriod > 86400 Then _
            Return SetError($TOTP_ERROR_INVALID_PARAMETER, 1, 0)

    If IsKeyword($iUnixTime) = 1 Then
        $iUnixTime = _TOTP_GetUnixTime()
        If @error Then Return SetError($TOTP_ERROR_INVALID_TIME, @error, 0)
    ElseIf Not IsInt($iUnixTime) Or $iUnixTime < 0 Then
        Return SetError($TOTP_ERROR_INVALID_TIME, 0, 0)
    EndIf

    Return SetError(0, 0, Int($iPeriod - Mod($iUnixTime, $iPeriod)))

EndFunc   ;==>_TOTP_GetRemainingSeconds


; #FUNCTION# =================================================================
; Name ..........: _TOTP_Equals
; Description ...: Compares two strings without short-circuiting on the first
;                  differing character. The number of loop iterations depends
;                  only on the input lengths, never on their content.
; Syntax ........: _TOTP_Equals($sFirst, $sSecond)
; Parameters ....: $sFirst  - First string.
;                  $sSecond - Second string.
; Return values .: True if both strings are identical, False otherwise.
; Author ........: Numeric1
; Remarks .......: Used to compare OTP codes, hashes and keys. AutoIt strings
;                  are immutable and interpreted, so this reduces but does not
;                  completely eliminate timing side channels.
; ===========================================================================

Func _TOTP_Equals($sFirst, $sSecond)

    If Not IsString($sFirst) Or Not IsString($sSecond) Then Return False

    Local $iLenFirst = StringLen($sFirst)
    Local $iLenSecond = StringLen($sSecond)
    Local $iLenMax = $iLenFirst
    If $iLenSecond > $iLenMax Then $iLenMax = $iLenSecond

    ; Length mismatch is accumulated like a content mismatch.
    Local $iDiff = BitXOR($iLenFirst, $iLenSecond)
    Local $iCharFirst = 0, $iCharSecond = 0

    For $i = 1 To $iLenMax
        $iCharFirst = ($i <= $iLenFirst) ? Asc(StringMid($sFirst, $i, 1)) : 0
        $iCharSecond = ($i <= $iLenSecond) ? Asc(StringMid($sSecond, $i, 1)) : 0
        $iDiff = BitOR($iDiff, BitXOR($iCharFirst, $iCharSecond))
    Next

    Return $iDiff = 0

EndFunc   ;==>_TOTP_Equals


; #FUNCTION# =================================================================
; Name ..........: _TOTP_FormatCode
; Description ...: Formats an OTP code into groups for display only.
; Syntax ........: _TOTP_FormatCode($sCode[, $iGroup = 3])
; Parameters ....: $sCode  - Digit-only OTP string.
;                  $iGroup - Group size in characters (1-8). Default 3.
; Return values .: Success - Formatted string, for example "123 456".
;                  Failure - Empty string and @error set.
; Author ........: Numeric1
; Remarks .......: Never send the formatted form to _TOTP_Verify(); only the
;                  original digit string is a valid code.
; Example .......: _TOTP_FormatCode("123456")      -> "123 456"
;                  _TOTP_FormatCode("12345678", 4) -> "1234 5678"
; ===========================================================================

Func _TOTP_FormatCode($sCode, $iGroup = 3)

    If Not IsString($sCode) Or $sCode = "" Or Not StringIsDigit($sCode) Then _
            Return SetError($TOTP_ERROR_INVALID_PARAMETER, 0, "")

    If Not IsInt($iGroup) Or $iGroup < 1 Or $iGroup > 8 Then _
            Return SetError($TOTP_ERROR_INVALID_PARAMETER, 1, "")

    Local $sResult = ""
    Local $iLen = StringLen($sCode)

    For $i = 1 To $iLen Step $iGroup
        If $sResult <> "" Then $sResult &= " "
        $sResult &= StringMid($sCode, $i, $iGroup)
    Next

    Return SetError(0, 0, $sResult)

EndFunc   ;==>_TOTP_FormatCode


; #FUNCTION# =================================================================
; Name ..........: _TOTP_GetUnixTime
; Description ...: Returns the current Unix timestamp in UTC.
; Syntax ........: _TOTP_GetUnixTime()
; Parameters ....: None.
; Return values .: Success - Unix timestamp.
;                  Failure - 0 and @error set.
; Author ........: Numeric1
; ===========================================================================

Func _TOTP_GetUnixTime()

    Local $tSystem = _Date_Time_GetSystemTime()
    If @error Then Return SetError(1, 0, 0)

    Local $sUTC = _Date_Time_SystemTimeToDateTimeStr($tSystem, 1)
    If @error Then Return SetError(1, 0, 0)

    Local $iTimestamp = _DateDiff("s", "1970/01/01 00:00:00", $sUTC)

    If @error Or $iTimestamp < 0 Then Return SetError(2, 0, 0)

    Return SetError(0, 0, $iTimestamp)

EndFunc   ;==>_TOTP_GetUnixTime


; #FUNCTION# =================================================================
; Name ..........: _TOTP_Base32Encode
; Description ...: Encodes binary data as RFC 4648 Base32 without padding.
; Syntax ........: _TOTP_Base32Encode($bData)
; Parameters ....: $bData - Non-empty binary data.
; Return values .: Success - Base32 string.
;                  Failure - Empty string and @error = 1.
; Author ........: Numeric1
; ===========================================================================

Func _TOTP_Base32Encode($bData)

    If Not IsBinary($bData) Or BinaryLen($bData) = 0 Then Return SetError(1, 0, "")

    Local Const $sAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
    Local $iBuffer = 0, $iBits = 0, $sResult = ""

    For $i = 1 To BinaryLen($bData)

        $iBuffer = BitAND(BitOR(BitShift($iBuffer, -8), Number(BinaryMid($bData, $i, 1))), 0xFFF)
        $iBits += 8

        While $iBits >= 5
            $iBits -= 5
            $sResult &= StringMid($sAlphabet, BitAND(BitShift($iBuffer, $iBits), 0x1F) + 1, 1)
        WEnd

    Next

    ; Pad the last group with zero bits.
    If $iBits > 0 Then _
            $sResult &= StringMid($sAlphabet, BitAND(BitShift($iBuffer, $iBits - 5), 0x1F) + 1, 1)

    Return SetError(0, 0, $sResult)

EndFunc   ;==>_TOTP_Base32Encode


; #FUNCTION# =================================================================
; Name ..........: _TOTP_Base32Decode
; Description ...: Decodes an RFC 4648 Base32-encoded string.
; Syntax ........: _TOTP_Base32Decode($sInput)
; Parameters ....: $sInput - Base32 input string.
; Return values .: Success - Decoded binary data.
;                  Failure - Empty binary, @error = 1 and @extended = reason
;                            (0 = empty or non-string input, 1-7 = bad format).
; Author ........: Numeric1
; Remarks .......: Spaces, hyphens and valid trailing padding are accepted.
;                  Non-zero unused trailing bits are rejected.
; ===========================================================================

Func _TOTP_Base32Decode($sInput)

    If Not IsString($sInput) Or $sInput = "" Then _
            Return SetError(1, 0, Binary(""))

    Local Const $sAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

    $sInput = StringUpper($sInput)
    $sInput = StringRegExpReplace($sInput, "[\s-]", "")

    ; Validate padding.
    Local $iPadding = 0
    Local $iPadPosition = StringInStr($sInput, "=")

    If $iPadPosition Then

        Local $sBeforePadding = StringLeft($sInput, $iPadPosition - 1)
        Local $sAfterPadding = StringMid($sInput, $iPadPosition)

        If Not StringRegExp($sAfterPadding, "^=+$") Then _
                Return SetError(1, 1, Binary(""))

        $iPadding = StringLen($sAfterPadding)
        $sInput = $sBeforePadding

        Local $iOriginalLength = StringLen($sBeforePadding) + $iPadding

        If Mod($iOriginalLength, 8) <> 0 Then _
                Return SetError(1, 2, Binary(""))

        Local $iExpectedPadding = 0

        Switch Mod(StringLen($sInput), 8)
            Case 2
                $iExpectedPadding = 6
            Case 4
                $iExpectedPadding = 4
            Case 5
                $iExpectedPadding = 3
            Case 7
                $iExpectedPadding = 1
            Case Else
                Return SetError(1, 3, Binary(""))
        EndSwitch

        If $iPadding <> $iExpectedPadding Then _
                Return SetError(1, 4, Binary(""))

    EndIf

    Local $iLen = StringLen($sInput)
    Local $iRest = Mod($iLen, 8)

    If $iLen = 0 Or $iRest = 1 Or $iRest = 3 Or $iRest = 6 Then _
            Return SetError(1, 5, Binary(""))

    Local $iBuffer = 0
    Local $iBits = 0
    Local $iValue = 0
    Local $sHex = ""

    For $i = 1 To $iLen

        $iValue = StringInStr($sAlphabet, StringMid($sInput, $i, 1), 1) - 1

        If $iValue < 0 Then Return SetError(1, 6, Binary(""))

        $iBuffer = BitAND(BitOR(BitShift($iBuffer, -5), $iValue), 0xFFF)
        $iBits += 5

        If $iBits >= 8 Then

            $iBits -= 8

            $sHex &= Hex(BitAND(BitShift($iBuffer, $iBits), 0xFF), 2)

        EndIf

    Next

    ; RFC 4648 requires unused trailing bits to be zero.
    If $iBits > 0 Then

        If BitAND($iBuffer, (2 ^ $iBits) - 1) <> 0 Then _
                Return SetError(1, 7, Binary(""))

    EndIf

    Return SetError(0, 0, Binary("0x" & $sHex))

EndFunc   ;==>_TOTP_Base32Decode


; #FUNCTION# =================================================================
; Name ..........: _TOTP_HMAC
; Description ...: Calculates HMAC using the selected SHA algorithm.
; Syntax ........: _TOTP_HMAC($bKey, $bData, $iAlgID)
; Parameters ....: $bKey   - Binary HMAC key.
;                  $bData  - Binary message.
;                  $iAlgID - CryptoAPI algorithm identifier.
; Return values .: Success - Binary HMAC digest.
;                  Failure - Empty binary and @error set.
; Author ........: Numeric1
; Remarks .......: Uses RFC 2104 inner and outer padding.
;                  SHA-1 and SHA-256 use a 64-byte block.
;                  SHA-512 uses a 128-byte block.
; ===========================================================================

Func _TOTP_HMAC($bKey, $bData, $iAlgID)

    Local $iBlockSize = 64

    If $iAlgID = $CALG_SHA_512 Then $iBlockSize = 128

    If BinaryLen($bKey) = 0 Then _
            Return SetError($TOTP_ERROR_INVALID_SECRET, 0, Binary(""))

    If Not _Crypt_Startup() Then _
            Return SetError($TOTP_ERROR_CRYPTO_STARTUP, @error, Binary(""))

    Local $iError = 0
    Local $iExtended = 0
    Local $bResult = Binary("")
    Local $bInner = Binary("")

    ; Hash keys exceeding the algorithm block size.
    If BinaryLen($bKey) > $iBlockSize Then

        $bKey = _Crypt_HashData($bKey, $iAlgID)

        If @error Then
            $iError = $TOTP_ERROR_HASH_FAILURE
            $iExtended = @error
        EndIf

    EndIf

    If Not $iError Then

        Local $sIpad = ""
        Local $sOpad = ""
        Local $iByte = 0

        For $i = 1 To $iBlockSize

            $iByte = 0

            If $i <= BinaryLen($bKey) Then
                $iByte = Number(BinaryMid($bKey, $i, 1))
            EndIf

            $sIpad &= Hex(BitXOR($iByte, 0x36), 2)
            $sOpad &= Hex(BitXOR($iByte, 0x5C), 2)

        Next

        ; Inner hash: H((K XOR ipad) || message).
        $bInner = _Crypt_HashData(Binary("0x" & $sIpad & Hex($bData)), $iAlgID)

        If @error Then

            $iError = $TOTP_ERROR_HASH_FAILURE
            $iExtended = @error

        Else

            ; Outer hash: H((K XOR opad) || inner hash).
            $bResult = _Crypt_HashData(Binary("0x" & $sOpad & Hex($bInner)), $iAlgID)

            If @error Then

                $iError = $TOTP_ERROR_HASH_FAILURE
                $iExtended = @error

            EndIf

        EndIf

    EndIf

    _Crypt_Shutdown()

    If $iError Then Return SetError($iError, $iExtended, Binary(""))

    Return SetError(0, 0, $bResult)

EndFunc   ;==>_TOTP_HMAC


; #FUNCTION# =================================================================
; Name ..........: _TOTP_GetAlgorithmID
; Description ...: Resolves a supported SHA algorithm identifier.
; Syntax ........: _TOTP_GetAlgorithmID($sAlgorithm)
; Parameters ....: $sAlgorithm - SHA1, SHA256 or SHA512.
; Return values .: Success - CryptoAPI algorithm identifier.
;                  Failure - 0 and @error = 1.
; Author ........: Numeric1
; ===========================================================================

Func _TOTP_GetAlgorithmID($sAlgorithm)

    If Not IsString($sAlgorithm) Then Return SetError(1, 1, 0)

    Switch StringUpper(StringStripWS($sAlgorithm, 3))

        Case "SHA1"
            Return SetError(0, 0, $CALG_SHA1)

        Case "SHA256"
            Return SetError(0, 0, $CALG_SHA_256)

        Case "SHA512"
            Return SetError(0, 0, $CALG_SHA_512)

    EndSwitch

    Return SetError(1, 0, 0)

EndFunc   ;==>_TOTP_GetAlgorithmID


; #FUNCTION# =================================================================
; Name ..........: _TOTP_CreateProvisioningURI
; Description ...: Creates an otpauth:// provisioning URI (Google Authenticator
;                  "Key Uri Format", not defined by RFC 6238).
; Syntax ........: _TOTP_CreateProvisioningURI($sSecret, $sAccountName,
;                  $sIssuer, [$iDigits = 6], [$iPeriod = 30],
;                  [$sAlgorithm = "SHA1"])
; Parameters ....: $sSecret      - Base32-encoded shared secret.
;                  $sAccountName - Account name, must not contain ":".
;                  $sIssuer      - Service or application name, must not contain ":".
;                  $iDigits      - Number of OTP digits (6-8).
;                  $iPeriod      - OTP validity period in seconds.
;                  $sAlgorithm   - SHA1, SHA256 or SHA512.
; Return values .: Success - Provisioning URI string.
;                  Failure - Empty string and @error set.
; Author ........: Numeric1
; Remarks .......: The URI contains the secret: treat it as sensitive data.
;                  Some authenticators ignore algorithm, digits or period.
;                  SHA1, 6 digits and 30 seconds are the most portable values.
; ===========================================================================

Func _TOTP_CreateProvisioningURI($sSecret, $sAccountName, $sIssuer, _
        $iDigits = 6, $iPeriod = 30, $sAlgorithm = "SHA1")

    ; Validate the secret.
    If Not IsString($sSecret) Or $sSecret = "" Then _
            Return SetError($TOTP_ERROR_INVALID_SECRET, 0, "")

    ; Validate account and issuer labels.
    If Not IsString($sAccountName) Then Return SetError($TOTP_ERROR_INVALID_PARAMETER, 1, "")
    If Not IsString($sIssuer) Then Return SetError($TOTP_ERROR_INVALID_PARAMETER, 2, "")

    $sAccountName = StringStripWS($sAccountName, 3)
    $sIssuer = StringStripWS($sIssuer, 3)

    If $sAccountName = "" Or StringInStr($sAccountName, ":") Then _
            Return SetError($TOTP_ERROR_INVALID_PARAMETER, 1, "")

    If $sIssuer = "" Or StringInStr($sIssuer, ":") Then _
            Return SetError($TOTP_ERROR_INVALID_PARAMETER, 2, "")

    ; Validate OTP configuration.
    If Not IsInt($iDigits) Or $iDigits < 6 Or $iDigits > 8 Then _
            Return SetError($TOTP_ERROR_INVALID_PARAMETER, 3, "")

    If Not IsInt($iPeriod) Or $iPeriod < 1 Or $iPeriod > 86400 Then _
            Return SetError($TOTP_ERROR_INVALID_PARAMETER, 4, "")

    _TOTP_GetAlgorithmID($sAlgorithm)
    If @error Then Return SetError($TOTP_ERROR_INVALID_ALGORITHM, 0, "")

    ; Validate the Base32 secret before building the URI.
    _TOTP_Base32Decode($sSecret)
    If @error Then Return SetError($TOTP_ERROR_INVALID_SECRET, @extended, "")

    ; Remove accepted separators and optional Base32 padding.
    Local $sNormalizedSecret = StringRegExpReplace(StringUpper($sSecret), "[\s=-]", "")

    Local $sEncodedIssuer = _TOTP_URIEncode($sIssuer)
    If @error Then Return SetError($TOTP_ERROR_INTERNAL, @error, "")
    Local $sEncodedAccount = _TOTP_URIEncode($sAccountName)
    If @error Then Return SetError($TOTP_ERROR_INTERNAL, @error, "")

    Local $sURI = "otpauth://totp/" & _
            $sEncodedIssuer & ":" & $sEncodedAccount & _
            "?secret=" & $sNormalizedSecret & _
            "&issuer=" & $sEncodedIssuer & _
            "&algorithm=" & StringUpper(StringStripWS($sAlgorithm, 3)) & _
            "&digits=" & $iDigits & _
            "&period=" & $iPeriod

    Return SetError(0, 0, $sURI)

EndFunc   ;==>_TOTP_CreateProvisioningURI


; #FUNCTION# =================================================================
; Name ..........: _TOTP_ParseProvisioningURI
; Description ...: Parses an otpauth://totp/ provisioning URI and validates
;                  every field (Google Authenticator "Key Uri Format").
; Syntax ........: _TOTP_ParseProvisioningURI($sURI)
; Parameters ....: $sURI - Provisioning URI string.
; Return values .: Success - 0-based array with 8 elements:
;                    [0] type      - "totp"
;                    [1] label     - decoded label, e.g. "ACME:alice"
;                    [2] issuer    - issuer parameter or label prefix
;                    [3] account   - account part of the label
;                    [4] secret    - normalized Base32 secret (no separators)
;                    [5] digits    - 6-8
;                    [6] period    - seconds (1-86400)
;                    [7] algorithm - "SHA1", "SHA256" or "SHA512"
;                  Failure - 0 and @error set:
;                    $TOTP_ERROR_INVALID_PARAMETER - @extended = reason:
;                       1 = not a string or empty
;                       2 = not a valid otpauth URI
;                       3 = unsupported type (only "totp" is accepted)
;                       6 = invalid digits or period
;                    $TOTP_ERROR_INVALID_SECRET    - missing or malformed secret
;                    $TOTP_ERROR_INVALID_ALGORITHM - unsupported algorithm
; Author ........: Numeric1
; Remarks .......: Unknown query parameters are ignored. Percent-encoding is
;                  decoded in labels and query values. Parameter names are
;                  case-insensitive; when a parameter is repeated, the last
;                  occurrence wins.
; ===========================================================================

Func _TOTP_ParseProvisioningURI($sURI)

    If Not IsString($sURI) Or StringStripWS($sURI, 3) = "" Then _
            Return SetError($TOTP_ERROR_INVALID_PARAMETER, 1, 0)

    Local $aMatch = StringRegExp(StringStripWS($sURI, 3), _
            "^(?i)otpauth://([^/]+)/([^?]*)\?(.*)\z", 1)
    If @error Then Return SetError($TOTP_ERROR_INVALID_PARAMETER, 2, 0)

    Local $sType = StringLower($aMatch[0])
    If $sType <> "totp" Then Return SetError($TOTP_ERROR_INVALID_PARAMETER, 3, 0)

    ; Decode the label ("issuer:account" or "account").
    Local $sLabel = _TOTP_URIDecode($aMatch[1])
    If @error Then Return SetError($TOTP_ERROR_INVALID_PARAMETER, 2, 0)

    ; Collect query parameters.
    Local $sSecret = "", $sIssuerParam = "", $bIssuerParam = False
    Local $iDigits = 6, $iPeriod = 30, $sAlgorithm = "SHA1"
    Local $aQuery, $aPair, $sKey, $sValue

    If $aMatch[2] <> "" Then

        $aQuery = StringSplit($aMatch[2], "&", 2)

        For $i = 0 To UBound($aQuery) - 1

            If $aQuery[$i] = "" Then ContinueLoop
            $aPair = StringSplit($aQuery[$i], "=", 2)
            If UBound($aPair) < 2 Then ContinueLoop

            $sKey = StringLower(StringStripWS(_TOTP_URIDecode($aPair[0]), 3))
            $sValue = _TOTP_URIDecode($aPair[1])
            If @error Then Return SetError($TOTP_ERROR_INVALID_PARAMETER, 2, 0)

            Switch $sKey
                Case "secret"
                    $sSecret = $sValue
                Case "issuer"
                    $sIssuerParam = $sValue
                    $bIssuerParam = True
                Case "digits"
                    If Not StringRegExp(StringStripWS($sValue, 3), "^\d{1,9}\z") Then _
                            Return SetError($TOTP_ERROR_INVALID_PARAMETER, 6, 0)
                    $iDigits = Int(Number(StringStripWS($sValue, 3)))
                Case "period"
                    If Not StringRegExp(StringStripWS($sValue, 3), "^\d{1,9}\z") Then _
                            Return SetError($TOTP_ERROR_INVALID_PARAMETER, 6, 0)
                    $iPeriod = Int(Number(StringStripWS($sValue, 3)))
                Case "algorithm"
                    $sAlgorithm = $sValue
            EndSwitch

        Next

    EndIf

    ; Validate the configuration before returning it.
    If $iDigits < 6 Or $iDigits > 8 Or $iPeriod < 1 Or $iPeriod > 86400 Then _
            Return SetError($TOTP_ERROR_INVALID_PARAMETER, 6, 0)

    _TOTP_GetAlgorithmID($sAlgorithm)
    If @error Then Return SetError($TOTP_ERROR_INVALID_ALGORITHM, 0, 0)
    $sAlgorithm = StringUpper(StringStripWS($sAlgorithm, 3))

    $sSecret = StringUpper($sSecret)
    $sSecret = StringRegExpReplace($sSecret, "[\s-]", "")

    If $sSecret = "" Then Return SetError($TOTP_ERROR_INVALID_SECRET, 0, 0)

    _TOTP_Base32Decode($sSecret)
    If @error Then Return SetError($TOTP_ERROR_INVALID_SECRET, @extended, 0)
    $sSecret = StringRegExpReplace($sSecret, "[\s=-]", "")

    ; Split the label into issuer and account name.
    Local $sLabelIssuer = "", $sAccount = "", $iColon = StringInStr($sLabel, ":")

    If $iColon Then
        $sLabelIssuer = StringStripWS(StringLeft($sLabel, $iColon - 1), 3)
        $sAccount = StringStripWS(StringMid($sLabel, $iColon + 1), 3)
    Else
        $sAccount = StringStripWS($sLabel, 3)
    EndIf

    Local $sIssuer = $sLabelIssuer
    If $bIssuerParam Then
        $sIssuer = StringStripWS($sIssuerParam, 3)
        If $sIssuer = "" Then $sIssuer = $sLabelIssuer
    EndIf

    Local $aResult[8]
    $aResult[0] = $sType
    $aResult[1] = $sLabel
    $aResult[2] = $sIssuer
    $aResult[3] = $sAccount
    $aResult[4] = $sSecret
    $aResult[5] = $iDigits
    $aResult[6] = $iPeriod
    $aResult[7] = $sAlgorithm

    Return SetError(0, 0, $aResult)

EndFunc   ;==>_TOTP_ParseProvisioningURI


; #FUNCTION# =================================================================
; Name ..........: _TOTP_URIEncode
; Description ...: Percent-encodes a string using UTF-8 for URI components.
; Syntax ........: _TOTP_URIEncode($sText)
; Parameters ....: $sText - Text to encode.
; Return values .: Success - URI-encoded string.
;                  Failure - Empty string and @error set.
; Author ........: Numeric1
; Remarks .......: Preserves RFC 3986 unreserved characters.
; ===========================================================================

Func _TOTP_URIEncode($sText)

    If Not IsString($sText) Then Return SetError(1, 0, "")

    ; Convert the input to UTF-8 bytes.
    Local $bUTF8 = StringToBinary($sText, 4)
    If @error Then Return SetError(2, @error, "")
    Local $sResult = ""
    Local $iByte = 0

    For $i = 1 To BinaryLen($bUTF8)

        $iByte = Number(BinaryMid($bUTF8, $i, 1))

        ; ALPHA / DIGIT / "-" / "." / "_" / "~"
        If ($iByte >= 0x41 And $iByte <= 0x5A) Or _
                ($iByte >= 0x61 And $iByte <= 0x7A) Or _
                ($iByte >= 0x30 And $iByte <= 0x39) Or _
                $iByte = 0x2D Or $iByte = 0x2E Or _
                $iByte = 0x5F Or $iByte = 0x7E Then

            $sResult &= Chr($iByte)

        Else

            $sResult &= "%" & Hex($iByte, 2)

        EndIf

    Next

    Return SetError(0, 0, $sResult)

EndFunc   ;==>_TOTP_URIEncode


; #FUNCTION# =================================================================
; Name ..........: _TOTP_URIDecode
; Description ...: Decodes percent-encoded UTF-8 text.
; Syntax ........: _TOTP_URIDecode($sText)
; Parameters ....: $sText - Text containing %XX escapes.
; Return values .: Success - Decoded string.
;                  Failure - Empty string and @error set:
;                            1 = not a string, 2 = malformed escape
;                            (@extended = position of the "%").
; Author ........: Numeric1
; Remarks .......: Follows RFC 3986: "+" is kept as a literal plus sign,
;                  a space is encoded as "%20".
; ===========================================================================

Func _TOTP_URIDecode($sText)

    If Not IsString($sText) Then Return SetError(1, 0, "")

    Local $iLen = StringLen($sText), $i = 1, $sChar, $sPair, $sHex = ""

    While $i <= $iLen

        $sChar = StringMid($sText, $i, 1)

        If $sChar = "%" Then

            $sPair = StringMid($sText, $i + 1, 2)
            If Not StringRegExp($sPair, "^[0-9A-Fa-f]{2}\z") Then Return SetError(2, $i, "")
            $sHex &= $sPair
            $i += 3

        Else

            $sHex &= Hex(StringToBinary($sChar, 4))
            $i += 1

        EndIf

    WEnd

    If $sHex = "" Then Return SetError(0, 0, "")

    Return SetError(0, 0, BinaryToString(Binary("0x" & $sHex), 4))

EndFunc   ;==>_TOTP_URIDecode


; #FUNCTION# =================================================================
; Name ..........: _TOTP_SelfTest
; Description ...: Tests the UDF, including the RFC 6238 Appendix B vectors,
;                  RFC 4226 counter 0, RFC 4648 Base32 and long HMAC keys.
; Syntax ........: _TOTP_SelfTest()
; Parameters ....: None.
; Return values .: Success - True.
;                  Failure - False, @error = 1, @extended = failed tests.
; Author ........: Numeric1
; ===========================================================================

Func _TOTP_SelfTest()

    Local Const $aAlgo[3] = ["SHA1", "SHA256", "SHA512"]

    Local Const $sBlock = "GEZDGNBVGY3TQOJQ"
    Local Const $aSecret[3] = [ _
            $sBlock & $sBlock, _
            $sBlock & $sBlock & $sBlock & "GEZA", _
            $sBlock & $sBlock & $sBlock & $sBlock & $sBlock & $sBlock & "GEZDGNA"]

    Local Const $aTime[6] = [59, 1111111109, 1111111111, 1234567890, 2000000000, 20000000000]

    Local Const $aExpected[6][3] = [ _
            ["94287082", "46119246", "90693936"], _
            ["07081804", "68084774", "25091201"], _
            ["14050471", "67062674", "99943326"], _
            ["89005924", "91819424", "93441116"], _
            ["69279037", "90698825", "38618901"], _
            ["65353130", "77737706", "47863826"]]

    Local $sActual, $iError, $iFailed = 0

    For $i = 0 To UBound($aTime) - 1
        For $j = 0 To UBound($aAlgo) - 1

            $sActual = _TOTP_Generate($aSecret[$j], 8, 30, $aTime[$i], $aAlgo[$j])
            $iError = @error

            If $iError Or Not ($sActual == $aExpected[$i][$j]) Then
                $iFailed += 1
                ConsoleWrite("FAIL " & $aAlgo[$j] & " T=" & $aTime[$i] & _
                        " expected=" & $aExpected[$i][$j] & _
                        " actual=" & $sActual & " @error=" & $iError & @CRLF)
            EndIf

        Next
    Next

    ; Timestamp 0 must not be replaced by the current time.
    $sActual = _TOTP_Generate($aSecret[0], 6, 30, 0)
    $iError = @error

    If $iError Or Not ($sActual == "755224") Then
        $iFailed += 1
        ConsoleWrite("FAIL SHA1 T=0 expected=755224 actual=" & $sActual & " @error=" & $iError & @CRLF)
    EndIf

    ; Provisioning URI: normalization, UTF-8 encoding (ChrW(233) = e acute).
    Local $sURI = _TOTP_CreateProvisioningURI("gezd gnbv-gy3t qojq", " Jos" & ChrW(233) & " ", "ACME Co")
    Local $sURIExpected = "otpauth://totp/ACME%20Co:Jos%C3%A9?secret=GEZDGNBVGY3TQOJQ" & _
            "&issuer=ACME%20Co&algorithm=SHA1&digits=6&period=30"

    If Not ($sURI == $sURIExpected) Then
        $iFailed += 1
        ConsoleWrite("FAIL provisioning URI" & @CRLF)
    EndIf

    ; A colon is forbidden in the label.
    _TOTP_CreateProvisioningURI($aSecret[0], "user", "A:B")

    If @error <> $TOTP_ERROR_INVALID_PARAMETER Then
        $iFailed += 1
        ConsoleWrite("FAIL colon in issuer was accepted" & @CRLF)
    EndIf

    ; Invalid input types must be rejected.
    _TOTP_Base32Decode(123)
    If @error = 0 Then
        $iFailed += 1
        ConsoleWrite("FAIL non-string Base32 input was accepted" & @CRLF)
    EndIf

    _TOTP_GetAlgorithmID(123)
    If @error = 0 Then
        $iFailed += 1
        ConsoleWrite("FAIL non-string algorithm was accepted" & @CRLF)
    EndIf

    _TOTP_CreateProvisioningURI($aSecret[0], "user", "issuer", 6, 30, 123)
    If @error <> $TOTP_ERROR_INVALID_ALGORITHM Then
        $iFailed += 1
        ConsoleWrite("FAIL non-string URI algorithm was accepted" & @CRLF)
    EndIf

    ; URI component encoding must escape reserved characters.
    Local $sEncoded = _TOTP_URIEncode("a&b+c/d@e")
    $iError = @error
    If $iError Or Not ($sEncoded == "a%26b%2Bc%2Fd%40e") Then
        $iFailed += 1
        ConsoleWrite("FAIL URI reserved-character encoding" & @CRLF)
    EndIf

    ; Spaces and case around the algorithm name must not reach the URI.
    $sURI = _TOTP_CreateProvisioningURI($aSecret[0], "user", "issuer", 6, 30, " sha256 ")
    $iError = @error
    If $iError Or Not StringInStr($sURI, "&algorithm=SHA256&", 1) Then
        $iFailed += 1
        ConsoleWrite("FAIL URI algorithm normalization" & @CRLF)
    EndIf

    ; HMAC keys longer than the block size (RFC 4231 case 6 inputs, 131 x 0xAA).
    Local $sLongKey = ""
    For $i = 1 To 131
        $sLongKey &= "AA"
    Next

    Local Const $bMessage = StringToBinary("Test Using Larger Than Block-Size Key - Hash Key First")
    Local Const $aDigest[3] = [ _
            "90D0DACE1C1BDC957339307803160335BDE6DF2B", _
            "60E431591EE0B67F0D8A26AACBF5B77F8E0BC6213728C5140546040F0EE37F54", _
            "80B24263C7C1A3EBB71493C1DD7BE8B49B46D1F41B4AEEC1121B013783F8F352" & _
            "6B56D037E05F2598BD0FD2215D6A1E5295E64F73F63F0AEC8B915A985D786598"]

    Local $bDigest
    For $j = 0 To UBound($aAlgo) - 1
        $bDigest = _TOTP_HMAC(Binary("0x" & $sLongKey), $bMessage, _TOTP_GetAlgorithmID($aAlgo[$j]))
        $iError = @error
        If $iError Or Not (Hex($bDigest) == $aDigest[$j]) Then
            $iFailed += 1
            ConsoleWrite("FAIL HMAC long key " & $aAlgo[$j] & @CRLF)
        EndIf
    Next

    ; Base32 encoding (RFC 4648 section 10, padding removed).
    If Not (_TOTP_Base32Encode(StringToBinary("f")) == "MY") Or _
            Not (_TOTP_Base32Encode(StringToBinary("foobar")) == "MZXW6YTBOI") Then
        $iFailed += 1
        ConsoleWrite("FAIL Base32 encoding" & @CRLF)
    EndIf

    ; Random secret: 20 bytes give 32 Base32 characters.
    Local $sRandom = _TOTP_GenerateSecret()
    $iError = @error
    Local $bRandom = _TOTP_Base32Decode($sRandom)
    If $iError Or StringLen($sRandom) <> 32 Or BinaryLen($bRandom) <> 20 Then
        $iFailed += 1
        ConsoleWrite("FAIL secret generation" & @CRLF)
    EndIf

    ; Verification: the code of step 1 is accepted one step later only with a window.
    Local $bValid = _TOTP_Verify($aSecret[0], "94287082", 1, 8, 30, 89)
    Local $iStep = @extended
    If Not $bValid Or $iStep <> 1 Then
        $iFailed += 1
        ConsoleWrite("FAIL verification inside the window" & @CRLF)
    EndIf

    $bValid = _TOTP_Verify($aSecret[0], "94287082", 0, 8, 30, 89)
    $iError = @error
    If $iError Or $bValid Then
        $iFailed += 1
        ConsoleWrite("FAIL verification outside the window" & @CRLF)
    EndIf

    ; Remaining validity time.
    If _TOTP_GetRemainingSeconds(30, 59) <> 1 Or _TOTP_GetRemainingSeconds(30, 60) <> 30 Then
        $iFailed += 1
        ConsoleWrite("FAIL remaining seconds" & @CRLF)
    EndIf

    ; Constant-time comparison.
    If Not _TOTP_Equals("123456", "123456") Or _TOTP_Equals("123456", "123457") Or _
            _TOTP_Equals("123456", "12345") Or _TOTP_Equals(123456, "123456") Then
        $iFailed += 1
        ConsoleWrite("FAIL constant-time equality" & @CRLF)
    EndIf

    ; Display formatting.
    If Not (_TOTP_FormatCode("123456") == "123 456") Or _
            Not (_TOTP_FormatCode("12345678", 4) == "1234 5678") Then
        $iFailed += 1
        ConsoleWrite("FAIL code formatting" & @CRLF)
    EndIf

    _TOTP_FormatCode("12a456")
    If @error <> $TOTP_ERROR_INVALID_PARAMETER Then
        $iFailed += 1
        ConsoleWrite("FAIL formatting accepted a non-digit code" & @CRLF)
    EndIf

    ; Percent-decoding (UTF-8 aware) and malformed escapes.
    If Not (_TOTP_URIDecode("a%20b%2Fc%2Bd") == "a b/c+d") Or _
            Not (_TOTP_URIDecode("Jos%C3%A9") == "Jos" & ChrW(233)) Or _
            Not (_TOTP_URIDecode("plain") == "plain") Then
        $iFailed += 1
        ConsoleWrite("FAIL URI decoding" & @CRLF)
    EndIf

    _TOTP_URIDecode("bad%ZZ")
    If @error = 0 Then
        $iFailed += 1
        ConsoleWrite("FAIL malformed URI escape was accepted" & @CRLF)
    EndIf

    ; Round trip: a URI built above must parse back to the same configuration.
    Local $aParsed = _TOTP_ParseProvisioningURI($sURI)
    If @error Or UBound($aParsed) <> 8 Or $aParsed[0] <> "totp" Or _
            $aParsed[2] <> "issuer" Or $aParsed[3] <> "user" Or _
            $aParsed[4] <> $aSecret[0] Or $aParsed[5] <> 6 Or $aParsed[6] <> 30 Or _
            $aParsed[7] <> "SHA256" Then
        $iFailed += 1
        ConsoleWrite("FAIL provisioning URI round trip" & @CRLF)
    EndIf

    ; Percent-encoded label and query parameters, unknown parameter ignored.
    $aParsed = _TOTP_ParseProvisioningURI("otpauth://totp/ACME%20Co%3Ajo%40example.com" & _
            "?secret=gezd%20gnbv-gy3t%20qojq&digits=%36&period=60&algorithm=sha512" & _
            "&issuer=ACME%20Co&edge=ignored")
    If @error Or UBound($aParsed) <> 8 Or $aParsed[1] <> "ACME Co:jo@example.com" Or _
            $aParsed[2] <> "ACME Co" Or $aParsed[3] <> "jo@example.com" Or _
            $aParsed[4] <> "GEZDGNBVGY3TQOJQ" Or $aParsed[5] <> 6 Or $aParsed[6] <> 60 Or _
            $aParsed[7] <> "SHA512" Then
        $iFailed += 1
        ConsoleWrite("FAIL percent-encoded URI parsing" & @CRLF)
    EndIf

    ; Issuer taken from the label prefix when the issuer parameter is absent.
    $aParsed = _TOTP_ParseProvisioningURI("otpauth://totp/Bank%3Aalice?secret=GEZDGNBVGY3TQOJQ")
    If @error Or $aParsed[2] <> "Bank" Or $aParsed[3] <> "alice" Then
        $iFailed += 1
        ConsoleWrite("FAIL label prefix issuer" & @CRLF)
    EndIf

    ; Malformed URI configurations must be rejected with the right error.
    _TOTP_ParseProvisioningURI("otpauth://totp/alice?digits=6")
    If @error <> $TOTP_ERROR_INVALID_SECRET Then
        $iFailed += 1
        ConsoleWrite("FAIL URI without secret was accepted" & @CRLF)
    EndIf

    _TOTP_ParseProvisioningURI("otpauth://hotp/alice?secret=GEZDGNBVGY3TQOJQ")
    If @error <> $TOTP_ERROR_INVALID_PARAMETER Or @extended <> 3 Then
        $iFailed += 1
        ConsoleWrite("FAIL non-TOTP URI was accepted" & @CRLF)
    EndIf

    _TOTP_ParseProvisioningURI("otpauth://totp/alice?secret=GEZDGNBVGY3TQOJQ&digits=5")
    If @error <> $TOTP_ERROR_INVALID_PARAMETER Or @extended <> 6 Then
        $iFailed += 1
        ConsoleWrite("FAIL URI with 5 digits was accepted" & @CRLF)
    EndIf

    _TOTP_ParseProvisioningURI("otpauth://totp/alice?secret=GEZDGNBVGY3TQOJQ&algorithm=MD5")
    If @error <> $TOTP_ERROR_INVALID_ALGORITHM Then
        $iFailed += 1
        ConsoleWrite("FAIL URI with MD5 was accepted" & @CRLF)
    EndIf

    ; The system clock path must work.
    _TOTP_Generate($aSecret[0])
    If @error Then
        $iFailed += 1
        ConsoleWrite("FAIL generation with current time" & @CRLF)
    EndIf

    If $iFailed Then Return SetError(1, $iFailed, False)

    Return SetError(0, 0, True)

EndFunc   ;==>_TOTP_SelfTest
