; Example_Core.au3
; Demonstrates the core TOTP/HOTP UDF (TOTP.au3) without any storage.
; Run with AutoIt3.exe from any folder.

#include "..\TOTP.au3"
Opt('MustDeclareVars', 1)

Local $sSecret = _TOTP_GenerateSecret()
If @error Then
    ConsoleWrite("Secret generation failed (@error = " & @error & ")." & @CRLF)
    Exit 1
EndIf

Local $sURI = _TOTP_CreateProvisioningURI($sSecret, "alice@example.com", "ACME Co")
If @error Then
    ConsoleWrite("URI creation failed (@error = " & @error & ", @extended = " & @extended & ")." & @CRLF)
    Exit 1
EndIf
ConsoleWrite("Provisioning URI: " & $sURI & @CRLF)

Local $aInfo = _TOTP_ParseProvisioningURI($sURI)
If @error Then
    ConsoleWrite("URI parsing failed (@error = " & @error & ", @extended = " & @extended & ")." & @CRLF)
    Exit 1
EndIf
ConsoleWrite("Parsed: type=" & $aInfo[0] & " label=" & $aInfo[1] & " issuer=" & $aInfo[2] & _
        " digits=" & $aInfo[5] & " period=" & $aInfo[6] & " algorithm=" & $aInfo[7] & @CRLF)

Local $sCode = _TOTP_Generate($aInfo[4], $aInfo[5], $aInfo[6], Default, $aInfo[7])
If @error Then
    ConsoleWrite("TOTP generation failed (@error = " & @error & ")." & @CRLF)
    Exit 1
EndIf
Local $iSecondsLeft = _TOTP_GetRemainingSeconds($aInfo[6])
ConsoleWrite("Current TOTP: " & _TOTP_FormatCode($sCode) & " (" & $iSecondsLeft & " s left)" & @CRLF)

If _TOTP_Verify($aInfo[4], $sCode, 1, $aInfo[5], $aInfo[6], Default, $aInfo[7]) Then
    ConsoleWrite("TOTP verified at step " & @extended & "." & @CRLF)
Else
    ConsoleWrite("TOTP verification failed (@error = " & @error & ")." & @CRLF)
    Exit 1
EndIf

; HOTP example with an explicit counter.
Local $iCounter = 0
Local $sHotpURI = _TOTP_CreateHOTPProvisioningURI($sSecret, "alice@example.com", "ACME Co", $iCounter)
Local $sHotpCode = _TOTP_GenerateHOTP($sSecret, $iCounter, 6, "SHA1")
ConsoleWrite("HOTP URI: " & $sHotpURI & @CRLF)
ConsoleWrite("HOTP code for counter " & $iCounter & ": " & _TOTP_FormatCode($sHotpCode) & @CRLF)
If _TOTP_VerifyHOTP($sSecret, $sHotpCode, $iCounter, 1, 6, "SHA1") Then
    ConsoleWrite("HOTP verified at counter " & @extended & "." & @CRLF)
Else
    ConsoleWrite("HOTP verification failed (@error = " & @error & ")." & @CRLF)
    Exit 1
EndIf
