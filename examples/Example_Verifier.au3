; Example_Verifier.au3
; Demonstrates enrollment, confirmation, login check, replay rejection,
; recovery code use and status with TOTP_Store.au3.
; A temporary vault is used; the real application vault is not touched.

#include "..\TOTP_Store.au3"
Opt('MustDeclareVars', 1)

Local $sFile = @TempDir & "\totp_example_verifier.ini"
FileDelete($sFile)

; Fixed time for deterministic output. In production, omit $iNow (Default).
Local $iNow = 1700000000
Local $sId = "alice"

Local $sURI = _TOTP_Verifier_Enroll($sFile, $sId, "ACME Co")
If @error Then
    ConsoleWrite("Enroll failed (@error = " & @error & ", @extended = " & @extended & ")." & @CRLF)
    Exit 1
EndIf
Local $aInfo = _TOTP_ParseProvisioningURI($sURI)
If @error Then
    ConsoleWrite("Enroll URI invalid." & @CRLF)
    Exit 1
EndIf
ConsoleWrite("Enrolled " & $sId & " (pending)." & @CRLF)

Local $sCode = _TOTP_Generate($aInfo[4], 6, 30, $iNow, "SHA1")
Local $aRecovery = _TOTP_Verifier_Confirm($sFile, $sId, $sCode, $iNow)
If @error Then
    ConsoleWrite("Confirm failed (@error = " & @error & ", @extended = " & @extended & ")." & @CRLF)
    Exit 1
EndIf
ConsoleWrite("Confirmed; recovery codes: " & UBound($aRecovery) & " (first: " & $aRecovery[0] & ")" & @CRLF)

; Next time step: accepted once, then rejected as a replay with @error = 0.
Local $sNextCode = _TOTP_Generate($aInfo[4], 6, 30, $iNow + 30, "SHA1")
If _TOTP_Verifier_Check($sFile, $sId, $sNextCode, $iNow + 30) Then
    ConsoleWrite("Login accepted." & @CRLF)
Else
    ConsoleWrite("Login failed (@error = " & @error & ")." & @CRLF)
    Exit 1
EndIf

If _TOTP_Verifier_Check($sFile, $sId, $sNextCode, $iNow + 30) Then
    ConsoleWrite("Unexpected replay acceptance." & @CRLF)
    Exit 1
Else
    ConsoleWrite("Replay rejected with @error = " & @error & "." & @CRLF)
EndIf

; Recovery code is single use.
If _TOTP_Verifier_UseRecovery($sFile, $sId, $aRecovery[0], $iNow + 30) Then
    ConsoleWrite("Recovery code accepted." & @CRLF)
Else
    ConsoleWrite("Recovery code failed (@error = " & @error & ")." & @CRLF)
    Exit 1
EndIf

Local $aStatus = _TOTP_Verifier_GetStatus($sFile, $sId, $iNow + 30)
If @error Then
    ConsoleWrite("Status failed (@error = " & @error & ")." & @CRLF)
    Exit 1
EndIf
ConsoleWrite("Status: " & $aStatus[0] & " failed=" & $aStatus[2] & " recoveryLeft=" & $aStatus[5] & @CRLF)

FileDelete($sFile)
