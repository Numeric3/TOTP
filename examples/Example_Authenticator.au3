; Example_Authenticator.au3
; Demonstrates authenticator vault operations, JSON export/import round trip
; and optional master password locking on temporary vault files.

#include "..\TOTP_Store.au3"
Opt('MustDeclareVars', 1)

Local $sFile = @TempDir & "\totp_example_accounts.ini"
Local $sCopy = @TempDir & "\totp_example_accounts_copy.ini"
FileDelete($sFile)
FileDelete($sCopy)

; Sample secret (base32 of "Hello!\xde\xad\xbe\xef"); use a fresh secret for a
; real account.
Local $sURI = _TOTP_CreateProvisioningURI("JBSWY3DPEHPK3PXP", "alice@example.com", "ACME Co")
If @error Then
    ConsoleWrite("URI creation failed." & @CRLF)
    Exit 1
EndIf

If Not _TOTP_Auth_Import($sFile, "alice", $sURI) Then
    ConsoleWrite("Import failed (@error = " & @error & ", @extended = " & @extended & ")." & @CRLF)
    Exit 1
EndIf

Local $sCode = _TOTP_Auth_GetCode($sFile, "alice")
If @error Then
    ConsoleWrite("Code generation failed (@error = " & @error & ")." & @CRLF)
    Exit 1
EndIf
ConsoleWrite("Code for alice: " & _TOTP_FormatCode($sCode) & " (" & @extended & " s left)" & @CRLF)

Local $aInfo = _TOTP_Auth_GetInfo($sFile, "alice")
If @error Then
    ConsoleWrite("GetInfo failed (@error = " & @error & ")." & @CRLF)
    Exit 1
EndIf
ConsoleWrite("Info: label=" & $aInfo[0] & " issuer=" & $aInfo[1] & " account=" & $aInfo[2] & _
        " digits=" & $aInfo[3] & " period=" & $aInfo[4] & " algorithm=" & $aInfo[5] & @CRLF)

Local $sExportedURI = _TOTP_Auth_ExportURI($sFile, "alice")
If @error Then
    ConsoleWrite("ExportURI failed (@error = " & @error & ")." & @CRLF)
    Exit 1
EndIf
ConsoleWrite("Exported URI: " & $sExportedURI & @CRLF)

Local $sJSON = _TOTP_Auth_ExportJSON($sFile)
If @error Then
    ConsoleWrite("ExportJSON failed (@error = " & @error & ")." & @CRLF)
    Exit 1
EndIf

Local $aImported = _TOTP_Auth_ImportJSON($sCopy, $sJSON)
Local $iErr = @error, $iExt = @extended
If $iErr Then
    ConsoleWrite("ImportJSON failed (@error = " & $iErr & ", @extended = " & $iExt & ")." & @CRLF)
    Exit 1
EndIf
ConsoleWrite("JSON import: added=" & UBound($aImported) & " skipped=" & $iExt & @CRLF)

$aImported = _TOTP_Auth_ImportJSON($sCopy, $sJSON)
$iErr = @error
$iExt = @extended
If $iErr Then
    ConsoleWrite("Second ImportJSON failed (@error = " & $iErr & ")." & @CRLF)
    Exit 1
EndIf
ConsoleWrite("Second JSON import: added=" & UBound($aImported) & " skipped=" & $iExt & @CRLF)

; Optional master password on the first vault.
If Not _TOTP_Store_SetPassword($sFile, "", "example password 123") Then
    ConsoleWrite("SetPassword failed (@error = " & @error & ", @extended = " & @extended & ")." & @CRLF)
    Exit 1
EndIf
ConsoleWrite("Protected: " & _TOTP_Store_IsProtected($sFile) & @CRLF)

_TOTP_Store_Lock($sFile)
_TOTP_Auth_GetCode($sFile, "alice")
ConsoleWrite("Locked read: @error=" & @error & " @extended=" & @extended & @CRLF)

If Not _TOTP_Store_Unlock($sFile, "example password 123") Then
    ConsoleWrite("Unlock failed (@error = " & @error & ", @extended = " & @extended & ")." & @CRLF)
    Exit 1
EndIf
$sCode = _TOTP_Auth_GetCode($sFile, "alice")
If @error Then
    ConsoleWrite("Code after unlock failed (@error = " & @error & ")." & @CRLF)
    Exit 1
EndIf
ConsoleWrite("Unlocked code generated." & @CRLF)

If Not _TOTP_Store_SetPassword($sFile, "example password 123", "") Then
    ConsoleWrite("Remove password failed (@error = " & @error & ", @extended = " & @extended & ")." & @CRLF)
    Exit 1
EndIf
ConsoleWrite("Protected after removal: " & _TOTP_Store_IsProtected($sFile) & @CRLF)

FileDelete($sFile)
FileDelete($sCopy)
