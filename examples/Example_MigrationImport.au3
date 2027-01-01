; Example_MigrationImport.au3
; Demonstrates Google Authenticator migration URI import:
; valid import, identical re-import skipping and all-or-nothing rejection.
; A temporary vault is used; the real application vault is not touched.

#include "..\TOTP_Store.au3"
Opt('MustDeclareVars', 1)

Local $sFile = @TempDir & "\totp_example_migration.ini"
FileDelete($sFile)

; Fixture with two TOTP accounts:
;   alice@example.com / ACME        / SHA1   / 6 digits
;   Bob               / Example     / SHA256 / 8 digits
Local $sMigration = "otpauth-migration://offline?data=" & _
        "CjoKCkhlbGxvId6tvu8SEWFsaWNlQGV4YW1wbGUuY29tGgRBQ01FIAEoATACOACaBgdpZ25vcmVkkAYqCiwKFAABAgMEBQYHCAkKCwwNDg8QERITEgNCb2IaB0V4YW1wbGUgAigCMAI4ABABGAEgACi5YA%3D%3D"

; Fixture containing a HOTP entry (must reject the whole batch).
Local $sHotpMigration = "otpauth-migration://offline?data=" & _
        "CjoKCkhlbGxvId6tvu8SEWFsaWNlQGV4YW1wbGUuY29tGgRBQ01FIAEoATACOACaBgdpZ25vcmVkkAYqCiwKCkhlbGxvId6tvu8SEGhvdHBAZXhhbXBsZS5jb20aBEFDTUUgASgBMAE4BRABGAEgACgH"

Local $aImported = _TOTP_Auth_ImportMigration($sFile, $sMigration)
Local $iErr = @error, $iExt = @extended
If $iErr Then
    ConsoleWrite("Migration import failed (@error = " & $iErr & ", @extended = " & $iExt & ")." & @CRLF)
    Exit 1
EndIf
ConsoleWrite("Imported " & UBound($aImported) & " account(s), skipped " & $iExt & "." & @CRLF)

Local $i
For $i = 0 To UBound($aImported) - 1
    Local $aInfo = _TOTP_Auth_GetInfo($sFile, $aImported[$i])
    If @error Then
        ConsoleWrite("GetInfo failed for " & $aImported[$i] & "." & @CRLF)
        Exit 1
    EndIf
    ConsoleWrite("  id=" & $aImported[$i] & " issuer=" & $aInfo[1] & " account=" & $aInfo[2] & _
            " digits=" & $aInfo[3] & " period=" & $aInfo[4] & " algorithm=" & $aInfo[5] & @CRLF)
Next

; Re-importing the same payload skips both accounts.
Local $aAgain = _TOTP_Auth_ImportMigration($sFile, $sMigration)
$iErr = @error
$iExt = @extended
If $iErr Then
    ConsoleWrite("Re-import failed (@error = " & $iErr & ")." & @CRLF)
    Exit 1
EndIf
ConsoleWrite("Re-import: added=" & UBound($aAgain) & " skipped=" & $iExt & @CRLF)

; A HOTP entry rejects the whole batch (nothing is written).
Local $vBad = _TOTP_Auth_ImportMigration($sFile, $sHotpMigration)
$iErr = @error
$iExt = @extended
If IsArray($vBad) Or $iErr <> $TOTP_STORE_ERR_PARAMETER Or $iExt <> 3 Then
    ConsoleWrite("Unexpected HOTP batch result (@error = " & $iErr & ", @extended = " & $iExt & ")." & @CRLF)
    Exit 1
EndIf
ConsoleWrite("HOTP batch rejected with @error=1 @extended=3." & @CRLF)

Local $aIds = _TOTP_Store_List($sFile, "A")
If @error Then
    ConsoleWrite("List failed (@error = " & @error & ")." & @CRLF)
    Exit 1
EndIf
ConsoleWrite("Vault still contains " & UBound($aIds) & " account(s)." & @CRLF)

FileDelete($sFile)
