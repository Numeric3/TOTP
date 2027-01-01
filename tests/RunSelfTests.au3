; RunSelfTests.au3
; Runs the complete TOTP and store self-tests. Exits with code 0 on success.
; Usage:
;   AutoIt3.exe tests\RunSelfTests.au3
;   AutoIt3_x64.exe tests\RunSelfTests.au3

#include "..\TOTP_Store.au3"
Opt('MustDeclareVars', 1)

Local $tStart = TimerInit()

Local $bCore = _TOTP_SelfTest()
Local $iCoreError = @error
Local $iCoreStep = @extended

Local $bStore = _TOTP_Store_SelfTest()
Local $iStoreError = @error
Local $iStoreStep = @extended

Local $iElapsed = Int(TimerDiff($tStart))

ConsoleWrite("TOTP  : " & $bCore & " (error " & $iCoreError & ", step " & $iCoreStep & ")" & @CRLF)
ConsoleWrite("Store : " & $bStore & " (error " & $iStoreError & ", step " & $iStoreStep & ")" & @CRLF)
ConsoleWrite("Elapsed: " & $iElapsed & " ms" & @CRLF)

If $bCore And $bStore Then
    ConsoleWrite("ALL SELF-TESTS PASSED" & @CRLF)
    Exit 0
EndIf

ConsoleWrite("SELF-TESTS FAILED" & @CRLF)
Exit 1
