#include <GUIConstantsEx.au3>
#include "TOTP_Store.au3"

; Minimal desktop authenticator. Secrets are DPAPI-protected.

Global Const $g_sVaultDir = @AppDataDir & "\TOTP_Authenticator"
Global Const $g_sVaultFile = $g_sVaultDir & "\accounts.ini"
DirCreate($g_sVaultDir)

Global $hGUI = GUICreate("TOTP Authenticator", 420, 300)
Global $idList = GUICtrlCreateListView("Account|Code|Seconds", 10, 10, 400, 240)
GUICtrlSendMsg($idList, 0x101E, 0, 200) ; LVM_SETCOLUMNWIDTH
GUICtrlSendMsg($idList, 0x101E, 1, 100)
Global $idAdd = GUICtrlCreateButton("Add from URI", 10, 260, 120, 30)
Global $aItems[0][2] ; account ID, control ID

_LoadAccounts()
GUISetState(@SW_SHOW)

Global $sLastSecond = ""

While 1
    Switch GUIGetMsg()
        Case $GUI_EVENT_CLOSE
            ExitLoop
        Case $idAdd
            _AddAccount()
    EndSwitch

    If @SEC <> $sLastSecond Then
        $sLastSecond = @SEC
        _Refresh()
    EndIf
WEnd

Func _LoadAccounts()
    For $i = 0 To UBound($aItems) - 1
        GUICtrlDelete($aItems[$i][1])
    Next
    ReDim $aItems[0][2]

    Local $aNames = IniReadSectionNames($g_sVaultFile)
    If @error Then Return

    ReDim $aItems[$aNames[0]][2]
    For $i = 1 To $aNames[0]
        $aItems[$i - 1][0] = $aNames[$i]
        $aItems[$i - 1][1] = GUICtrlCreateListViewItem($aNames[$i] & "||", $idList)
    Next
    $sLastSecond = ""
EndFunc   ;==>_LoadAccounts

Func _Refresh()
    Local $sCode, $iError, $iLeft
    For $i = 0 To UBound($aItems) - 1
        $sCode = _TOTP_Auth_GetCode($g_sVaultFile, $aItems[$i][0])
        $iError = @error
        $iLeft = @extended
        If $iError Then
            GUICtrlSetData($aItems[$i][1], $aItems[$i][0] & "|error " & $iError & "|")
        Else
            GUICtrlSetData($aItems[$i][1], $aItems[$i][0] & "|" & $sCode & "|" & $iLeft)
        EndIf
    Next
EndFunc   ;==>_Refresh

Func _AddAccount()
    Local $sId = InputBox("Add account", "Short name (letters, digits . _ @ -):", "", "", 380, 150, Default, Default, 0, $hGUI)
    If @error Then Return

    Local $sURI = InputBox("Add account", "Paste the otpauth:// URI:", "", "*", 380, 150, Default, Default, 0, $hGUI)
    If @error Then Return

    If Not _TOTP_Auth_Import($g_sVaultFile, $sId, $sURI) Then
        MsgBox(16, "TOTP", "Import failed (@error = " & @error & ").", 0, $hGUI)
        Return
    EndIf
    _LoadAccounts()
EndFunc   ;==>_AddAccount
