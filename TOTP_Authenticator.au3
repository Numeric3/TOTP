#include <GUIConstantsEx.au3>
#include <ListViewConstants.au3>
#include <GuiListView.au3>
#include "TOTP_Store.au3"

; Title .........: TOTP_Authenticator
; Version .......: 2.1
; AutoIt Version : 3.3.18.0
; Description ...: Desktop TOTP authenticator.
;                  Secrets are DPAPI-protected per Windows account in
;                  %APPDATA%\TOTP_Authenticator\accounts.ini.

Global Const $TOTP_AUTHENTICATOR_VERSION = "2.1.0"

Global Const $g_sVaultDir = @AppDataDir & "\TOTP_Authenticator"
Global Const $g_sVaultFile = $g_sVaultDir & "\accounts.ini"
DirCreate($g_sVaultDir)

Global $g_aItems[0][3] ; [account ID, listview item control ID, display label]
Global $g_aCodes[0]    ; last generated code per row
Global $g_sLastSecond = ""
Global $g_hStatusHold = 0   ; TimerInit() handle while a transient message is shown
Global $g_iStatusHoldMs = 0

Global $g_hGUI = GUICreate("TOTP Authenticator", 720, 460)
Global $g_idHeader = GUICtrlCreateLabel("TOTP Authenticator", 16, 10, 500, 28)
GUICtrlSetFont($g_idHeader, 15, 600, 0, "Segoe UI")
Global $g_idSubtitle = GUICtrlCreateLabel("Time-based one-time passwords  |  secrets sealed with Windows DPAPI", 18, 42, 600, 18)
GUICtrlSetColor($g_idSubtitle, 0x6B6B6B)

Global $g_idList = GUICtrlCreateListView("Account|Service / Account|Code|Expires", 16, 68, 688, 300)
_GUICtrlListView_SetExtendedListViewStyle($g_idList, $LVS_EX_FULLROWSELECT)
_GUICtrlListView_SetColumnWidth($g_idList, 0, 190)
_GUICtrlListView_SetColumnWidth($g_idList, 1, 280)
_GUICtrlListView_SetColumnWidth($g_idList, 2, 110)
_GUICtrlListView_SetColumnWidth($g_idList, 3, 80)
GUICtrlSetFont($g_idList, 10, 400, 0, "Consolas")

Global $g_idAdd = GUICtrlCreateButton("Add from URI...", 16, 380, 120, 30)
Global $g_idCopy = GUICtrlCreateButton("Copy code", 144, 380, 100, 30)
Global $g_idDelete = GUICtrlCreateButton("Delete", 252, 380, 90, 30)
Global $g_idRefresh = GUICtrlCreateButton("Refresh", 604, 380, 100, 30)

Global $g_idStatus = GUICtrlCreateLabel("", 16, 424, 688, 20)
GUICtrlSetColor($g_idStatus, 0x555555)

_LoadAccounts()
_Refresh()
GUISetState(@SW_SHOW, $g_hGUI)

While 1

    Switch GUIGetMsg()
        Case $GUI_EVENT_CLOSE
            ExitLoop
        Case $g_idAdd
            _AddAccount()
        Case $g_idCopy
            _CopyCode()
        Case $g_idDelete
            _DeleteAccount()
        Case $g_idRefresh
            $g_hStatusHold = 0
            _Refresh()
    EndSwitch

    If @SEC <> $g_sLastSecond Then
        $g_sLastSecond = @SEC
        _Refresh()
    EndIf

WEnd

Func _LoadAccounts()
    _GUICtrlListView_DeleteAllItems($g_idList)
    ReDim $g_aItems[0][3]
    ReDim $g_aCodes[0]
    $g_sLastSecond = ""

    Local $aIds = _TOTP_Store_List($g_sVaultFile, "A")
    If @error Then Return

    Local $iCount = UBound($aIds)
    If $iCount = 0 Then Return

    ReDim $g_aItems[$iCount][3]
    ReDim $g_aCodes[$iCount]

    For $i = 0 To $iCount - 1

        Local $sId = $aIds[$i]
        Local $aInfo = _TOTP_Auth_GetInfo($g_sVaultFile, $sId)
        Local $sLabel

        If @error Then
            $sLabel = "(unreadable record)"
        ElseIf $aInfo[1] <> "" And $aInfo[2] <> "" Then
            $sLabel = $aInfo[1] & ": " & $aInfo[2]
        ElseIf $aInfo[2] <> "" Then
            $sLabel = $aInfo[2]
        Else
            $sLabel = $aInfo[0]
        EndIf

        ; ListView item text is "|" separated; keep labels single-line.
        $sLabel = StringRegExpReplace($sLabel, "[\r\n|]", " ")

        $g_aItems[$i][0] = $sId
        $g_aItems[$i][1] = GUICtrlCreateListViewItem($sId & "|" & $sLabel & "||", $g_idList)
        $g_aItems[$i][2] = $sLabel

    Next

EndFunc   ;==>_LoadAccounts

Func _Refresh()
    Local $iCount = UBound($g_aItems)

    For $i = 0 To $iCount - 1

        Local $sCode = _TOTP_Auth_GetCode($g_sVaultFile, $g_aItems[$i][0])
        Local $iError = @error
        Local $iLeft = @extended

        If $iError Then
            $g_aCodes[$i] = ""
            GUICtrlSetData($g_aItems[$i][1], $g_aItems[$i][0] & "|" & $g_aItems[$i][2] & "|error " & $iError & "|")
        Else
            $g_aCodes[$i] = $sCode
            GUICtrlSetData($g_aItems[$i][1], $g_aItems[$i][0] & "|" & $g_aItems[$i][2] & "|" & _
                    _TOTP_FormatCode($sCode) & "|" & $iLeft & " s")
        EndIf

    Next

    ; The periodic refresh does not erase a transient confirmation message.
    If $g_hStatusHold = 0 Or TimerDiff($g_hStatusHold) > $g_iStatusHoldMs Then
        $g_hStatusHold = 0
        Local $sAccounts = ($iCount = 1) ? "account" : "accounts"
        GUICtrlSetData($g_idStatus, $iCount & " " & $sAccounts & "  |  refreshed " & _
                StringFormat("%02d:%02d:%02d", @HOUR, @MIN, @SEC) & "  |  codes are generated locally")
    EndIf

EndFunc   ;==>_Refresh

; Shows a status message. With $iHoldMs > 0, _Refresh() keeps it visible for
; that duration before restoring the account summary.
Func _SetStatus($sText, $iHoldMs = 0)
    GUICtrlSetData($g_idStatus, $sText)
    If $iHoldMs > 0 Then
        $g_hStatusHold = TimerInit()
        $g_iStatusHoldMs = $iHoldMs
    Else
        $g_hStatusHold = 0
        $g_iStatusHoldMs = 0
    EndIf
EndFunc   ;==>_SetStatus

Func _SelectedIndex()
    Local $iSel = _GUICtrlListView_GetSelectionMark($g_idList)
    If $iSel < 0 Or $iSel >= UBound($g_aItems) Then Return -1
    Return $iSel
EndFunc   ;==>_SelectedIndex

Func _AddAccount()
    Local $sId = InputBox("Add account", "Short account ID (letters, digits, . _ @ -):", "", "", 420, 150, Default, Default, 0, $g_hGUI)
    If @error Then Return

    $sId = StringStripWS($sId, 3)
    If Not StringRegExp($sId, "^[A-Za-z0-9._@-]{1,64}\z") Then
        MsgBox(48, "Add account", "Invalid account ID." & @CRLF & "Use 1 to 64 characters among A-Z a-z 0-9 . _ @ -", 0, $g_hGUI)
        Return
    EndIf

    Local $sURI = InputBox("Add account", "Paste the otpauth://totp/ provisioning URI:", "", "*", 420, 150, Default, Default, 0, $g_hGUI)
    If @error Then Return

    If Not _TOTP_Auth_Import($g_sVaultFile, $sId, $sURI) Then
        Local $iError = @error
        Local $sReason = "Import failed (@error = " & $iError & ")."
        If $iError = $TOTP_STORE_ERR_PARAMETER Then $sReason = "Invalid provisioning URI."
        If $iError = $TOTP_STORE_ERR_EXISTS Then $sReason = "This account ID already exists."
        MsgBox(16, "Add account", $sReason, 0, $g_hGUI)
        Return
    EndIf

    _LoadAccounts()
    _Refresh()
    _SetStatus("Account '" & $sId & "' added.", 3000)

EndFunc   ;==>_AddAccount

Func _CopyCode()
    Local $iSel = _SelectedIndex()
    If $iSel < 0 And UBound($g_aItems) = 1 Then $iSel = 0

    If $iSel < 0 Then
        _SetStatus("Select an account first.", 2500)
        Return
    EndIf

    If $g_aCodes[$iSel] = "" Then
        _SetStatus("No code available for this account.", 2500)
        Return
    EndIf

    ClipPut($g_aCodes[$iSel])
    _SetStatus("Code for '" & $g_aItems[$iSel][0] & "' copied to the clipboard.", 3000)

EndFunc   ;==>_CopyCode

Func _DeleteAccount()
    Local $iSel = _SelectedIndex()
    If $iSel < 0 Then
        _SetStatus("Select an account to delete.", 2500)
        Return
    EndIf

    Local $sId = $g_aItems[$iSel][0]
    Local $iAnswer = MsgBox(4 + 32 + 256, "TOTP Authenticator", _
            "Delete account '" & $sId & "'?" & @CRLF & "Its secret will be permanently removed from the vault.", 0, $g_hGUI)
    If $iAnswer <> 6 Then Return

    If Not _TOTP_Store_Remove($g_sVaultFile, $sId) Then
        MsgBox(16, "TOTP Authenticator", "Delete failed (@error = " & @error & ").", 0, $g_hGUI)
        Return
    EndIf

    _LoadAccounts()
    _Refresh()
    _SetStatus("Account '" & $sId & "' deleted.", 3000)

EndFunc   ;==>_DeleteAccount
