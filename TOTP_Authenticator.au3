#include <GUIConstantsEx.au3>
#include <ListViewConstants.au3>
#include <GuiListView.au3>
#include <StaticConstants.au3>
#include <SendMessage.au3>
#include <Timers.au3>
#include <FileConstants.au3>
#include "TOTP_Store.au3"
#include "QRC.au3"

Opt('MustDeclareVars', 1)

; Title .........: TOTP_Authenticator
; Version .......: 3.0
; AutoIt Version : 3.3.18.0
; Description ...: Desktop TOTP authenticator.
;                  Secrets are DPAPI-protected per Windows account in
;                  %APPDATA%\TOTP_Authenticator\accounts.ini.
;                  Codes are masked by default, recalculated only when their
;                  time step changes, copied values clear from the clipboard
;                  after 30 seconds, and the session locks after 60 seconds
;                  of inactivity. An optional master password protects the
;                  vault across sessions and is required after auto-lock and
;                  at startup. Accounts can be imported from Google
;                  Authenticator migration QR URIs. QR preview uses QRC.au3
;                  (Numeric3/QRCode).

Global Const $TOTP_AUTHENTICATOR_VERSION = "3.0.0"
Global Const $TOTP_CLIPBOARD_CLEAR_MS = 30000
Global Const $TOTP_AUTO_LOCK_MS = 60000
Global Const $TOTP_GUI_BG = 0xF0F0F0

Global Const $g_sVaultDir = @AppDataDir & "\TOTP_Authenticator"
Global Const $g_sVaultFile = $g_sVaultDir & "\accounts.ini"
DirCreate($g_sVaultDir)

Global $g_aAccounts[0][8] ; [0] id, [1] label, [2] search text, [3] period, [4] digits, [5] algorithm, [6] readable, [7] error
Global $g_aVisible[0][5]  ; [0] id, [1] listview item control, [2] label, [3] period, [4] digits
Global $g_aCodes[0]
Global $g_aLeft[0]
Global $g_aRowError[0]

Global $g_sLastSecond = ""
Global $g_sFilter = ""
Global $g_bLocked = False
Global $g_bRevealed = False
Global $g_bClipPending = False
Global $g_sClipValue = ""
Global $g_hClipTimer = 0
Global $g_iLastActivity = TimerInit()

Global $g_hStatusHold = 0
Global $g_iStatusHoldMs = 0
Global $g_iSelectAfter = -1

Global $g_hGUI = GUICreate("TOTP Authenticator", 900, 585)
GUISetBkColor($TOTP_GUI_BG, $g_hGUI)

Global $g_idHeader = GUICtrlCreateLabel("TOTP Authenticator", 16, 10, 500, 28)
GUICtrlSetFont($g_idHeader, 15, 600, 0, "Segoe UI")
Global $g_idSubtitle = GUICtrlCreateLabel("Time-based one-time passwords  |  secrets sealed with Windows DPAPI", 18, 42, 700, 18)
GUICtrlSetColor($g_idSubtitle, 0x6B6B6B)

Global $g_idSearchLabel = GUICtrlCreateLabel("Search:", 16, 73, 50, 20)
Global $g_idSearch = GUICtrlCreateInput("", 70, 69, 260, 24)
GUICtrlSetTip($g_idSearch, "Filter accounts by ID, label, issuer or account name (Ctrl+F)")

Global $g_idList = GUICtrlCreateListView("Account|Service / Account|Code|Expires", 16, 102, 868, 352)
_GUICtrlListView_SetExtendedListViewStyle($g_idList, $LVS_EX_FULLROWSELECT)
_GUICtrlListView_SetColumnWidth($g_idList, 0, 170)
_GUICtrlListView_SetColumnWidth($g_idList, 1, 400)
_GUICtrlListView_SetColumnWidth($g_idList, 2, 160)
_GUICtrlListView_SetColumnWidth($g_idList, 3, 100)
GUICtrlSetFont($g_idList, 10, 400, 0, "Consolas")

Global $g_idAdd = GUICtrlCreateButton("Add from URI...", 16, 470, 120, 30)
Global $g_idCopy = GUICtrlCreateButton("Copy code", 144, 470, 90, 30)
Global $g_idReveal = GUICtrlCreateButton("Reveal codes", 242, 470, 110, 30)
Global $g_idQR = GUICtrlCreateButton("Show QR", 360, 470, 90, 30)
Global $g_idExportURI = GUICtrlCreateButton("Export URI", 458, 470, 90, 30)
Global $g_idImportMigration = GUICtrlCreateButton("Import Migration...", 556, 470, 130, 30)
Global $g_idPassword = GUICtrlCreateButton("Password...", 694, 470, 100, 30)
Global $g_idRefresh = GUICtrlCreateButton("Refresh", 802, 470, 82, 30)

Global $g_idImportJSON = GUICtrlCreateButton("Import JSON...", 16, 510, 120, 30)
Global $g_idExportJSON = GUICtrlCreateButton("Export JSON...", 144, 510, 120, 30)
Global $g_idDelete = GUICtrlCreateButton("Delete", 272, 510, 90, 30)
Global $g_idHint = GUICtrlCreateLabel("Ctrl+C copy | Ctrl+H reveal | Ctrl+F search | Ctrl+Q QR | Ctrl+R refresh", 380, 516, 504, 18)
GUICtrlSetColor($g_idHint, 0x6B6B6B)

GUICtrlSetTip($g_idAdd, "Import an otpauth://totp/ URI (Ctrl+N)")
GUICtrlSetTip($g_idCopy, "Copy the selected code; clipboard clears after 30 s (Ctrl+C)")
GUICtrlSetTip($g_idReveal, "Show or hide codes (Ctrl+H)")
GUICtrlSetTip($g_idQR, "Show a QR code for the selected account URI (Ctrl+Q)")
GUICtrlSetTip($g_idExportURI, "Copy the selected account provisioning URI; clears after 30 s (Ctrl+E)")
GUICtrlSetTip($g_idImportMigration, "Import a Google Authenticator otpauth-migration:// URI (Ctrl+M)")
GUICtrlSetTip($g_idPassword, "Set, change or remove the vault master password (Ctrl+P)")
GUICtrlSetTip($g_idRefresh, "Refresh codes now (Ctrl+R)")
GUICtrlSetTip($g_idImportJSON, "Import accounts from a JSON export (Ctrl+O)")
GUICtrlSetTip($g_idExportJSON, "Export all accounts to JSON; contains secrets (Ctrl+S)")
GUICtrlSetTip($g_idDelete, "Delete the selected account")

; Hidden accelerator target: Ctrl+F focuses the search box.
Global $g_idFocusSearch = GUICtrlCreateButton("", -100, -100, 10, 10)
GUICtrlSetState($g_idFocusSearch, $GUI_HIDE)

Global $g_idStatus = GUICtrlCreateLabel("", 16, 555, 868, 20)
GUICtrlSetColor($g_idStatus, 0x555555)

Local $aAccel[11][2] = [ _
        ["^c", $g_idCopy], ["^h", $g_idReveal], ["^f", $g_idFocusSearch], _
        ["^q", $g_idQR], ["^r", $g_idRefresh], ["^n", $g_idAdd], _
        ["^e", $g_idExportURI], ["^o", $g_idImportJSON], ["^s", $g_idExportJSON], _
        ["^m", $g_idImportMigration], ["^p", $g_idPassword]]
GUISetAccelerators($aAccel, $g_hGUI)

If _TOTP_Store_IsProtected($g_sVaultFile) Then $g_bLocked = True
_ApplyFilter(True)
GUISetState(@SW_SHOW, $g_hGUI)
If $g_bLocked Then _UnlockVault()

Local $iLastSearchCheck = TimerInit(), $sLastFilterText = "", $sSearchText = ""
Local $iMsg = 0

While 1
    $iMsg = GUIGetMsg()
    If $iMsg <> 0 Then $g_iLastActivity = TimerInit()

    Switch $iMsg
        Case $GUI_EVENT_CLOSE
            _ClearClipboardIfOurs()
            ExitLoop
        Case $g_idAdd
            _AddAccount()
        Case $g_idCopy
            _CopyCode()
        Case $g_idDelete
            _DeleteAccount()
        Case $g_idRefresh
            $g_iLastActivity = TimerInit()
            $g_hStatusHold = 0
            _Refresh(True)
        Case $g_idReveal
            _ToggleReveal()
        Case $g_idQR
            _ShowQR()
        Case $g_idExportURI
            _ExportURI()
        Case $g_idImportJSON
            _ImportJSON()
        Case $g_idExportJSON
            _ExportJSON()
        Case $g_idImportMigration
            _ImportMigration()
        Case $g_idPassword
            _ManagePassword()
        Case $g_idFocusSearch
            GUICtrlSetState($g_idSearch, $GUI_FOCUS)
    EndSwitch

    ; Edit changes are not delivered by GUIGetMsg; poll the search box.
    If TimerDiff($iLastSearchCheck) >= 100 Then
        $iLastSearchCheck = TimerInit()
        $sSearchText = GUICtrlRead($g_idSearch)
        If $sSearchText <> $sLastFilterText Then
            $sLastFilterText = $sSearchText
            $g_iLastActivity = TimerInit()
            _ApplyFilter(False)
        EndIf
    EndIf

    If $g_bClipPending And TimerDiff($g_hClipTimer) >= $TOTP_CLIPBOARD_CLEAR_MS Then
        _ClearClipboardIfOurs()
        If Not $g_bLocked Then _SetStatus("Clipboard cleared.", 2500)
    EndIf

    _CheckAutoLock()

    If @SEC <> $g_sLastSecond Then
        $g_sLastSecond = @SEC
        _Refresh(False)
    EndIf

    Sleep(15)
WEnd

_TOTP_Store_Lock($g_sVaultFile)
GUIDelete($g_hGUI)

Func _LoadAccounts()
    ReDim $g_aAccounts[0][8]

    Local $aIds = _TOTP_Store_List($g_sVaultFile, "A")
    If @error Then Return

    Local $iCount = UBound($aIds)
    If $iCount = 0 Then Return

    ReDim $g_aAccounts[$iCount][8]

    For $i = 0 To $iCount - 1

        Local $sId = $aIds[$i]
        Local $aInfo = _TOTP_Auth_GetInfo($g_sVaultFile, $sId)
        Local $iError = @error
        Local $sLabel, $sIssuer = "", $sAccount = "", $iPeriod = 30, $iDigits = 6, $sAlgorithm = "SHA1"

        If $iError Then
            $sLabel = "(unreadable record)"
        Else
            $sIssuer = $aInfo[1]
            $sAccount = $aInfo[2]
            If $aInfo[1] <> "" And $aInfo[2] <> "" Then
                $sLabel = $aInfo[1] & ": " & $aInfo[2]
            ElseIf $aInfo[2] <> "" Then
                $sLabel = $aInfo[2]
            Else
                $sLabel = $aInfo[0]
            EndIf
            If $sLabel = "" Then $sLabel = $sId
            $iPeriod = $aInfo[4]
            $iDigits = $aInfo[3]
            $sAlgorithm = $aInfo[5]
        EndIf

        ; ListView item text is "|" separated; keep labels single-line.
        $sLabel = StringRegExpReplace($sLabel, "[\r\n|]", " ")

        $g_aAccounts[$i][0] = $sId
        $g_aAccounts[$i][1] = $sLabel
        $g_aAccounts[$i][2] = StringLower($sId & " " & $sLabel & " " & $sIssuer & " " & $sAccount)
        $g_aAccounts[$i][3] = $iPeriod
        $g_aAccounts[$i][4] = $iDigits
        $g_aAccounts[$i][5] = $sAlgorithm
        $g_aAccounts[$i][6] = ($iError = 0) ? 1 : 0
        $g_aAccounts[$i][7] = $iError

    Next

EndFunc   ;==>_LoadAccounts

Func _ApplyFilter($bReload = False)
    If $bReload Then _LoadAccounts()

    Local $sPreviousId = _SelectedId()
    Local $sFilter = StringStripWS(GUICtrlRead($g_idSearch), 3)
    Local $sNeedle = StringLower($sFilter)
    $g_sFilter = $sFilter

    _GUICtrlListView_DeleteAllItems($g_idList)
    ReDim $g_aVisible[0][5]
    $g_iSelectAfter = -1

    Local $iVisible = 0
    For $i = 0 To UBound($g_aAccounts) - 1

        If $sNeedle <> "" And StringInStr($g_aAccounts[$i][2], $sNeedle) = 0 Then ContinueLoop

        Local $sId = $g_aAccounts[$i][0]
        Local $sLabel = $g_aAccounts[$i][1]

        ReDim $g_aVisible[$iVisible + 1][5]
        $g_aVisible[$iVisible][0] = $sId
        $g_aVisible[$iVisible][1] = GUICtrlCreateListViewItem($sId & "|" & $sLabel & "||", $g_idList)
        $g_aVisible[$iVisible][2] = $sLabel
        $g_aVisible[$iVisible][3] = $g_aAccounts[$i][3]
        $g_aVisible[$iVisible][4] = $g_aAccounts[$i][4]

        If $sPreviousId <> "" And $sId = $sPreviousId Then $g_iSelectAfter = $iVisible
        $iVisible += 1

    Next

    ReDim $g_aCodes[$iVisible]
    ReDim $g_aLeft[$iVisible]
    ReDim $g_aRowError[$iVisible]

    Local $j
    For $j = 0 To $iVisible - 1
        $g_aCodes[$j] = ""
        $g_aLeft[$j] = 0
        $g_aRowError[$j] = 0
    Next

    If $g_iSelectAfter >= 0 Then
        _GUICtrlListView_SetItemSelected($g_idList, $g_iSelectAfter, True, True)
        _GUICtrlListView_SetSelectionMark($g_idList, $g_iSelectAfter)
        _GUICtrlListView_EnsureVisible($g_idList, $g_iSelectAfter)
    EndIf

    _Refresh(True)
EndFunc   ;==>_ApplyFilter

Func _Refresh($bForce = False)
    Local $iCount = UBound($g_aVisible)

    If $g_bLocked Then
        Local $k
        For $k = 0 To $iCount - 1
            _RenderRow($k)
        Next
        _UpdateStatusSummary()
        Return
    EndIf

    For $i = 0 To $iCount - 1

        Local $iPeriod = $g_aVisible[$i][3]
        Local $iNowLeft = _TOTP_GetRemainingSeconds($iPeriod)
        If @error Then $iNowLeft = 0

        ; Generate only when forced, on first use, or when the step wraps.
        Local $bNewStep = $bForce Or _
                ($g_aCodes[$i] = "" And $g_aRowError[$i] = 0) Or _
                ($iNowLeft > $g_aLeft[$i])

        If $bNewStep Then
            Local $sCode = _TOTP_Auth_GetCode($g_sVaultFile, $g_aVisible[$i][0])
            Local $iError = @error
            If $iError Then
                $g_aCodes[$i] = ""
                $g_aRowError[$i] = $iError
                $g_aLeft[$i] = $iNowLeft
            Else
                $g_aCodes[$i] = $sCode
                $g_aRowError[$i] = 0
                $g_aLeft[$i] = @extended
            EndIf
        Else
            $g_aLeft[$i] = $iNowLeft
        EndIf

        _RenderRow($i)

    Next

    _UpdateStatusSummary()
EndFunc   ;==>_Refresh

Func _RenderRow($i)
    Local $sId = $g_aVisible[$i][0]
    Local $sLabel = $g_aVisible[$i][2]
    Local $hItem = $g_aVisible[$i][1]
    Local $sMask = _MaskCode($g_aVisible[$i][4])

    If $g_aRowError[$i] <> 0 Then
        GUICtrlSetData($hItem, $sId & "|" & $sLabel & "|error " & $g_aRowError[$i] & "|")
    ElseIf $g_bLocked Then
        GUICtrlSetData($hItem, $sId & "|" & $sLabel & "|" & $sMask & "|locked")
    ElseIf $g_bRevealed Then
        GUICtrlSetData($hItem, $sId & "|" & $sLabel & "|" & _TOTP_FormatCode($g_aCodes[$i]) & "|" & $g_aLeft[$i] & " s")
    Else
        GUICtrlSetData($hItem, $sId & "|" & $sLabel & "|" & $sMask & "|" & $g_aLeft[$i] & " s")
    EndIf
EndFunc   ;==>_RenderRow

Func _MaskCode($iDigits)
    Local $sMask = "", $i
    For $i = 1 To $iDigits
        $sMask &= "*"
        If Mod($i, 3) = 0 And $i < $iDigits Then $sMask &= " "
    Next
    Return $sMask
EndFunc   ;==>_MaskCode

Func _UpdateStatusSummary()
    If $g_hStatusHold <> 0 And TimerDiff($g_hStatusHold) <= $g_iStatusHoldMs Then Return
    $g_hStatusHold = 0
    $g_iStatusHoldMs = 0

    Local $iVisible = UBound($g_aVisible)
    Local $iTotal = UBound($g_aAccounts)

    If $g_bLocked Then
        GUICtrlSetData($g_idStatus, "Locked  |  " & $iVisible & " of " & $iTotal & " accounts shown  |  click Unlock to continue")
        Return
    EndIf

    Local $sCount
    If $g_sFilter <> "" Then
        $sCount = $iVisible & " of " & $iTotal & " accounts shown"
    Else
        $sCount = $iTotal & " " & (($iTotal = 1) ? "account" : "accounts")
    EndIf

    GUICtrlSetData($g_idStatus, $sCount & "  |  refreshed " & _
            StringFormat("%02d:%02d:%02d", @HOUR, @MIN, @SEC) & "  |  codes are generated locally")
EndFunc   ;==>_UpdateStatusSummary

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
    If $iSel < 0 Or $iSel >= UBound($g_aVisible) Then Return -1
    Return $iSel
EndFunc   ;==>_SelectedIndex

Func _SelectedId()
    Local $iSel = _SelectedIndex()
    If $iSel < 0 Then Return ""
    Return $g_aVisible[$iSel][0]
EndFunc   ;==>_SelectedId

Func _SelectedOrSingle()
    Local $iSel = _SelectedIndex()
    If $iSel < 0 And UBound($g_aVisible) = 1 Then $iSel = 0
    Return $iSel
EndFunc   ;==>_SelectedOrSingle

Func _RequireUnlocked()
    If Not $g_bLocked Then Return True
    _SetStatus("Session locked. Click Unlock first.", 2500)
    Return False
EndFunc   ;==>_RequireUnlocked

Func _ToggleReveal()
    If $g_bLocked Then
        _UnlockVault()
        Return
    EndIf
    $g_bRevealed = Not $g_bRevealed
    $g_iLastActivity = TimerInit()
    GUICtrlSetData($g_idReveal, $g_bRevealed ? "Hide codes" : "Reveal codes")
    _Refresh(False)
EndFunc   ;==>_ToggleReveal

Func _UnlockVault()
    If Not $g_bLocked Then Return

    If _TOTP_Store_IsProtected($g_sVaultFile) Then
        Local $sPassword = InputBox("Unlock vault", "Enter the master password:", "", "*", 420, 150, Default, Default, 0, $g_hGUI)
        If @error Then
            _Refresh(False)
            _SetStatus("Vault locked. Click Unlock to enter your master password.", 4000)
            Return
        EndIf

        If Not _TOTP_Store_Unlock($g_sVaultFile, $sPassword) Then
            Local $iError = @error, $iExtended = @extended
            $sPassword = ""
            _Refresh(False)
            If $iError = $TOTP_STORE_ERR_PASSWORD And $iExtended = 2 Then
                _SetStatus("Wrong master password. Vault stays locked.", 4000)
            Else
                _SetStatus("Could not unlock vault (@error = " & $iError & ", @extended = " & $iExtended & ").", 4000)
            EndIf
            Return
        EndIf
        $sPassword = ""
    EndIf

    $g_bLocked = False
    $g_bRevealed = False
    $g_iLastActivity = TimerInit()
    GUICtrlSetData($g_idReveal, "Reveal codes")
    _ApplyFilter(True)
    _SetStatus("Unlocked. Codes stay masked until you click Reveal codes.", 3500)
EndFunc   ;==>_UnlockVault

Func _LockVault()
    If $g_bLocked Then Return
    $g_bLocked = True
    $g_bRevealed = False
    _TOTP_Store_Lock($g_sVaultFile)
    _ClearClipboardIfOurs()
    Local $i
    For $i = 0 To UBound($g_aCodes) - 1
        $g_aCodes[$i] = ""
    Next
    GUICtrlSetData($g_idReveal, "Unlock")
    _Refresh(False)
    _SetStatus("Locked after 1 minute of inactivity.", 4000)
EndFunc   ;==>_LockVault

Func _CheckAutoLock()
    If $g_bLocked Then Return

    ; Physical mouse or keyboard activity in the active window counts as
    ; activity even when it does not produce a GUI event (arrow keys, hover).
    If WinActive($g_hGUI) Then
        Local $iSystemIdle = _Timer_GetIdleTime()
        If Not @error And $iSystemIdle < 1000 Then $g_iLastActivity = TimerInit()
    EndIf

    If TimerDiff($g_iLastActivity) >= $TOTP_AUTO_LOCK_MS Then _LockVault()
EndFunc   ;==>_CheckAutoLock

Func _CopySensitive($sValue)
    ClipPut($sValue)
    $g_sClipValue = $sValue
    $g_hClipTimer = TimerInit()
    $g_bClipPending = True
EndFunc   ;==>_CopySensitive

Func _ClearClipboardIfOurs()
    If Not $g_bClipPending Then Return
    If ClipGet() == $g_sClipValue Then ClipPut("")
    $g_bClipPending = False
    $g_sClipValue = ""
    $g_hClipTimer = 0
EndFunc   ;==>_ClearClipboardIfOurs

Func _CopyCode()
    If Not _RequireUnlocked() Then Return

    Local $iSel = _SelectedOrSingle()
    If $iSel < 0 Then
        _SetStatus("Select an account first.", 2500)
        Return
    EndIf

    If $g_aCodes[$iSel] = "" Then
        _SetStatus("No code available for this account.", 2500)
        Return
    EndIf

    _CopySensitive($g_aCodes[$iSel])
    $g_iLastActivity = TimerInit()
    _SetStatus("Code for '" & $g_aVisible[$iSel][0] & "' copied; clipboard clears in 30 s.", 3500)
EndFunc   ;==>_CopyCode

Func _ExportURI()
    If Not _RequireUnlocked() Then Return

    Local $iSel = _SelectedOrSingle()
    If $iSel < 0 Then
        _SetStatus("Select an account first.", 2500)
        Return
    EndIf

    Local $sId = $g_aVisible[$iSel][0]
    Local $sURI = _TOTP_Auth_ExportURI($g_sVaultFile, $sId)
    If @error Then
        _SetStatus("Could not export account '" & $sId & "' (error " & @error & ").", 3500)
        Return
    EndIf

    _CopySensitive($sURI)
    $g_iLastActivity = TimerInit()
    _SetStatus("Provisioning URI for '" & $sId & "' copied (contains the secret); clears in 30 s.", 4000)
EndFunc   ;==>_ExportURI

Func _ShowQR()
    If Not _RequireUnlocked() Then Return

    Local $iSel = _SelectedOrSingle()
    If $iSel < 0 Then
        _SetStatus("Select an account first.", 2500)
        Return
    EndIf

    Local $sId = $g_aVisible[$iSel][0]
    Local $sURI = _TOTP_Auth_ExportURI($g_sVaultFile, $sId)
    If @error Then
        _SetStatus("Could not export account '" & $sId & "' (error " & @error & ").", 3500)
        Return
    EndIf

    Local $aQR = _QRC_Encode($sURI, "M", 0, "auto", -1, False, True)
    If @error Then
        MsgBox(16, "Show QR", "QR encoding failed (@error = " & @error & ", @extended = " & @extended & ").", 0, $g_hGUI)
        Return
    EndIf

    Local $iModules = _QRC_GetSize($aQR)
    Local $iModuleSize = Int(280 / ($iModules + 8))
    If $iModuleSize < 2 Then $iModuleSize = 2
    If $iModuleSize > 6 Then $iModuleSize = 6
    Local $iSide = $iModuleSize * ($iModules + 8)

    Local $hBmp = _QRC_GetHBITMAP($aQR, $iModuleSize, 4, "#000000", "#f0f0f0")
    If @error Or $hBmp = 0 Then
        MsgBox(16, "Show QR", "QR rendering failed (@error = " & @error & ", @extended = " & @extended & ").", 0, $g_hGUI)
        Return
    EndIf

    Local $iWidth = $iSide + 40
    Local $iHeight = $iSide + 132

    GUISetState(@SW_DISABLE, $g_hGUI)
    Local $hQR = GUICreate("QR code - " & $sId, $iWidth, $iHeight)
    GUISetBkColor($TOTP_GUI_BG, $hQR)
    Local $idPic = GUICtrlCreatePic("", 20, 16, $iSide, $iSide, $SS_BITMAP)
    _SendMessage(GUICtrlGetHandle($idPic), $STM_SETIMAGE, 0, $hBmp)
    GUICtrlCreateLabel("Contains the account secret. Keep this QR code private.", 16, $iSide + 26, $iWidth - 32, 36)
    Local $idClose = GUICtrlCreateButton("Close", Int(($iWidth - 90) / 2), $iSide + 72, 90, 28)
    GUISetState(@SW_SHOW, $hQR)
    WinActivate($hQR)

    While 1
        Switch GUIGetMsg()
            Case $GUI_EVENT_CLOSE, $idClose
                ExitLoop
        EndSwitch
        If $g_bClipPending And TimerDiff($g_hClipTimer) >= $TOTP_CLIPBOARD_CLEAR_MS Then _ClearClipboardIfOurs()
        Sleep(15)
    WEnd

    GUIDelete($hQR)
    _QRC_FreeHBITMAP($hBmp)
    GUISetState(@SW_ENABLE, $g_hGUI)
    WinActivate($g_hGUI)
    $g_iLastActivity = TimerInit()
EndFunc   ;==>_ShowQR

Func _AddAccount()
    If Not _RequireUnlocked() Then Return

    Local $sId = InputBox("Add account", "Short account ID (letters, digits, . _ @ -):", "", "", 420, 150, Default, Default, 0, $g_hGUI)
    If @error Then Return

    $sId = StringStripWS($sId, 3)
    If Not StringRegExp($sId, "^[A-Za-z0-9._@-]{1,64}\z") Then
        MsgBox(48, "Add account", "Invalid account ID." & @CRLF & "Use 1 to 64 characters among A-Z a-z 0-9 . _ @ -", 0, $g_hGUI)
        Return
    EndIf

    Local $sURI = InputBox("Add account", "Paste the otpauth://totp/ provisioning URI:", "", "*", 420, 150, Default, Default, 0, $g_hGUI)
    If @error Then Return

    $g_iLastActivity = TimerInit()

    If Not _TOTP_Auth_Import($g_sVaultFile, $sId, $sURI) Then
        Local $iError = @error, $iExtended = @extended
        Local $sReason
        Switch $iError
            Case $TOTP_STORE_ERR_PARAMETER
                If $iExtended = 3 Then
                    $sReason = "This vault only accepts otpauth://totp/ URIs." & @CRLF & "HOTP provisioning URIs are not supported by this authenticator."
                ElseIf $iExtended = 1 Then
                    $sReason = "Invalid provisioning URI."
                Else
                    $sReason = "Invalid secret or algorithm in the provisioning URI."
                EndIf
            Case $TOTP_STORE_ERR_EXISTS
                $sReason = "This account ID already exists."
            Case Else
                $sReason = "Import failed (@error = " & $iError & ")."
        EndSwitch
        MsgBox(16, "Add account", $sReason, 0, $g_hGUI)
        Return
    EndIf

    _ApplyFilter(True)
    _SetStatus("Account '" & $sId & "' added.", 3000)
EndFunc   ;==>_AddAccount

Func _DeleteAccount()
    If Not _RequireUnlocked() Then Return

    Local $iSel = _SelectedIndex()
    If $iSel < 0 Then
        _SetStatus("Select an account to delete.", 2500)
        Return
    EndIf

    Local $sId = $g_aVisible[$iSel][0]
    Local $iAnswer = MsgBox(4 + 32 + 256, "TOTP Authenticator", _
            "Delete account '" & $sId & "'?" & @CRLF & "Its secret will be permanently removed from the vault.", 0, $g_hGUI)
    If $iAnswer <> 6 Then Return

    If Not _TOTP_Store_Remove($g_sVaultFile, $sId) Then
        MsgBox(16, "TOTP Authenticator", "Delete failed (@error = " & @error & ").", 0, $g_hGUI)
        Return
    EndIf

    $g_iLastActivity = TimerInit()
    _ApplyFilter(True)
    _SetStatus("Account '" & $sId & "' deleted.", 3000)
EndFunc   ;==>_DeleteAccount

Func _ImportJSON()
    If Not _RequireUnlocked() Then Return

    Local $sPath = FileOpenDialog("Import accounts from JSON", $g_sVaultDir, "JSON files (*.json)", _
            $FD_FILEMUSTEXIST + $FD_PATHMUSTEXIST, "", $g_hGUI)
    If @error Or $sPath = "" Then Return

    Local $iSize = FileGetSize($sPath)
    If @error Or $iSize > 2097152 Then
        MsgBox(16, "Import JSON", "The selected file cannot be read or is larger than 2 MB.", 0, $g_hGUI)
        Return
    EndIf

    Local $hFile = FileOpen($sPath, 0)
    If $hFile = -1 Then
        MsgBox(16, "Import JSON", "Cannot open the selected file.", 0, $g_hGUI)
        Return
    EndIf
    Local $sData = FileRead($hFile)
    FileClose($hFile)

    Local $aImported = _TOTP_Auth_ImportJSON($g_sVaultFile, $sData)
    Local $iError = @error, $iExtended = @extended
    $g_iLastActivity = TimerInit()

    If $iError Then
        Local $sReason
        Switch $iError
            Case $TOTP_STORE_ERR_PARAMETER
                Switch $iExtended
                    Case 1
                        $sReason = "The file is empty."
                    Case 2
                        $sReason = "The file is not a valid TOTP authenticator JSON export."
                    Case 3
                        $sReason = "The JSON file contains an invalid or duplicate account ID."
                    Case 4
                        $sReason = "The JSON file contains an invalid or non-TOTP provisioning URI."
                    Case Else
                        $sReason = "Invalid JSON export."
                EndSwitch
            Case Else
                $sReason = "Import failed (@error = " & $iError & ")."
        EndSwitch
        MsgBox(16, "Import JSON", $sReason, 0, $g_hGUI)
        Return
    EndIf

    Local $iCount = UBound($aImported)
    If $iCount > 0 Then _ApplyFilter(True)
    _SetStatus("JSON import: " & $iCount & " account(s) added, " & $iExtended & " already present.", 5000)
EndFunc   ;==>_ImportJSON

Func _ExportJSON()
    If Not _RequireUnlocked() Then Return

    Local $iAnswer = MsgBox(4 + 48 + 256, "Export JSON", _
            "The JSON export contains your account secrets in readable form." & @CRLF & _
            "Anyone with the file can generate your codes. Store it securely." & @CRLF & @CRLF & _
            "Continue?", 0, $g_hGUI)
    If $iAnswer <> 6 Then Return

    Local $sJSON = _TOTP_Auth_ExportJSON($g_sVaultFile)
    If @error Then
        MsgBox(16, "Export JSON", "Export failed (@error = " & @error & ", @extended = " & @extended & ").", 0, $g_hGUI)
        Return
    EndIf

    Local $sPath = FileSaveDialog("Export accounts to JSON", $g_sVaultDir, "JSON files (*.json)", _
            $FD_PATHMUSTEXIST + $FD_PROMPTOVERWRITE, "accounts-export.json", $g_hGUI)
    If @error Or $sPath = "" Then Return
    If StringRight(StringLower($sPath), 5) <> ".json" Then $sPath &= ".json"

    Local $hFile = FileOpen($sPath, 2)
    If $hFile = -1 Then
        MsgBox(16, "Export JSON", "Cannot write to:" & @CRLF & $sPath, 0, $g_hGUI)
        Return
    EndIf
    Local $iWritten = FileWrite($hFile, $sJSON)
    Local $iWriteError = @error
    FileClose($hFile)

    If $iWritten = 0 Or $iWriteError <> 0 Then
        MsgBox(16, "Export JSON", "Writing the export failed (@error = " & $iWriteError & ").", 0, $g_hGUI)
        Return
    EndIf

    $g_iLastActivity = TimerInit()
    _SetStatus("Accounts exported to " & $sPath, 5000)
EndFunc   ;==>_ExportJSON

Func _ImportMigration()
    If Not _RequireUnlocked() Then Return
    $g_iLastActivity = TimerInit()

    Local $sURI = InputBox("Import migration", "Paste the otpauth-migration://offline?data=... URI:", "", "*", 520, 150, Default, Default, 0, $g_hGUI)
    If @error Then Return
    $sURI = StringStripWS($sURI, 3)
    If $sURI = "" Then
        _SetStatus("No migration URI provided.", 3000)
        Return
    EndIf

    Local $aImported = _TOTP_Auth_ImportMigration($g_sVaultFile, $sURI)
    Local $iError = @error, $iExtended = @extended
    $g_iLastActivity = TimerInit()

    If $iError Then
        Local $sReason
        Switch $iError
            Case $TOTP_STORE_ERR_PARAMETER
                Switch $iExtended
                    Case 1
                        $sReason = "Invalid migration URI. Expected otpauth-migration://offline?data=..."
                    Case 2
                        $sReason = "The migration payload is malformed or contains no accounts."
                    Case 3
                        $sReason = "The payload contains an unsupported entry." & @CRLF & _
                                "Only TOTP accounts with SHA1, SHA256 or SHA512 and 6 or 8 digits are accepted." & @CRLF & _
                                "HOTP and MD5 entries cannot be imported."
                    Case 4
                        $sReason = "Could not generate unique account IDs for the import."
                    Case Else
                        $sReason = "Invalid migration payload."
                EndSwitch
            Case $TOTP_STORE_ERR_PASSWORD
                $sReason = "The vault is locked. Unlock it first."
            Case Else
                $sReason = "Import failed (@error = " & $iError & ", @extended = " & $iExtended & ")."
        EndSwitch
        MsgBox(16, "Import migration", $sReason, 0, $g_hGUI)
        Return
    EndIf

    Local $iCount = UBound($aImported)
    If $iCount > 0 Then _ApplyFilter(True)
    _SetStatus("Migration import: " & $iCount & " account(s) added, " & $iExtended & " already present.", 5000)
EndFunc   ;==>_ImportMigration

Func _ManagePassword()
    If Not _RequireUnlocked() Then Return
    $g_iLastActivity = TimerInit()

    Local $bProtected = _TOTP_Store_IsProtected($g_sVaultFile)
    If @error Then
        MsgBox(16, "Master password", "The vault metadata is unreadable (@error = " & @error & ").", 0, $g_hGUI)
        Return
    EndIf

    Local $iDialogH = $bProtected ? 292 : 236
    GUISetState(@SW_DISABLE, $g_hGUI)
    Local $hDlg = GUICreate("Master password", 460, $iDialogH, -1, -1, -1, -1, $g_hGUI)
    GUISetBkColor($TOTP_GUI_BG, $hDlg)

    Local $iY = 16
    Local $idCur = 0
    If $bProtected Then
        GUICtrlCreateLabel("Current password:", 16, $iY, 428, 20)
        $idCur = GUICtrlCreateInput("", 16, $iY + 22, 428, 24, 0x0020)
        $iY += 58
    EndIf
    GUICtrlCreateLabel("New password (8 to 256 characters):", 16, $iY, 428, 20)
    Local $idNew = GUICtrlCreateInput("", 16, $iY + 22, 428, 24, 0x0020)
    $iY += 58
    GUICtrlCreateLabel("Confirm new password:", 16, $iY, 428, 20)
    Local $idConfirm = GUICtrlCreateInput("", 16, $iY + 22, 428, 24, 0x0020)
    $iY += 58
    Local $idMessage = GUICtrlCreateLabel("", 16, $iY, 428, 36)
    GUICtrlSetColor($idMessage, 0xA00000)
    $iY += 42
    Local $idApply = GUICtrlCreateButton("Set / Change", 16, $iY, 120, 30)
    Local $idRemove = -1
    If $bProtected Then $idRemove = GUICtrlCreateButton("Remove password", 144, $iY, 130, 30)
    Local $idCancel = GUICtrlCreateButton("Cancel", 354, $iY, 90, 30)
    GUICtrlSetState($idApply, $GUI_DEFBUTTON)

    GUISetState(@SW_SHOW, $hDlg)
    WinActivate($hDlg)

    Local $bChanged = False, $bClose = False, $sDoneText = ""

    While Not $bClose
        Local $iDlgMsg = GUIGetMsg()
        Switch $iDlgMsg
            Case $GUI_EVENT_CLOSE, $idCancel
                $bClose = True
            Case $idApply
                Local $sCur = $bProtected ? GUICtrlRead($idCur) : ""
                Local $sNew = GUICtrlRead($idNew)
                Local $sConfirm = GUICtrlRead($idConfirm)
                If $sNew = "" Then
                    GUICtrlSetData($idMessage, "Enter a new password (8 to 256 characters).")
                    ContinueLoop
                EndIf
                If $sNew <> $sConfirm Then
                    GUICtrlSetData($idMessage, "The new password and its confirmation do not match.")
                    ContinueLoop
                EndIf
                If _TOTP_Store_SetPassword($g_sVaultFile, $sCur, $sNew) Then
                    $bChanged = True
                    $sDoneText = $bProtected ? "Master password changed." : "Master password set."
                    $bClose = True
                Else
                    Local $iError = @error, $iExtended = @extended
                    GUICtrlSetData($idMessage, _PasswordErrorText($iError, $iExtended))
                EndIf
                $sCur = ""
                $sNew = ""
                $sConfirm = ""
            Case $idRemove
                Local $sCur = GUICtrlRead($idCur)
                If _TOTP_Store_SetPassword($g_sVaultFile, $sCur, "") Then
                    $bChanged = True
                    $sDoneText = "Master password removed."
                    $bClose = True
                Else
                    Local $iError = @error, $iExtended = @extended
                    GUICtrlSetData($idMessage, _PasswordErrorText($iError, $iExtended))
                EndIf
                $sCur = ""
        EndSwitch
        Sleep(15)
    WEnd

    GUIDelete($hDlg)
    GUISetState(@SW_ENABLE, $g_hGUI)
    WinActivate($g_hGUI)
    $g_iLastActivity = TimerInit()

    If $bChanged Then
        _ApplyFilter(True)
        _SetStatus($sDoneText, 4000)
    EndIf
EndFunc   ;==>_ManagePassword

Func _PasswordErrorText($iError, $iExtended = 0)
    Switch $iError
        Case $TOTP_STORE_ERR_PARAMETER
            If $iExtended = 2 Then Return "Password must be 8 to 256 printable characters."
            Return "Invalid password input."
        Case $TOTP_STORE_ERR_PASSWORD
            Switch $iExtended
                Case 2
                    Return "Current password is incorrect."
                Case 3
                    Return "The vault is not password protected."
                Case Else
                    Return "The vault is locked."
            EndSwitch
        Case $TOTP_STORE_ERR_CRYPTO
            Return "Password key derivation failed (error " & $iExtended & ")."
        Case $TOTP_STORE_ERR_PROTECTION
            Return "Could not re-encrypt the vault records."
        Case Else
            Return "Password update failed (@error = " & $iError & ", @extended = " & $iExtended & ")."
    EndSwitch
EndFunc   ;==>_PasswordErrorText
