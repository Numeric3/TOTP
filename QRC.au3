; #INDEX# =======================================================================================================================
; Title .........: QRC UDF - pure AutoIt QR Code Model 2 encoder
; AutoIt Version : 3.3.18.0 (tested x86 and x64)
; Language ......: English
; Version ........: 1.0.0
; Modified .......: 2027-01-01
; Description ...: Pure AutoIt QR Code Model 2 encoder (ISO/IEC 18004).
;                  Versions 1-40, error correction levels L/M/Q/H, numeric, alphanumeric, byte and Kanji modes,
;                  automatic mode and version selection, all eight masks with penalty scoring, ECI, optional
;                  error correction boosting, and pure AutoIt renderers (text, SVG, PNG, BMP, HBITMAP, clipboard).
;                  No third-party library and no ActiveX; standard AutoIt includes only. Raster rendering uses
;                  the Windows GDI+ DLL through the standard GDIPlus.au3 include.
;                  Public API uses the unique _QRC_ prefix and the QRC.au3 include name, so it cannot collide
;                  with the _QRCode_ / QRCode.au3 DLL wrappers published earlier on the AutoIt forums. The QR
;                  object is an AutoIt array; use the public $QRC_OBJ_* indexes or the _QRC_Get* accessors.
;                  Raster functions manage _GDIPlus_Startup/_GDIPlus_Shutdown themselves; the HBITMAP returned
;                  by _QRC_GetHBITMAP belongs to the caller, who must release it with _QRC_FreeHBITMAP().
; Syntax ........: #include "QRC.au3"
; Author ........: Numeric1
; Link ..........: https://github.com/Numeric3/QRCode
; License .......: MIT, Copyright (c) 2026-2027 Numeric1 (Kalilou Sagnon).
; ===============================================================================================================================
#include-once
#include <GDIPlus.au3>
#include <WinAPI.au3>
#include <Clipboard.au3>

Opt('MustDeclareVars', 1)

; UDF version (see CHANGELOG.md)
Global Const $QRC_VERSION = '1.0.0'

; Error correction levels (also accepted as strings "L", "M", "Q", "H")
Global Const $QRC_ECC_L = 0
Global Const $QRC_ECC_M = 1
Global Const $QRC_ECC_Q = 2
Global Const $QRC_ECC_H = 3

; QR object layout: a 1D AutoIt array, because AutoIt cannot store a 2D array inside another array.
Global Const $QRC_OBJ_VERSION = 0 ; version 1-40
Global Const $QRC_OBJ_ECC = 1     ; numeric level 0-3 ($QRC_ECC_*)
Global Const $QRC_OBJ_MASK = 2    ; chosen mask 0-7
Global Const $QRC_OBJ_SIZE = 3    ; module count per side (17 + 4 * version)
Global Const $QRC_OBJ_MODE = 4    ; mode name: numeric, alphanumeric, byte or kanji
Global Const $QRC_OBJ_PENALTY = 5 ; penalty score of the chosen mask
Global Const $QRC_OBJ_ECI = 6     ; True when an ECI 26 header was emitted
Global Const $QRC_OBJ_DATA = 7    ; number of data codewords
Global Const $QRC_OBJ_ROW0 = 8    ; first module row string; row y is $aQR[$QRC_OBJ_ROW0 + y], '0' light / '1' dark

Global Const $__QRC_ALNUM = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:'

; Error correction codewords per block, indexed [error level][version - 1]
Global Const $__g_aQRCEccPerBlock[4][40] = [ _
	[7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24, 26, 30, 22, 24, 28, 30, 28, 28, 28, 28, 30, 30, 26, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30], _
	[10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26, 26, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28], _
	[13, 22, 18, 26, 18, 24, 18, 22, 20, 24, 28, 26, 24, 20, 30, 24, 28, 28, 26, 30, 28, 30, 30, 30, 30, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30], _
	[17, 28, 22, 16, 22, 28, 26, 26, 24, 28, 24, 28, 22, 24, 24, 30, 28, 28, 26, 28, 30, 24, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30] ]

; Number of error correction blocks, indexed [error level][version - 1]
Global Const $__g_aQRCBlocks[4][40] = [ _
	[1, 1, 1, 1, 1, 2, 2, 2, 2, 4, 4, 4, 4, 4, 6, 6, 6, 6, 7, 8, 8, 9, 9, 10, 12, 12, 12, 13, 14, 15, 16, 17, 18, 19, 19, 20, 21, 22, 24, 25], _
	[1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16, 17, 17, 18, 20, 21, 23, 25, 26, 28, 29, 31, 33, 35, 37, 38, 40, 43, 45, 47, 49], _
	[1, 1, 2, 2, 4, 4, 6, 6, 8, 8, 8, 10, 12, 16, 12, 17, 16, 18, 21, 20, 23, 23, 25, 27, 29, 34, 34, 35, 38, 40, 43, 45, 48, 51, 53, 56, 59, 62, 65, 68], _
	[1, 1, 2, 4, 4, 4, 5, 6, 8, 8, 11, 11, 16, 16, 18, 16, 19, 21, 25, 25, 25, 34, 30, 32, 35, 37, 40, 42, 45, 48, 51, 54, 57, 60, 63, 66, 70, 74, 77, 81] ]

; Galois field tables, built on first use
Global $__g_aQRCExp[512]
Global $__g_aQRCLog[256]
Global $__g_bQRCGFReady = False


; #FUNCTION# ====================================================================================================================
; Name ..........: _QRC_Encode
; Description ...: Encodes data into a QR Code symbol object.
; Syntax ........: _QRC_Encode($vData, $sEcc = "M", $iVersion = 0, $sMode = "auto", $iMask = -1, $bEci = False, $bBoostEcc = False)
; Parameters ....: $vData      - String (UTF-8 encoded for byte mode) or binary data (byte mode only).
;                  $sEcc       - Error correction: "L", "M", "Q", "H" or $QRC_ECC_L/M/Q/H. Default "M".
;                  $iVersion   - 0 for automatic smallest version, or 1-40 to force a version.
;                  $sMode      - "auto" (default), "numeric", "alphanumeric" (or "alnum"), "byte", "kanji".
;                  $iMask      - -1 for automatic best mask (penalty), or 0-7 to force a mask.
;                  $bEci       - True to prepend an ECI 26 (UTF-8) designator.
;                  $bBoostEcc  - True to raise the error correction level (never lower it) when data fits.
; Return values .: Success     QR object array (see $QRC_OBJ_* constants).
;                  Failure     0 and @error:
;                                 1 = data is not a string/binary
;                                 2 = invalid error correction level
;                                 3 = invalid version
;                                 4 = invalid mask
;                                 5 = invalid mode
;                                 6 = data too long; @extended = required bits
;                                 7 = empty data
;                                 8 = data cannot be encoded in the forced mode
; Author ........: Numeric1
; Remarks .......: With $iVersion = 0 the smallest version that fits is selected. Auto mode compares the exact
;                  bit cost of the four modes for the candidate version (one segment only). With $iMask = -1
;                  all eight masks are evaluated on the complete final symbol, format bits included; ties keep
;                  the lower mask. $bBoostEcc raises the level within the selected version and never lowers it.
; ===============================================================================================================================
Func _QRC_Encode($vData, $sEcc = 'M', $iVersion = 0, $sMode = 'auto', $iMask = -1, $bEci = False, $bBoostEcc = False)
	Local $iEcc, $iModeReq, $bIsBin, $sText, $iTextLen, $iByteLen, $bNumOk, $bAlnumOk, $bKanjiOk
	Local $aBytes, $aKanji, $aUtf8, $iKanjiLen, $iChar, $i, $iCh
	Local $iStartV, $iEndV, $iV, $iMode, $iBits, $iSelV, $iSelMode, $iSelEcc, $iSelBits, $iFailBits, $iE
	Local $iDataCW, $iCapBits, $iTotalCW, $aBuf, $iBitLen, $iTerm, $iPadIdx, $iGenIdx
	Local $iNumBlocks, $iECLen, $iShortLen, $iLongCount, $iShortCount, $aGen, $aBlocks, $aEccs
	Local $iOffset, $b, $iLen, $aBlk, $iMaxLen, $iTotalEC, $aCodewords, $iPos, $iEC
	Local $iSize, $aMod, $aFunc, $aPos, $iN, $iJ, $iBestMask, $iBestPenalty, $iPenalty, $aQR
	Local $iMaskStart, $iMaskEnd

	$iEcc = __QRC_ParseEcc($sEcc)
	If $iEcc < 0 Then Return SetError(2, 0, 0)
	If Not __QRC_IsInteger($iVersion) Or $iVersion < 0 Or $iVersion > 40 Then Return SetError(3, 0, 0)
	If Not __QRC_IsInteger($iMask) Or $iMask < -1 Or $iMask > 7 Then Return SetError(4, 0, 0)
	$iModeReq = __QRC_ParseMode($sMode)
	If $iModeReq < 0 Then Return SetError(5, 0, 0)

	$bIsBin = IsBinary($vData)
	If $bIsBin Then
		If BinaryLen($vData) = 0 Then Return SetError(7, 0, 0)
		If $iModeReq <> 0 And $iModeReq <> 4 Then Return SetError(8, 0, 0)
		$sText = ''
		$iTextLen = 0
	ElseIf IsString($vData) Then
		If StringLen($vData) = 0 Then Return SetError(7, 0, 0)
		$sText = $vData
		$iTextLen = StringLen($sText)
	Else
		Return SetError(1, 0, 0)
	EndIf

	; Byte representation: binary as-is, text as UTF-8
	If $bIsBin Then
		$aUtf8 = $vData
	Else
		$aUtf8 = StringToBinary($sText, 4)
	EndIf
	$aBytes = __QRC_ToByteArray($aUtf8)
	$iByteLen = UBound($aBytes)

	; Character class detection
	$bNumOk = False
	$bAlnumOk = False
	$bKanjiOk = False
	$iKanjiLen = 0
	If Not $bIsBin Then
		$bNumOk = True
		$bAlnumOk = True
		For $i = 1 To $iTextLen
			$iCh = AscW(StringMid($sText, $i, 1))
			If $iCh < 48 Or $iCh > 57 Then $bNumOk = False
			If $iCh > 127 Then
				$bAlnumOk = False
			ElseIf StringInStr($__QRC_ALNUM, Chr($iCh), 1) = 0 Then
				$bAlnumOk = False
			EndIf
		Next
		If $iModeReq = 8 Or $iModeReq = 0 Then
			$aKanji = __QRC_KanjiBytes($sText)
			If IsArray($aKanji) Then
				If UBound($aKanji) > 0 Then
					$bKanjiOk = True
					$iKanjiLen = Int(UBound($aKanji) / 2)
				EndIf
			EndIf
		EndIf
	EndIf

	; Forced mode compatibility
	If $iModeReq = 1 And Not $bNumOk Then Return SetError(8, 1, 0)
	If $iModeReq = 2 And Not $bAlnumOk Then Return SetError(8, 2, 0)
	If $iModeReq = 8 And Not $bKanjiOk Then Return SetError(8, 8, 0)

	; Version selection
	$iStartV = ($iVersion > 0 ? $iVersion : 1)
	$iEndV = ($iVersion > 0 ? $iVersion : 40)
	$iSelV = 0
	$iSelMode = 0
	$iSelEcc = $iEcc
	$iSelBits = 0
	For $iV = $iStartV To $iEndV
		If $iModeReq = 0 Then
			$iMode = __QRC_PickMode($iV, $iTextLen, $iByteLen, $iKanjiLen, $bNumOk, $bAlnumOk, $bKanjiOk, $bEci)
		Else
			$iMode = $iModeReq
		EndIf
		$iBits = __QRC_TotalBits($iV, $iMode, $iTextLen, $iByteLen, $iKanjiLen, $bEci)
		If $iBits <= __QRC_DataCodewords($iV, $iEcc) * 8 Then
			$iSelV = $iV
			$iSelMode = $iMode
			$iSelBits = $iBits
			ExitLoop
		EndIf
	Next
	If $iSelV = 0 Then
		If $iModeReq = 0 Then
			$iMode = __QRC_PickMode(40, $iTextLen, $iByteLen, $iKanjiLen, $bNumOk, $bAlnumOk, $bKanjiOk, $bEci)
		Else
			$iMode = $iModeReq
		EndIf
		$iFailBits = __QRC_TotalBits(40, $iMode, $iTextLen, $iByteLen, $iKanjiLen, $bEci)
		Return SetError(6, $iFailBits, 0)
	EndIf

	; Optional error correction boost (never below the requested level)
	If $bBoostEcc Then
		For $iE = $QRC_ECC_H To $iEcc + 1 Step -1
			If $iSelBits <= __QRC_DataCodewords($iSelV, $iE) * 8 Then
				$iSelEcc = $iE
				ExitLoop
			EndIf
		Next
	EndIf

	; Build the data bit stream
	$iDataCW = __QRC_DataCodewords($iSelV, $iSelEcc)
	$iCapBits = $iDataCW * 8
	$iTotalCW = __QRC_RawCodewords($iSelV)
	Local $aBuf[$iDataCW + 16]
	$iBitLen = 0
	If $bEci Then
		__QRC_AppendBits($aBuf, $iBitLen, 0x7, 4)
		__QRC_AppendEci($aBuf, $iBitLen, 26)
	EndIf
	__QRC_AppendSegment($aBuf, $iBitLen, $iSelMode, $iSelV, $sText, $aBytes, $aKanji)
	$iTerm = $iCapBits - $iBitLen
	If $iTerm > 4 Then $iTerm = 4
	If $iTerm > 0 Then __QRC_AppendBits($aBuf, $iBitLen, 0, $iTerm)
	While BitAND($iBitLen, 7) <> 0
		__QRC_AppendBits($aBuf, $iBitLen, 0, 1)
	WEnd
	$iPadIdx = 0
	While BitShift($iBitLen, 3) < $iDataCW
		__QRC_AppendBits($aBuf, $iBitLen, ($iPadIdx = 0 ? 0xEC : 0x11), 8)
		$iPadIdx = 1 - $iPadIdx
	WEnd

	; Split into blocks, compute Reed-Solomon codes, interleave
	__QRC_GFInit()
	$iNumBlocks = $__g_aQRCBlocks[$iSelEcc][$iSelV - 1]
	$iECLen = $__g_aQRCEccPerBlock[$iSelEcc][$iSelV - 1]
	$iShortLen = Int($iDataCW / $iNumBlocks)
	$iLongCount = Mod($iDataCW, $iNumBlocks)
	$iShortCount = $iNumBlocks - $iLongCount
	$iTotalEC = $iTotalCW - $iDataCW
	$iMaxLen = $iShortLen + ($iLongCount > 0 ? 1 : 0)
	$aGen = __QRC_RSGenerator($iECLen)
	; AutoIt has no arrays of arrays: use rectangular 2D arrays [block][codeword index]
	Local $aBlockData[$iNumBlocks][$iMaxLen]
	Local $aBlockEcc[$iNumBlocks][$iECLen]
	Local $aRem
	$iOffset = 0
	For $b = 0 To $iNumBlocks - 1
		$iLen = $iShortLen + ($b >= $iShortCount ? 1 : 0)
		For $i = 0 To $iLen - 1
			$aBlockData[$b][$i] = $aBuf[$iOffset + $i]
		Next
		$aRem = __QRC_RSRemainder($aBuf, $iOffset, $iLen, $aGen, $iECLen)
		For $i = 0 To $iECLen - 1
			$aBlockEcc[$b][$i] = $aRem[$i]
		Next
		$iOffset += $iLen
	Next
	Local $aCodewords[$iTotalCW]
	$iPos = 0
	For $i = 0 To $iMaxLen - 1
		For $b = 0 To $iNumBlocks - 1
			If $i < $iShortLen + ($b >= $iShortCount ? 1 : 0) Then
				$aCodewords[$iPos] = $aBlockData[$b][$i]
				$iPos += 1
			EndIf
		Next
	Next
	For $i = 0 To $iECLen - 1
		For $b = 0 To $iNumBlocks - 1
			$aCodewords[$iPos] = $aBlockEcc[$b][$i]
			$iPos += 1
		Next
	Next
	If $iPos <> $iTotalCW Or UBound($aCodewords) <> $iTotalCW Or $iTotalEC <> $iNumBlocks * $iECLen Then Return SetError(10, 0, 0)

	; Build the module matrix
	$iSize = 17 + 4 * $iSelV
	Local $aMod[$iSize][$iSize]
	Local $aFunc[$iSize][$iSize]
	For $i = 0 To $iSize - 1
		For $iJ = 0 To $iSize - 1
			$aMod[$i][$iJ] = 0
			$aFunc[$i][$iJ] = False
		Next
	Next

	; Timing patterns
	For $i = 0 To $iSize - 1
		__QRC_SetFunc($aMod, $aFunc, 6, $i, (Mod($i, 2) = 0 ? 1 : 0))
		__QRC_SetFunc($aMod, $aFunc, $i, 6, (Mod($i, 2) = 0 ? 1 : 0))
	Next
	; Finder patterns and separators
	__QRC_DrawFinder($aMod, $aFunc, 3, 3, $iSize)
	__QRC_DrawFinder($aMod, $aFunc, $iSize - 4, 3, $iSize)
	__QRC_DrawFinder($aMod, $aFunc, 3, $iSize - 4, $iSize)
	; Alignment patterns
	$aPos = __QRC_AlignmentPositions($iSelV)
	$iN = UBound($aPos)
	If $iN > 0 Then
		For $i = 0 To $iN - 1
			For $iJ = 0 To $iN - 1
				If Not (($i = 0 And $iJ = 0) Or ($i = 0 And $iJ = $iN - 1) Or ($i = $iN - 1 And $iJ = 0)) Then
					__QRC_DrawAlignment($aMod, $aFunc, $aPos[$i], $aPos[$iJ], $iSize)
				EndIf
			Next
		Next
	EndIf
	; Reserve format area, then version area
	__QRC_DrawFormat($aMod, $aFunc, $iSize, $iSelEcc, 0)
	If $iSelV >= 7 Then __QRC_DrawVersion($aMod, $aFunc, $iSize, $iSelV)

	; Place data bits in zigzag order
	$iBitLen = 0
	Local $iRight, $iR, $iVert, $iJj, $iX, $iY, $bUp, $iCW, $iBitVal, $iTotalBits
	$iTotalBits = $iTotalCW * 8
	$iTotalCW = UBound($aCodewords)
	For $iRight = $iSize - 1 To 1 Step -2
		$iR = $iRight
		If $iR <= 6 Then $iR -= 1
		For $iVert = 0 To $iSize - 1
			For $iJj = 0 To 1
				$iX = $iR - $iJj
				$bUp = (BitAND($iR + 1, 2) = 0)
				If $bUp Then
					$iY = $iSize - 1 - $iVert
				Else
					$iY = $iVert
				EndIf
				If Not $aFunc[$iY][$iX] Then
					$iBitVal = 0
					If $iBitLen < $iTotalBits Then
						$iCW = $aCodewords[BitShift($iBitLen, 3)]
						$iBitVal = BitAND(BitShift($iCW, 7 - BitAND($iBitLen, 7)), 1)
					EndIf
					$aMod[$iY][$iX] = $iBitVal
					$iBitLen += 1
				EndIf
			Next
		Next
	Next

	; Choose the mask with the lowest penalty (or use the forced mask)
	If $iMask < 0 Then
		$iMaskStart = 0
		$iMaskEnd = 7
	Else
		$iMaskStart = $iMask
		$iMaskEnd = $iMask
	EndIf
	$iBestMask = $iMaskStart
	$iBestPenalty = -1
	For $i = $iMaskStart To $iMaskEnd
		; Evaluate each candidate as the complete final symbol: format bits for that mask included
		__QRC_DrawFormat($aMod, $aFunc, $iSize, $iSelEcc, $i)
		$iPenalty = __QRC_CalcPenalty($aMod, $aFunc, $iSize, $i)
		If $iBestPenalty < 0 Or $iPenalty < $iBestPenalty Then
			$iBestPenalty = $iPenalty
			$iBestMask = $i
		EndIf
	Next
	; Apply the chosen mask to data modules and draw the real format bits
	For $iY = 0 To $iSize - 1
		For $iX = 0 To $iSize - 1
			If Not $aFunc[$iY][$iX] Then
				$aMod[$iY][$iX] = BitXOR($aMod[$iY][$iX], __QRC_MaskBit($iX, $iY, $iBestMask))
			EndIf
		Next
	Next
	__QRC_DrawFormat($aMod, $aFunc, $iSize, $iSelEcc, $iBestMask)

	; Result object: metadata plus one string per module row
	Dim $aQR[$QRC_OBJ_ROW0 + $iSize]
	$aQR[$QRC_OBJ_VERSION] = $iSelV
	$aQR[$QRC_OBJ_ECC] = $iSelEcc
	$aQR[$QRC_OBJ_MASK] = $iBestMask
	$aQR[$QRC_OBJ_SIZE] = $iSize
	$aQR[$QRC_OBJ_MODE] = __QRC_ModeName($iSelMode)
	$aQR[$QRC_OBJ_PENALTY] = $iBestPenalty
	$aQR[$QRC_OBJ_ECI] = $bEci
	$aQR[$QRC_OBJ_DATA] = $iDataCW
	Local $sRowOut
	For $iY = 0 To $iSize - 1
		$sRowOut = ''
		For $iX = 0 To $iSize - 1
			If $aMod[$iY][$iX] Then
				$sRowOut &= '1'
			Else
				$sRowOut &= '0'
			EndIf
		Next
		$aQR[$QRC_OBJ_ROW0 + $iY] = $sRowOut
	Next
	Return SetError(0, 0, $aQR)
EndFunc


; #FUNCTION# ====================================================================================================================
; Name ..........: _QRC_GetVersion
; Description ...: Returns the QR Code version (1-40) of a QR object.
; Syntax ........: _QRC_GetVersion($aQR)
; Parameters ....: $aQR - QR object returned by _QRC_Encode.
; Return values .: Success     Version number (1-40), @error = 0.
;                  Failure     0 and @error = 1 when $aQR is not a valid QR object.
; Author ........: Numeric1
; ===============================================================================================================================
Func _QRC_GetVersion($aQR)
	If Not __QRC_IsObject($aQR) Then Return SetError(1, 0, 0)
	Return SetError(0, 0, $aQR[$QRC_OBJ_VERSION])
EndFunc


; #FUNCTION# ====================================================================================================================
; Name ..........: _QRC_GetErrorLevel
; Description ...: Returns the error correction level letter ("L", "M", "Q" or "H") of a QR object.
; Syntax ........: _QRC_GetErrorLevel($aQR)
; Parameters ....: $aQR - QR object returned by _QRC_Encode.
; Return values .: Success     "L", "M", "Q" or "H", @error = 0.
;                  Failure     "" and @error = 1 when $aQR is not a valid QR object.
; Author ........: Numeric1
; Remarks .......: The level may be higher than requested when boost ECC was used; use _QRC_GetErrorLevel to
;                  read the effective level.
; ===============================================================================================================================
Func _QRC_GetErrorLevel($aQR)
	If Not __QRC_IsObject($aQR) Then Return SetError(1, 0, '')
	Local $aNames[4] = ['L', 'M', 'Q', 'H']
	Return SetError(0, 0, $aNames[$aQR[$QRC_OBJ_ECC]])
EndFunc


; #FUNCTION# ====================================================================================================================
; Name ..........: _QRC_GetMask
; Description ...: Returns the mask number (0-7) of a QR object.
; Syntax ........: _QRC_GetMask($aQR)
; Parameters ....: $aQR - QR object returned by _QRC_Encode.
; Return values .: Success     Mask number 0-7, @error = 0.
;                  Failure     -1 and @error = 1 when $aQR is not a valid QR object.
; Author ........: Numeric1
; ===============================================================================================================================
Func _QRC_GetMask($aQR)
	If Not __QRC_IsObject($aQR) Then Return SetError(1, 0, -1)
	Return SetError(0, 0, $aQR[$QRC_OBJ_MASK])
EndFunc


; #FUNCTION# ====================================================================================================================
; Name ..........: _QRC_GetSize
; Description ...: Returns the module count per side of a QR object (21 to 177).
; Syntax ........: _QRC_GetSize($aQR)
; Parameters ....: $aQR - QR object returned by _QRC_Encode.
; Return values .: Success     Module count per side (21..177), @error = 0.
;                  Failure     0 and @error = 1 when $aQR is not a valid QR object.
; Author ........: Numeric1
; Remarks .......: Version v gives 17 + 4 * v modules. Pixel side of a raster image is
;                  $iModuleSize * (size + 2 * $iBorder).
; ===============================================================================================================================
Func _QRC_GetSize($aQR)
	If Not __QRC_IsObject($aQR) Then Return SetError(1, 0, 0)
	Return SetError(0, 0, $aQR[$QRC_OBJ_SIZE])
EndFunc


; #FUNCTION# ====================================================================================================================
; Name ..........: _QRC_GetMode
; Description ...: Returns the encoding mode name used by the QR object.
; Syntax ........: _QRC_GetMode($aQR)
; Parameters ....: $aQR - QR object returned by _QRC_Encode.
; Return values .: Success     "numeric", "alphanumeric", "byte" or "kanji", @error = 0.
;                  Failure     "" and @error = 1 when $aQR is not a valid QR object.
; Author ........: Numeric1
; ===============================================================================================================================
Func _QRC_GetMode($aQR)
	If Not __QRC_IsObject($aQR) Then Return SetError(1, 0, '')
	Return SetError(0, 0, $aQR[$QRC_OBJ_MODE])
EndFunc


; #FUNCTION# ====================================================================================================================
; Name ..........: _QRC_GetPenalty
; Description ...: Returns the penalty score of the chosen mask.
; Syntax ........: _QRC_GetPenalty($aQR)
; Parameters ....: $aQR - QR object returned by _QRC_Encode.
; Return values .: Success     Penalty score (N1-N4 sum) of the chosen mask, @error = 0.
;                  Failure     -1 and @error = 1 when $aQR is not a valid QR object.
; Author ........: Numeric1
; Remarks .......: For a forced mask the score is the one of that mask, not the lowest of the eight.
; ===============================================================================================================================
Func _QRC_GetPenalty($aQR)
	If Not __QRC_IsObject($aQR) Then Return SetError(1, 0, -1)
	Return SetError(0, 0, $aQR[$QRC_OBJ_PENALTY])
EndFunc


; #FUNCTION# ====================================================================================================================
; Name ..........: _QRC_GetMatrix
; Description ...: Returns a new 2D module matrix [y][x] (1 = dark, 0 = light) built from a QR object.
; Syntax ........: _QRC_GetMatrix($aQR)
; Parameters ....: $aQR - QR object returned by _QRC_Encode.
; Return values .: Success     Size x size 2D array indexed [y][x], @error = 0.
;                  Failure     0 and @error = 1 when $aQR is not a valid QR object.
; Author ........: Numeric1
; Remarks .......: The QR object itself stores rows as strings (see $QRC_OBJ_ROW0); this helper is a convenience
;                  copy. The matrix contains no quiet zone; add a border when rendering yourself.
; ===============================================================================================================================
Func _QRC_GetMatrix($aQR)
	If Not __QRC_IsObject($aQR) Then Return SetError(1, 0, 0)
	Local $iSize = $aQR[$QRC_OBJ_SIZE]
	Local $aM[$iSize][$iSize]
	Local $iX, $iY, $sRow
	For $iY = 0 To $iSize - 1
		$sRow = $aQR[$QRC_OBJ_ROW0 + $iY]
		For $iX = 0 To $iSize - 1
			If StringMid($sRow, $iX + 1, 1) = '1' Then
				$aM[$iY][$iX] = 1
			Else
				$aM[$iY][$iX] = 0
			EndIf
		Next
	Next
	Return SetError(0, 0, $aM)
EndFunc


; #FUNCTION# ====================================================================================================================
; Name ..........: _QRC_ToString
; Description ...: Renders a QR object as an ASCII string.
; Syntax ........: _QRC_ToString($aQR, $iBorder = 4, $sDark = "##", $sLight = "  ")
; Parameters ....: $aQR     - QR object returned by _QRC_Encode.
;                  $iBorder - Quiet zone in modules, 0..64. Default 4.
;                  $sDark   - Text used for dark modules; non-empty, no @CR or @LF. Default "##".
;                  $sLight  - Text used for light modules; non-empty, no @CR or @LF. Default two spaces.
; Return values .: Success     String with lines separated by @CRLF (no trailing line break).
;                  Failure     "" and @error:
;                                 1 = bad QR object
;                                 2 = bad border
;                                 3 = bad module strings
; Author ........: Numeric1
; Remarks .......: Pure string operation; works on any platform. Each module is one $sDark/$sLight unit, so
;                  two-character defaults give a 2:1 rectangular aspect suitable for monospace consoles.
; ===============================================================================================================================
Func _QRC_ToString($aQR, $iBorder = 4, $sDark = '##', $sLight = '  ')
	If Not __QRC_IsObject($aQR) Then Return SetError(1, 0, '')
	If Not __QRC_IsInteger($iBorder) Or $iBorder < 0 Or $iBorder > 64 Then Return SetError(2, 0, '')
	If $sDark = '' Or $sLight = '' Or StringInStr($sDark, @CR) Or StringInStr($sDark, @LF) Or StringInStr($sLight, @CR) Or StringInStr($sLight, @LF) Then Return SetError(3, 0, '')
	Local $iSize = $aQR[$QRC_OBJ_SIZE]
	Local $sBorder = '', $sLine, $sOut = '', $sRow
	Local $iX, $iY, $iB
	For $iB = 1 To $iBorder + $iSize + $iBorder
		$sBorder &= $sLight
	Next
	For $iB = 1 To $iBorder
		$sOut &= $sBorder & @CRLF
	Next
	For $iY = 0 To $iSize - 1
		$sLine = ''
		$sRow = $aQR[$QRC_OBJ_ROW0 + $iY]
		For $iB = 1 To $iBorder
			$sLine &= $sLight
		Next
		For $iX = 0 To $iSize - 1
			If StringMid($sRow, $iX + 1, 1) = '1' Then
				$sLine &= $sDark
			Else
				$sLine &= $sLight
			EndIf
		Next
		For $iB = 1 To $iBorder
			$sLine &= $sLight
		Next
		$sOut &= $sLine
		If $iY < $iSize - 1 Or $iBorder > 0 Then $sOut &= @CRLF
	Next
	For $iB = 1 To $iBorder
		$sOut &= $sBorder
		If $iB < $iBorder Then $sOut &= @CRLF
	Next
	Return SetError(0, 0, $sOut)
EndFunc


; #FUNCTION# ====================================================================================================================
; Name ..........: _QRC_GetSVG
; Description ...: Returns a crisp SVG representation of a QR object as a string.
; Syntax ........: _QRC_GetSVG($aQR, $iModuleSize = 4, $iBorder = 4, $sDark = "#000000", $sLight = "#ffffff")
; Parameters ....: $aQR         - QR object returned by _QRC_Encode.
;                  $iModuleSize - Width of one module in SVG pixels, 1..1000. Default 4.
;                  $iBorder     - Quiet zone in modules, 0..64. Default 4.
;                  $sDark       - Dark color as hex or CSS color string (no ", <, >, &). Default "#000000".
;                  $sLight      - Light color, same rules. Default "#ffffff".
; Return values .: Success     SVG string (single <path> holding all dark runs, crispEdges).
;                  Failure     "" and @error:
;                                 1 = bad QR object
;                                 2 = bad module size or border
;                                 3 = bad color string
; Author ........: Numeric1
; Remarks .......: Pure string operation; there is no 4096-pixel raster limit for SVG. No XML prolog is emitted;
;                  colors are inserted verbatim into fill attributes after the forbidden-character check.
; ===============================================================================================================================
Func _QRC_GetSVG($aQR, $iModuleSize = 4, $iBorder = 4, $sDark = '#000000', $sLight = '#ffffff')
	If Not __QRC_IsObject($aQR) Then Return SetError(1, 0, '')
	If Not __QRC_IsInteger($iModuleSize) Or $iModuleSize < 1 Or $iModuleSize > 1000 Then Return SetError(2, 0, '')
	If Not __QRC_IsInteger($iBorder) Or $iBorder < 0 Or $iBorder > 64 Then Return SetError(2, 0, '')
	If Not __QRC_IsColor($sDark) Or Not __QRC_IsColor($sLight) Then Return SetError(3, 0, '')
	Local $iSize = $aQR[$QRC_OBJ_SIZE]
	Local $iTotal = $iSize + 2 * $iBorder
	Local $iPixel = $iTotal * $iModuleSize
	Local $sSvg, $iY, $iX, $iX0, $sPath = '', $sRow
	For $iY = 0 To $iSize - 1
		$sRow = $aQR[$QRC_OBJ_ROW0 + $iY]
		$iX = 0
		While $iX < $iSize
			If StringMid($sRow, $iX + 1, 1) = '1' Then
				$iX0 = $iX
				While $iX < $iSize
					If StringMid($sRow, $iX + 1, 1) <> '1' Then ExitLoop
					$iX += 1
				WEnd
				$sPath &= 'M' & ($iX0 + $iBorder) & ' ' & ($iY + $iBorder) & 'h' & ($iX - $iX0) & 'v1h-' & ($iX - $iX0) & 'z'
			Else
				$iX += 1
			EndIf
		WEnd
	Next
	$sSvg = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ' & $iTotal & ' ' & $iTotal & '" width="' & $iPixel & '" height="' & $iPixel & '" shape-rendering="crispEdges">' & @CRLF
	$sSvg &= '<rect width="' & $iTotal & '" height="' & $iTotal & '" fill="' & $sLight & '"/>' & @CRLF
	If $sPath <> '' Then $sSvg &= '<path fill="' & $sDark & '" d="' & $sPath & '"/>' & @CRLF
	$sSvg &= '</svg>'
	Return SetError(0, 0, $sSvg)
EndFunc


; #FUNCTION# ====================================================================================================================
; Name ..........: _QRC_SaveSVG
; Description ...: Writes a QR object as an SVG file.
; Syntax ........: _QRC_SaveSVG($aQR, $sPath, $iModuleSize = 4, $iBorder = 4, $sDark = "#000000", $sLight = "#ffffff")
; Parameters ....: $aQR         - QR object returned by _QRC_Encode.
;                  $sPath       - Output file path (any extension; an existing file is overwritten).
;                  $iModuleSize - Width of one module in SVG pixels, 1..1000. Default 4.
;                  $iBorder     - Quiet zone in modules, 0..64. Default 4.
;                  $sDark       - Dark color string; see _QRC_GetSVG. Default "#000000".
;                  $sLight      - Light color string; see _QRC_GetSVG. Default "#ffffff".
; Return values .: Success     Output path.
;                  Failure     "" and @error from _QRC_GetSVG (1, 2, 3), or 4 when the file cannot be written.
; Author ........: Numeric1
; ===============================================================================================================================
Func _QRC_SaveSVG($aQR, $sPath, $iModuleSize = 4, $iBorder = 4, $sDark = '#000000', $sLight = '#ffffff')
	Local $sSvg = _QRC_GetSVG($aQR, $iModuleSize, $iBorder, $sDark, $sLight)
	If @error Then Return SetError(@error, @extended, '')
	If Not IsString($sPath) Or $sPath = '' Then Return SetError(4, 0, '')
	Local $hFile = FileOpen($sPath, 2)
	If $hFile = -1 Then Return SetError(4, 0, '')
	Local $iWritten = FileWrite($hFile, $sSvg)
	FileClose($hFile)
	If $iWritten = 0 Then Return SetError(4, 0, '')
	Return SetError(0, 0, $sPath)
EndFunc


; #FUNCTION# ====================================================================================================================
; Name ..........: _QRC_GetBMP
; Description ...: Returns a 24-bit BMP image of a QR object as binary data.
; Syntax ........: _QRC_GetBMP($aQR, $iModuleSize = 8, $iBorder = 4, $sDark = "#000000", $sLight = "#ffffff")
; Parameters ....: $aQR         - QR object returned by _QRC_Encode.
;                  $iModuleSize - Pixels per module, 1..128. Default 8.
;                  $iBorder     - Quiet zone in modules, 0..64. Default 4.
;                  $sDark       - Dark color as #RRGGBB, RRGGBB or 0xRRGGBB. Default "#000000".
;                  $sLight      - Light color, same formats. Default "#ffffff".
; Return values .: Success     Binary BMP image (bottom-up DIB, quiet zone included).
;                  Failure     Empty binary and @error:
;                                 1 = bad QR object
;                                 2 = bad module size/border, or image side above 4096 pixels (@extended = side)
;                                 3 = color is not hex #RRGGBB, RRGGBB or 0xRRGGBB
;                                 5 = GDI+ failure
; Author ........: Numeric1
; Remarks .......: Raster limits: module size 1-128, border 0-64, image side 4096 pixels maximum.
;                  Windows only: GDI+ is started and stopped inside the function.
; ===============================================================================================================================
Func _QRC_GetBMP($aQR, $iModuleSize = 8, $iBorder = 4, $sDark = '#000000', $sLight = '#ffffff')
	Local $iDark, $iLight, $iPixels
	If Not __QRC_ValidateRaster($aQR, $iModuleSize, $iBorder, $sDark, $sLight, $iDark, $iLight, $iPixels) Then Return SetError(@error, @extended, Binary(''))
	If Not _GDIPlus_Startup() Then Return SetError(5, 0, Binary(''))
	Local $hBmp = __QRC_DrawRaster($aQR, $iModuleSize, $iBorder, $iDark, $iLight, $iPixels)
	If @error Or $hBmp = 0 Then
		_GDIPlus_Shutdown()
		Return SetError(5, 0, Binary(''))
	EndIf
	Local $sClsid = _GDIPlus_EncodersGetCLSID('BMP')
	Local $pStream = 0, $pData = 0, $hMem, $iBytes = 0, $bOut = Binary(''), $bOk = False
	If $sClsid <> '' Then
		$pStream = _WinAPI_CreateStreamOnHGlobal(0, True)
		If $pStream <> 0 Then
			Local $tEnc = _WinAPI_GUIDFromString($sClsid)
			If _GDIPlus_ImageSaveToStream($hBmp, $pStream, $tEnc, 0) Then
				$hMem = _WinAPI_GetHGlobalFromStream($pStream)
				If $hMem <> 0 Then
					$iBytes = _MemGlobalSize($hMem)
					$pData = _MemGlobalLock($hMem)
					If $pData <> 0 And $iBytes > 0 Then
						Local $tMem = DllStructCreate('byte[' & $iBytes & ']', $pData)
						$bOut = DllStructGetData($tMem, 1)
						$bOk = True
					EndIf
					If $pData <> 0 Then _MemGlobalUnlock($hMem)
				EndIf
			EndIf
		EndIf
	EndIf
	If $pStream <> 0 Then _WinAPI_ReleaseStream($pStream)
	_GDIPlus_BitmapDispose($hBmp)
	_GDIPlus_Shutdown()
	If Not $bOk Then Return SetError(5, 0, Binary(''))
	; Trim to the exact BMP size stored in the file header (the stream memory block can be padded)
	Local $iFileSize = 0, $k
	If BinaryLen($bOut) >= 54 Then
		For $k = 0 To 3
			$iFileSize += Number(BinaryMid($bOut, 3 + $k, 1)) * (256 ^ $k)
		Next
		If $iFileSize >= 54 And $iFileSize < BinaryLen($bOut) Then $bOut = BinaryMid($bOut, 1, $iFileSize)
	EndIf
	Return SetError(0, 0, $bOut)
EndFunc


; #FUNCTION# ====================================================================================================================
; Name ..........: _QRC_SaveBMP
; Description ...: Writes a QR object as a 24-bit BMP file.
; Syntax ........: _QRC_SaveBMP($aQR, $sPath, $iModuleSize = 8, $iBorder = 4, $sDark = "#000000", $sLight = "#ffffff")
; Parameters ....: $aQR         - QR object returned by _QRC_Encode.
;                  $sPath       - Output file path (any extension; an existing file is overwritten).
;                  $iModuleSize - Pixels per module, 1..128. Default 8.
;                  $iBorder     - Quiet zone in modules, 0..64. Default 4.
;                  $sDark       - Dark color as #RRGGBB, RRGGBB or 0xRRGGBB. Default "#000000".
;                  $sLight      - Light color, same formats. Default "#ffffff".
; Return values .: Success     Output path.
;                  Failure     "" and @error from _QRC_GetBMP (1, 2, 3, 5), or 4 when the file cannot be written.
; Author ........: Numeric1
; Remarks .......: Partial files are deleted when the written size does not match the BMP image.
; ===============================================================================================================================
Func _QRC_SaveBMP($aQR, $sPath, $iModuleSize = 8, $iBorder = 4, $sDark = '#000000', $sLight = '#ffffff')
	Local $bBmp = _QRC_GetBMP($aQR, $iModuleSize, $iBorder, $sDark, $sLight)
	If @error Then Return SetError(@error, @extended, '')
	If Not IsString($sPath) Or $sPath = '' Then Return SetError(4, 0, '')
	Local $hFile = FileOpen($sPath, 18)
	If $hFile = -1 Then Return SetError(4, 0, '')
	Local $iWritten = FileWrite($hFile, $bBmp)
	FileClose($hFile)
	If $iWritten = 0 Or FileGetSize($sPath) <> BinaryLen($bBmp) Then
		FileDelete($sPath)
		Return SetError(4, 0, '')
	EndIf
	Return SetError(0, 0, $sPath)
EndFunc


; #FUNCTION# ====================================================================================================================
; Name ..........: _QRC_SavePNG
; Description ...: Writes a QR object as a 24-bit PNG file using the Windows GDI+ PNG encoder.
; Syntax ........: _QRC_SavePNG($aQR, $sPath, $iModuleSize = 8, $iBorder = 4, $sDark = "#000000", $sLight = "#ffffff")
; Parameters ....: $aQR         - QR object returned by _QRC_Encode.
;                  $sPath       - Output file path (any extension; an existing file is overwritten).
;                  $iModuleSize - Pixels per module, 1..128. Default 8.
;                  $iBorder     - Quiet zone in modules, 0..64. Default 4.
;                  $sDark       - Dark color as #RRGGBB, RRGGBB or 0xRRGGBB. Default "#000000".
;                  $sLight      - Light color, same formats. Default "#ffffff".
; Return values .: Success     Output path.
;                  Failure     "" and @error:
;                                 1 = bad QR object
;                                 2 = bad module size/border, or image side above 4096 pixels (@extended = side)
;                                 3 = color is not hex #RRGGBB, RRGGBB or 0xRRGGBB
;                                 4 = file cannot be created or saved (@extended = GDI+ status)
;                                 5 = GDI+ startup/encoder failure
; Author ........: Numeric1
; Remarks .......: The file extension is free; the PNG encoder is chosen explicitly. Windows only.
; ===============================================================================================================================
Func _QRC_SavePNG($aQR, $sPath, $iModuleSize = 8, $iBorder = 4, $sDark = '#000000', $sLight = '#ffffff')
	Local $iDark, $iLight, $iPixels
	If Not __QRC_ValidateRaster($aQR, $iModuleSize, $iBorder, $sDark, $sLight, $iDark, $iLight, $iPixels) Then Return SetError(@error, @extended, '')
	If Not IsString($sPath) Or $sPath = '' Then Return SetError(4, 0, '')
	If Not _GDIPlus_Startup() Then Return SetError(5, 0, '')
	Local $hBmp = __QRC_DrawRaster($aQR, $iModuleSize, $iBorder, $iDark, $iLight, $iPixels)
	If @error Or $hBmp = 0 Then
		_GDIPlus_Shutdown()
		Return SetError(5, 0, '')
	EndIf
	Local $sClsid = _GDIPlus_EncodersGetCLSID('PNG')
	If $sClsid = '' Then
		_GDIPlus_BitmapDispose($hBmp)
		_GDIPlus_Shutdown()
		Return SetError(5, 0, '')
	EndIf
	Local $bSaved = _GDIPlus_ImageSaveToFileEx($hBmp, $sPath, $sClsid)
	Local $iGdipErr = @error
	_GDIPlus_BitmapDispose($hBmp)
	_GDIPlus_Shutdown()
	If Not $bSaved Then Return SetError(4, $iGdipErr, '')
	Return SetError(0, 0, $sPath)
EndFunc


; #FUNCTION# ====================================================================================================================
; Name ..........: _QRC_GetHBITMAP
; Description ...: Returns a GDI HBITMAP (24-bit, opaque) of a QR object.
; Syntax ........: _QRC_GetHBITMAP($aQR, $iModuleSize = 8, $iBorder = 4, $sDark = "#000000", $sLight = "#ffffff")
; Parameters ....: $aQR         - QR object returned by _QRC_Encode.
;                  $iModuleSize - Pixels per module, 1..128. Default 8.
;                  $iBorder     - Quiet zone in modules, 0..64. Default 4.
;                  $sDark       - Dark color as #RRGGBB, RRGGBB or 0xRRGGBB. Default "#000000".
;                  $sLight      - Light color, same formats. Default "#ffffff".
; Return values .: Success     HBITMAP handle; the caller owns it and must release it with _QRC_FreeHBITMAP().
;                  Failure     0 and @error:
;                                 1 = bad QR object
;                                 2 = bad module size/border, or image side above 4096 pixels (@extended = side)
;                                 3 = color is not hex #RRGGBB, RRGGBB or 0xRRGGBB
;                                 5 = GDI+ failure
; Author ........: Numeric1
; Remarks .......: The HBITMAP can be attached to a standard Pic control with STM_SETIMAGE (see GuiExample.au3).
;                  There is no alpha channel: pass the window background color as $sLight to blend in.
; ===============================================================================================================================
Func _QRC_GetHBITMAP($aQR, $iModuleSize = 8, $iBorder = 4, $sDark = '#000000', $sLight = '#ffffff')
	Local $iDark, $iLight, $iPixels
	If Not __QRC_ValidateRaster($aQR, $iModuleSize, $iBorder, $sDark, $sLight, $iDark, $iLight, $iPixels) Then Return SetError(@error, @extended, 0)
	If Not _GDIPlus_Startup() Then Return SetError(5, 0, 0)
	Local $hBmp = __QRC_DrawRaster($aQR, $iModuleSize, $iBorder, $iDark, $iLight, $iPixels)
	If @error Or $hBmp = 0 Then
		_GDIPlus_Shutdown()
		Return SetError(5, 0, 0)
	EndIf
	Local $hBitmap = _GDIPlus_BitmapCreateHBITMAPFromBitmap($hBmp, 0xFFFFFFFF)
	Local $iGdipErr = @error
	_GDIPlus_BitmapDispose($hBmp)
	_GDIPlus_Shutdown()
	If $hBitmap = 0 Then Return SetError(5, $iGdipErr, 0)
	Return SetError(0, 0, $hBitmap)
EndFunc


; #FUNCTION# ====================================================================================================================
; Name ..........: _QRC_FreeHBITMAP
; Description ...: Releases an HBITMAP returned by _QRC_GetHBITMAP and clears the caller's variable.
; Syntax ........: _QRC_FreeHBITMAP(ByRef $hBmp)
; Parameters ....: $hBmp - HBITMAP handle returned by _QRC_GetHBITMAP. Passed ByRef: set to 0 on success.
; Return values .: Success     True; the bitmap is deleted and $hBmp becomes 0.
;                  Failure     False and @error:
;                                 1 = $hBmp is not a pointer, or is already 0 (nothing to release)
;                                 2 = handle is not a bitmap (GDI object type is not $OBJ_BITMAP); handle untouched
;                                 3 = GDI DeleteObject failed; handle untouched
; Author ........: Numeric1
; Remarks .......: Destroy any GUI control that displays the bitmap before releasing it. Because $hBmp is
;                  cleared on success, calling the function twice on the same variable is safe (the second
;                  call returns error 1). _WinAPI_DeleteObject() remains available for raw handle cleanup.
; ===============================================================================================================================
Func _QRC_FreeHBITMAP(ByRef $hBmp)
	If Not IsPtr($hBmp) Or $hBmp = 0 Then Return SetError(1, 0, False)
	If _WinAPI_GetObjectType($hBmp) <> $OBJ_BITMAP Then Return SetError(2, 0, False)
	If Not _WinAPI_DeleteObject($hBmp) Then Return SetError(3, 0, False)
	$hBmp = 0
	Return SetError(0, 0, True)
EndFunc


; #FUNCTION# ====================================================================================================================
; Name ..........: _QRC_SetClipboard
; Description ...: Copies a QR bitmap to the clipboard as a device-independent bitmap (CF_DIB).
; Syntax ........: _QRC_SetClipboard($aQR, $iModuleSize = 8, $iBorder = 4, $sDark = "#000000", $sLight = "#ffffff")
; Parameters ....: $aQR         - QR object returned by _QRC_Encode.
;                  $iModuleSize - Pixels per module, 1..128. Default 8.
;                  $iBorder     - Quiet zone in modules, 0..64. Default 4.
;                  $sDark       - Dark color as #RRGGBB, RRGGBB or 0xRRGGBB. Default "#000000".
;                  $sLight      - Light color, same formats. Default "#ffffff".
; Return values .: Success     True; the previous clipboard contents are replaced.
;                  Failure     False and @error from _QRC_GetBMP (1, 2, 3, 5), or 6 when the clipboard is busy or
;                              refused the data.
; Author ........: Numeric1
; Remarks .......: Windows also exposes the CF_DIB as CF_BITMAP automatically, so Paint, Office and browsers can
;                  paste it. Up to 5 attempts are made, 20 ms apart, while the clipboard is busy.
; ===============================================================================================================================
Func _QRC_SetClipboard($aQR, $iModuleSize = 8, $iBorder = 4, $sDark = '#000000', $sLight = '#ffffff')
	Local $bBmp = _QRC_GetBMP($aQR, $iModuleSize, $iBorder, $sDark, $sLight)
	If @error Then Return SetError(@error, @extended, False)
	Local $bDib = BinaryMid($bBmp, 15) ; strip the 14-byte BITMAPFILEHEADER, keep BITMAPINFOHEADER + pixels
	Local $iTry, $hMem = 0
	For $iTry = 1 To 5
		$hMem = _ClipBoard_SetData($bDib, $CF_DIB)
		If $hMem <> 0 Then ExitLoop
		Sleep(20)
	Next
	If $hMem = 0 Then Return SetError(6, 0, False)
	Return SetError(0, 0, True)
EndFunc


; ================================================================================================================================
; Internal helpers
; ================================================================================================================================

Func __QRC_IsInteger($v)
	Return IsNumber($v) And $v = Int($v)
EndFunc


Func __QRC_IsObject($aQR)
	If Not IsArray($aQR) Then Return False
	If UBound($aQR, 0) <> 1 Then Return False
	If Not __QRC_IsInteger($aQR[0]) Then Return False
	Local $iSize = $aQR[$QRC_OBJ_SIZE]
	If Not __QRC_IsInteger($iSize) Or $iSize < 21 Or $iSize > 177 Then Return False
	If UBound($aQR) <> $QRC_OBJ_ROW0 + $iSize Then Return False
	If Not IsString($aQR[$QRC_OBJ_ROW0]) Then Return False
	If StringLen($aQR[$QRC_OBJ_ROW0]) <> $iSize Then Return False
	Return True
EndFunc


Func __QRC_IsColor($sColor)
	If Not IsString($sColor) Or $sColor = '' Or StringLen($sColor) > 64 Then Return False
	Return StringRegExp($sColor, '["<>&]') = 0
EndFunc


; Parses a raster color (#RRGGBB, RRGGBB or 0xRRGGBB) into a 24-bit RGB value, or -1 when invalid.
Func __QRC_ParseRasterColor($sColor)
	If Not IsString($sColor) Then Return -1
	Local $s = StringStripWS($sColor, 3)
	If StringLeft($s, 1) = '#' Then
		$s = StringMid($s, 2)
	ElseIf StringLeft($s, 2) = '0x' Or StringLeft($s, 2) = '0X' Then
		$s = StringMid($s, 3)
	EndIf
	If Not StringRegExp($s, '^[0-9A-Fa-f]{6}$') Then Return -1
	Return Dec($s)
EndFunc


Func __QRC_ValidateRaster($aQR, $iModuleSize, $iBorder, $sDark, $sLight, ByRef $iDark, ByRef $iLight, ByRef $iPixels)
	Local $iRgbDark, $iRgbLight
	If Not __QRC_IsObject($aQR) Then Return SetError(1, 0, False)
	If Not __QRC_IsInteger($iModuleSize) Or $iModuleSize < 1 Or $iModuleSize > 128 Then Return SetError(2, 0, False)
	If Not __QRC_IsInteger($iBorder) Or $iBorder < 0 Or $iBorder > 64 Then Return SetError(2, 0, False)
	$iPixels = ($aQR[$QRC_OBJ_SIZE] + 2 * $iBorder) * $iModuleSize
	If $iPixels > 4096 Then Return SetError(2, $iPixels, False)
	$iRgbDark = __QRC_ParseRasterColor($sDark)
	$iRgbLight = __QRC_ParseRasterColor($sLight)
	If $iRgbDark < 0 Or $iRgbLight < 0 Then Return SetError(3, 0, False)
	$iDark = BitOR(0xFF000000, $iRgbDark)
	$iLight = BitOR(0xFF000000, $iRgbLight)
	Return SetError(0, 0, True)
EndFunc


; Draws the QR modules on a fresh 24-bit GDI+ bitmap. The caller owns the returned bitmap and has already called _GDIPlus_Startup().
Func __QRC_DrawRaster($aQR, $iModuleSize, $iBorder, $iDark, $iLight, $iPixels)
	Local $hBmp = _GDIPlus_BitmapCreateFromScan0($iPixels, $iPixels, $GDIP_PXF24RGB)
	If @error Or $hBmp = 0 Then Return SetError(5, 0, 0)
	Local $hCtx = _GDIPlus_ImageGetGraphicsContext($hBmp)
	If @error Or $hCtx = 0 Then
		_GDIPlus_BitmapDispose($hBmp)
		Return SetError(5, 0, 0)
	EndIf
	If Not _GDIPlus_GraphicsClear($hCtx, $iLight) Then
		_GDIPlus_GraphicsDispose($hCtx)
		_GDIPlus_BitmapDispose($hBmp)
		Return SetError(5, 0, 0)
	EndIf
	Local $hBrush = _GDIPlus_BrushCreateSolid($iDark)
	If @error Or $hBrush = 0 Then
		_GDIPlus_GraphicsDispose($hCtx)
		_GDIPlus_BitmapDispose($hBmp)
		Return SetError(5, 0, 0)
	EndIf
	Local $iSize = $aQR[$QRC_OBJ_SIZE], $iY, $iX, $iX0, $sRow
	For $iY = 0 To $iSize - 1
		$sRow = $aQR[$QRC_OBJ_ROW0 + $iY]
		$iX = 0
		While $iX < $iSize
			If StringMid($sRow, $iX + 1, 1) = '1' Then
				$iX0 = $iX
				While $iX < $iSize And StringMid($sRow, $iX + 1, 1) = '1'
					$iX += 1
				WEnd
				_GDIPlus_GraphicsFillRect($hCtx, ($iX0 + $iBorder) * $iModuleSize, ($iY + $iBorder) * $iModuleSize, ($iX - $iX0) * $iModuleSize, $iModuleSize, $hBrush)
			Else
				$iX += 1
			EndIf
		WEnd
	Next
	_GDIPlus_GraphicsDispose($hCtx)
	_GDIPlus_BrushDispose($hBrush)
	Return SetError(0, 0, $hBmp)
EndFunc


Func __QRC_ParseEcc($vEcc)
	If IsString($vEcc) Then
		Switch StringUpper(StringStripWS($vEcc, 3))
			Case 'L'
				Return $QRC_ECC_L
			Case 'M'
				Return $QRC_ECC_M
			Case 'Q'
				Return $QRC_ECC_Q
			Case 'H'
				Return $QRC_ECC_H
			Case Else
				Return -1
		EndSwitch
	EndIf
	If __QRC_IsInteger($vEcc) And $vEcc >= 0 And $vEcc <= 3 Then Return Int($vEcc)
	Return -1
EndFunc


Func __QRC_ParseMode($sMode)
	If Not IsString($sMode) Then Return -1
	Switch StringLower(StringStripWS($sMode, 3))
		Case 'auto', ''
			Return 0
		Case 'numeric', 'num'
			Return 1
		Case 'alphanumeric', 'alnum'
			Return 2
		Case 'byte', 'binary'
			Return 4
		Case 'kanji'
			Return 8
		Case Else
			Return -1
	EndSwitch
EndFunc


Func __QRC_ModeName($iMode)
	Switch $iMode
		Case 1
			Return 'numeric'
		Case 2
			Return 'alphanumeric'
		Case 4
			Return 'byte'
		Case 8
			Return 'kanji'
	EndSwitch
	Return 'unknown'
EndFunc


Func __QRC_ToByteArray($vBin)
	Local $iLen = BinaryLen($vBin)
	Local $aBytes[$iLen]
	If $iLen = 0 Then Return $aBytes
	Local $tData = DllStructCreate('byte data[' & $iLen & ']')
	DllStructSetData($tData, 1, $vBin)
	Local $i
	For $i = 0 To $iLen - 1
		$aBytes[$i] = DllStructGetData($tData, 'data', $i + 1)
	Next
	Return $aBytes
EndFunc


; Converts text to Shift-JIS bytes. Returns 0 unless every character maps to one valid QR Kanji double-byte.
Func __QRC_KanjiBytes($sText)
	Local $bSjis = _WinAPI_WideCharToMultiByte($sText, 932, True, True)
	If @error Then Return 0
	Local $iLen = BinaryLen($bSjis)
	If $iLen = 0 Or Mod($iLen, 2) <> 1 Then Return 0
	If Number(BinaryMid($bSjis, $iLen, 1)) <> 0 Then Return 0
	$iLen -= 1
	If $iLen = 0 Or Mod($iLen, 2) <> 0 Or $iLen <> 2 * StringLen($sText) Then Return 0
	Local $tData = DllStructCreate('byte data[' & $iLen & ']')
	DllStructSetData($tData, 1, BinaryMid($bSjis, 1, $iLen))
	Local $aBytes[$iLen]
	Local $i, $iHi, $iLo, $iCode
	For $i = 0 To $iLen - 1 Step 2
		$iHi = DllStructGetData($tData, 'data', $i + 1)
		$iLo = DllStructGetData($tData, 'data', $i + 2)
		$iCode = $iHi * 256 + $iLo
		If Not (($iCode >= 0x8140 And $iCode <= 0x9FFC) Or ($iCode >= 0xE040 And $iCode <= 0xEBBF)) Then Return 0
		$aBytes[$i] = $iHi
		$aBytes[$i + 1] = $iLo
	Next
	Return $aBytes
EndFunc


Func __QRC_CharCountBits($iMode, $iVersion)
	Local $iIdx = ($iVersion <= 9 ? 0 : ($iVersion <= 26 ? 1 : 2))
	Local $aNumeric[3] = [10, 12, 14]
	Local $aAlnum[3] = [9, 11, 13]
	Local $aByte[3] = [8, 16, 16]
	Local $aKanji[3] = [8, 10, 12]
	Switch $iMode
		Case 1
			Return $aNumeric[$iIdx]
		Case 2
			Return $aAlnum[$iIdx]
		Case 4
			Return $aByte[$iIdx]
		Case 8
			Return $aKanji[$iIdx]
	EndSwitch
	Return 0
EndFunc


; Total bits for one segment including mode indicator, character count and ECI (when requested).
Func __QRC_TotalBits($iVersion, $iMode, $iTextLen, $iByteLen, $iKanjiLen, $bEci)
	Local $iBits = 0, $iRem
	Switch $iMode
		Case 1
			$iRem = Mod($iTextLen, 3)
			$iBits = Int($iTextLen / 3) * 10
			If $iRem = 2 Then
				$iBits += 7
			ElseIf $iRem = 1 Then
				$iBits += 4
			EndIf
		Case 2
			$iBits = Int($iTextLen / 2) * 11 + (Mod($iTextLen, 2) = 1 ? 6 : 0)
		Case 4
			$iBits = $iByteLen * 8
		Case 8
			$iBits = $iKanjiLen * 13
	EndSwitch
	$iBits += 4 + __QRC_CharCountBits($iMode, $iVersion)
	If $bEci Then $iBits += 12
	Return $iBits
EndFunc


Func __QRC_PickMode($iVersion, $iTextLen, $iByteLen, $iKanjiLen, $bNumOk, $bAlnumOk, $bKanjiOk, $bEci)
	Local $iBestMode = 4
	Local $iBestBits = __QRC_TotalBits($iVersion, 4, $iTextLen, $iByteLen, $iKanjiLen, $bEci)
	Local $iBits
	If $bNumOk Then
		$iBits = __QRC_TotalBits($iVersion, 1, $iTextLen, $iByteLen, $iKanjiLen, $bEci)
		If $iBits < $iBestBits Then
			$iBestBits = $iBits
			$iBestMode = 1
		EndIf
	EndIf
	If $bAlnumOk Then
		$iBits = __QRC_TotalBits($iVersion, 2, $iTextLen, $iByteLen, $iKanjiLen, $bEci)
		If $iBits < $iBestBits Then
			$iBestBits = $iBits
			$iBestMode = 2
		EndIf
	EndIf
	If $bKanjiOk Then
		$iBits = __QRC_TotalBits($iVersion, 8, $iTextLen, $iByteLen, $iKanjiLen, $bEci)
		If $iBits < $iBestBits Then
			$iBestBits = $iBits
			$iBestMode = 8
		EndIf
	EndIf
	Return $iBestMode
EndFunc


Func __QRC_RawCodewords($iVersion)
	Local $iResult = (16 * $iVersion + 128) * $iVersion + 64
	If $iVersion >= 2 Then
		Local $iNumAlign = Int($iVersion / 7) + 2
		$iResult -= (25 * $iNumAlign - 10) * $iNumAlign - 55
		If $iVersion >= 7 Then $iResult -= 36
	EndIf
	Return Int($iResult / 8)
EndFunc


Func __QRC_DataCodewords($iVersion, $iEcc)
	Return __QRC_RawCodewords($iVersion) - $__g_aQRCEccPerBlock[$iEcc][$iVersion - 1] * $__g_aQRCBlocks[$iEcc][$iVersion - 1]
EndFunc


Func __QRC_GFInit()
	If $__g_bQRCGFReady Then Return
	Local $iX = 1, $i
	For $i = 0 To 254
		$__g_aQRCExp[$i] = $iX
		$__g_aQRCLog[$iX] = $i
		$iX = $iX * 2
		If BitAND($iX, 0x100) Then $iX = BitXOR($iX, 0x11D)
	Next
	For $i = 255 To 511
		$__g_aQRCExp[$i] = $__g_aQRCExp[$i - 255]
	Next
	$__g_aQRCLog[0] = 0
	$__g_bQRCGFReady = True
EndFunc


Func __QRC_GFMul($iA, $iB)
	If $iA = 0 Or $iB = 0 Then Return 0
	Return $__g_aQRCExp[$__g_aQRCLog[$iA] + $__g_aQRCLog[$iB]]
EndFunc


; Generator polynomial of the given degree; result[0] = 1 (leading coefficient).
Func __QRC_RSGenerator($iDegree)
	Local $aGen[$iDegree + 1]
	Local $i, $iJ, $iRoot = 1
	For $i = 0 To $iDegree
		$aGen[$i] = 0
	Next
	$aGen[0] = 1
	For $i = 0 To $iDegree - 1
		For $iJ = $i + 1 To 1 Step -1
			$aGen[$iJ] = BitXOR($aGen[$iJ], __QRC_GFMul($aGen[$iJ - 1], $iRoot))
		Next
		$iRoot = __QRC_GFMul($iRoot, 2)
	Next
	Return $aGen
EndFunc


Func __QRC_RSRemainder(ByRef $aData, $iOffset, $iDataLen, ByRef $aGen, $iECLen)
	Local $aRem[$iECLen]
	Local $i, $iJ, $iFactor, $iLogF
	For $i = 0 To $iECLen - 1
		$aRem[$i] = 0
	Next
	For $i = 0 To $iDataLen - 1
		$iFactor = BitXOR($aData[$iOffset + $i], $aRem[0])
		For $iJ = 0 To $iECLen - 2
			$aRem[$iJ] = $aRem[$iJ + 1]
		Next
		$aRem[$iECLen - 1] = 0
		If $iFactor <> 0 Then
			For $iJ = 1 To $iECLen
				$aRem[$iJ - 1] = BitXOR($aRem[$iJ - 1], __QRC_GFMul($iFactor, $aGen[$iJ]))
			Next
		EndIf
	Next
	Return $aRem
EndFunc


Func __QRC_AppendBits(ByRef $aBytes, ByRef $iBitLen, $iValue, $iCount)
	Local $i, $iIdx, $iShift
	For $i = $iCount - 1 To 0 Step -1
		$iIdx = BitShift($iBitLen, 3)
		If $iIdx >= UBound($aBytes) Then ReDim $aBytes[$iIdx + 64]
		If BitAND($iValue, BitShift(1, -$i)) Then
			$iShift = 7 - BitAND($iBitLen, 7)
			$aBytes[$iIdx] = BitOR($aBytes[$iIdx], BitShift(1, -$iShift))
		EndIf
		$iBitLen += 1
	Next
EndFunc


Func __QRC_AppendEci(ByRef $aBuf, ByRef $iBitLen, $iDesignator)
	If $iDesignator < 0 Or $iDesignator > 999999 Then Return SetError(1, 0, 0)
	If $iDesignator < 128 Then
		__QRC_AppendBits($aBuf, $iBitLen, $iDesignator, 8)
	ElseIf $iDesignator < 16384 Then
		__QRC_AppendBits($aBuf, $iBitLen, BitOR(0x8000, $iDesignator), 16)
	Else
		__QRC_AppendBits($aBuf, $iBitLen, BitOR(0xC00000, $iDesignator), 24)
	EndIf
	Return SetError(0, 0, 0)
EndFunc


Func __QRC_AppendSegment(ByRef $aBuf, ByRef $iBitLen, $iMode, $iVersion, $sText, ByRef $aBytes, $aKanji)
	Local $iLen, $iCount, $i, $iJ, $iDigit, $iVal, $iCh, $iPos, $iV0, $iV1, $iHi, $iLo, $iCode, $iBase, $iShifted
	__QRC_AppendBits($aBuf, $iBitLen, $iMode, 4)
	Switch $iMode
		Case 1
			$iLen = StringLen($sText)
			__QRC_AppendBits($aBuf, $iBitLen, $iLen, __QRC_CharCountBits(1, $iVersion))
			$iPos = 1
			While $iPos <= $iLen
				$iCount = ($iPos + 2 <= $iLen ? 3 : $iLen - $iPos + 1)
				$iVal = 0
				For $i = 0 To $iCount - 1
					$iDigit = AscW(StringMid($sText, $iPos + $i, 1)) - 48
					$iVal = $iVal * 10 + $iDigit
				Next
				If $iCount = 3 Then
					__QRC_AppendBits($aBuf, $iBitLen, $iVal, 10)
				ElseIf $iCount = 2 Then
					__QRC_AppendBits($aBuf, $iBitLen, $iVal, 7)
				Else
					__QRC_AppendBits($aBuf, $iBitLen, $iVal, 4)
				EndIf
				$iPos += $iCount
			WEnd
		Case 2
			$iLen = StringLen($sText)
			__QRC_AppendBits($aBuf, $iBitLen, $iLen, __QRC_CharCountBits(2, $iVersion))
			$iPos = 1
			While $iPos <= $iLen
				$iV0 = StringInStr($__QRC_ALNUM, StringMid($sText, $iPos, 1), 1) - 1
				If $iPos + 1 <= $iLen Then
					$iV1 = StringInStr($__QRC_ALNUM, StringMid($sText, $iPos + 1, 1), 1) - 1
					__QRC_AppendBits($aBuf, $iBitLen, $iV0 * 45 + $iV1, 11)
					$iPos += 2
				Else
					__QRC_AppendBits($aBuf, $iBitLen, $iV0, 6)
					$iPos += 1
				EndIf
			WEnd
		Case 4
			$iLen = UBound($aBytes)
			__QRC_AppendBits($aBuf, $iBitLen, $iLen, __QRC_CharCountBits(4, $iVersion))
			For $i = 0 To $iLen - 1
				__QRC_AppendBits($aBuf, $iBitLen, $aBytes[$i], 8)
			Next
		Case 8
			$iLen = UBound($aKanji)
			__QRC_AppendBits($aBuf, $iBitLen, Int($iLen / 2), __QRC_CharCountBits(8, $iVersion))
			For $i = 0 To $iLen - 1 Step 2
				$iHi = $aKanji[$i]
				$iLo = $aKanji[$i + 1]
				$iCode = $iHi * 256 + $iLo
				If $iCode <= 0x9FFC Then
					$iShifted = $iCode - 0x8140
				Else
					$iShifted = $iCode - 0xC140
				EndIf
				$iVal = BitAND(BitShift($iShifted, 8), 0xFF) * 0xC0 + BitAND($iShifted, 0xFF)
				__QRC_AppendBits($aBuf, $iBitLen, $iVal, 13)
			Next
	EndSwitch
EndFunc


; Alignment pattern center coordinates, including 6 (finder corners are skipped by the caller).
Func __QRC_AlignmentPositions($iVersion)
	If $iVersion = 1 Then
		Local $aEmpty[0]
		Return $aEmpty
	EndIf
	Local $iNum = Int($iVersion / 7) + 2
	Local $iStep
	If $iVersion = 32 Then
		$iStep = 26
	Else
		$iStep = Int(($iVersion * 4 + $iNum * 2 + 1) / ($iNum * 2 - 2)) * 2
	EndIf
	Local $aPos[$iNum]
	Local $i, $iPos
	$aPos[0] = 6
	$iPos = $iVersion * 4 + 10
	For $i = 1 To $iNum - 1
		$aPos[$i] = $iPos
		$iPos -= $iStep
	Next
	; Sort ascending (simple insertion sort, at most 7 items)
	Local $iKey, $iJ
	For $i = 1 To $iNum - 1
		$iKey = $aPos[$i]
		$iJ = $i - 1
		While $iJ >= 0 And $aPos[$iJ] > $iKey
			$aPos[$iJ + 1] = $aPos[$iJ]
			$iJ -= 1
		WEnd
		$aPos[$iJ + 1] = $iKey
	Next
	Return $aPos
EndFunc


Func __QRC_SetFunc(ByRef $aMod, ByRef $aFunc, $iX, $iY, $iVal)
	$aMod[$iY][$iX] = $iVal
	$aFunc[$iY][$iX] = True
EndFunc


Func __QRC_DrawFinder(ByRef $aMod, ByRef $aFunc, $iCx, $iCy, $iSize)
	Local $iDx, $iDy, $iX, $iY, $iDist, $iVal
	For $iDy = -4 To 4
		For $iDx = -4 To 4
			$iX = $iCx + $iDx
			$iY = $iCy + $iDy
			If $iX >= 0 And $iX < $iSize And $iY >= 0 And $iY < $iSize Then
				$iDist = Abs($iDx)
				If Abs($iDy) > $iDist Then $iDist = Abs($iDy)
				If $iDist = 2 Or $iDist = 4 Then
					$iVal = 0
				Else
					$iVal = 1
				EndIf
				__QRC_SetFunc($aMod, $aFunc, $iX, $iY, $iVal)
			EndIf
		Next
	Next
EndFunc


Func __QRC_DrawAlignment(ByRef $aMod, ByRef $aFunc, $iCx, $iCy, $iSize)
	Local $iDx, $iDy, $iX, $iY, $iDist, $iVal
	For $iDy = -2 To 2
		For $iDx = -2 To 2
			$iX = $iCx + $iDx
			$iY = $iCy + $iDy
			If $iX >= 0 And $iX < $iSize And $iY >= 0 And $iY < $iSize Then
				$iDist = Abs($iDx)
				If Abs($iDy) > $iDist Then $iDist = Abs($iDy)
				$iVal = ($iDist <> 1 ? 1 : 0)
				__QRC_SetFunc($aMod, $aFunc, $iX, $iY, $iVal)
			EndIf
		Next
	Next
EndFunc


Func __QRC_FormatBits($iEcc, $iMask)
	Local $aEcl[4] = [1, 0, 3, 2]
	Local $iData = BitOR(BitShift($aEcl[$iEcc], -3), $iMask)
	Local $iRem = $iData, $i
	For $i = 0 To 9
		$iRem = BitXOR(BitShift($iRem, -1), BitAND(BitShift($iRem, 9), 1) * 0x537)
	Next
	Return BitXOR(BitOR(BitShift($iData, -10), $iRem), 0x5412)
EndFunc


Func __QRC_VersionBits($iVersion)
	Local $iRem = $iVersion, $i
	For $i = 0 To 11
		$iRem = BitXOR(BitShift($iRem, -1), BitAND(BitShift($iRem, 11), 1) * 0x1F25)
	Next
	Return BitOR(BitShift($iVersion, -12), $iRem)
EndFunc


Func __QRC_DrawFormat(ByRef $aMod, ByRef $aFunc, $iSize, $iEcc, $iMask)
	Local $iBits = __QRC_FormatBits($iEcc, $iMask)
	Local $i, $iBit
	; First copy around the top-left finder
	For $i = 0 To 5
		__QRC_SetFunc($aMod, $aFunc, 8, $i, BitAND(BitShift($iBits, $i), 1))
	Next
	__QRC_SetFunc($aMod, $aFunc, 8, 7, BitAND(BitShift($iBits, 6), 1))
	__QRC_SetFunc($aMod, $aFunc, 8, 8, BitAND(BitShift($iBits, 7), 1))
	__QRC_SetFunc($aMod, $aFunc, 7, 8, BitAND(BitShift($iBits, 8), 1))
	For $i = 9 To 14
		__QRC_SetFunc($aMod, $aFunc, 14 - $i, 8, BitAND(BitShift($iBits, $i), 1))
	Next
	; Second copy: top-right column and bottom-left row
	For $i = 0 To 7
		__QRC_SetFunc($aMod, $aFunc, $iSize - 1 - $i, 8, BitAND(BitShift($iBits, $i), 1))
	Next
	For $i = 8 To 14
		__QRC_SetFunc($aMod, $aFunc, 8, $iSize - 15 + $i, BitAND(BitShift($iBits, $i), 1))
	Next
	; Fixed dark module
	__QRC_SetFunc($aMod, $aFunc, 8, $iSize - 8, 1)
EndFunc


Func __QRC_DrawVersion(ByRef $aMod, ByRef $aFunc, $iSize, $iVersion)
	Local $iBits = __QRC_VersionBits($iVersion)
	Local $i, $iA, $iB, $iBit
	For $i = 0 To 17
		$iBit = BitAND(BitShift($iBits, $i), 1)
		$iA = $iSize - 11 + Mod($i, 3)
		$iB = Int($i / 3)
		__QRC_SetFunc($aMod, $aFunc, $iA, $iB, $iBit)
		__QRC_SetFunc($aMod, $aFunc, $iB, $iA, $iBit)
	Next
EndFunc


Func __QRC_MaskBit($iX, $iY, $iMask)
	Local $iP
	Switch $iMask
		Case 0
			Return (Mod($iX + $iY, 2) = 0 ? 1 : 0)
		Case 1
			Return (Mod($iY, 2) = 0 ? 1 : 0)
		Case 2
			Return (Mod($iX, 3) = 0 ? 1 : 0)
		Case 3
			Return (Mod($iX + $iY, 3) = 0 ? 1 : 0)
		Case 4
			Return (Mod(Int($iY / 2) + Int($iX / 3), 2) = 0 ? 1 : 0)
		Case 5
			$iP = $iX * $iY
			Return (Mod($iP, 2) + Mod($iP, 3) = 0 ? 1 : 0)
		Case 6
			$iP = $iX * $iY
			Return (Mod(Mod($iP, 2) + Mod($iP, 3), 2) = 0 ? 1 : 0)
		Case 7
			$iP = $iX * $iY
			Return (Mod(Mod($iX + $iY, 2) + Mod($iP, 3), 2) = 0 ? 1 : 0)
	EndSwitch
	Return 0
EndFunc


Func __QRC_CalcPenalty(ByRef $aMod, ByRef $aFunc, $iSize, $iMask)
	Local $aM[$iSize][$iSize]
	Local $aRows[$iSize]
	Local $iX, $iY, $iRun, $iPrev, $iPenalty = 0, $iDark = 0, $iTotal = $iSize * $iSize
	Local $sRow, $sCol

	For $iY = 0 To $iSize - 1
		$sRow = ''
		For $iX = 0 To $iSize - 1
			If $aFunc[$iY][$iX] Then
				$aM[$iY][$iX] = $aMod[$iY][$iX]
			Else
				$aM[$iY][$iX] = BitXOR($aMod[$iY][$iX], __QRC_MaskBit($iX, $iY, $iMask))
			EndIf
			If $aM[$iY][$iX] Then
				$sRow &= '1'
				$iDark += 1
			Else
				$sRow &= '0'
			EndIf
		Next
		$aRows[$iY] = $sRow
	Next

	; Rule 1 and rule 3, rows
	For $iY = 0 To $iSize - 1
		$iRun = 1
		$iPrev = $aM[$iY][0]
		For $iX = 1 To $iSize - 1
			If $aM[$iY][$iX] = $iPrev Then
				$iRun += 1
			Else
				If $iRun >= 5 Then $iPenalty += 3 + ($iRun - 5)
				$iPrev = $aM[$iY][$iX]
				$iRun = 1
			EndIf
		Next
		If $iRun >= 5 Then $iPenalty += 3 + ($iRun - 5)
		$iPenalty += __QRC_FinderPenalty($aRows[$iY])
	Next

	; Rule 1 and rule 3, columns
	For $iX = 0 To $iSize - 1
		$sCol = ''
		For $iY = 0 To $iSize - 1
			If $aM[$iY][$iX] Then
				$sCol &= '1'
			Else
				$sCol &= '0'
			EndIf
		Next
		$iRun = 1
		$iPrev = $aM[0][$iX]
		For $iY = 1 To $iSize - 1
			If $aM[$iY][$iX] = $iPrev Then
				$iRun += 1
			Else
				If $iRun >= 5 Then $iPenalty += 3 + ($iRun - 5)
				$iPrev = $aM[$iY][$iX]
				$iRun = 1
			EndIf
		Next
		If $iRun >= 5 Then $iPenalty += 3 + ($iRun - 5)
		$iPenalty += __QRC_FinderPenalty($sCol)
	Next

	; Rule 2: 2x2 blocks of the same color
	For $iY = 0 To $iSize - 2
		For $iX = 0 To $iSize - 2
			If $aM[$iY][$iX] = $aM[$iY][$iX + 1] And $aM[$iY][$iX] = $aM[$iY + 1][$iX] And $aM[$iY][$iX] = $aM[$iY + 1][$iX + 1] Then
				$iPenalty += 3
			EndIf
		Next
	Next

	; Rule 4: dark/light balance
	$iPenalty += 10 * Int(Abs($iDark * 20 - $iTotal * 10) / $iTotal)
	Return $iPenalty
EndFunc


; N3 penalty for one row or column. The quiet zone outside the symbol counts as light,
; and both orientations (light before the 1011101 core, light after it) are scored.
Func __QRC_FinderPenalty($sLine)
	Local $sPadded = '0000' & $sLine & '0000'
	Return 40 * (__QRC_CountPattern($sPadded, '00001011101') + __QRC_CountPattern($sPadded, '10111010000'))
EndFunc


; Counts overlapping occurrences of a literal pattern in a line.
Func __QRC_CountPattern($sLine, $sPattern)
	Local $iCount = 0, $iPos = 1
	While True
		$iPos = StringInStr($sLine, $sPattern, 1, 1, $iPos)
		If $iPos = 0 Then ExitLoop
		$iCount += 1
		$iPos += 1
	WEnd
	Return $iCount
EndFunc
