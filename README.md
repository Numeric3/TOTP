# TOTP for AutoIt

Time-based and HMAC-based one-time passwords (RFC 6238 / RFC 4226) in pure AutoIt: a core UDF, a DPAPI-encrypted persistence layer with a full verifier and authenticator, and a small desktop authenticator GUI.

No external binaries, no add-on libraries: only Windows CryptoAPI (`Advapi32.dll` through `Crypt.au3`), DPAPI (`crypt32.dll`) and GDI+ for the QR preview.

## Files

| File | Version | Role |
|---|---|---|
| `TOTP.au3` | 7.0 | Core UDF: Base32 (RFC 4648), HMAC (RFC 2104), TOTP (RFC 6238) and HOTP (RFC 4226) generation and verification, `otpauth://` URI builders and parser |
| `TOTP_Store.au3` | 2.2 | DPAPI-encrypted records: verifier (enrollment, login, anti-replay, lockout, recovery codes) and authenticator (import, issuer-aware account info, code generation, URI/JSON export, JSON import) |
| `TOTP_Authenticator.au3` | 2.2 | Desktop authenticator GUI: masked codes, search, shortcuts, QR preview, clipboard auto-clear, inactivity lock, JSON import/export (uses `TOTP_Store.au3` and `QRC.au3`) |
| `QRC.au3` | 1.0.0 | Pure-AutoIt QR Code Model 2 encoder vendored from [Numeric3/QRCode](https://github.com/Numeric3/QRCode) for the QR preview (MIT) |
| `LICENSE` | - | MIT License |

Keep `TOTP.au3`, `TOTP_Store.au3`, `TOTP_Authenticator.au3` and `QRC.au3` in the same directory: `TOTP_Store.au3` includes `TOTP.au3`, and `TOTP_Authenticator.au3` includes both `TOTP_Store.au3` and `QRC.au3` by relative path.

Version constants: `$TOTP_VERSION`, `$TOTP_STORE_VERSION`, `$TOTP_AUTHENTICATOR_VERSION`.

## Requirements

- Windows (DPAPI and CryptoAPI)
- AutoIt 3.3.18.0 or later

## Quick start

### Core UDF

```autoit
#include "TOTP.au3"

; 1. Create a secret once per account (20 random bytes -> 32 Base32 characters)
Local $sSecret = _TOTP_GenerateSecret()

; 2. Build a provisioning URI for a QR code or manual entry
Local $sURI = _TOTP_CreateProvisioningURI($sSecret, "alice@example.com", "ACME Co")

; 3. Verify a code typed by the user
Local $bValid = _TOTP_Verify($sSecret, "123456")
If $bValid Then
    ; @extended = matched time step; store it to reject replays
EndIf

; 4. Time left before the current code expires
Local $iSecondsLeft = _TOTP_GetRemainingSeconds()
```

### HOTP (RFC 4226)

```autoit
; Build a provisioning URI for a counter-based account
Local $sHotpURI = _TOTP_CreateHOTPProvisioningURI($sSecret, "alice@example.com", "ACME Co", 0)

; Generate the code for the current counter (0 to $TOTP_MAX_COUNTER)
Local $sHotpCode = _TOTP_GenerateHOTP($sSecret, $iCounter)

; Verify a code against the expected counter and a forward window
Local $bHotpValid = _TOTP_VerifyHOTP($sSecret, $sHotpCode, $iCounter, 1)
If $bHotpValid Then
    ; @extended = matched counter; store (matched + 1) and reject old counters
    $iCounter = @extended + 1
EndIf
```

### Parsing an imported provisioning URI

```autoit
Local $aInfo = _TOTP_ParseProvisioningURI($sURI)
If Not @error Then
    ; $aInfo[0] type      "totp" or "hotp"
    ; $aInfo[1] label     decoded, e.g. "ACME Co:alice@example.com"
    ; $aInfo[2] issuer    issuer parameter or label prefix
    ; $aInfo[3] account   account part of the label
    ; $aInfo[4] secret    normalized Base32 secret
    ; $aInfo[5] digits    6-8
    ; $aInfo[6] period    seconds for TOTP, 0 for HOTP
    ; $aInfo[7] algorithm "SHA1", "SHA256" or "SHA512"
    ; $aInfo[8] counter   HOTP counter, -1 for TOTP
EndIf
```

The parser percent-decodes the label and every query value, validates the secret, digits, period or counter, and algorithm, ignores unknown parameters, and accepts `otpauth://totp/` and `otpauth://hotp/` URIs. A literal `=` inside a query value is preserved because only the first `=` separates the parameter name from its value.

### Verifier (server side)

```autoit
#include "TOTP_Store.au3"

Local $sFile = @ScriptDir & "\verifier.ini" ; use a dedicated file

; Enrollment: create a pending account and return the URI to show to the user
Local $sURI = _TOTP_Verifier_Enroll($sFile, "alice", "ACME Co")

; Confirmation: the user enters the first code; returns 10 one-time recovery codes
Local $aRecovery = _TOTP_Verifier_Confirm($sFile, "alice", $sCode)

; Login: True or False. False with @error = 0 means "code rejected".
If _TOTP_Verifier_Check($sFile, "alice", $sCode) Then
    ; authenticated
EndIf

; Recovery code (single use, shares the lockout counter)
If _TOTP_Verifier_UseRecovery($sFile, "alice", $sRecoveryCode) Then
    ; authenticated
EndIf

; Lost recovery codes: regenerate them after a valid TOTP code
Local $aNewCodes = _TOTP_Verifier_RegenerateRecovery($sFile, "alice", $sCode)

; Account status and administrative unlock
Local $aStatus = _TOTP_Verifier_GetStatus($sFile, "alice")
; $aStatus[0] "pending" / "active"   [1] last accepted step
; $aStatus[2] failed attempts        [3] locked-until timestamp
; $aStatus[4] lock seconds left      [5] remaining recovery codes
_TOTP_Verifier_Unlock($sFile, "alice")
```

### Authenticator (client side)

```autoit
#include "TOTP_Store.au3"

Local $sFile = @ScriptDir & "\accounts.ini"

If _TOTP_Auth_Import($sFile, "github", $sURI) Then
    Local $sCode = _TOTP_Auth_GetCode($sFile, "github") ; @extended = seconds left
    Local $aInfo = _TOTP_Auth_GetInfo($sFile, "github")
    ; $aInfo[0] label  [1] issuer  [2] account
    ; $aInfo[3] digits [4] period  [5] algorithm
EndIf
```

### Desktop authenticator

Run `TOTP_Authenticator.au3` with AutoIt (or compile it). The vault is stored in
`%APPDATA%\TOTP_Authenticator\accounts.ini`.

- **Add from URI...** (Ctrl+N): paste an `otpauth://totp/` provisioning URI (masked input).
- **Copy code** (Ctrl+C): copies the selected account's current 6-8 digit code. The clipboard is cleared automatically after 30 seconds if it still contains that value.
- **Reveal codes / Hide codes** (Ctrl+H): codes are masked as `*** ***` by default; this button toggles their display.
- **Show QR** (Ctrl+Q): opens a modal QR preview of the selected account's provisioning URI, rendered with `QRC.au3`. The QR code contains the secret.
- **Export URI** (Ctrl+E): copies the selected account's provisioning URI to the clipboard (same 30-second auto-clear).
- **Import JSON...** (Ctrl+O) / **Export JSON...** (Ctrl+S): restore accounts from, or back up all accounts to, the JSON format below. Existing account IDs are skipped on import. The export contains secrets in readable form and asks for confirmation.
- **Delete**: removes the selected account after confirmation.
- **Refresh** (Ctrl+R): forces an immediate recalculation. Otherwise codes are recalculated only when their time step changes; the countdown updates every second.
- **Search box** (Ctrl+F): filters accounts by ID, label, issuer or account name (case-insensitive).
- **Auto-lock**: after 60 seconds without input (or without interaction while the window is inactive), cached codes are cleared, codes are hidden, the clipboard is cleared if it still holds a copied value, and sensitive actions require **Unlock**. Unlocking leaves codes masked until **Reveal codes** is clicked.
- Columns: account ID, decoded service/account label, formatted code, seconds left.

Keyboard shortcuts: `Ctrl+N` add, `Ctrl+C` copy, `Ctrl+H` reveal/hide, `Ctrl+F` search, `Ctrl+Q` QR, `Ctrl+E` export URI, `Ctrl+R` refresh, `Ctrl+O` import JSON, `Ctrl+S` export JSON.

Only `otpauth://totp/` URIs are imported by the authenticator vault; HOTP URIs are rejected. The issuer is stored with each record, so an issuer that differs from the label prefix is still reported by `_TOTP_Auth_GetInfo`.

### JSON export format

```json
{
  "format": "totp-authenticator",
  "version": 1,
  "accounts": [
    {
      "id": "phone",
      "uri": "otpauth://totp/..."
    }
  ]
}
```

The file contains the account secrets inside the URIs. `_TOTP_Auth_ImportJSON` validates the format, every ID and every TOTP URI before writing anything; malformed files, duplicate IDs in the file and non-TOTP URIs are rejected. IDs already present in the vault are counted as skipped.

## API reference

### `TOTP.au3`

| Function | Description |
|---|---|
| `_TOTP_Generate($sSecret, $iDigits, $iPeriod, $iUnixTime, $sAlgorithm)` | Generate a TOTP code (RFC 6238) |
| `_TOTP_GenerateHOTP($sSecret, $iCounter, $iDigits, $sAlgorithm)` | Generate an HOTP code (RFC 4226); counter 0 to `$TOTP_MAX_COUNTER` |
| `_TOTP_GenerateSecret($iBytes = 20)` | Generate a cryptographically random Base32 secret |
| `_TOTP_Verify($sSecret, $sCode, $iWindow, $iDigits, $iPeriod, $iUnixTime, $sAlgorithm)` | Verify a TOTP code; True and `@extended` = matched step |
| `_TOTP_VerifyHOTP($sSecret, $sCode, $iCounter, $iWindow, $iDigits, $sAlgorithm)` | Verify an HOTP code; True and `@extended` = matched counter |
| `_TOTP_GetRemainingSeconds($iPeriod = 30, $iUnixTime = Default)` | Seconds left in the current step |
| `_TOTP_CreateProvisioningURI($sSecret, $sAccountName, $sIssuer, ...)` | Build an `otpauth://totp/` URI |
| `_TOTP_CreateHOTPProvisioningURI($sSecret, $sAccountName, $sIssuer, $iCounter, ...)` | Build an `otpauth://hotp/` URI |
| `_TOTP_ParseProvisioningURI($sURI)` | Parse and validate an `otpauth://totp/` or `otpauth://hotp/` URI |
| `_TOTP_FormatCode($sCode, $iGroup = 3)` | Display formatting only, e.g. `"123 456"` |
| `_TOTP_Equals($sFirst, $sSecond)` | Constant-time string comparison |
| `_TOTP_URIEncode($sText)` / `_TOTP_URIDecode($sText)` | RFC 3986 UTF-8 percent codec |
| `_TOTP_SelfTest()` | Full RFC test suite (returns True on success) |

Supported algorithms: `SHA1`, `SHA256`, `SHA512`. Digits: 6-8. Period: 1-86400 seconds. HOTP counters: 0 to `$TOTP_MAX_COUNTER` (9223372036854775807). Internal helpers use the `__TOTP_` prefix.

### `TOTP_Store.au3`

Error codes (`@error`):

| Constant | Value | Meaning |
|---|---|---|
| `$TOTP_STORE_ERR_PARAMETER` | 1 | Invalid argument |
| `$TOTP_STORE_ERR_STORAGE` | 2 | File or record format problem |
| `$TOTP_STORE_ERR_PROTECTION` | 3 | DPAPI decryption/encryption failure |
| `$TOTP_STORE_ERR_NOT_FOUND` | 4 | Unknown account ID |
| `$TOTP_STORE_ERR_EXISTS` | 5 | Account ID already in use |
| `$TOTP_STORE_ERR_LOCKED` | 6 | Locked out; `@extended` = seconds to wait |
| `$TOTP_STORE_ERR_STATE` | 7 | Wrong account state (pending/active) or clock error |
| `$TOTP_STORE_ERR_CRYPTO` | 8 | Cryptographic failure |

Convention: a verifier check returns `False` with `@error = 0` when the code is simply rejected.

| Function | Description |
|---|---|
| `_TOTP_Verifier_Enroll($sFile, $sId, $sIssuer)` | Create a pending account, return its provisioning URI |
| `_TOTP_Verifier_Confirm($sFile, $sId, $sCode)` | Activate the account, return the recovery codes array |
| `_TOTP_Verifier_Check($sFile, $sId, $sCode)` | Login check for an active account |
| `_TOTP_Verifier_UseRecovery($sFile, $sId, $sCode)` | Consume a one-time recovery code |
| `_TOTP_Verifier_GetStatus($sFile, $sId)` | Status array without modifying the record |
| `_TOTP_Verifier_Unlock($sFile, $sId)` | Administrative unlock (clears failures and lockout) |
| `_TOTP_Verifier_RegenerateRecovery($sFile, $sId, $sCode)` | Replace all recovery codes after a valid TOTP code |
| `_TOTP_Auth_Import($sFile, $sId, $sURI)` | Import an `otpauth://totp/` URI into an authenticator vault (HOTP rejected) |
| `_TOTP_Auth_GetCode($sFile, $sId)` | Current code; `@extended` = seconds left |
| `_TOTP_Auth_GetInfo($sFile, $sId)` | Public account information (no secret), including the stored issuer |
| `_TOTP_Auth_ExportURI($sFile, $sId)` | Rebuild the canonical `otpauth://totp/` URI (contains the secret) |
| `_TOTP_Auth_ExportJSON($sFile)` | Export all authenticator accounts as JSON (contains secrets) |
| `_TOTP_Auth_ImportJSON($sFile, $sJSON)` | Import accounts from JSON; returns imported IDs array, `@extended` = skipped existing IDs |
| `_TOTP_Store_List($sFile, $sKind = "")` | List account IDs, optionally only `"V"` or `"A"` records |
| `_TOTP_Store_Remove($sFile, $sId)` | Remove an account (caller must authorize) |
| `_TOTP_Store_SelfTest()` | Full store/verifier/authenticator test suite |

Account IDs: 1-64 characters among `A-Z a-z 0-9 . _ @ -`.

The optional `$iNow` parameter of verifier functions is a clock override intended for tests and deterministic replay. Leave it at `Default` in production code; non-integer or negative values are rejected with `$TOTP_STORE_ERR_PARAMETER`.

## Security model

- **Secrets at rest**: each record is encrypted with Windows DPAPI (user scope, `CRYPTPROTECT_UI_FORBIDDEN`). Only the same Windows account on the same machine can decrypt it. No secret, code or recovery code is ever written in clear text.
- **Record binding**: the account ID is stored inside the encrypted blob, so encrypted records cannot be swapped between accounts.
- **Anti-replay**: the last accepted time step is stored per account; a step is accepted at most once. Rejected replays do not count as failed attempts.
- **Lockout**: five failed attempts trigger a 300-second lockout that doubles at each new threshold (capped at 24 hours). The failure counter is shared between TOTP codes and recovery codes and resets on success.
- **Recovery codes**: 10 one-time codes of 12 Base32 characters (60 bits). Each code is stored as a unique 160-bit salt and a 128-round iterated SHA-256 hash. Legacy v1.0 (unsalted) hashes are still verifiable and are removed when consumed.
- **Comparisons**: OTP codes and hashes are compared with `_TOTP_Equals`, which does not stop at the first differing character.
- **Concurrency**: read-modify-write operations on a vault are serialized by a mutex derived from the SHA-256 of the normalized vault path, in the session-local namespace so unrelated vaults do not block each other and another user cannot squat the name.
- **GUI privacy**: codes are masked by default; copied codes and exported URIs are cleared from the clipboard after 30 seconds only if the clipboard still holds that value; the session auto-locks after 60 seconds of inactivity and clears cached codes; the QR preview displays the provisioning URI, which contains the secret. The JSON export is unencrypted and must be protected by the user. There is no master password in this version.

### Limitations to keep in mind

- DPAPI protection is tied to the Windows account and machine: it is not portable and cannot be recovered after an administrative password reset. Plan backups/exports for critical deployments.
- Any process running under the same Windows account can decrypt the vault. DPAPI protects data at rest, not against malware running as the user.
- A copy of an older vault file can be restored by someone who can write to it (rollback). Protect file permissions and backups accordingly.
- Use separate vault files for the verifier and the authenticator.
- The system clock must be accurate; the default verification window is +/-1 time step.

## Self-tests

Both self-tests return `True` on success:

```autoit
#include "TOTP_Store.au3"

ConsoleWrite("TOTP:  " & _TOTP_SelfTest() & " (error " & @error & ", step " & @extended & ")" & @CRLF)
ConsoleWrite("Store: " & _TOTP_Store_SelfTest() & " (error " & @error & ", step " & @extended & ")" & @CRLF)
```

Coverage:

- RFC 6238 Appendix B vectors for SHA1/SHA256/SHA512, RFC 4226 HOTP counters 0-9, RFC 4231 long-key HMAC vectors, RFC 4648 Base32 encoding.
- TOTP and HOTP URI building, round-trip parsing, literal `=` in query values, padded secrets, percent-encoding/decoding, malformed URIs and parameters, counter bounds, display formatting, constant-time equality.
- HOTP counter validation and forward-window verification.
- Enrollment, confirmation, anti-replay, recovery code consumption/reuse/regeneration, legacy recovery hashes, lockout and exponential back-off, administrative unlock, tampered records, invalid clock overrides, authenticator import/info/listing/removal.
- Issuer persistence when it differs from the label prefix, HOTP URI rejection by the authenticator vault, and legacy 6-field authenticator records.
- URI export round trips (label, issuer, secret, configuration, legacy issuer fallback), JSON export/import, skipped existing IDs, malformed JSON, duplicate IDs and non-TOTP URIs in JSON.

## Changelog

### 2.2 / 7.0

**`TOTP_Store.au3` 2.2**
- Added `_TOTP_Auth_ExportURI`, `_TOTP_Auth_ExportJSON` and `_TOTP_Auth_ImportJSON`.
- `_TOTP_Auth_ExportURI` rebuilds the full label, stored issuer (or legacy label prefix), secret, digits, period and algorithm.
- JSON import validates the format, IDs and TOTP URIs before writing, skips existing IDs and reports them through `@extended`.
- Extended self-test (URI/JSON export and import, skipped IDs, malformed JSON, duplicate IDs, HOTP URI rejection).

**`TOTP_Authenticator.au3` 2.2**
- Added QR preview (Show QR) rendered with the vendored `QRC.au3`.
- Added masked codes with Reveal/Hide, search filter and keyboard shortcuts.
- Added clipboard auto-clear after 30 seconds and inactivity auto-lock after 60 seconds with Unlock.
- Codes are recalculated only when their time step changes; the countdown updates every second.
- Added Export URI and JSON import/export; clearer error message for HOTP URIs.
- Version constant `$TOTP_AUTHENTICATOR_VERSION = "2.2.0"`.

**Vendored dependency**
- Added `QRC.au3` 1.0.0 from Numeric3/QRCode for the QR preview (MIT).

**`TOTP.au3` 7.0** - unchanged in this lot.

### 2.1 / 7.0

**`TOTP.au3` 7.0**
- Added `_TOTP_GenerateHOTP`, `_TOTP_VerifyHOTP` and `_TOTP_CreateHOTPProvisioningURI`.
- `_TOTP_ParseProvisioningURI` now accepts both `otpauth://totp/` and `otpauth://hotp/` URIs and returns a 9-element array with the HOTP counter (`[8]`, -1 for TOTP).
- Fixed query values containing `=`: only the first `=` separates name and value, so issuers such as `A=B` and padded secrets are preserved.
- Renamed internal helpers to the `__TOTP_` prefix.
- Added `$TOTP_VERSION` and `$TOTP_MAX_COUNTER`; extended self-tests.

**`TOTP_Store.au3` 2.1**
- Authenticator records now store the issuer explicitly; `_TOTP_Auth_GetInfo` returns it even when it differs from the label prefix.
- Legacy v2.0 6-field authenticator records remain readable and fall back to the label prefix.
- `_TOTP_Auth_Import` rejects HOTP URIs with `$TOTP_STORE_ERR_PARAMETER` and `@extended = 3`.
- Added `$TOTP_STORE_VERSION`; extended self-test (issuer persistence, literal `=`, HOTP rejection, legacy records).

**`TOTP_Authenticator.au3` 2.1**
- Added `$TOTP_AUTHENTICATOR_VERSION`; uses the issuer-aware store layer.

### 2.0 / 6.0

**`TOTP.au3` 6.0**
- Added `_TOTP_ParseProvisioningURI`, `_TOTP_URIDecode`, `_TOTP_FormatCode`, `_TOTP_Equals`.
- `_TOTP_Verify` compares codes in constant time.
- Extended self-test (parser, percent-decoding, formatting, equality).

**`TOTP_Store.au3` 2.0**
- Added `_TOTP_Verifier_GetStatus`, `_TOTP_Verifier_Unlock`, `_TOTP_Verifier_RegenerateRecovery`, `_TOTP_Auth_GetInfo`, `_TOTP_Store_List`.
- Recovery codes: 12 characters, salted 128-round SHA-256 hashes; legacy v1.0 hashes remain accepted.
- Mutex now derived from the vault path in the session-local namespace.
- Strict validation of the `$iNow` override; overflow-safe lockout cap.
- `_TOTP_Auth_Import` now uses `_TOTP_ParseProvisioningURI` (percent-decoded label, issuer, digits, period, algorithm).
- Fixed `_TOTP_Store_Remove` reporting success for unknown account IDs (`IniDelete` returns 1 even when the section is absent).
- Extended self-test (status, unlock, regeneration, legacy hashes, integrity, listing, removal).

**`TOTP_Authenticator.au3` 2.0**
- Redesigned layout: account, service/account label, formatted code, expiry.
- Added Copy code, Delete (with confirmation), Refresh, and a status bar with transient messages.

### 1.0 / 5.0
- Initial release: RFC 6238 core, DPAPI store, verifier and minimal authenticator GUI.

## License

MIT License. See [LICENSE](LICENSE).
