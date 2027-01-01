# TOTP for AutoIt

Time-based and HMAC-based one-time passwords (RFC 6238 / RFC 4226) in pure AutoIt: a core UDF, a DPAPI-encrypted persistence layer with a full verifier and authenticator, and a small desktop authenticator GUI.

No external binaries, no add-on libraries: only Windows CryptoAPI (`Advapi32.dll` through `Crypt.au3`), DPAPI (`crypt32.dll`), `bcrypt.dll` for PBKDF2-HMAC-SHA256 and GDI+ for the QR preview.

See [USAGE.md](USAGE.md) for a complete usage guide, [CHANGELOG.md](CHANGELOG.md) for the full version history, and `examples\` / `tests\` for runnable scripts.

## Files

| File | Version | Role |
|---|---|---|
| `TOTP.au3` | 7.0 | Core UDF: Base32 (RFC 4648), HMAC (RFC 2104), TOTP (RFC 6238) and HOTP (RFC 4226) generation and verification, `otpauth://` URI builders and parser |
| `TOTP_Store.au3` | 3.0 | DPAPI-encrypted records: verifier (enrollment, login, anti-replay, lockout, recovery codes) and authenticator (import, issuer-aware account info, code generation, URI/JSON export, JSON import, migration URI import). Atomic vault replacement, cross-session mutex and optional master password |
| `TOTP_Authenticator.au3` | 3.0 | Desktop authenticator GUI: masked codes, search, shortcuts, QR preview, clipboard auto-clear, inactivity lock, master password, migration import, JSON import/export (uses `TOTP_Store.au3` and `QRC.au3`) |
| `QRC.au3` | 1.0.0 | Pure-AutoIt QR Code Model 2 encoder vendored from [Numeric3/QRCode](https://github.com/Numeric3/QRCode) for the QR preview (MIT) |
| `README.md` | - | Overview, quick start and API reference |
| `USAGE.md` | - | Detailed usage guide, workflow notes, error handling and security guidance |
| `CHANGELOG.md` | - | Version history |
| `examples\` | - | Runnable standalone examples (`Example_Core.au3`, `Example_Verifier.au3`, `Example_Authenticator.au3`, `Example_MigrationImport.au3`) |
| `tests\` | - | Self-test runner (`RunSelfTests.au3`) |
| `LICENSE` | - | MIT License |

Keep `TOTP.au3`, `TOTP_Store.au3`, `TOTP_Authenticator.au3` and `QRC.au3` in the same directory: `TOTP_Store.au3` includes `TOTP.au3`, and `TOTP_Authenticator.au3` includes both `TOTP_Store.au3` and `QRC.au3` by relative path. The files in `examples\` and `tests\` include the UDFs with relative paths (`..\TOTP...`), so keep the folder layout unchanged.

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

; Google Authenticator migration URI (all-or-nothing import)
Local $aImported = _TOTP_Auth_ImportMigration($sFile, $sMigrationURI)
If Not @error Then
    ; UBound($aImported) accounts added, @extended already present
EndIf

; Optional master password
_TOTP_Store_SetPassword($sFile, "", "correct horse battery staple")
_TOTP_Store_Lock($sFile)
_TOTP_Auth_GetCode($sFile, "github") ; fails with $TOTP_STORE_ERR_PASSWORD / @extended 1
_TOTP_Store_Unlock($sFile, "correct horse battery staple")
Local $sCode2 = _TOTP_Auth_GetCode($sFile, "github")
```

### Desktop authenticator

Run `TOTP_Authenticator.au3` with AutoIt (or compile it). The vault is stored in
`%APPDATA%\TOTP_Authenticator\accounts.ini`.

- **Add from URI...** (Ctrl+N): paste an `otpauth://totp/` provisioning URI (masked input).
- **Import Migration...** (Ctrl+M): paste a Google Authenticator migration URI (`otpauth-migration://offline?data=...`). Only TOTP entries with SHA1, SHA256 or SHA512 and 6 or 8 digits are accepted; period is fixed at 30 seconds. The batch is validated before any write and imported atomically. Identical existing accounts are skipped; other ID collisions get a `-2`, `-3`... suffix.
- **Copy code** (Ctrl+C): copies the selected account's current 6-8 digit code. The clipboard is cleared automatically after 30 seconds if it still contains that value.
- **Reveal codes / Hide codes** (Ctrl+H): codes are masked as `*** ***` by default; this button toggles their display.
- **Show QR** (Ctrl+Q): opens a modal QR preview of the selected account's provisioning URI, rendered with `QRC.au3`. The QR code contains the secret.
- **Export URI** (Ctrl+E): copies the selected account's provisioning URI to the clipboard (same 30-second auto-clear).
- **Import JSON...** (Ctrl+O) / **Export JSON...** (Ctrl+S): restore accounts from, or back up all accounts to, the JSON format below. Existing account IDs are skipped on import. The export contains secrets in readable form and asks for confirmation.
- **Password...** (Ctrl+P): set, change or remove the optional vault master password. Changing or removing it requires the current password; all records are re-encrypted and the vault file is replaced atomically.
- **Delete**: removes the selected account after confirmation.
- **Refresh** (Ctrl+R): forces an immediate recalculation. Otherwise codes are recalculated only when their time step changes; the countdown updates every second.
- **Search box** (Ctrl+F): filters accounts by ID, label, issuer or account name (case-insensitive).
- **Auto-lock**: after 60 seconds without input (or without interaction while the window is inactive), cached codes are cleared, codes are hidden, the clipboard is cleared if it still holds a copied value, and the cached master-password key is discarded. Sensitive actions require **Unlock**; when the vault is password protected, Unlock asks for the master password. Unlocking leaves codes masked until **Reveal codes** is clicked.
- **Startup**: when the vault is password protected, the master password is requested at startup. Cancelling or entering a wrong password leaves the vault locked; click **Unlock** to try again.
- Columns: account ID, decoded service/account label, formatted code, seconds left.

Keyboard shortcuts: `Ctrl+N` add, `Ctrl+C` copy, `Ctrl+H` reveal/hide, `Ctrl+F` search, `Ctrl+Q` QR, `Ctrl+E` export URI, `Ctrl+R` refresh, `Ctrl+O` import JSON, `Ctrl+S` export JSON, `Ctrl+M` import migration, `Ctrl+P` password.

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

### Google Authenticator migration import

`otpauth-migration://offline?data=<Base64 protobuf>` payloads are decoded and validated before the first write. Every entry in the payload must be a TOTP account with SHA1, SHA256 or SHA512 and 6 or 8 digits; HOTP entries, MD5 and other algorithms, missing/invalid secrets or labels reject the whole batch with `$TOTP_STORE_ERR_PARAMETER` (`@extended` 1 malformed URI, 2 malformed Base64/protobuf payload or no entries, 3 unsupported entry, 4 ID space exhausted). The migration format has no period field, so imported accounts use a 30-second period. IDs are derived from each entry label (sanitized to `A-Z a-z 0-9 . _ @ -`); an existing account with the same ID and identical configuration is skipped and counted in `@extended`, while a different account with the same ID gets a `-2`, `-3`... suffix. See `examples\Example_MigrationImport.au3`.

### Master password

The optional master password is an application-level lock on top of DPAPI. A 16-byte random salt and a verifier are stored in the reserved `totp-store:meta` INI section (its colon means it can never collide with an account ID). The password is stretched with PBKDF2-HMAC-SHA256 (210000 iterations, via `bcrypt.dll`) into a 32-byte key used as DPAPI optional entropy for every record. Vaults without the metadata section remain readable and unprotected; setting a password re-encrypts every record atomically. Passwords are 8 to 256 printable characters. The derived key is cached only in process memory per vault path and is discarded by `_TOTP_Store_Lock`, by the GUI auto-lock and on exit.

There is **no password recovery**: if the master password is forgotten, the records cannot be decrypted by the API. There is also no rate limiting in `_TOTP_Store_Unlock` itself beyond the PBKDF2 cost; applications that expose it to untrusted input should add their own throttling.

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
| `$TOTP_STORE_ERR_PASSWORD` | 9 | Master password required or wrong; `@extended` 1 locked/required, 2 wrong password, 3 state mismatch |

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
| `_TOTP_Auth_ImportMigration($sFile, $sURI)` | Import a Google Authenticator migration URI; returns imported IDs array, `@extended` = skipped identical accounts |
| `_TOTP_Store_List($sFile, $sKind = "")` | List account IDs, optionally only `"V"` or `"A"` records |
| `_TOTP_Store_Remove($sFile, $sId)` | Remove an account (caller must authorize) |
| `_TOTP_Store_IsProtected($sFile)` | True when the vault has master-password metadata (`@error` set if metadata is malformed) |
| `_TOTP_Store_Unlock($sFile, $sPassword)` | Verify the master password and cache its key for this process |
| `_TOTP_Store_Lock($sFile)` | Discard the cached master-password key for this process |
| `_TOTP_Store_SetPassword($sFile, $sCurrent, $sNew)` | Set, change (`$sNew` non-empty) or remove (`$sNew` empty) the master password |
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
- **Concurrency and atomicity**: read-modify-write operations on a vault are serialized by a named mutex derived from the SHA-256 of the current user name and normalized vault path, in the `Global\` namespace so processes in different sessions of the same user are serialized too. Every write goes to a temporary copy in the same folder and replaces the original with `MoveFileExW(MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)` only after the whole update succeeds; temp files are deleted on failure.
- **Optional master password**: PBKDF2-HMAC-SHA256 (210000 iterations) derives a 32-byte key from the password and a random 16-byte salt; the key is used as DPAPI optional entropy, so records cannot be decrypted with DPAPI alone. A verifier hash detects a wrong password before any record is touched. Metadata lives in the reserved `totp-store:meta` section. Unprotected vaults remain readable; setting, changing or removing the password re-encrypts all records atomically. The cached key is discarded on lock and exit. There is no recovery for a forgotten password.
- **GUI privacy**: codes are masked by default; copied codes and exported URIs are cleared from the clipboard after 30 seconds only if the clipboard still holds that value; the session auto-locks after 60 seconds of inactivity and clears cached codes and the cached master-password key; the QR preview displays the provisioning URI, which contains the secret. The JSON export is unencrypted and must be protected by the user.

### Limitations to keep in mind

- DPAPI protection is tied to the Windows account and machine: it is not portable and cannot be recovered after an administrative password reset. Plan backups/exports for critical deployments.
- Any process running under the same Windows account can decrypt an unprotected vault. The master password adds a key-derivation barrier, but a process that can inspect the running application or user input while the vault is unlocked can still access the key. DPAPI and the master password protect data at rest, not against malware running as the user.
- A copy of an older vault file can be restored by someone who can write to it (rollback). Protect file permissions and backups accordingly.
- A forgotten master password cannot be recovered through the API; keep a secure backup of the vault or JSON export if needed.
- Google Authenticator migration does not carry the period; imported entries are fixed at 30 seconds.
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
- Global cross-session mutex naming, temp-file cleanup, Google Authenticator migration import (valid entries, deterministic IDs, duplicate skipping and suffixes, HOTP/MD5/missing-type rejection, malformed URI/Base64/protobuf payloads, all-or-nothing behavior).
- Master password set/change/remove, wrong password and locked-vault errors on all read/write paths, protected metadata removal, legacy unprotected vault readability and password re-encryption.

Run all self-tests with `tests\RunSelfTests.au3` or see [USAGE.md](USAGE.md).

## Changelog

See [CHANGELOG.md](CHANGELOG.md) for the complete history. Latest release: 3.0 / 7.0.

## License

MIT License. See [LICENSE](LICENSE).
