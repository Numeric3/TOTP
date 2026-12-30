# TOTP for AutoIt

Time-based one-time passwords (RFC 6238 / RFC 4226) in pure AutoIt: a core UDF, a DPAPI-encrypted persistence layer with a full verifier and authenticator, and a small desktop authenticator GUI.

No external binaries, no add-on libraries: only Windows CryptoAPI (`Advapi32.dll` through `Crypt.au3`) and DPAPI (`crypt32.dll`).

## Files

| File | Version | Role |
|---|---|---|
| `TOTP.au3` | 6.0 | Core UDF: Base32 (RFC 4648), HMAC (RFC 2104), TOTP/HOTP generation and verification, `otpauth://` URI builder and parser |
| `TOTP_Store.au3` | 2.0 | DPAPI-encrypted records: verifier (enrollment, login, anti-replay, lockout, recovery codes) and authenticator (import, account info, code generation) |
| `TOTP_Authenticator.au3` | 2.0 | Desktop authenticator GUI (uses `TOTP_Store.au3`) |

Keep the three files in the same directory: `TOTP_Store.au3` includes `TOTP.au3` by relative path.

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

### Parsing an imported provisioning URI

```autoit
Local $aInfo = _TOTP_ParseProvisioningURI($sURI)
If Not @error Then
    ; $aInfo[0] type      "totp"
    ; $aInfo[1] label     decoded, e.g. "ACME Co:alice@example.com"
    ; $aInfo[2] issuer    issuer parameter or label prefix
    ; $aInfo[3] account   account part of the label
    ; $aInfo[4] secret    normalized Base32 secret
    ; $aInfo[5] digits    6-8
    ; $aInfo[6] period    seconds
    ; $aInfo[7] algorithm "SHA1", "SHA256" or "SHA512"
EndIf
```

The parser percent-decodes the label and every query value, validates the secret, digits, period and algorithm, ignores unknown parameters, and rejects anything that is not a valid `otpauth://totp/` URI.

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

- **Add from URI...**: paste an `otpauth://totp/` provisioning URI (masked input).
- **Copy code**: copies the selected account's current 6-8 digit code.
- **Delete**: removes the selected account after confirmation.
- **Refresh**: forces an immediate refresh; codes otherwise update every second.
- Columns: account ID, decoded service/account label, formatted code, seconds left.

## API reference

### `TOTP.au3`

| Function | Description |
|---|---|
| `_TOTP_Generate($sSecret, $iDigits, $iPeriod, $iUnixTime, $sAlgorithm)` | Generate a TOTP code (RFC 6238) |
| `_TOTP_GenerateSecret($iBytes = 20)` | Generate a cryptographically random Base32 secret |
| `_TOTP_Verify($sSecret, $sCode, $iWindow, $iDigits, $iPeriod, $iUnixTime, $sAlgorithm)` | Verify a code; True and `@extended` = matched step |
| `_TOTP_GetRemainingSeconds($iPeriod = 30, $iUnixTime = Default)` | Seconds left in the current step |
| `_TOTP_CreateProvisioningURI($sSecret, $sAccountName, $sIssuer, ...)` | Build an `otpauth://` URI |
| `_TOTP_ParseProvisioningURI($sURI)` | Parse and validate an `otpauth://` URI |
| `_TOTP_FormatCode($sCode, $iGroup = 3)` | Display formatting only, e.g. `"123 456"` |
| `_TOTP_Equals($sFirst, $sSecond)` | Constant-time string comparison |
| `_TOTP_URIEncode($sText)` / `_TOTP_URIDecode($sText)` | RFC 3986 UTF-8 percent codec |
| `_TOTP_SelfTest()` | Full RFC test suite (returns True on success) |

Supported algorithms: `SHA1`, `SHA256`, `SHA512`. Digits: 6-8. Period: 1-86400 seconds.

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
| `_TOTP_Auth_Import($sFile, $sId, $sURI)` | Import an `otpauth://` URI into an authenticator vault |
| `_TOTP_Auth_GetCode($sFile, $sId)` | Current code; `@extended` = seconds left |
| `_TOTP_Auth_GetInfo($sFile, $sId)` | Public account information (no secret) |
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

### Limitations to keep in mind

- DPAPI protection is tied to the Windows account and machine: it is not portable and cannot be recovered after an administrative password reset. Plan backups/exports for critical deployments.
- Any process running under the same Windows account can decrypt the vault. DPAPI protects data at rest, not against malware running as the user.
- A copy of an older vault file can be restored by someone who can write to it (rollback). Protect file permissions and backups accordingly.
- Use separate vault files for the verifier and the authenticator.
- The system clock must be accurate; the default verification window is ±1 time step.

## Self-tests

Both self-tests return `True` on success:

```autoit
#include "TOTP_Store.au3"

ConsoleWrite("TOTP:  " & _TOTP_SelfTest() & " (error " & @error & ", step " & @extended & ")" & @CRLF)
ConsoleWrite("Store: " & _TOTP_Store_SelfTest() & " (error " & @error & ", step " & @extended & ")" & @CRLF)
```

Coverage:

- RFC 6238 Appendix B vectors for SHA1/SHA256/SHA512, RFC 4226 counter 0, RFC 4231 long-key HMAC vectors, RFC 4648 Base32 encoding.
- URI building, round-trip parsing, percent-encoding/decoding, malformed URIs and parameters, display formatting, constant-time equality.
- Enrollment, confirmation, anti-replay, recovery code consumption/reuse/regeneration, legacy recovery hashes, lockout and exponential back-off, administrative unlock, tampered records, invalid clock overrides, authenticator import/info/listing/removal.

## Changelog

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
