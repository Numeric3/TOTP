# TOTP for AutoIt - Usage Guide

This guide covers the common workflows of `TOTP.au3`, `TOTP_Store.au3` and the
desktop `TOTP_Authenticator.au3`. All files are pure AutoIt and require
AutoIt 3.3.18.0 or later on Windows.

Keep the four UDF files in one folder:

- `TOTP.au3` (core UDF, version 7.0)
- `TOTP_Store.au3` (storage layer, version 3.0; includes `TOTP.au3`)
- `QRC.au3` (QR encoder, version 1.0.0, vendored from Numeric3/QRCode)
- `TOTP_Authenticator.au3` (desktop GUI, version 3.0; includes the others)

## Quick verification

Run the self-tests from the repository root:

```text
"C:\Program Files (x86)\AutoIt3\AutoIt3.exe" tests\RunSelfTests.au3
```

`tests\RunSelfTests.au3` runs `_TOTP_SelfTest()` and
`_TOTP_Store_SelfTest()` and exits with code 0 when both return `True`.
The examples in `examples\` are standalone scripts; run them with `AutoIt3.exe`
from any folder.

## Core UDF: TOTP and HOTP

### Generate a secret

```autoit
#include "TOTP.au3"

; 20 random bytes encoded as 32 Base32 characters (default).
Local $sSecret = _TOTP_GenerateSecret()

; Any byte count from 16 to 64 can be requested.
Local $sShortSecret = _TOTP_GenerateSecret(16)
```

Always create a new secret per account. The generated secret has full entropy;
do not reuse secrets between accounts or services.

### TOTP codes

```autoit
Local $sCode = _TOTP_Generate($sSecret, 6, 30, Default, "SHA1")
Local $iSecondsLeft = _TOTP_GetRemainingSeconds(30)

If _TOTP_Verify($sSecret, $sInputCode, 1, 6, 30, Default, "SHA1") Then
    ; Accepted. @extended is the matched time step.
    Local $iMatchedStep = @extended
EndIf
```

Parameters:

- Digits: 6 to 8. Six digits is the most portable choice.
- Period: 1 to 86400 seconds; 30 seconds is standard.
- Algorithms: `SHA1`, `SHA256`, `SHA512`.
- `$iUnixTime` defaults to `Default` (current UTC time). Pass an explicit
  Unix timestamp for deterministic tests. Explicit timestamps must be
  integers from 0 to `9007199254740991` (`2^53 - 1`) so AutoIt can divide
  them exactly.
- Verification window: number of adjacent time steps accepted around the
  current step. Use 1 for normal clock skew; larger windows increase replay
  exposure.

`_TOTP_Verify` returns `False` with `@error = 0` when the code is simply
wrong or expired. Check `@error` separately from the boolean result.

### HOTP codes

```autoit
; The URI counter is the first counter the user should use.
Local $sHotpURI = _TOTP_CreateHOTPProvisioningURI($sSecret, "alice@example.com", "ACME Co", 0)

Local $sCode = _TOTP_GenerateHOTP($sSecret, $iCounter, 6, "SHA1")
If _TOTP_VerifyHOTP($sSecret, $sInputCode, $iCounter, 1, 6, "SHA1") Then
    ; @extended is the matched counter. Store @extended + 1 to reject replays.
    $iCounter = @extended + 1
EndIf
```

Counters range from 0 to `$TOTP_MAX_COUNTER`
(`9223372036854775807`). Values outside this range or non-integers are
rejected with `$TOTP_ERROR_INVALID_PARAMETER`.

### Provisioning URIs

```autoit
Local $sURI = _TOTP_CreateProvisioningURI($sSecret, "alice@example.com", "ACME Co", 6, 30, "SHA1")

Local $aInfo = _TOTP_ParseProvisioningURI($sURI)
If Not @error Then
    ; [0] type       "totp" or "hotp"
    ; [1] label      decoded, e.g. "ACME Co:alice@example.com"
    ; [2] issuer     issuer parameter or label prefix
    ; [3] account    account part of the label
    ; [4] secret     normalized Base32 secret
    ; [5] digits     6-8
    ; [6] period     seconds for TOTP, 0 for HOTP
    ; [7] algorithm  "SHA1", "SHA256" or "SHA512"
    ; [8] counter    HOTP counter, -1 for TOTP
EndIf
```

The parser percent-decodes labels and query values, validates the secret,
digits, period or counter and algorithm, ignores unknown query parameters,
and accepts both `otpauth://totp/` and `otpauth://hotp/` URIs. A literal `=`
inside a query value is preserved because only the first `=` separates the
parameter name from its value. `_TOTP_FormatCode` formats a code for display
only (for example `123 456`). `_TOTP_Equals` performs a constant-time string
comparison for codes and hashes.

The label must be either `account` or `issuer:account`. Both label parts
must be non-empty, and only one `:` separator is accepted.

### Core error handling

Core functions use the `$TOTP_ERROR_*` constants defined in `TOTP.au3`.
Typical failures include invalid secret (`$TOTP_ERROR_INVALID_SECRET`),
invalid parameter (`$TOTP_ERROR_INVALID_PARAMETER`) and invalid algorithm
(`$TOTP_ERROR_INVALID_ALGORITHM`). Check `@error` and `@extended` after every
call when the input comes from a user or a file.

## Verifier workflow (server side)

The verifier stores enrollment state, anti-replay counters, lockout state and
one-time recovery codes in a dedicated vault file. Use a separate file from
the authenticator vault.

```autoit
#include "TOTP_Store.au3"

Local $sFile = @ScriptDir & "\verifier.ini"

; 1. Enrollment: create a pending account and show the URI as a QR code.
Local $sURI = _TOTP_Verifier_Enroll($sFile, "alice", "ACME Co")

; 2. Confirmation: the user enters the first valid code.
;    Returns 10 one-time recovery codes (12 Base32 chars each, 60 bits).
Local $aRecovery = _TOTP_Verifier_Confirm($sFile, "alice", $sFirstCode)

; 3. Login check for an active account.
If _TOTP_Verifier_Check($sFile, "alice", $sCode) Then
    ; Authenticated.
EndIf

; Rejected code: False with @error = 0.
If Not _TOTP_Verifier_Check($sFile, "alice", $sCode) And @error = 0 Then
    ; Wrong or replayed code; the failure counter was incremented.
EndIf

; 4. Recovery code (single use, shares the lockout counter).
If _TOTP_Verifier_UseRecovery($sFile, "alice", $sRecoveryCode) Then
    ; Authenticated.
EndIf

; 5. Lost recovery codes: regenerate after a valid TOTP code.
Local $aNewCodes = _TOTP_Verifier_RegenerateRecovery($sFile, "alice", $sCode)

; 6. Status and administrative unlock.
Local $aStatus = _TOTP_Verifier_GetStatus($sFile, "alice")
; [0] "pending" / "active"   [1] last accepted step
; [2] failed attempts        [3] locked-until Unix timestamp
; [4] lock seconds left      [5] remaining recovery codes
_TOTP_Verifier_Unlock($sFile, "alice")

; 7. Remove an account after your own authorization checks.
_TOTP_Store_Remove($sFile, "alice")
```

Verifier behavior:

- **Anti-replay**: each time step is accepted at most once. A replayed code is
  rejected without counting as a failed attempt.
- **Lockout**: five failed attempts lock the account for 300 seconds; each new
  threshold doubles the lock duration (capped at 24 hours). The failure counter
  is shared between TOTP codes and recovery codes and resets on success.
- **Recovery codes**: stored as a unique 160-bit salt and a 128-round iterated
  SHA-256 hash. Legacy v1.0 unsalted hashes remain verifiable and are removed
  when consumed.
- **Clock override**: every verifier function accepts an optional `$iNow`
  parameter for tests and deterministic replay. Leave it at `Default` in
  production; non-integer or negative values are rejected with
  `$TOTP_STORE_ERR_PARAMETER`.

## Authenticator vault (client side)

```autoit
#include "TOTP_Store.au3"

Local $sFile = @ScriptDir & "\accounts.ini"

; Import an otpauth://totp/ URI under a short account ID.
If Not _TOTP_Auth_Import($sFile, "github", $sURI) Then
    ; @extended: 1 malformed/unsupported URI, 2 invalid secret/algorithm,
    ;            3 not a TOTP URI (HOTP rejected).
EndIf

; Generate the current code. @extended = seconds left in the step.
Local $sCode = _TOTP_Auth_GetCode($sFile, "github")

; Public account information (no secret).
Local $aInfo = _TOTP_Auth_GetInfo($sFile, "github")
; [0] label  [1] issuer  [2] account  [3] digits  [4] period  [5] algorithm

; Rebuild the canonical provisioning URI (contains the secret).
Local $sExportURI = _TOTP_Auth_ExportURI($sFile, "github")

; Export all accounts as JSON (contains secrets in readable form).
Local $sJSON = _TOTP_Auth_ExportJSON($sFile)

; Import JSON into another vault. Existing IDs are skipped.
Local $aImported = _TOTP_Auth_ImportJSON($sOtherFile, $sJSON)
; UBound($aImported) = added count; @extended = skipped existing count.

; List IDs (optionally only "V" verifier or "A" authenticator records).
Local $aIds = _TOTP_Store_List($sFile, "A")

; Remove one account (caller must authorize).
_TOTP_Store_Remove($sFile, "github")
```

Account IDs are 1 to 64 characters among `A-Z a-z 0-9 . _ @ -`. The
authenticator vault accepts only `otpauth://totp/` URIs; HOTP URIs are
rejected with `$TOTP_STORE_ERR_PARAMETER` and `@extended = 3`. The issuer is
stored explicitly, so an issuer that differs from the label prefix is still
reported by `_TOTP_Auth_GetInfo`. Legacy 6-field records from v2.0 remain
readable and fall back to the label prefix.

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

`_TOTP_Auth_ImportJSON` validates the format version, every ID and every TOTP
URI before writing anything. Malformed files, duplicate IDs in the file and
non-TOTP URIs are rejected. IDs already present in the vault are skipped and
counted in `@extended`. The whole import is committed through one atomic vault
replacement. The export contains account secrets inside the URIs; protect the
file accordingly.

## Google Authenticator migration import

`_TOTP_Auth_ImportMigration($sFile, $sMigrationURI)` accepts a URI of the form
`otpauth-migration://offline?data=<Base64 protobuf>` exported by Google
Authenticator. The Base64 payload is decoded and the protobuf entries are
validated before the first write. The entire batch is then written through a
single atomic vault replacement, so a bad entry never leaves a partial import.

Rules:

- Only TOTP entries with SHA1, SHA256 or SHA512 and 6 or 8 digits are accepted.
- HOTP entries (type 1), MD5, missing or invalid secrets/labels and malformed
  entries reject the whole batch.
- The migration format has no period field; imported accounts use period 30.
- Account IDs are derived deterministically from each entry label by replacing
  characters outside `A-Z a-z 0-9 . _ @ -` with `-`, trimming separators and
  limiting the length to 56 characters.
- Re-importing an identical account (same ID and same secret, digits, period,
  algorithm, label and issuer) skips it and counts it in `@extended`.
- A different account whose derived ID is already used gets a `-2`, `-3`...
  suffix (up to `-9999`).

Failure codes (`@error = $TOTP_STORE_ERR_PARAMETER` unless noted):

| `@extended` | Meaning |
|---|---|
| 1 | Malformed migration URI (missing scheme, host, `offline?`, `data` parameter or invalid percent-encoding) |
| 2 | Malformed Base64 or protobuf payload, unsupported version/batch, or no entries |
| 3 | Unsupported entry (HOTP, MD5/unknown algorithm, invalid digits, secret, name or issuer, missing type) |
| 4 | Could not generate a unique account ID in the `-2`..`-9999` space |
| - | `$TOTP_STORE_ERR_PASSWORD` if the vault is locked or needs the master password; storage/protection/crypto errors are propagated |

On success the function returns a 0-based array of imported IDs (possibly
empty when every entry was skipped) and `@extended` = skipped identical count.
See `examples\Example_MigrationImport.au3` for a runnable fixture.

## Optional master password

Vaults are DPAPI-protected per Windows account. An optional master password
adds an application-level lock that also prevents silent access from another
process running as the same user without the password.

```autoit
; Set a password on an unprotected vault (current password is empty).
If Not _TOTP_Store_SetPassword($sFile, "", "correct horse battery staple") Then
    ; @error / @extended explain the failure.
EndIf

; Check protection state.
Local $bProtected = _TOTP_Store_IsProtected($sFile)

; After SetPassword the derived key is cached for this process.
Local $bUnlocked = True

; Simulate a lock (also done by the GUI auto-lock and at exit).
_TOTP_Store_Lock($sFile)

; Any vault operation now fails with $TOTP_STORE_ERR_PASSWORD, @extended = 1.
_TOTP_Auth_GetInfo($sFile, "github") ; fails while locked

; Unlock with the password. Wrong password returns @error = 9, @extended = 2.
If _TOTP_Store_Unlock($sFile, "correct horse battery staple") Then
    Local $sCode = _TOTP_Auth_GetCode($sFile, "github")
EndIf

; Change the password (requires the current one).
_TOTP_Store_SetPassword($sFile, "correct horse battery staple", "new password 123")

; Remove protection (requires the current password).
_TOTP_Store_SetPassword($sFile, "new password 123", "")
```

Details:

- Password policy: 8 to 256 printable characters; control characters are
  rejected. Invalid new passwords return `$TOTP_STORE_ERR_PARAMETER` with
  `@extended = 2`.
- Key derivation: PBKDF2-HMAC-SHA256 with 210000 iterations and a random
  16-byte salt, implemented through `bcrypt.dll`. The derived 32-byte key is
  used as DPAPI optional entropy for every record.
- Metadata: stored in the reserved INI section `totp-store:meta` with version
  `1`, KDF name, iteration count, salt and a SHA-256 verifier hash. The colon
  in the section name guarantees it can never collide with an account ID.
- Unprotected vaults (no metadata section) remain readable. Setting the
  password re-encrypts every record under the new entropy; changing or
  removing it re-encrypts every record again. All of this happens in a
  temporary copy and is committed atomically.
- The key cache is per process and per normalized vault path. It is cleared
  by `_TOTP_Store_Lock`, by a failed verifier check, and when protection is
  removed.
- Error codes: `$TOTP_STORE_ERR_PASSWORD` with `@extended = 1` (password
  required / vault locked), `2` (wrong password) or `3` (state mismatch, for
  example unlocking an unprotected vault with a non-empty password, or
  changing/removing a password without one). Malformed metadata returns
  `$TOTP_STORE_ERR_STORAGE`.
- There is no password recovery. If the master password is forgotten, the
  records cannot be decrypted through the API; keep a secure backup or JSON
  export.

## Desktop authenticator GUI

Run `TOTP_Authenticator.au3` with AutoIt or compile it. The vault is
`%APPDATA%\TOTP_Authenticator\accounts.ini`. For tests, redirect
`$g_sVaultDir` in a temporary copy of the script; do not modify your real
vault during automated tests.

### Startup and lock

- When the vault has a master password, startup immediately shows an unlock
  prompt. Cancelling or entering a wrong password leaves the window locked
  (empty list); click **Unlock** (or Ctrl+H) to prompt again.
- When no master password is set, startup opens normally.
- After 60 seconds without input (or without interaction while the window is
  inactive), auto-lock clears cached codes, hides codes, clears the clipboard
  if it still holds a copied value, and discards the cached master-password
  key. If the vault is protected, Unlock asks for the password again.
- Codes stay masked after any unlock until **Reveal codes** is clicked.

### Buttons and shortcuts

| Action | Shortcut | Description |
|---|---|---|
| Add from URI... | Ctrl+N | Import one `otpauth://totp/` URI (masked input) |
| Import Migration... | Ctrl+M | Import a Google Authenticator migration URI |
| Copy code | Ctrl+C | Copy the selected code; clipboard clears after 30 s |
| Reveal codes / Hide codes | Ctrl+H | Toggle code masking (Unlock while locked) |
| Show QR | Ctrl+Q | Modal QR preview of the selected account URI |
| Export URI | Ctrl+E | Copy the selected provisioning URI; clears after 30 s |
| Import JSON... | Ctrl+O | Import accounts from a JSON export, skipping existing IDs |
| Export JSON... | Ctrl+S | Export all accounts to JSON (asks for confirmation) |
| Password... | Ctrl+P | Set, change or remove the master password |
| Delete | - | Delete the selected account after confirmation |
| Refresh | Ctrl+R | Force immediate code recalculation |
| Search box | Ctrl+F | Filter by ID, label, issuer or account name |

Codes are recalculated only when their time step changes; the expiry countdown
updates every second. The QR preview displays the provisioning URI, which
contains the secret; close it when done.

### Password dialog

- On an unprotected vault, enter the new password twice and click
  **Set / Change**. The vault becomes protected immediately.
- On a protected vault, enter the current password and the new password twice
  to change it, or click **Remove password** to return to an unprotected
  vault. Removing protection requires the current password.
- Policy and wrong-password errors are shown inside the dialog; the dialog
  stays open so the input can be corrected. Cancel closes it without changes.

### Migration import dialog

Paste the full `otpauth-migration://offline?data=...` URI (masked input) and
press Enter. On success the status bar reports how many accounts were added
and how many identical accounts were already present. On failure an error
dialog explains whether the URI is malformed, the payload is invalid, or an
entry is unsupported (HOTP, MD5, wrong digits or invalid secret/label).

## Storage, concurrency and file layout

- Each record is stored in its own INI section named after the account ID with
  a single `data` key holding a hexadecimal DPAPI blob. The account ID is also
  bound inside the encrypted blob so records cannot be swapped between
  accounts.
- Writes copy the vault to a temporary file in the same folder, modify the
  copy, then replace the original with
  `MoveFileExW(MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)`. Failure
  deletes the temporary copy; the original stays intact.
- Read-modify-write operations are serialized by a named mutex derived from
  the SHA-256 of the current user name and normalized vault path in the
  `Global\` namespace. Processes in different sessions of the same user are
  serialized; unrelated vaults and other users do not block each other.
- Reads do not take the mutex. Because writes are committed by atomic replace,
  readers see either the old or the new complete file, never a partial write.

## Error reference

### `TOTP_Store.au3`

| Constant | Value | Meaning |
|---|---|---|
| `$TOTP_STORE_ERR_PARAMETER` | 1 | Invalid argument; see function-specific `@extended` |
| `$TOTP_STORE_ERR_STORAGE` | 2 | File, metadata or record format problem; I/O failure |
| `$TOTP_STORE_ERR_PROTECTION` | 3 | DPAPI encryption/decryption failure |
| `$TOTP_STORE_ERR_NOT_FOUND` | 4 | Unknown account ID |
| `$TOTP_STORE_ERR_EXISTS` | 5 | Account ID already in use |
| `$TOTP_STORE_ERR_LOCKED` | 6 | Verifier lockout; `@extended` = seconds to wait |
| `$TOTP_STORE_ERR_STATE` | 7 | Wrong account state (pending/active) or clock error |
| `$TOTP_STORE_ERR_CRYPTO` | 8 | Cryptographic failure |
| `$TOTP_STORE_ERR_PASSWORD` | 9 | Master password required/wrong; `@extended`: 1 required or locked, 2 wrong, 3 state mismatch |

Function-specific `@extended` values:

- `_TOTP_Verifier_Enroll` / `_TOTP_Verifier_Confirm`: parameter validation and
  active/pending state errors as documented in `TOTP_Store.au3`.
- `_TOTP_Auth_Import`: 1 malformed URI or unsupported parameters, 2 invalid
  secret or algorithm, 3 not a TOTP URI (HOTP rejected).
- `_TOTP_Auth_ImportJSON`: 1 empty input, 2 malformed JSON/format/version,
  3 invalid or duplicate ID, 4 invalid or non-TOTP URI.
- `_TOTP_Auth_ImportMigration`: 1 malformed migration URI, 2 malformed
  Base64/protobuf payload or no entries, 3 unsupported entry, 4 ID space
  exhausted.
- `_TOTP_Store_SetPassword`: parameter `@extended` 1 invalid argument, 2 new
  password invalid or empty while unprotected; password `@extended` 2 wrong
  current password, 3 state mismatch.

## Security notes

- DPAPI protection is tied to the Windows account and machine. It is not
  portable and cannot be recovered after an administrative password reset.
- The master password is an additional at-rest key-derivation barrier. It does
  not protect a vault while it is unlocked; any process running as the same
  Windows user that can observe the application or user input while unlocked
  may still access the key. Use a dedicated Windows account for servers.
- Any process running under the same Windows account can decrypt an
  unprotected vault. Protect file permissions and backups.
- A copy of an older vault file can be restored by someone who can write to it
  (rollback). Protect file permissions and backups accordingly.
- Exported JSON and QR codes contain secrets in readable form. Protect them
  and delete them when no longer needed.
- Use separate vault files for the verifier and the authenticator.
- The system clock must be accurate; the default verification window is
  +/-1 time step.
- Google Authenticator migration does not carry the period; imported accounts
  use 30 seconds. HOTP accounts are not imported by the authenticator vault.

## Troubleshooting

- **`_TOTP_Store_Unlock` returns `@extended = 2`**: wrong password (an empty
  password on a protected vault is also wrong). Nothing is modified.
- **A protected vault operation returns error 9, extended 1**: the vault is
  locked or its key cache was cleared. Call `_TOTP_Store_Unlock($sFile,
  $sPassword)` in the same process before reading or writing.
- **`_TOTP_Auth_ImportMigration` returns extended 3**: the payload contains at
  least one HOTP, MD5 or otherwise invalid entry. Nothing was imported; export
  those accounts separately or convert them to TOTP outside the vault.
- **`IniReadSection` finds `totp-store:meta`**: that section is the master
  password metadata, not an account. It is intentionally rejected as an
  account ID by the store; do not edit or delete it manually.
- **Self-test fails at a step number**: `@extended` is the failing step
  number as documented in `TOTP_Store.au3`; use it with the coverage list in
  `README.md` and `CHANGELOG.md`.
