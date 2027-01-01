# Changelog

All notable changes to this project. Version numbers follow the constants
`$TOTP_VERSION`, `$TOTP_STORE_VERSION` and `$TOTP_AUTHENTICATOR_VERSION`.

## 3.0 / 7.0

**`TOTP_Store.au3` 3.0**
- Added atomic vault updates: read-modify-write operations copy the vault to a
  temporary file in the same folder and replace the original with
  `MoveFileExW(MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)` after the
  whole update succeeds. Temporary files are deleted on failure.
- Added `_TOTP_Auth_ImportMigration` for Google Authenticator
  `otpauth-migration://offline?data=...` URIs. Payloads are parsed strictly
  from Base64/protobuf, every entry is validated before the first write, and
  the whole batch is written through one atomic replacement. Only TOTP entries
  with SHA1, SHA256 or SHA512 and 6 or 8 digits are accepted; HOTP, MD5 and
  malformed entries reject the batch. Period is fixed at 30 seconds.
- Migration IDs are deterministic from the entry label, sanitized to the vault
  ID character set. Identical existing accounts are skipped (`@extended`), and
  other collisions get a `-2`, `-3`... suffix.
- Added the optional vault master password: `_TOTP_Store_IsProtected`,
  `_TOTP_Store_Unlock`, `_TOTP_Store_Lock` and `_TOTP_Store_SetPassword`.
  PBKDF2-HMAC-SHA256 (210000 iterations, `bcrypt.dll`) derives a 32-byte key
  from the password and a random 16-byte salt; the key is used as DPAPI
  optional entropy for every record. Salt, iterations and a verifier hash are
  stored in the reserved `totp-store:meta` section. Passwords are 8 to 256
  printable characters.
- Added `$TOTP_STORE_ERR_PASSWORD = 9` with `@extended` 1 (required/locked),
  2 (wrong password) and 3 (state mismatch). All read and write paths check
  the vault lock; protected vaults return the error instead of silently
  failing decryption.
- Existing unprotected vaults remain readable. Setting, changing or removing
  the master password re-encrypts all records atomically and updates the
  in-process key cache.
- `_TOTP_Auth_ImportJSON` now builds the whole batch in a temporary copy and
  commits once; `_TOTP_Auth_Import` and `_TOTP_Store_Remove` use atomic
  replacement.
- Mutex name now uses the `Global\` namespace and includes the current user
  name and normalized vault path, serializing processes across Windows
  sessions of the same user without blocking other vaults or other users.
- Extended self-test (steps 63-115): global mutex naming, temp-file cleanup,
  migration import (fixtures, deterministic IDs, duplicate skipping, suffix
  collision, HOTP/MD5/missing-type rejection, malformed URI/Base64/protobuf,
  all-or-nothing behavior), password set/change/remove, wrong password,
  locked-vault errors on all paths, metadata removal and legacy readability.
- Version constant `$TOTP_STORE_VERSION = "3.0.0"`.

**`TOTP_Authenticator.au3` 3.0**
- Startup now asks for the master password when the vault is password
  protected; cancelling or entering a wrong password leaves the vault locked
  and Unlock retries the prompt.
- Auto-lock now discards the cached master-password key (`_TOTP_Store_Lock`),
  so Unlock requires the password again; the key is also discarded on exit.
- Added the **Password...** dialog (Ctrl+P) to set, change or remove the
  master password. It requires the current password for changes/removal and
  reports policy and wrong-password errors inline.
- Added **Import Migration...** (Ctrl+M) for Google Authenticator migration
  URIs, with clear error messages for malformed payloads and unsupported
  entries.
- Keyboard shortcuts `Ctrl+M` (migration) and `Ctrl+P` (password) added to the
  existing shortcuts.
- Version constant `$TOTP_AUTHENTICATOR_VERSION = "3.0.0"`.

**Documentation, examples and tests**
- Added `USAGE.md`, `CHANGELOG.md`, runnable examples in `examples\` and a
  self-test runner in `tests\RunSelfTests.au3`.
- Updated `README.md` for version 3.0, the master password, migration import,
  atomic writes and the cross-session mutex.

**`TOTP.au3` 7.0** - unchanged in this release.
**`QRC.au3` 1.0.0** - unchanged in this release.

## 2.2 / 7.0

**`TOTP_Store.au3` 2.2**
- Added `_TOTP_Auth_ExportURI`, `_TOTP_Auth_ExportJSON` and
  `_TOTP_Auth_ImportJSON`.
- `_TOTP_Auth_ExportURI` rebuilds the full label, stored issuer (or legacy
  label prefix), secret, digits, period and algorithm.
- JSON import validates the format, IDs and TOTP URIs before writing, skips
  existing IDs and reports them through `@extended`.
- Extended self-test (URI/JSON export and import, skipped IDs, malformed JSON,
  duplicate IDs, HOTP URI rejection).

**`TOTP_Authenticator.au3` 2.2**
- Added QR preview (Show QR) rendered with the vendored `QRC.au3`.
- Added masked codes with Reveal/Hide, search filter and keyboard shortcuts.
- Added clipboard auto-clear after 30 seconds and inactivity auto-lock after
  60 seconds with Unlock.
- Codes are recalculated only when their time step changes; the countdown
  updates every second.
- Added Export URI and JSON import/export; clearer error message for HOTP URIs.
- Version constant `$TOTP_AUTHENTICATOR_VERSION = "2.2.0"`.

**Vendored dependency**
- Added `QRC.au3` 1.0.0 from Numeric3/QRCode for the QR preview (MIT).

**`TOTP.au3` 7.0** - unchanged in this lot.

## 2.1 / 7.0

**`TOTP.au3` 7.0**
- Added `_TOTP_GenerateHOTP`, `_TOTP_VerifyHOTP` and
  `_TOTP_CreateHOTPProvisioningURI`.
- `_TOTP_ParseProvisioningURI` now accepts both `otpauth://totp/` and
  `otpauth://hotp/` URIs and returns a 9-element array with the HOTP counter
  (`[8]`, -1 for TOTP).
- Fixed query values containing `=`: only the first `=` separates name and
  value, so issuers such as `A=B` and padded secrets are preserved.
- Renamed internal helpers to the `__TOTP_` prefix.
- Added `$TOTP_VERSION` and `$TOTP_MAX_COUNTER`; extended self-tests.

**`TOTP_Store.au3` 2.1**
- Authenticator records now store the issuer explicitly; `_TOTP_Auth_GetInfo`
  returns it even when it differs from the label prefix.
- Legacy v2.0 6-field authenticator records remain readable and fall back to
  the label prefix.
- `_TOTP_Auth_Import` rejects HOTP URIs with `$TOTP_STORE_ERR_PARAMETER` and
  `@extended = 3`.
- Added `$TOTP_STORE_VERSION`; extended self-test (issuer persistence, literal
  `=`, HOTP rejection, legacy records).

**`TOTP_Authenticator.au3` 2.1**
- Added `$TOTP_AUTHENTICATOR_VERSION`; uses the issuer-aware store layer.

## 2.0 / 6.0

**`TOTP.au3` 6.0**
- Added `_TOTP_ParseProvisioningURI`, `_TOTP_URIDecode`, `_TOTP_FormatCode`,
  `_TOTP_Equals`.
- `_TOTP_Verify` compares codes in constant time.
- Extended self-test (parser, percent-decoding, formatting, equality).

**`TOTP_Store.au3` 2.0**
- Added `_TOTP_Verifier_GetStatus`, `_TOTP_Verifier_Unlock`,
  `_TOTP_Verifier_RegenerateRecovery`, `_TOTP_Auth_GetInfo`,
  `_TOTP_Store_List`.
- Recovery codes: 12 characters, salted 128-round SHA-256 hashes; legacy v1.0
  hashes remain accepted.
- Mutex now derived from the vault path in the session-local namespace.
- Strict validation of the `$iNow` override; overflow-safe lockout cap.
- `_TOTP_Auth_Import` now uses `_TOTP_ParseProvisioningURI` (percent-decoded
  label, issuer, digits, period, algorithm).
- Fixed `_TOTP_Store_Remove` reporting success for unknown account IDs
  (`IniDelete` returns 1 even when the section is absent).
- Extended self-test (status, unlock, regeneration, legacy hashes, integrity,
  listing, removal).

**`TOTP_Authenticator.au3` 2.0**
- Redesigned layout: account, service/account label, formatted code, expiry.
- Added Copy code, Delete (with confirmation), Refresh, and a status bar with
  transient messages.

## 1.0 / 5.0
- Initial release: RFC 6238 core, DPAPI store, verifier and minimal
  authenticator GUI.
