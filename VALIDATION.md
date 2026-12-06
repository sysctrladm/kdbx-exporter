# Validation and outstanding release work — v1.0.4

Base: supplied `KDBX-Exporter-v1.0.2-Hardening-Source.zip`, not a verified checkout of the current GitHub branch or any intervening v1.0.3. No live repository changes were made. Review differences before replacing newer files.

## Compatibility scope

The new default `KeePassXC Compatible CSV` uses the standard ten-column layout documented in KeePassXC's `tests/TestCsvExporter.cpp` (https://github.com/keepassxreboot/keepassxc/blob/develop/tests/TestCsvExporter.cpp). The existing extracted group path, title, username, password, URL, notes, normalized TOTP, icon and timestamps are mapped to those columns. It writes UTF-8 without BOM, quoted fields and LF record terminators. The old Universal CSV schema is unchanged. No third-party exporter implementation is copied. This is a schema-compatible export candidate, not a byte-for-byte clone of KeePassXC; upstream source and actual destination behavior were not fully verified. Entry references, unusual OTP formats, literal slashes, duplicate group names and date handling may differ. CSV contains occupied group paths, not empty groups; use group inventory or full archive for those.

## Checks

Locally passed: four Python synthetic reference tests (including exact CSV header, nested occupied groups, Unicode, comma/quote/newline round trip, TOTP, timestamps, exclusion of recycled records and header-only empty database), Python syntax compilation, Swift parse-only validation, workflow YAML parsing and version consistency. The Rust CSV regression test and encrypted fixture parity test are included in CI, but were not run here: no Rust toolchain or macOS SDK. Actual destination imports remain untested. Both macOS architecture builds and a synthetic import in the intended password manager must pass before release.

## Release

No Cargo.lock is supplied: preserve the repository's existing lockfile if available, run the workflow manually, compare the generated lockfiles for both architectures, commit the updated one and rerun. Tag only the tested commit. See BUILD-INSTRUCTIONS.md. Do not overwrite existing releases or reuse published tags.

## Remaining hardening

Pin a Rust/Xcode version after confirming CI compatibility, run `cargo audit` on the prepared project and lockfile before release, consider independent audit and Apple Developer ID/notarization. Encrypted output and credit-card/identity type mapping are not implemented; no custom cryptography or guessing sensitive field schemas has been added. The exporter still decrypts twice to obtain validated model and original XML; complete memory wiping is not guaranteed. Hard-link publishing requires a trusted compatible filesystem; crash leftovers are possible. Real Bitwarden import behavior (including case sensitivity and empty folders) requires testing. Exports remain plaintext.
