<div align="center">
  <img src="AppIcon.png" width="110" alt="KDBX Exporter icon">
  <h1>KDBX Exporter</h1>
  <p>Private, lightweight KeePass database export for macOS.</p>
  <p><a href="https://github.com/sysctrladm/kdbx-exporter/releases/latest">Download</a> · <a href="BUILD-INSTRUCTIONS.md">Build</a> · <a href="SECURITY.md">Security</a></p>
  <p><img alt="macOS 15+" src="https://img.shields.io/badge/macOS-15%2B-2677d9"> <img alt="MIT" src="https://img.shields.io/badge/license-MIT-blue"> <img alt="Version" src="https://img.shields.io/badge/version-1.0.4-blue"></p>
</div>

## Overview

KDBX Exporter is a read-only utility designed to migrate your own encrypted KeePass database to another password manager or preserve decoded data locally. The interface uses SwiftUI; the conversion engine uses the MIT-licensed [keepass-rs](https://github.com/sseemayer/keepass-rs) library, statically linked into the application. No Python runtime, PyInstaller, Homebrew or separate engine executable is distributed in the app.

**Release status:** v1.0.4 is a source-level KeePassXC-style CSV compatibility update, retaining v1.0.2 hardening. The macOS build and encrypted regression suite must pass on both architectures before publishing. This project is not independently audited. Never upload real databases or plaintext exports to CI.

## Download and use

1. Open [Releases](https://github.com/sysctrladm/kdbx-exporter/releases/latest) after a successful release.
2. Select the `arm64` DMG for Apple Silicon or the `x86_64` DMG for Intel. Requires macOS 15 or later.
3. Verify the DMG against `SHA256SUMS.txt` if desired (`shasum -a 256 file.dmg`). Open the disk image and drag the app to Applications.
4. Choose or drop your KDBX file. Provide the original master password and optional key file.
5. Select an export format and destination. The app displays dedicated progress and result screens.

Builds are ad-hoc signed, not Apple-notarized. macOS may block them; only open builds you have reviewed and trust. Do not disable Gatekeeper globally. See [Apple's instructions](https://support.apple.com/guide/mac-help/open-a-mac-app-from-an-unidentified-developer-mh40616/mac).

## Export formats

| Format | Contents |
|---|---|
| KeePassXC Compatible CSV (default) | Ten standard columns, active entries and occupied nested group paths |
| Universal CSV (Extended) | Active entries, standard fields, raw custom fields, OTP, group paths and entry metadata |
| Apple Passwords | Standard login fields and supported TOTP URI |
| Bitwarden JSON (with folders) | Active logins and notes-only items, custom fields, supported TOTP and explicit folder records, including empty and nested groups |
| Bitwarden CSV | Login CSV, occupied group paths, custom text fields and supported TOTP URI |
| Groups CSV | All group names, paths, UUIDs, parent UUIDs and recycle status; no password entries |
| 1Password | CSV intended for manual column mapping |
| Complete archive | Active CSV, all-entry CSV including historical/recycled versions, decoded XML, groups.json, groups.csv, attachments and manifest |
| JSON | Structured rows, full group hierarchy, XML and base64 binary content |
| KeePass XML | Decoded XML; referenced KDBX4 binaries are separate in archive/JSON |

### Preserving groups

Choose **Complete archive** for the full hierarchy (including root, empty and recycled groups), `groups.csv` for a readable inventory and `groups.json` for group metadata. The standalone **Groups CSV** mode produces the same inventory without password entry rows. The `group_path_json` field preserves names containing slashes without ambiguity; UUID and parent UUID identify groups independently of names.

For Bitwarden individual-vault migration, choose **Bitwarden JSON (with folders)** and select Bitwarden (json) in the destination importer. This emits explicit folder IDs and associates active items by group UUID, preserving empty folder records and excluding recycled groups and historical entries. The database root is included as a folder, matching the previous CSV path convention. Bitwarden represents nesting using slash-delimited names. Both Bitwarden formats escape literal `%`, `/`, and `~` as `%25`, `%2F`, and `%7E`; empty segments become `%00`; duplicate sibling names receive a `~` plus their UUID. This changes ambiguous display names deliberately, not the original database. JSON classifies notes-only entries as secure notes; other entries remain logins with custom fields, rather than guessing credit-card or identity schemas. The complete archive retains the original structure. Verify empty-folder import behavior in a test vault before migration; destination behavior is not guaranteed. This format does not carry attachments or complete KeePass metadata. See [Bitwarden custom import format](https://bitwarden.com/help/condition-bitwarden-import/).

KeePassXC Compatible CSV is the recommended first choice when your destination already accepts KeePassXC CSV. It uses Group, Title, Username, Password, URL, Notes, TOTP, Icon, Last Modified and Created in that order, UTF-8, quoted fields, LF line endings and root-inclusive slash-separated paths. Dates use the extracted KDBX timestamp representation (normally UTC ISO 8601). It does not resolve entry references or promise byte-for-byte parity with KeePassXC. Empty groups cannot be represented without fake entries. Literal slashes and duplicate group names can remain ambiguous in CSV. Select the KeePassXC importer in the destination and test with a synthetic vault. Universal CSV (Extended) and Bitwarden CSV retain paths only for entries that exist. Apple Passwords and the existing 1Password CSV do not carry KeePass groups. No fake login records are generated for empty groups.

Known KeePass OTP fields are normalized to `otpauth://` URIs where possible; original fields are kept. Unknown plugin formats are not interpreted. The complete archive is intended for data preservation, not guaranteed lossless re-import. The engine rejects unknown protected XML fields, unmatched entries or attachment mappings rather than silently exporting incorrect data. Unreferenced attachment bytes may receive generated names. KDBX3 attachment protection variants and nonstandard plugin features require further compatibility testing. Permanently deleted data, hardware secrets and external files cannot be recovered. Keep the original encrypted database.

## Security

All conversion is local. The application has no intentional network requests, analytics or password storage. Exports are **unencrypted** and may contain passwords, OTP seeds, historical data and recovery codes. Output is staged in a private (0700) directory with a 0600 file and published atomically without replacing an existing file. Use a trusted local filesystem supporting hard links (e.g. APFS); unsupported destinations fail closed. A forced termination can leave plaintext in a hidden `.kdbx-export-*` staging directory; remove it after confirming no export is running. Do not open CSVs in spreadsheet software. See [SECURITY.md](SECURITY.md).

## Build and release

**Starting a new repository?** Follow [the full browser-only setup guide](BUILD-INSTRUCTIONS.md). It covers hidden files, the GitHub Actions workflow, retrieving `Cargo.lock`, building both DMGs and publishing `v1.0.4`. Copy [RELEASE-NOTES.md](RELEASE-NOTES.md) into the GitHub release description. The source archive retains the protected-field and quick-xml 0.42 fixes. The v1.0.4 lockfile must be generated or updated and verified by a successful manual CI build.

The GitHub workflow builds Apple Silicon and Intel DMGs. Rust and Python used by CI run on GitHub's hosted machines only; Python is used solely for packaging and generating synthetic reference-test fixtures. CI requires the native executable to pass all ten formats before packaging. Actions are pinned to verified release commit SHAs; Rust and Xcode versions still follow runner updates. See [BUILD-INSTRUCTIONS.md](BUILD-INSTRUCTIONS.md) for the web-only setup and release process.

## License

Original source is MIT licensed. Rust dependencies have their own licenses; their notices are collected into the application bundle. The reference tests use PyKeePass on CI only; it is not linked or distributed with the native app. See [THIRD-PARTY.md](THIRD-PARTY.md).
