<div align="center">
  <img src="AppIcon.png" width="110" alt="KDBX Exporter icon">
  <h1>KDBX Exporter</h1>
  <p>Private, lightweight KeePass database export for macOS.</p>
  <p><a href="https://github.com/sysctrladm/kdbx-exporter/releases/latest">Download</a> · <a href="BUILD-INSTRUCTIONS.md">Build</a> · <a href="SECURITY.md">Security</a></p>
  <p><img alt="macOS 15+" src="https://img.shields.io/badge/macOS-15%2B-2677d9"> <img alt="MIT" src="https://img.shields.io/badge/license-MIT-blue"> <img alt="Version" src="https://img.shields.io/badge/version-1.0.0-blue"></p>
</div>

## Overview

KDBX Exporter is a read-only utility designed to migrate your own encrypted KeePass database to another password manager or preserve decoded data locally. The interface uses SwiftUI; the conversion engine uses the MIT-licensed [keepass-rs](https://github.com/sseemayer/keepass-rs) library, statically linked into the application. No Python runtime, PyInstaller, Homebrew or separate engine executable is distributed in the app.

**Release status:** source candidate; native builds and parity tests must pass before publishing. This project is not independently audited. Support for specific databases and destination applications must be verified with synthetic files and then with an encrypted backup of your own data. Never upload private databases to CI.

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
| Universal CSV | Active entries, standard fields, raw custom fields, OTP, group paths and entry metadata |
| Apple Passwords | Standard login fields and supported TOTP URI |
| Bitwarden | Login CSV, group paths, custom text fields and supported TOTP URI |
| 1Password | CSV intended for manual column mapping |
| Complete archive | Active CSV, all-entry CSV including historical/recycled versions, decoded XML, groups, attachments and manifest |
| JSON | Structured rows, XML and base64 binary content |
| KeePass XML | Decoded XML; referenced KDBX4 binaries are separate in archive/JSON |

Known KeePass OTP fields are normalized to `otpauth://` URIs where possible; original fields are kept. Unknown plugin formats are not interpreted. The complete archive is intended for data preservation, not guaranteed lossless re-import. The engine rejects unknown protected XML fields, unmatched entries or attachment mappings rather than silently exporting incorrect data. Unreferenced attachment bytes may receive generated names. KDBX3 attachment protection variants and nonstandard plugin features require further compatibility testing. Permanently deleted data, hardware secrets and external files cannot be recovered. Keep the original encrypted database.

## Security

All conversion is local. The application has no intentional network requests, analytics or password storage. Exports are **unencrypted** and may contain passwords, OTP seeds, historical data and recovery codes. Output uses exclusive creation and restrictive permissions. Do not open CSVs in spreadsheet software. See [SECURITY.md](SECURITY.md).

## Build and release

The GitHub workflow builds Apple Silicon and Intel DMGs. Rust and Python used by CI run on GitHub's hosted machines only; Python is used solely for packaging and generating synthetic reference-test fixtures. The native executable is tested against all seven formats before packaging. See [BUILD-INSTRUCTIONS.md](BUILD-INSTRUCTIONS.md) for the web-only setup and release process.

## License

Original source is MIT licensed. Rust dependencies have their own licenses; their notices are collected into the application bundle. The reference tests use PyKeePass on CI only; it is not linked or distributed with the native app. See [THIRD-PARTY.md](THIRD-PARTY.md).
