## KDBX Exporter v1.0.4

KeePassXC-style CSV compatibility update, retaining group-export and security-hardening improvements to KDBX Exporter, a lightweight, offline KeePass database export utility for macOS.

### New in v1.0.4

- KeePassXC Compatible CSV is the default: ten standard columns, UTF-8, quoted fields, LF records and root-inclusive group paths.
- Universal CSV (Extended) retains its original 31-column schema.
- New reference and native regression tests cover group paths, quoting, Unicode and empty output. Destination imports and native builds must still be verified.

### Group export changes

- Empty and nested groups are included in Groups CSV and in the complete archive.
- Bitwarden JSON includes separate active folder records and login-to-folder associations.
- Existing extended CSV headers are unchanged; Bitwarden folder names now escape reserved characters and distinguish duplicate siblings by UUID. Apple Passwords and 1Password CSV do not preserve groups.
- Group counts are shown for group-aware exports.

Notes-only entries become secure notes in Bitwarden JSON. Unmapped OTP values are retained in custom fields. Export staging is private and atomically published without overwrites. UUID indexing and a lightweight group-only traversal reduce unnecessary processing. Release actions are pinned and version checks tightened.

Source update pending successful native CI and destination import testing.

### Features

- Native SwiftUI interface with light and dark mode, file selection and drag-and-drop.
- Statically linked Rust engine using keepass-rs, with corrected protected-field decoding order.
- No bundled Python runtime or additional software required.
- Ten export formats: KeePassXC Compatible CSV, Groups CSV, Bitwarden JSON with folders, Universal CSV, Apple Passwords CSV, Bitwarden CSV, 1Password CSV (manual mapping), Complete ZIP, JSON and KeePass XML.
- Password and optional key-file authentication; supported OTP fields and custom fields.
- Dedicated progress, success and failure screens.
- Separate Apple Silicon and Intel builds; macOS 15 or later.

### Download and installation

Choose the arm64 DMG for Apple Silicon or the x86_64 DMG for Intel. Open the disk image and drag KDBX Exporter into Applications. Verify the download against SHA256SUMS.txt if desired.

### Security and compatibility

All exported data is unencrypted. Keep your original encrypted database, handle exports privately and delete them after migration. Destination import formats may not retain all metadata. Complete archives preserve more information, but are not a guaranteed lossless re-import format. Test with synthetic data first. The application is not independently audited and is ad-hoc signed, not Apple-notarized.

MIT license for original source; third-party dependencies retain their respective licenses.
