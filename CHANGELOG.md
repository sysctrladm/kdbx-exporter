# Changelog

## 1.0.4 — KeePassXC-style CSV compatibility (native CI pending)

- Default KeePassXC Compatible CSV: canonical ten-column layout with occupied group paths.
- Retain the extended CSV and all existing formats and security hardening.
- Add reference, Rust and encrypted fixture parity tests; update release instructions.
- Based on the supplied v1.0.2 archive, not a verified v1.0.3 checkout.

## 1.0.2 — hardening (source candidate; native CI pending)

- Escape ambiguous Bitwarden folder names and disambiguate duplicate siblings by UUID.
- Map notes-only entries to secure notes in Bitwarden JSON; retain unmapped raw OTP fields.
- Stage and atomically publish output without overwriting files; clean up on normal errors.
- Index entries by UUID, avoid full group-tree metadata clones and skip entry hydration for Groups CSV.
- Wipe extracted rows and attachments on drop; provide safe error categories.
- Derive release version from Cargo.toml, verify tag and lockfile, pin action SHAs and enable PR builds.
- Add synthetic and native regression cases; actual macOS builds and destination imports remain unverified.

## 1.0.1 — group-export fix (pending CI validation)

- Export every group independently of login entries via Groups CSV and Complete ZIP groups.csv.
- Add Bitwarden JSON with explicit folder IDs and active login-to-folder associations.
- Preserve empty and nested groups; retain root and recycled groups in the full inventory.
- Show group counts on the result screen and clarify destination limitations.
- Add regression cases for empty folders, duplicate names under different parents, nesting and groups-only databases.
- Existing CSV layouts remain unchanged; no fake login entries.

## 1.0.0 — initial native release

- Native SwiftUI interface, file chooser, drag-and-drop and optional key file.
- Dedicated progress, success and failure screens; no redundant toolbar open button.
- Original blue lock and download icon.
- Replace Python runtime with statically linked Rust keepass-rs engine.
- Seven export modes and synthetic parity tests against the previous engine.
- Separate compressed ARM64 and x86_64 DMGs and automated release checksums.
- Bundle identifier `sysctrladm.kdbx.exporter`.

- Fix protected-field decryption order, including password history and protected OTP fields.
- Adapt the patch to the quick-xml 0.42 string API.
- Extend encrypted synthetic regression tests and safe diagnostic reporting.

Manual CI build #4 passed on both architectures. Commit the tested dependency lockfile and verify the locked build and local application before publishing.
