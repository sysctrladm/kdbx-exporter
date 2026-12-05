# Changelog

## 1.0.0 — initial native release candidate

- Native SwiftUI interface, file chooser, drag-and-drop and optional key file.
- Dedicated progress, success and failure screens; no redundant toolbar open button.
- Original blue lock and download icon.
- Replace Python runtime with statically linked Rust keepass-rs engine.
- Seven export modes and synthetic parity tests against the previous engine.
- Separate compressed ARM64 and x86_64 DMGs and automated release checksums.
- Bundle identifier `sysctrladm.kdbx.exporter`.

Native compilation, parity tests, compatibility and actual sizes must be verified before release.
