# Validation and outstanding release work

Base: uploaded v1.0.1 native source archive, not a fresh checkout of GitHub. Network access to the repository and Cargo registry was unavailable in the editing environment. No live repository changes were made.

Locally passed: three Python synthetic reference tests (including nested/empty groups, ambiguous names and a secure note), Python syntax compilation, Swift parse-only validation, workflow YAML parsing and version consistency. Rust regression tests and encrypted fixture parity were added but cannot run here (no Rust toolchain or macOS SDK). Actual destination imports are untested. Do not label the release production-ready until both CI builds and synthetic imports pass.

No Cargo.lock is supplied: preserve the repository's existing lockfile, run the workflow manually, compare the generated lockfiles for both architectures, commit the updated one and rerun. Tag only the tested commit. See BUILD-INSTRUCTIONS.md.

Remaining hardening: pin a Rust/Xcode version after confirming CI compatibility, run `cargo audit` on the prepared project and lockfile before release, consider independent audit and Apple Developer ID/notarization. Encrypted output and credit-card/identity type mapping are not implemented; no custom cryptography or guessing sensitive field schemas has been added. The exporter still decrypts twice to obtain validated model and original XML; complete memory wiping is not guaranteed. Hard-link publishing requires a trusted compatible filesystem; crash leftovers are possible. Real Bitwarden import behavior (including case sensitivity and empty folders) requires testing.
