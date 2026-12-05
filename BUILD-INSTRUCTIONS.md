# Build and release v1.0.0 — GitHub browser workflow

## 1. Preserve your previous repository

Recommended: rename it to `kdbx-exporter-legacy` in Settings → General rather than deleting it immediately. Download any releases you want to retain. This keeps a known-working fallback, issues and history. Delete later only if you are certain. Never upload real KDBX files, passwords, key files or exported files.

## 2. Create the new repository

Create `sysctrladm/kdbx-exporter` with a README on https://github.com/new. Public repositories normally have free standard hosted Actions runners; private repositories are subject to usage limits. Extract the ZIP. Upload all visible root files (not the enclosing folder or the ZIP), replacing the README. In Finder use Command+Shift+. to show hidden files. Create `.gitignore` and `.github/workflows/build-macos.yml` using GitHub's Add file → Create new file and paste each file's exact contents. Do not put the workflow at the root. A separate workflow file is supplied for convenient copy/paste.

## 3. First manual build and Cargo.lock

Open Actions → Build and release macOS DMG → Run workflow → main. The first build generates Cargo.lock because the preparation environment had no Rust toolchain or crates access. Both runner jobs must pass; logs show actual compressed sizes. Download the `KDBX-Exporter-arm64` artifact, extract it, rename `Cargo-arm64.lock` to `Cargo.lock` and upload that file to the repository root. If any build fails, do not publish. Read the first fatal error in the logs. A committed lockfile is required for tagged builds so the dependency graph is identical for the two architectures. Run the workflow again on main once the lockfile is committed.

Test a synthetic database on your Mac (including success/failure screens and icon). Inspect the dependency license notices and dependency tree. Compare output to your current working exporter before trusting the Rust version with real data. This is not a security audit. If your data uses KDBX3, unusual protected fields, plugins, or other edge cases, run dedicated synthetic tests for those features before release.

## 4. Release v1.0.0

After both manual builds pass and you test the app, open https://github.com/sysctrladm/kdbx-exporter/releases/new. Choose or create tag `v1.0.0`, target `main`, title `KDBX Exporter v1.0.0`. Add release notes. Publish; if creating the tag does not start the workflow, open Actions and manually select the `v1.0.0` tag in the Run workflow branch/tag selector. The release job uploads DMGs only after both builds pass and their lockfiles match. If you want to avoid a visible empty release, create the tag first via the Tags page (if available) or use a draft release and publish it after assets appear. Do not overwrite already published binaries under an existing tag; use a new patch version for fixes.

Expected assets:
- KDBX-Exporter-1.0.0-arm64.dmg
- KDBX-Exporter-1.0.0-x86_64.dmg
- SHA256SUMS.txt
- dependencies-arm64.txt, dependencies-x86_64.txt
- Cargo-arm64.lock, Cargo-x86_64.lock

Permanent download page: https://github.com/sysctrladm/kdbx-exporter/releases/latest

Future release tags: `v1.0.1`, `v1.1.0`, etc. Update README, CHANGELOG and Cargo.toml as appropriate; refresh and commit Cargo.lock when dependencies change. Tag builds use the tag as CFBundleShortVersionString and CFBundleVersion.

## Local build (optional, not required on your Mac)

On a macOS build host only, install Rust and Xcode, generate/commit Cargo.lock, install PyKeePass 4.2.0 in a virtual environment, run `cargo test --locked --lib`, then `python build_macos.py arm64 1.0.0` (or x86_64 on Intel). None of these tools are needed to run the resulting app.
