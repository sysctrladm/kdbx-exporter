# KDBX Exporter v1.0.2 — repository, build and release guide

Everything below can be done in the GitHub website and Finder. No development tools are required on your Mac. The ZIP contains source code, not compiled DMGs.

## 1. Keep a backup

The existing repository is https://github.com/sysctrladm/kdbx-exporter. Back up its source, prior release artifacts and dependency lockfile before updating. The public repository listing may differ from the uploaded native source. This archive is based on the supplied native v1.0.1 source, not a verified checkout of the current GitHub branch. Upload the new source on a branch or commit after reviewing the differences. Keep the old Python files if you want them for reference, but review older workflows to avoid conflicting builds.

The v1.0.2 source must pass new CI tests; do not publish using previous build results.

If starting over, consider renaming the old repository to `kdbx-exporter-legacy` in Settings → General instead of deleting it, so you retain working artifacts and history. Never upload real databases, key files or plaintext exports.

## 2. Create a new repository (skip if you are keeping the current one)

1. Open https://github.com/new and select your owner account.
2. Name the repository `kdbx-exporter`. Description: `Lightweight, native and offline KeePass database exporter for macOS.`
3. Select Public (or Private if preferred). Initialize with a README to create the main branch. Do not select a separate license or gitignore template; the project supplies these files.
4. Extract the source ZIP. In GitHub, use Add file → Upload files. Upload all visible files from inside the extracted project folder, including README.md and LICENSE. Do not upload the enclosing folder or the ZIP itself.
5. In Finder use Command+Shift+. to show hidden files. On GitHub use Add file → Create new file. Name it `.gitignore` and paste the contents of the supplied hidden file, then commit.
6. Create another file named `.github/workflows/build-macos.yml` (including the full directory path). Paste the contents of the supplied file at that exact path and commit. Do not place it in the repository root. GitHub creates intermediate folders automatically.
7. The package version changed to 1.0.2. Generate a fresh lockfile on the first manual build if none exists. If retaining the previous lockfile, update its local package version using `cargo fetch` (without `--locked` on the preparation run only) after preparing the patched crate, then verify the locked build.

If using a different owner or repository name, adjust links in README and this guide; the workflow obtains its repository from GitHub automatically. The app bundle identifier remains `sysctrladm.kdbx.exporter`.

## 3. Manual build and dependency lockfile (required before release)

Open Actions → Build and release macOS DMG → Run workflow → select `main` → Run workflow. For the original repo: https://github.com/sysctrladm/kdbx-exporter/actions/workflows/build-macos.yml

The workflow downloads keepass-rs 0.18.5 and applies `prepare_keepass.py`, then resolves dependencies, runs Rust unit tests, compiles SwiftUI and Rust, signs the app, runs encrypted synthetic parity checks for the export formats, and packages the DMGs. Both architecture jobs must be green. A layered icon warning alone is nonfatal: the original blue ICNS is the fallback. Read the first fatal error if any build fails; do not disable the tests.

If `Cargo.lock` was missing or from an older version:

1. Open the successful new v1.0.2 manual run.
2. At the bottom, under Artifacts, download `KDBX-Exporter-arm64` and extract the ZIP.
3. Find `Cargo-arm64.lock`, rename it exactly `Cargo.lock` (capital C; no `.txt` extension).
4. Upload it to the repository root beside `Cargo.toml` and commit with `Add tested Cargo.lock for v1.0.2`.
5. Run the workflow on `main` again; both jobs must pass using the committed lockfile. If possible, confirm the lockfiles from both artifacts are identical.

Cargo.lock is not included in the supplied archive. Obtain the updated lockfile from the successful v1.0.2 CI artifact. Tagged builds refuse to proceed without a committed lockfile. Keep it in version control and do not add it to .gitignore.

## 4. Test the application before publishing

Download both artifacts from the successful locked build. Extract the artifact ZIPs, then open the appropriate DMG for your Mac. Test using a synthetic database (correct and wrong password, optional key file, nine formats, custom protected fields, OTP, history, attachments and result screens). Keep the original encrypted data. The CI fixtures do not establish universal compatibility or constitute a security audit. If you depend on unusual KDBX3 features or plugin fields, validate those on synthetic files too. Check the original blue icon and dark/light appearance. Builds are ad-hoc signed, not notarized. Do not disable Gatekeeper globally.

## 5. Publish v1.0.2 (automatic DMG upload)

Use this route for a normal editable GitHub release. If immutable releases are enabled, the workflow cannot add assets to an already published immutable release; see the note below.

1. Confirm `main` contains the correct final source and the tested `Cargo.lock`; the latest main build should be green.
2. Open https://github.com/sysctrladm/kdbx-exporter/releases/new (or your new repository's Releases → Draft a new release).
3. Select Choose a tag, type `v1.0.2`, then select Create new tag: v1.0.2 on publish. Target: `main`. If the correct tag already exists, select it instead and confirm it points at the tested commit.
4. Release title: `KDBX Exporter v1.0.2`. Paste the contents of RELEASE-NOTES.md into the description.
5. Leave the attachment area empty: the existing tagged workflow will rebuild and upload the assets. Do not upload the source ZIP as the installer. Leave pre-release unchecked and choose Set as the latest release if shown.
6. Click Publish release. This creates the tag if new and starts the workflow for `v1.0.2`. The release may be temporarily visible without binaries.
7. Open Actions and select the tag-triggered run. Both build jobs and the release job must pass. If no run starts, open the workflow, choose Run workflow, select tag `v1.0.2` (not main), and run it. Do not start a second run if the first is already active.
8. Refresh Releases and confirm both DMGs and SHA256SUMS.txt are present. If the run fails, do not advertise the release as ready. Review the failed step. Do not re-upload binaries over an existing public version; use a new patch version for fixes after publication.

Immutable releases: with that setting enabled, prepare a draft and attach both tested DMGs, checksum file and dependency notices before publishing, rather than relying on uploads to an already immutable release. The supplied tag workflow assumes it can upload assets to an editable release; if you need fully automated immutable releases, adjust the release job to create a draft and publish only once all assets are attached. Do not run competing manual and automatic asset uploads.

Expected automated release assets:

- `KDBX-Exporter-1.0.2-arm64.dmg` (Apple Silicon)
- `KDBX-Exporter-1.0.2-x86_64.dmg` (Intel)
- `SHA256SUMS.txt`
- `dependencies-arm64.txt`, `dependencies-x86_64.txt`
- `Cargo-arm64.lock`, `Cargo-x86_64.lock`
- GitHub-generated Source code (zip) and Source code (tar.gz)

Official download page: https://github.com/sysctrladm/kdbx-exporter/releases/latest

The public download page should contain the DMGs, not the CI artifact ZIPs. The workflow computes SHA-256 for each DMG and requires both lockfiles to match before publishing assets.

## 6. Future releases

Update version references in Cargo.toml, version.py, README, CHANGELOG and and update the lockfile when necessary. Keep the same bundle identifier. Run and test a manual build, commit the lockfile, then create a new matching version tag (e.g. v1.0.2). Never move a published tag or replace its binaries silently.

## Optional local development

On a macOS development host, install Rust and Xcode, then run `python prepare_keepass.py` before any Cargo command. Run `cargo fetch` if the existing lockfile needs updating, or generate it if missing; install PyKeePass 4.2.0 in an isolated Python environment for synthetic CI-style tests, run `cargo test --locked --lib`, and then `python build_macos.py arm64 1.0.2` (or `x86_64` on Intel). Run in a clean checkout to avoid stale staging files. None of these tools are required by the built application.
