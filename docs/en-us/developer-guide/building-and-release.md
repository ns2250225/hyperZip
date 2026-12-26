# Build & Release

How to compile HyperZip locally, assemble the portable package, and how the automated GitHub Actions release pipeline works.

---

## 1. Toolchain Prerequisites

- Windows 10 (21H2+) or Windows 11 on `x86_64`
- Rust: `rustup` + `stable-x86_64-pc-windows-msvc`
- Visual Studio C++ Build Tools with the Windows SDK (provides `rc.exe` for icon / manifest embedding)
- The repository ships [`.cargo/config.toml`](../../../.cargo/config.toml), which pins a crates mirror and enables `+crt-static` for the MSVC target — do not override `RUSTFLAGS` unless you intend to drop static CRT linking.

---

## 2. Local Build

```powershell
# Compile check
cargo check --workspace

# Unit + integration + security tests
cargo test --workspace

# Run the desktop GUI in development mode
cargo run -p hyperzip-gui --bin hyperzip

# CLI smoke check
cargo run -p hyperzip-cli -- info

# Build every release artifact
cargo build --release --workspace
```

Release binaries land in `target\release\`:

| Artifact | Crate | Notes |
| :--- | :--- | :--- |
| `hyperzip.exe` | `hyperzip-gui` | `WINDOWS_GUI` subsystem, no console flash |
| `hzip.exe` | `hyperzip-cli` | Console tool, NDJSON progress support |
| `hyperzip_shell.dll` | `hyperzip-shell` | Win11 `IExplorerCommand` COM DLL |
| `hyperzip-sfx-stub.exe` | `hyperzip-sfx-stub` | SFX launcher stub embedded by `hzip sfx` / the GUI when building `.exe` self-extracting packages |

Profiles are defined in the root [Cargo.toml](../../../Cargo.toml): `lto = "fat"`, `codegen-units = 1`, `strip = "symbols"`, `panic = "abort"`. Both the desktop app (`hyperzip-gui`) and the CLI (`hyperzip-cli`) use `mimalloc` as their global allocator.

---

## 3. Packaging a Portable Build Locally

### One-click packaging script (recommended)

Use [`scripts/package-local.ps1`](../../../scripts/package-local.ps1), which mirrors the steps in `.github/workflows/release.yml`:

```powershell
# Build and package the win-x64 portable zip
.\scripts\package-local.ps1

# Run fmt / clippy / test before packaging (matches CI verify job)
.\scripts\package-local.ps1 -Verify

# Also package win-arm64 (requires the aarch64-pc-windows-msvc target)
.\scripts\package-local.ps1 -Arm64
```

Outputs are written to `dist\portable\` and `dist\HyperZip-win-x64.zip` (plus `dist\portable-arm64\` and `dist\HyperZip-win-arm64.zip` when `-Arm64` is passed).

> **Note**: Launch HyperZip via `dist\portable\HyperZip.exe`. Do not double-click `hyperzip-sfx-stub.exe` directly — it is only the empty SFX archive stub and will display `This executable is not a HyperZip SFX archive (missing manifest trailer).`.

### Manual steps

To run the steps manually, build GUI, CLI, and Shell DLL first, then build `hyperzip-sfx-stub` **separately** (building it together with the GUI/CLI unifies `hyperzip-core` features and bloats the stub):

```powershell
cargo build --release -p hyperzip-gui -p hyperzip-cli -p hyperzip-shell
cargo build --release -p hyperzip-sfx-stub
```

Then assemble and compress the portable folder:

```powershell
New-Item -ItemType Directory -Force dist\portable | Out-Null
Copy-Item target\release\hyperzip.exe dist\portable\HyperZip.exe
Copy-Item target\release\hzip.exe dist\portable\hzip.exe
Copy-Item target\release\hyperzip_shell.dll dist\portable\hyperzip_shell.dll
Copy-Item target\release\hyperzip-sfx-stub.exe dist\portable\hyperzip-sfx-stub.exe
Copy-Item LICENSE dist\portable\LICENSE
Copy-Item THIRD_PARTY_NOTICES.md dist\portable\THIRD_PARTY_NOTICES.md
New-Item -ItemType File -Force dist\portable\portable.flag | Out-Null
Compress-Archive -Path dist\portable\* -DestinationPath dist\HyperZip-win-x64.zip -Force
```

The empty `portable.flag` puts the package into portable mode: configuration and the DPAPI vault are written next to the executables instead of `%APPDATA%`.

When creating self-extracting packages, `hzip sfx` and the GUI resolve the stub in this order: explicit `--stub <path>` → `HYPERZIP_SFX_STUB` environment variable → the directory of the running executable (`hyperzip-sfx-stub.exe`). If none is found the command fails with a hint to run `cargo build -p hyperzip-sfx-stub`.

If you only need a single self-contained GUI binary:

```powershell
cargo build --release -p hyperzip-gui --bin hyperzip
New-Item -ItemType Directory -Force -Path dist | Out-Null
Copy-Item -Force target\release\hyperzip.exe dist\HyperZip.exe
```

### MSI & Winget

[`packaging/`](../../../packaging/) contains non-automated templates:

- `hyperzip.wxs` — WiX MSI definition
- `hyperzip.winget.yaml` — Winget singleton manifest

Both need the `PackageVersion`, installer URL, and `InstallerSha256` fields updated by hand for each version; no workflow builds or publishes them yet.

---

## 4. GitHub Actions Pipelines (CI, Release & Fuzz)

The repository has three workflows:

- **CI** (`.github/workflows/ci.yml`): on pushes and pull requests to `main`, runs `cargo fmt --all -- --check`, `cargo check --workspace --tests`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo test --workspace` on `windows-latest`.
- **Release** (`.github/workflows/release.yml`): on `v*` tag pushes or manual dispatch, runs the same format, Clippy, and test gate (`verify` job) before building the portable package and optionally publishing a GitHub Release.
- **Fuzz** (`.github/workflows/fuzz.yml`): runs weekly (Mondays 03:00 UTC) or on manual dispatch using nightly Rust + `cargo-fuzz` to run `fuzz_parsers` (which also drives DMG/LZFSE, VHD/VHDX virtual-disk, diskfs, and Inno crypto/slice parsers through `formats/fuzz_api.rs`).

### Release triggers

| Trigger | Behavior |
| :--- | :--- |
| `push` of a tag matching `v*` | Pass verification, build, then publish a GitHub Release for that tag |
| `workflow_dispatch` with an empty `tag` input | Pass verification, build, and upload the artifact only — no Release |
| `workflow_dispatch` with `tag` filled in | Pass verification, build, then publish a Release named after that tag |

### Release job graph

```text
verify (windows-latest) ──needs──▶ build (windows-latest) ──needs──▶ release (ubuntu-latest)
   Clippy + tests                  artifact: hyperzip                  publishes dist/* as Release assets
```

### `verify` job — Verify (Clippy & Tests)

1. Checks out the commit with `actions/checkout@v6` and installs stable Rust (with the `clippy` component) via `dtolnay/rust-toolchain@stable`.
2. Reuses `target/` via `Swatinem/rust-cache@v2` with cache key `verify`.
3. Runs `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo test --workspace`. Any non-zero exit blocks build and release. Static CRT flags come from the repository's `.cargo/config.toml`.

### `build` job — HyperZip (Portable win-x64)

Runs only after `verify` succeeds:

1. `actions/checkout@v6` — checkout the tagged (or dispatched) commit.
2. `dtolnay/rust-toolchain@stable` — install the stable MSVC toolchain.
3. `Swatinem/rust-cache@v2` with cache key `portable` — reuse `target/` between runs.
4. Build the four release targets (`+crt-static` comes from `.cargo/config.toml`) with optional update public keys injected via environment variables (empty = no built-in pin):
   ```powershell
   cargo build --release -p hyperzip-gui -p hyperzip-cli -p hyperzip-shell -p hyperzip-sfx-stub
   ```
   - `HYPERZIP_UPDATE_ED25519_PUBKEY` ← `secrets.HYPERZIP_UPDATE_ED25519_PUBKEY`
   - `HYPERZIP_UPDATE_SM2_PUBKEY` ← `secrets.HYPERZIP_UPDATE_SM2_PUBKEY`
5. Assemble `dist\portable\` — `HyperZip.exe`, `hzip.exe`, `hyperzip_shell.dll`, `hyperzip-sfx-stub.exe`, `LICENSE`, `THIRD_PARTY_NOTICES.md`, and an empty `portable.flag` — then compress to `dist\HyperZip-win-x64.zip`.
6. **Sign assets & generate update.json**: runs the built `hzip.exe update-manifest` to produce and sign `dist\update.json`:
   - `--version` is the tag without the leading `v`; `--notes` is the matching `## [<version>]` section of `CHANGELOG.md` (falling back to `HyperZip <TAG>` if absent); `--channel stable`
   - `--base-url https://github.com/<repo>/releases/download/<TAG>`
   - `--asset dist/HyperZip-win-x64.zip --asset-kind portable-zip`
   - `--output dist\update.json`
   - Environment: `HYPERZIP_UPDATE_ED25519_SK`, `HYPERZIP_UPDATE_SM2_SK` (at least one signing key is required or the command fails), optional `HYPERZIP_UPDATE_SM2_DIST_ID`
   - A non-zero exit code fails the step immediately.
7. `actions/upload-artifact@v4` — uploads `dist/HyperZip-win-x64.zip` and `dist/update.json` as artifact **`hyperzip`** (`if-no-files-found: error`, so a broken build fails loudly).

### Required Secrets

| Secret | Used for | Required |
| :--- | :--- | :--- |
| `HYPERZIP_UPDATE_ED25519_PUBKEY` | Compile-time pinned Ed25519 update public key (32-byte hex) | Optional (unset = no built-in Ed25519 pin) |
| `HYPERZIP_UPDATE_SM2_PUBKEY` | Compile-time pinned SM2 update public key (SEC1 hex) | Optional |
| `HYPERZIP_UPDATE_ED25519_SK` | Ed25519 signing key for `hzip update-manifest` manifest/asset signatures | Provide with or instead of the SM2 key |
| `HYPERZIP_UPDATE_SM2_SK` | SM2 signing key for `hzip update-manifest` manifest/asset signatures | Provide with or instead of the Ed25519 key |
| `HYPERZIP_UPDATE_SM2_DIST_ID` | Optional SM2 dist_id (default `1234567812345678`) | Optional |

> The generated `update.json` is published as a Release asset, which the client's default manifest URL `https://github.com/ns2250225/hyperZip/releases/latest/download/update.json` reads directly. Public and secret keys must match as a pair or clients will reject the update. With no signing key configured, the step fails by design (consistent with the "reject unsigned manifests" policy).

### `release` job — Publish GitHub Release

Runs only when the run was triggered by a `v*` tag push **or** the `tag` input is non-empty. It requests `contents: write` (the workflow-level permission is read-only).

1. Checkout, then `actions/download-artifact@v4` with `pattern: hyperzip` and `merge-multiple: true` into `dist/`.
2. Extract the matching version section from `CHANGELOG.md` into `RELEASE_NOTES.md`, falling back to `git log -1 --pretty=%B` if no section matches.
3. `softprops/action-gh-release@v2`:
   - `tag_name` / `name`: the `tag` input, falling back to the pushed tag (`github.ref_name`)
   - `body_path: RELEASE_NOTES.md` plus `generate_release_notes: true` (auto-appended commit list)
   - `fail_on_unmatched_files: true` — the run fails if `dist/*` is empty
   - uploads every file in `dist/` as a Release asset

Authentication uses the ephemeral `secrets.GITHUB_TOKEN`; no extra secrets are required for publishing (the update-signing secrets are only used in the `build` job, see the table above).

### What the pipeline intentionally does not do

- **No MSI / Winget publishing.** Those templates are maintained manually.
- **No multi-arch or Store packaging.** The artifact is `win-x64` only.
- **No Authenticode code signing of the release binaries themselves.** `HyperZip-win-x64.zip`, `hzip.exe`, etc. ship unsigned; integrity is provided by the Ed25519/SM2 signatures over `update.json` plus per-asset SHA-256/detached signatures. Authenticode is optional only when creating SFX packages (`hzip sfx --sign-cert` / `--sign-thumbprint`).

---

## 5. Cutting a Release

1. Bump `[workspace.package].version` in the root [Cargo.toml](../../../Cargo.toml) and refresh `Cargo.lock` (`cargo check --workspace`).
2. Update [CHANGELOG.md](../../../CHANGELOG.md) (it also feeds the Release body and the `notes` in `update.json`).
3. Make sure the repository Secrets hold the update signing keys (`HYPERZIP_UPDATE_ED25519_SK` / `HYPERZIP_UPDATE_SM2_SK`, at least one, plus the matching public-key secrets; otherwise the signing step after the build fails).
4. Commit the release changes (`chore: release vX.Y.Z`).
5. Tag and push:
   ```powershell
   git tag vX.Y.Z
   git push origin vX.Y.Z
   ```
6. Watch the **Release** workflow. The published release body is the tag commit message plus GitHub's auto-generated notes — write a descriptive tag commit message if you want readable notes.
7. Verify `HyperZip-win-x64.zip` and `update.json` in the release assets and, if needed, re-run the workflow manually with the `tag` input to publish against an existing tag.
