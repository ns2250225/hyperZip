<div align="center">

<img src="assets/hyperzip.png" alt="HyperZip Logo" width="128" height="128" />

# HyperZip

**High-performance native multi-format archiver for Windows 10/11, written in Rust**

*Single-file portable binary · Zero console flash · Hybrid P/E-core scheduling · 30 archive & image formats*

<p>
  <a href="https://github.com/ns2250225/hyperZip/actions/workflows/release.yml"><img src="https://img.shields.io/github/actions/workflow/status/ns2250225/hyperZip/release.yml?style=flat-square&label=build" alt="Build Status" /></a>
  <img src="https://img.shields.io/badge/Platform-Windows%2010%2F11-0078D6?style=flat-square&logo=windows" alt="Platform" />
  <img src="https://img.shields.io/badge/Language-Rust%202021-DEA584?style=flat-square&logo=rust" alt="Language" />
  <img src="https://img.shields.io/badge/Formats-30%20Supported-2EA44F?style=flat-square" alt="Formats" />
  <img src="https://img.shields.io/badge/License-MITNC--1.1-orange?style=flat-square" alt="License" />
</p>

<p>
  <b>English</b> | <a href="./README.zh-CN.md">简体中文</a>
</p>

</div>

---

## Overview

**HyperZip** is a native Windows archive manager built with Rust (with `.rar` read-only extraction provided by `libunrar`). The GUI, the `hzip` CLI, and the Win11 shell extension share `hyperzip-core`, `hyperzip-win`, the `hyperzip.json` config file, and the DPAPI-encrypted password vault (`vault.dpapi.json`); self-extracting packages are launched by the bundled `hyperzip-sfx-stub.exe`.

| Component | Binary | Description |
| :--- | :--- | :--- |
| **Desktop app** | `HyperZip.exe` | Standalone egui/eframe native GUI, zero WebView dependency, static CRT linking, single-file portable execution |
| **CLI** | `hzip.exe` | Script-friendly command-line tool with NDJSON structured progress output |
| **Win11 Shell Extension** | `hyperzip_shell.dll` | Native `IExplorerCommand` top-level context menu COM DLL that automatically launches the registered `HyperZip.exe` |
| **SFX launcher** | `hyperzip-sfx-stub.exe` | Minimal Win32 GUI stub embedded into `.exe` packages created by `hzip sfx` / the GUI |

---

## Features

- **Hardware-Aware Performance**: Runtime SIMD detection (`AVX2` / `AES-NI` / `PCLMULQDQ`), Windows hybrid P/E-core thread pinning (All / P-cores / E-cores background mode), NTFS `SetEndOfFile` preallocation and sequential-read cache hints; parallel libdeflate ZIP compression streamed straight into the archive, pigz-style multithreaded Deflate for large files, parallel Gzip for `.gz` / `.tar.gz`, adaptive-window LDM for `.zst` / `.tar.zst`, buffered parallel small-file extraction for `.7z` / `.tar.*`, an AVX2-accelerated SM3 path, `mimalloc` allocator, and fat-LTO release builds.
- **30 Formats & Smart Engine**: Full read/write for mainstream archives, zero-temp-file streaming for `.tar.*` (including `.tar.br`), `.lz4`/`.br` single-stream read/write, read-only extraction for `.iso` (UDF ECMA-167 / ISO 9660 / Joliet), `.dmg` (UDIF raw/zlib/bzip2/LZFSE), `.vhd`/`.vhdx` (fixed/dynamic + MBR/GPT), and `.msi`/`.msp`/`.mst`/`.exe` SFX / NSIS / Inno installers (including encrypted installers and external `.bin` slices), with direct filesystem browsing of DMG/VHD/VHDX partitions (FAT/exFAT/NTFS); single-file `.exe` SFX creation with a minimal Win32 GUI stub (`hzip sfx` / EXE pill in the GUI, optional custom icon, version info, and Authenticode signing); Smart Store / Smart Extract, pre-compression smart analysis (duplicate files, Top-N space usage, dictionary/format/ratio recommendations), extension/path mixed compression strategy rules (e.g. `*.log=zstd:ultra`, `*.png=store`, `*.db=lzma2`), TAR hard-link deduplication, and automatic filename encoding detection.
- **Read-Only Mount & Signed Auto-Update**: `hzip mount` / `hzip unmount` / `hzip mounts` and the GUI **Read-only Mount (WinFsp)** dialog expose `.zip` / `.7z` / `.iso` / `.vhd` / `.vhdx` as a read-only drive letter (WinFsp 2.x required; stored data is served zero-copy, compressed entries use a bounded 256 MiB memory cache); Settings offers signed automatic updates (verifies Ed25519 / SM2 signatures over `update.json` and the downloaded asset, replaces the portable executable in place or runs `.msi` installers, and the release pipeline generates the signed manifest via `hzip update-manifest`).
- **Security, Privacy & Recovery**: Default protection against Zip Slip, Zip Bombs, symlink escapes, RTLO/bidi overrides, and double extensions; Mark of the Web (`:Zone.Identifier`) inheritance; Windows Defender / AMSI scanning; privacy packing; Windows Hello vault unlock; encryption strength detection that flags weak legacy ZipCrypto; damaged archive salvage; split-volume direct read (RAR5 / legacy RAR / split ZIP / numbered volumes); parallel hashing (`BLAKE3` / `SHA-256` / `SM3` / `CRC32`) and unified Ed25519 / ECDSA P-256 / SM2 file signing and verification.
- **Shared Workflows**: in-archive add/delete (ZIP / 7z / TAR family) and **in-archive text/config editing with write-back** (built-in editor or an external editor that auto-writes every save back; Office/ODF/CSV/TSV entries can open in the system default app and are re-compressed back into the archive), cross-archive entry drag & drop, extract conflict policies (ask / overwrite / skip / auto-rename), extract-and-delete (removes the archive and every volume), hash & checksum manifest dialog (with history and one-click `<file>.<algo>` export), background task queue (concurrency cap, speed limit, completion toast, auto-shutdown), standard **PAR2 recovery sets** (create / verify / repair with automatic D3D12 GPU acceleration for large workloads, also available from the CLI), automatic background Integrity Health after opening an archive (large archives reuse a fingerprinted scan cache), and archive diff / incremental patch generation.
- **Native Windows Experience**: Multiple archive tabs per window (reorder, middle-click close, detach to a new window, `Ctrl+Tab` / `Ctrl+1..9` / `Ctrl+W`) with single-instance forwarding (files opened from Explorer land in a new tab; `--new-window` forces a fresh window), nested archive browsing (double-click archive-in-archive, up to 8 levels / 2 GiB), virtual scrolling for 1M+ entries, Everything-style live filtering, streaming in-archive full-text search (bounded per-entry reads, cancelable, hit preview), thumbnail **Grid view** (`Ctrl+G`), in-memory preview (`Space` / double-click with code/JSON/Markdown/image/Hex), `CF_HDROP` clipboard paste & copy, virtual drag-out and a custom drop target (drag entries straight onto another archive tab/window), `ITaskbarList3` taskbar progress, and compact no-console quick task windows.
- **Themes & Localization**: 9 preset accent seeds (config-compatible), Mica / Mica Alt / Acrylic window materials, opacity/radius/density tuning, accent color derived from a single `#RRGGBB` seed, `ui_scale` (`75%`–`175%`, `Ctrl +/-/0`), and a `language` config with Simplified Chinese / English / Japanese built in (no external locale packs or runtime imports).

---

## Installation

### Requirements

- Windows 10 (21H2+) or Windows 11, `x86_64`
- No runtime, WebView2, or installer required — the portable build is a single zip
- Optional: read-only mounting requires [WinFsp 2.x](https://winfsp.dev/) (`winfsp-x64.dll`)

### Portable package

1. Download `HyperZip-win-x64.zip` from the [latest release](https://github.com/ns2250225/hyperZip/releases).
2. Extract it anywhere (for example `D:\Tools\HyperZip`).
3. Run `HyperZip.exe` for the GUI, or `hzip.exe` from a terminal.

The extracted folder contains `HyperZip.exe`, `hzip.exe`, `hyperzip_shell.dll`, `hyperzip-sfx-stub.exe`, and `portable.flag` (`hyperzip-sfx-stub.exe` is used by `hzip sfx` / the GUI when creating self-extracting packages).

---

## Usage

### Desktop app

Launch `HyperZip.exe`, then drag archives or folders onto the window. Filter with the search box, preview any entry with `Space` or a double-click, and use the task queue for long-running jobs.

### CLI examples

```powershell
# Inspect hardware acceleration and supported formats
hzip info

# Fast compression on E-cores & Smart Extract
hzip a backup.zip ./src --preset fast --core-mode e-only
hzip x backup.zip -o ./out --smart

# Create a self-extracting package / mount an archive as a read-only drive (the latter needs WinFsp 2.x)
hzip sfx setup.exe .\dist -p "S3cret!"
hzip mount archive.zip -d X
```

See the [`hzip` CLI reference](./docs/en-us/user-guide/cli-guide.md) for every subcommand and flag.

### Explorer context menu

Register or unregister the top-level context menu items (no administrator rights required):

```powershell
.\HyperZip.exe --register-shell
.\HyperZip.exe --unregister-shell
```

### Portable mode

Place an empty `portable.flag` (or `hyperzip.portable` / `hyperzip.json`) beside `HyperZip.exe`, pass `--portable`, or set `HYPERZIP_PORTABLE=1`. Configuration and the password vault are then stored next to the executables instead of `%APPDATA%`.

---

## Building from Source

```powershell
cargo test --workspace
cargo run -p hyperzip-gui --bin hyperzip

# One-click local portable package (mirrors GitHub Actions release.yml)
.\scripts\package-local.ps1
```

Outputs are written to `dist\portable\HyperZip.exe` and `dist\HyperZip-win-x64.zip` (do not double-click `hyperzip-sfx-stub.exe` directly). Toolchain requirements, manual packaging steps, and the release pipeline are documented in [Build & Release](./docs/en-us/developer-guide/building-and-release.md).

---

## Documentation

- [English documentation index](./docs/en-us/README.md)
- [简体中文文档索引](./docs/zh-cn/README.md)

### User guide

| Guide | Audience | Summary |
| :--- | :--- | :--- |
| [**Security & Privacy**](./docs/en-us/user-guide/security-privacy.md) | All users | MotW, RTLO/double-extension blocking, Defender/AMSI, privacy packing, Windows Hello, weak-encryption detection, update/signature verification, in-archive edit temp copies |
| [**Supported Formats & Smart Engine**](./docs/en-us/user-guide/formats.md) | All users | 30 formats (including DMG/VHD/VHDX filesystem browsing, Inno encryption & slices, MSI features/patches), Smart Store/Extract, smart suggestions, read-only mount, encoding detection, split volumes, recovery |
| [**`hzip` CLI Reference**](./docs/en-us/user-guide/cli-guide.md) | CLI users / Ops | All `hzip.exe` subcommands (including `sfx` / `mount` / `update-manifest`), flags, hashing, recovery, vault, scripting |
| [**Benchmark Comparisons**](./docs/en-us/user-guide/benchmarks.md) | All users | Measured comparisons vs 7-Zip 26.00, Bandizip 8.03, official zstd 1.5.7, pigz 2.8, and WinRAR 7.30 |
| [**Themes & Appearance**](./docs/en-us/user-guide/themes.md) | Users | 9 preset accent seeds, Windows native materials, tuning sliders, accent color derivation |

### Developer guide

| Guide | Audience | Summary |
| :--- | :--- | :--- |
| [**System Architecture**](./docs/en-us/developer-guide/architecture.md) | Contributors | Workspace layout, module boundaries, lock-free pipeline, security thresholds, WinFsp read-only mounts, SFX/auto-update signing chain, Explorer coalescing |
| [**Build & Release**](./docs/en-us/developer-guide/building-and-release.md) | Contributors / Maintainers | Local builds, portable packaging (including the SFX stub), MSI/Winget templates, GitHub Actions release workflow (including `update.json` signing) |
| [**UI Translation Guide**](./docs/en-us/developer-guide/i18n-locales.md) | Translators | Built-in languages (`ui/i18n.rs`) and translation conventions |

---

## Benchmarks

> Environment: Windows 11 x64, 12-core hybrid CPU (8P + 4E), `AVX2 + AES-NI + PCLMULQDQ`

| Metric | Result |
| :--- | :--- |
| Standalone GUI binary (`HyperZip.exe`) | **14.88 MB** (static CRT, zero external DLLs, `WINDOWS_GUI` subsystem) |
| CLI (`hzip.exe`) / Shell DLL | **7.84 MB** / **0.38 MB** |
| 4,000 × 4 KB small files → `.tar.zst` streaming | **149 ms** (16.71 MB → 26.15 KB) |
| 32 MB parallel hash throughput (`BLAKE3 + SHA-256 + CRC32`) | **1,502.5 MB/s** |

---

## Contributing

Contributions are welcome. Read [CONTRIBUTING.md](./CONTRIBUTING.md) for the toolchain, test commands, CI/CD pipeline, and commit conventions before opening a pull request.

## Security

Please report vulnerabilities privately instead of opening a public issue — see [SECURITY.md](./SECURITY.md).

## Changelog

Release history is tracked in [CHANGELOG.md](./CHANGELOG.md).

## License

Source-available under the [MIT + No Capture License (MITNC-1.1)](./LICENSE) (`LicenseRef-MITNC-1.1`). Note: this is a source-available license, not an OSI-approved open-source license.

Third-party components bundled with HyperZip (including RARLAB's `libunrar`, used strictly for read-only `.rar` extraction) remain under their respective licenses — see [THIRD_PARTY_NOTICES.md](./THIRD_PARTY_NOTICES.md).
