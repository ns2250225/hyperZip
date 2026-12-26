# Supported Formats & Smart Engine

Overview of the 30 archive and image formats supported by **HyperZip**, smart compression/extraction strategies, encoding detection, multi-volume reading, recovery records, read-only mounting, and disk-image filesystem browsing.

---

## 1. Supported Formats (30 Total)

| Category | Extensions | Capabilities |
| :--- | :--- | :--- |
| **ZIP container (R/W)** | `.zip` | Store / Deflate / Zstd / BZip2; unencrypted archives are written through a streaming writer (no per-entry temp ZIPs); files ≤ 16 MiB use parallel **libdeflate** batches overlapped with archive writes; files ≥ 16 MiB support **pigz-style multithreaded Deflate** (4 MiB chunks + 32 KiB dictionary carry-over producing one standard Deflate stream) and chunked parallel Zstd (enabled by default, disable with `--no-zip-parallel`); `memmap2` + Rayon parallel extraction with mmap read-ahead, single-write handling for entries < 64 KiB, disk preallocation, and byte-level live progress; AES-256, archive comments, and in-archive add/delete (rebuilds a temporary archive, then atomically replaces the original) |
| **7z container (R/W)** | `.7z` | Native multithreaded LZMA2 (bundled LZMA SDK 26.00, supports prompt cancellation mid-compression and byte-level solid-block progress) / LZMA / BZip2 / PPMd / Zstd; pre-creates directories on extract with buffered parallel batch writes for files ≤ 1 MiB; AES-256, header encryption, and in-archive add/delete (extracts to temp, rebuilds, then atomically replaces the original) |
| **Streaming compound (R/W)** | `.tar`, `.tar.zst`/`.tzst`, `.tar.gz`/`.tgz`, `.tar.xz`/`.txz`, `.tar.bz2`/`.tbz2`, `.tar.br`/`.tbr`, `.tar.lz4`/`.tlz4` | Direct pipeline streaming with **zero intermediate `.tar` temp files**; `.tar.gz` uses **pigz-style multithreaded Gzip** (adaptive 128 KiB–1 MiB chunks + 32 KiB dictionary carry-over, one standard Gzip member; preset levels `fast`=3 / `balanced`=6 / `ultra`=9); `.tar.zst` enables Zstd long-distance matching (LDM) in `fast` / `balanced` / `ultra` presets (no custom level, input > 2 MiB) with a window sized to the input (up to 128 MiB); optional **Zstd custom dictionary** (`--zstd-dict`, or the GUI Advanced checkbox): automatically selects and samples compressible small files (≤ 2 MiB total, at most 32 KiB head per file, skipping high-entropy media/archives), trains a dictionary with ZDICT, and embeds it at the stream head as a standard Zstd skippable frame (`0x184D2A5C`, payload tagged `HZIPDICT`), recognized automatically on extract/browse/verify; dictionary mode is preserved when modifying the archive (add/delete/rename); buffered parallel batch writes for files ≤ 1 MiB on extract |
| **Single-stream (R/W)** | `.gz`, `.zst`, `.xz`, `.bz2`, `.lz4`, `.br` | High-speed streaming compression/decompression (including LZ4 Frame & Brotli); `.gz` uses the parallel Gzip writer above; `.zst` enables adaptive-window LDM in `fast` / `balanced` / `ultra` presets (no custom level, input > 2 MiB) |
| **ZIP containers (read by ext/magic)** | `.apk`, `.jar`, `.war`, `.epub`, `.docx`, `.xlsx`, `.pptx`, `.vsix`, `.whl`, `.nupkg`, `.xpi`, `.odt`, `.ods`, `.odp`, `.cbz`, `.crx`, `.xap`, `.kmz`, `.ipa` | Handled as ZIP (including `.z00`–`.z99` splits) without hijacking system file associations |
| **Read-only archives & installers** | `.rar`/`.cbr` (RAR5 encrypted/solid/`.partN.rar`/`.r00`–`.r99` multi-volume), `.cab`, `.lzh`/`.lha`, `.ar`/`.a`/`.lib`, `.deb`, `.cpio`, `.rpm`, `.msi`/`.msp`/`.mst`/`.cfb` (MSI `File`/`Directory`/`Component` exact install tree, embedded/external CABs; generic CFB fallback), `.exe` (7z/RAR/ZIP SFX, **NSIS / Inno Setup per-file directory tree reconstruction**) | Browse, extract, verify, and preview; MSI supports Feature include/exclude filtering (`MsiFeatureFilter`, expands parent/child features with warnings), pure-Rust `.msp` patch inspection/unpack, and applies `.mst`/`.msp` via `MsiDatabaseApplyTransformW` on a temporary copy (core API only, not yet exposed in the CLI/GUI); Inno Setup installers support 6.4+ password encryption (PBKDF2-HMAC-SHA256 derivation + XChaCha20, password processed as UTF-16LE) and legacy RC4 (SHA-1/MD5 salt), plus merging external `.bin` slices (slice magics `idska16`/`idska32`/`idskb32`) |
| **Read-only images** | `.iso` (**UDF ECMA-167** + ISO 9660 + Joliet), `.wim`/`.esd`/`.swm`, `.dmg`, `.vhd`, `.vhdx` | Prefers UDF for Win10/11 & >4GB ISOs; `.dmg` is parsed as UDIF (`koly` trailer, XML plist `blkx`, raw/zlib/bzip2/LZFSE with pure-Rust LZFSE/LZVN decoding); `.vhd` (fixed/dynamic) and `.vhdx` parse MBR/GPT partition tables; DMG/VHD/VHDX partitions can be browsed directly as FAT12/16/32, exFAT, or NTFS filesystems (method `container-FS`), falling back to raw sector/partition views when filesystem parsing fails; browse, extract, and preview |

> Extension aliases are recognized as well: `.gzip`, `.zstd`, `.bzip2`, `.brotli`, `.tbz`, `.tar.zstd`; `.r00`–`.r99` and `.z00`–`.z99` are handled as RAR / ZIP volume suffixes.

---

## 2. Smart Compression & Extraction

### 2.1 Smart Store (Skip Already-Compressed Data)

Three checks decide whether an input should be `Store`d instead of wastefully recompressed:

1. **Extension list**: common images, audio/video, archives, and pre-compressed documents/fonts (e.g. `.jpg`, `.png`, `.mp4`, `.zip`, `.pdf`, `.docx`, `.woff2`).
2. **Magic-byte headers**: JPEG, PNG, GIF, WebP, ZIP, 7z, GZ, ZSTD, XZ, BZ2, RAR, LZ4, MKV/WebM, MP4/MOV, FLAC, OGG, MP3 (ID3), WOFF2.
3. **Shannon entropy**: samples the first 4 KiB; when the sample is `>= 1024` bytes and entropy is `> 7.88 bits/byte`, the entry is stored directly.

### 2.2 Solid Type-Cluster Sorting

When creating solid `.7z` archives, inputs are grouped by type to maximize LZMA2 dictionary reuse:

1. Source code (`.rs`, `.c`, `.cpp`, `.py`, `.js`, `.ts`, ...)
2. Markup, config, and text (`.txt`, `.md`, `.json`, `.toml`, `.yaml`, `.xml`, `.log`, ...)
3. Executables and native binaries (`.exe`, `.dll`, `.lib`, `.obj`, `.wasm`, ...)
4. Uncompressed assets and databases (`.bmp`, `.wav`, `.dds`, `.sqlite`, ...)
5. Generic / unknown files
6. Already-compressed media and archives (always placed at the end of the solid stream)

The full sort order is: **directories first → cluster group → extension → base filename (without directory) → full archive path**. Sorting by base filename brings same-series files in different subfolders (e.g. `chunk.001`, `chunk.002`) next to each other for better solid-dictionary matches.

### 2.3 Mixed Compression Strategy Rules (Per-Extension / Per-Path Codecs)
More controllable than a single Smart Store switch: matched files can be routed to their own codec, level/preset, and dictionary, so one archive can mix compression methods — e.g. logs as `zstd ultra`, images as `store`, databases as `lzma2`.

**Rule syntax** (repeatable `--rule` on the CLI; one rule per line in the GUI dialog's "Mixed compression rules" box):

```text
*.log = zstd:ultra      # `*.log -> zstd ultra` works too
*.png = store
*.db  = lzma2:9         # explicit level; presets (zstd:ultra) and dict=64 are supported too
**/cache/** = store     # path glob; ** spans any number of directories
*.tmp = auto            # hand back to the archive-wide policy (including Smart Store)
```

- **Codecs**: `auto` / `store` / `deflate` / `zstd` / `lzma2` / `lzma` / `bzip2` / `ppmd` (case-insensitive; aliases such as `copy`, `zst`, `xz`, `bz2` are accepted).
- **Level / preset**: append a numeric level (`zstd:19`), a preset (`fast` / `balanced` / `ultra` / `custom`), and/or `dict=<MiB>` for the LZMA2/LZMA dictionary size.
- **Matching**: case-insensitive. A pattern without `/` (like `*.log`) matches the file name and therefore applies at any depth; a pattern with `/` matches the archive-relative path with `*`, `?`, and `**` across directories; a trailing `/` means that directory and everything under it. `\` in patterns is normalised to `/`.
- **Precedence**: rules are evaluated top-to-bottom and the **last matching rule wins**, so a broad rule can be followed by a specific exception (`*.log=zstd` then `logs/keep.log=lzma2`). A matching rule with a concrete codec **bypasses Smart Store**; a rule with `auto` hands the file back to the default policy.
- **Defaults**: when a rule omits level/preset, the archive-wide preset, `--level`, and `--dict-mb` apply; when it names a preset, that preset's tier level is used (e.g. `zstd:ultra` = 19).
- **Format support**: `.zip` and `.7z` support mixed per-file codecs. In solid `.7z` mode files are grouped into solid folders by resolved strategy so each group keeps its own codec while preserving in-group solid compression. ZIP cannot store LZMA/LZMA2/PPMd streams, so those rules map to Zstd at the requested tier inside `.zip`; `.7z` honours every codec. Single-stream formats (`.tar.gz`, `.tar.zst`, `.gz`, `.zst`, ...) have one encoder for the whole stream and ignore rules.
- **Templates & GUI**: `hzip template save ... --rule "*.log=zstd:ultra"` stores rules in a shared template; template rules come first and extra `--rule` flags are appended after them (and win). The GUI dialog remembers the last-used rules.

### 2.4 Smart Extract

Before extracting, HyperZip inspects the archive's top-level layout so loose files never scatter across the target folder:

- **Single root folder or a single file**: extract directly into the target directory with no redundant nesting.
- **Multiple loose files/folders**: create `<target>/<archive_stem>/` and strip compound extensions such as `.tar.zst`, `.tar.gz`, or `.zip.001`.

### 2.5 Smart Pre-Compression Analysis (GUI)

After you pick files/folders to compress in the GUI, the compress dialog shows pre-analysis results:

- **File type composition**: entry count and size share per type;
- **Duplicate file groups**: BLAKE3-based grouping of byte-identical files, reporting the number of groups and the bytes that could be saved;
- **Top-N space usage**: largest directories and extensions;
- **Suggestions**: Zstd dictionary suggestion, suggested mixed compression rules, and a recommended format with an estimated ratio — apply them to the current parameters with one click; small samples show a note that the statistics may be skewed.

### 2.6 TAR Hard-Link Deduplication

Optional when creating `.tar` family archives: byte-identical files are detected with parallel BLAKE3 comparison, the first file stores the data, and the rest are recorded as TAR hard-link entries — extracting still yields every file in full. This option is currently only exposed as the GUI compress-dialog checkbox (core field `CompressOptions::tar_hardlink_dedup`); the CLI keeps it off.

---

## 3. Encoding, Preview, Hashing & Vault

- **Cross-platform encoding sniffing**: auto-detects `UTF-8`, `GBK`, `GB18030`, `Shift-JIS`, `Big5`, and `EUC-KR` filenames; the GUI can re-decode instantly when a manual override is needed.
- **In-memory preview**: press `Space` or double-click without writing plaintext temp files — `←`/`→`/`↑`/`↓` to navigate, supporting highlighted code, JSON, Markdown, images, and binary Hex.
- **One-click hashing & unified file signing**: multithreaded `BLAKE3` / `SHA-256` / `SM3` (AVX2-accelerated) / `CRC32` with standard `.sha256` / `.blake3` manifest export and verification; the GUI Hash dialog keeps a history (up to 200 entries) and offers one-click `<file>.<algo>` checksum export. Unified file signing supports Ed25519 + SHA-256 (default `.ed25519.sig`), ECDSA P-256 + SHA-256 (`.p256.sig`), and **SM2 + SM3** (`.sm2`); the GUI Hash dialog can generate keypairs, sign, and verify with automatic signature-type detection; CLI `hzip sm2` supports `--key-file`, `HYPERZIP_SM2_SECRET_KEY`, and `--secret-key-stdin`.
- **Local encrypted vault**: stores frequently used passwords with Windows DPAPI and can silently auto-try them when opening encrypted archives.

---

## 4. Volumes, Fault Tolerance & Recovery

- **Volumes & direct read**: split by `100MB` / `500MB` / `2GB` / `4GB` / `FAT32` or a custom size; multi-volume archives open transparently **without manual pre-joining**. Detects `.NNN` (3–4 digit) volumes, RAR5 `partN`, legacy RAR `.rar`/`.rNN`, and split ZIP `.zNN`/`.zip`; when a volume is missing, the error names the specific missing file.
- **Extract and delete**: when enabled, a successful extraction removes the original archive and **all** volumes (e.g. `.part1.rar` … `.partN.rar`, `.z01`/`.zip`); the setting is `delete_archive_after_extract`.
- **Read-only drive mount (WinFsp)**: `.zip`, `.7z`, `.iso`, `.vhd`, and `.vhdx` can be mounted as a read-only drive letter (WinFsp 2.x required) and browsed/copied in Explorer like a normal disk. Stored ZIP entries, UDF files, raw VHD/VHDX ranges, and empty files are served **zero-copy** via byte-range reads; compressed or encrypted entries are decompressed once on demand into a bounded memory cache (256 MiB cap). See `hzip mount` / `unmount` / `mounts` in the CLI reference and the GUI **Read-only Mount (WinFsp)** dialog.
- **Standard PAR2 2.0 recovery sets (`.par2`)**: slice-level Reed-Solomon parity (`.par2` index + `.volXX+YY.par2` volumes) that reconstructs damaged or missing data files; available from the CLI (`hzip par2 create` / `verify` / `repair`) and the GUI's Integrity Health panel. Larger workloads (total input ≥ 256 MiB with ≥ 32 recovery blocks) use a **D3D12 GPU compute shader** to accelerate recovery-block generation and repair, falling back to CPU automatically when no suitable GPU is available or below the thresholds; pass `hzip par2 create --no-gpu` to force the CPU path.
- **Corrupt archive salvage**:
  - Three fault policies: `strict` (fail), `skip-corrupt` (skip bad blocks), and `best-effort` (extract as much as possible);
  - For a damaged `.zip` central directory, a raw `PK\x03\x04` local-header scanner salvages the intact entries.

---
