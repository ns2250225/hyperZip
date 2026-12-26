# `hzip` CLI Reference

`hzip.exe` is the command-line tool bundled with **HyperZip** for scripting, CI/CD, and batch archive operations.

> Tip: run `hzip --help` or `hzip <subcommand> --help` for full flags and defaults. Subcommands also accept `ouch`-style aliases: `a` (`add` / `compress`), `x` (`extract`), `l` (`list`), `t` (`test`), `d` (`delete`).
> Global options: `--json` (progress events stream as NDJSON, final results print as JSON), `-j` / `--threads <N>`, and `--core-mode <all|p-only|e-only>` apply to all subcommands.

---

## 1. Environment & Supported Formats (`hzip info`)

```powershell
hzip info
```

Prints detected SIMD instruction sets, hybrid P/E-core topology, and all 30 supported formats with capability markers: `R/W` or `Read-Only`, plus `Stream` for streaming compound formats and `Encrypt` for encryption support (for example `[R/W, Encrypt]` or `[R/W, Stream]`).

---

## 2. Compress (`hzip a`)

```powershell
# Fast ZIP with Smart Store, E-core background mode, and NDJSON progress
hzip a backup.zip ./src ./assets --preset fast --smart-store=true --core-mode e-only --json

# Ultra 7z with AES-256, header encryption, 10% recovery record, and 500MB splits
hzip a archive.7z ./project --preset ultra -p "MyPassword" --encrypt-headers --recovery 10 --split 500MB

# Zero-temp-file streaming .tar.zst
hzip a release.tar.zst ./src --threads 8

# Many similar small files (JSON / logs / code / game assets): train and embed a Zstd dictionary
hzip a dataset.tar.zst ./logs --zstd-dict --zstd-dict-size-kb 110

# Explicit Zstd codec with comment; update existing archive with -u
hzip a out.zip ./src --codec zstd --level 12 --comment "build $(date)"
hzip a out.zip ./extra -u --codec auto

# Mixed per-extension/path strategies: logs as zstd ultra, images stored, databases as lzma2 (ZIP maps it to Zstd)
hzip a mixed.7z ./project --rule "*.log=zstd:ultra" --rule "*.png=store" --rule "*.db=lzma2:9" --rule "**/cache/**=store"

# Exclude build artifacts and VCS folders
hzip a source.zip ./repo -x target/,node_modules/,.git/,*.tmp
```

| Flag | Description |
| :--- | :--- |
| `--preset <fast\|balanced\|ultra\|custom>` | Compression preset (default `balanced`) |
| `--codec <auto\|store\|deflate\|zstd\|lzma2\|lzma\|bzip2\|ppmd>` | Explicit codec (default `auto`) |
| `--level <N>` | Override compression level |
| `--dict-mb <N>` | 7z LZMA2/LZMA dictionary size (MB) |
| `--block-mb <N>` | Multithreaded block size (MB) |
| `-j` / `--threads <N>` | Worker thread count (global) |
| `--core-mode <all\|p-only\|e-only>` | CPU core scheduling mode (global) |
| `--smart-store <true\|false>` | Skip already-compressed files (default `true`) |
| `--rule <PATTERN=SPEC>` | Mixed compression strategy rule (repeatable, last match wins): `PATTERN=CODEC[:LEVEL\|:PRESET\|:dict=MiB]`, e.g. `--rule "*.log=zstd:ultra" --rule "*.png=store" --rule "*.db=lzma2"`. Matches the archive-relative path or file name (`**` spans directories) and applies per file in `.zip` / `.7z` (in `.zip`, LZMA2/LZMA/PPMd map to Zstd at the same tier); explicit rules override Smart Store |
| `--solid-cluster <true\|false>` | Sort by file type for solid streams (default `true`) |
| `-p <PASSWORD>` | Archive password |
| `--encrypt-headers` | Encrypt `.7z` filenames/headers |
| `--comment <TEXT>` | Write `.zip` comment |
| `-u` / `--update` | Append to an existing archive instead of recreating |
| `--recovery <PCT>` | Generate a PAR2 recovery set (1–100% redundancy; 5–50% is typical) |
| `--split <SIZE>` | Split volume size (e.g. `100MB`, `500MB`, `2GB`, `4GB`, `FAT32`) |
| `--privacy` | Strip timestamps/ACL/owner metadata and drop OS junk files |
| `--delete-sources` | Delete source files after success |
| `-x` / `--exclude <PATTERN>` | Exclude matching paths (comma-separated or repeatable, e.g. `-x target/,node_modules/,.git/,*.tmp`) |
| `--gitignore` | Automatically load `.gitignore` rules from input directories |
| `--template <NAME>` | Apply a saved compression template from `hyperzip.json` |
| `--no-zip-parallel` | Disable large-file ZIP parallel compression: large Zstd entries fall back to single-frame single-threaded output (strict compatibility with third-party ZIP+Zstd readers), and Deflate entries ≥ 16 MiB also skip pigz-style multithreaded chunking (which otherwise emits a single standard Deflate stream) |
| `--zstd-dict` | Automatically sample the input and train a Zstd custom dictionary for many similar small files; embedded in `.tar.zst` / `.zst` archives (standard skippable frame) and recognized automatically on extract/list/verify with no extra flags. Falls back to plain Zstd when training data is insufficient |
| `--zstd-dict-size-kb <KB>` | Zstd dictionary size cap (16–110 KB, default 110 KB; the actual dictionary shrinks with sample size) |
| `--json` | Emit NDJSON progress events |

> Default levels per `--preset`: `.gz` / `.tar.gz` use `3 / 6 / 9` (`fast` / `balanced` / `ultra`); `.zst` / `.tar.zst` use `1 / 9 / 19` and enable adaptive-window Zstd long-distance matching (up to 128 MiB) when no `--level` is given and input exceeds 2 MiB; `.7z` and other formats use `3 / 9 / 19`.

---

## 3. Extract (`hzip x`)

```powershell
hzip x release.tar.zst -o ./out --smart
hzip x downloaded.zip -o ./out --defender-scan --amsi-scan
hzip x broken.zip -o ./out --fault-policy best-effort --only "src/main.rs"
```

| Flag | Description |
| :--- | :--- |
| `-o <DIR>` | Output directory (default `.`) |
| `--smart` | Extract cleanly without messy scatter or redundant nesting |
| `--overwrite <true\|false>` | Overwrite existing files (default `true`) |
| `--conflict <overwrite\|skip\|rename>` | Existing-file conflict policy: overwrite / skip / auto-rename (`file (1).ext`), default `overwrite` |
| `-p <PASSWORD>` | Decryption password |
| `--no-vault` | Disable automatic DPAPI vault attempts |
| `--encoding <auto\|utf-8\|gbk\|gb18030\|shift-jis\|big5\|euc-kr\|windows-1252>` | Filename encoding |
| `--fault-policy <strict\|skip-corrupt\|best-effort>` | Corrupt archive handling (default `strict`) |
| `--only <PATH...>` | Extract selected entry paths only |
| `--max-ratio <FLOAT>` | Override Zip Bomb ratio limit (default `100.0`) |
| `--no-motw` | Disable `:Zone.Identifier` MotW propagation |
| `--defender-scan` | Pre-extract Windows Defender scan (`MpCmdRun.exe`) |
| `--amsi-scan` | Scan extracted buffers via Windows AMSI |
| `--block-rtlo` / `--no-block-rtlo` | Enable (default) or disable RTLO filename blocking |
| `--no-defender` | Skip custom Defender scan even when enabled |

---

## 4. List, Test & Audit (`hzip l` / `hzip t`)

```powershell
# List entries with a legacy filename encoding
hzip l legacy.zip --encoding gbk

# List an encrypted archive (or add --no-vault to disable DPAPI vault auto-try)
hzip l secret.7z -p "MyPassword" --no-vault

# Filter entries by regex or substring
hzip l archive.zip -f "\.(rs|md)$"

# Full integrity check and security audit (Zip Slip / Zip Bomb / corrupted entries)
hzip t archive.zip -p "MyPassword" --encoding auto
```

> `hzip t` exits with code `2` when the integrity check fails, which is convenient for CI gating.

---

## 4.5 In-Archive Update & Delete (`hzip a -u` / `hzip d`)

Updates and deletions on writable archives (`.zip` / `.7z` / `.tar.*`) are crash-safe rewrites rather than in-place patching:

- **ZIP**: copies kept entries and appends new entries into a temporary archive in the same folder, then atomically replaces the original file.
- **7z / `.tar.*`**: extracts the archive to a temporary directory, merges additions/deletions, rebuilds the archive, and replaces the original file.

```powershell
# Append new files to an existing archive (same as hzip a with -u)
hzip a out.zip ./extra -u

# Delete specific entries (provide password when modifying encrypted .7z)
hzip d out.zip "docs/old.pdf" "build/tmp.txt" -p "MyPassword"

# Rename an entry inside a writable archive (aliases: rename / mv)
hzip rn out.zip "docs/old.pdf" "docs/new.pdf" -p "MyPassword"

# View, update, or clear a ZIP archive comment (in-place O(1), no rebuild)
hzip comment out.zip
hzip comment out.zip "release v2.0.0"
hzip comment out.zip --clear
```

### Batch Operations (`batch-compress` / `batch-extract` / `batch-convert`)

```powershell
# Compress each input into its own separate archive (alias: bc)
hzip batch-compress ./dir1 ./dir2 --to 7z -o ./out --preset balanced --gitignore

# Extract multiple archives concurrently into same-named subfolders (alias: bx; --jobs defaults to auto 1..4)
hzip batch-extract *.zip -o ./extracted --conflict rename --jobs 4

# Batch-convert archives to another writable format (alias: bconv; --keep-password conflicts with --out-password)
hzip batch-convert *.rar --to tar.zst -o ./converted --encoding auto --jobs 2
```

### Compression Templates (`hzip template`)

```powershell
# List, save, or remove shared compression templates stored in hyperzip.json
hzip template list
hzip template save release --format 7z --preset ultra --encrypt-headers --gitignore -x target/,node_modules/ --rule "*.log=zstd:ultra" --rule "*.png=store"
hzip template remove release
```

---

## 4.6 Corrupt Archive Salvage (`hzip repair`)

When an archive is severely damaged or no `.par2` recovery set is available in its directory, salvage entries with best-effort extraction:

```powershell
# Uses a sibling .par2 recovery set if present; otherwise falls back to the raw ZIP local-header scanner
hzip repair broken.zip -o ./recovered --encoding auto
```

---

## 4.7 Archive Diff (`hzip diff`)

Compares two archives entry-by-entry (base → target) using relative paths, sizes, and CRC32 — never raw bytes — so cross-format comparisons (e.g. `.zip` vs `.7z`) work.

```powershell
# Compare two archives and list added / removed / modified entries
hzip diff old.zip new.zip

# Pass separate passwords and include unchanged entries
hzip diff base.7z target.7z -p "BasePass" --target-password "TargetPass" --include-identical
```

| Flag | Description |
| :--- | :--- |
| `<BASE>` / `<TARGET>` | Base (older) and target (newer) archives |
| `-p` / `--base-password` | Password for the base archive |
| `--target-password` | Password for the target archive |
| `--no-vault` | Disable automatic DPAPI vault attempts |
| `--encoding <...>` | Filename encoding (default `auto`) |
| `--include-identical` | Include unchanged (`identical`) entries in the report |
| `--json` | Emit a structured JSON report |

Entries are classified as `added` / `removed` / `modified` (CRC32 or content changed) / `size-changed` (size moved while CRC stayed) / `identical`.

---

## 4.8 Incremental Patch (`hzip patch`)

Diffs two archives and packs only the entries added, modified, or resized in `target` into a standalone patch archive — useful for incremental backups.

```powershell
# Create a patch archive containing only the delta
hzip patch old.zip new.zip patch.zip --preset fast

# Encrypted case: -p for base, --target-password for target, --password for the patch itself
hzip patch base.7z target.7z patch.7z -p "BasePass" --target-password "TargetPass" --password "PatchPass"
```

| Flag | Description |
| :--- | :--- |
| `<BASE>` / `<TARGET>` / `<OUTPUT>` | Base archive, target archive, and patch output (must be a writable format) |
| `-p` / `--base-password` | Password for the base archive |
| `--target-password` | Password for the target archive |
| `--password` | Encryption password for the patch archive itself |
| `--preset` / `--codec` / `--level` | Compression options for the patch archive |
| `--encrypt-headers` | Encrypt patch `.7z` filenames/headers |
| `--no-vault` | Disable automatic DPAPI vault attempts |

---

## 4.9 Read-Only Repack (`hzip convert`)

Extracts a read-only archive (`.rar` / `.cab` / `.iso` / `.msi`, ...) into a temporary directory and repacks it into a writable format (`.zip` / `.7z` / `.tar.*`).

```powershell
# Repack an MSI installer into ZIP
hzip convert setup.msi setup.zip

# RAR -> encrypted 7z with 500MB volumes and a 10% PAR2 recovery set
hzip convert old.rar new.7z -p "RarPass" --out-password "NewPass" --split 500MB --recovery 10
```

| Flag | Description |
| :--- | :--- |
| `<INPUT>` / `<OUTPUT>` | Input archive and output archive (output must be writable) |
| `-p` / `--password` | Password for the input archive |
| `--out-password` | Password for the output archive |
| `--preset` / `--codec` / `--level` | Compression options for the output archive |
| `--encrypt-headers` | Encrypt output `.7z` filenames/headers |
| `--split` / `--recovery` | Output volume size and PAR2 redundancy percentage |
| `--delete-source` | Delete the input archive after a successful conversion |
| `--no-vault` | Disable automatic DPAPI vault attempts for the input archive |

---

## 4.10 Self-Extracting Packages (`hzip sfx`)

Packs files/folders into a single double-clickable `.exe` self-extracting package with a minimal Windows GUI stub (auto-detects Chinese / English / Japanese UI), for recipients without extraction software. Creating an `.exe` may trigger SmartScreen or antivirus blocks — prefer `.zip` when possible.

```powershell
# Build setup.exe: inner 7z payload + encryption + default extraction folder + run a readme afterwards
hzip sfx setup.exe .\dist --password "S3cret!" --hint "See email" --extract-dir "{exe_dir}\MyApp" --run "start readme.txt"

# Preview the package composition and warnings only (creates nothing)
hzip sfx setup.exe .\dist --dry-run

# Use a .zip inner payload instead (widest compatibility); embed a custom icon and version info
hzip sfx setup.exe .\dist --payload zip --icon .\app.ico --company "Example" --product "Setup" --description "MyApp installer" --file-version 1.2.0.0

# Authenticode-sign with a PFX certificate (prefer the HYPERZIP_SFX_SIGN_PASSWORD environment variable)
hzip sfx setup.exe .\dist --sign-cert .\cert.pfx --timestamp-url http://timestamp.digicert.com
```

Before creation (and with `--dry-run`) an `sfx-summary` is emitted with the total file count and type composition (documents / images / media / archives / executables-scripts), plus warnings when the package contains executables or scripts (`.exe` / `.ps1` / `.bat` ...), double extensions or RTLO spoofing.

| Flag | Description |
| :--- | :--- |
| `<OUTPUT>` / `<INPUTS>` | Output `.exe` path and files/folders to pack |
| `--payload 7z\|zip` | Inner payload format (default `7z`, supports AES-256 and header encryption; `zip` is the most compatible) |
| `-p` / `--password` | Password for the inner archive (the stub prompts the recipient) |
| `--encrypt-headers` | Also encrypt 7z file names/headers (`--payload 7z` only) |
| `--extract-dir` | Default extraction folder template (`%ENV%`, `{exe_dir}`, `{exe_name}`); empty = `<exe dir>\<exe stem>` |
| `--run` | Command to run after successful extraction (working directory = extraction folder; supports `{dir}` / `%OUTDIR%`) |
| `--hint` | Password hint shown beside the stub's password box |
| `--title` | Window/package title (default: output file stem) |
| `--lang auto\|zh\|en\|ja` | Stub UI language (default: follow the system UI language) |
| `--stub` | Explicit `hyperzip-sfx-stub.exe` path (default: beside `hzip.exe` or via `HYPERZIP_SFX_STUB`) |
| `--dry-run` | Print composition and risk warnings without creating the `.exe` |
| `--preset` / `--codec` / `--level` / `--dict-mb` / `--block-mb` / `--smart-store` / `--solid-cluster` | Compression options for the inner payload |
| `--privacy` / `--exclude` / `--gitignore` | Privacy mode, exclude patterns, `.gitignore` filtering |
| `--no-zip-parallel` | Disable large-file parallel compression for the inner ZIP payload (same meaning as in `hzip a`) |
| `--delete-sources` | Delete source files/folders after the `.exe` is built |
| `--icon <PATH>` | Embed a custom `.ico` icon (PE `RT_ICON` / `RT_GROUP_ICON`; pure-Rust PE resource rewriting keeps the stub's existing resources and updates the PE checksum) |
| `--company <TEXT>` / `--product <TEXT>` | Company name / product name in the version information |
| `--description <TEXT>` | File description in the version information (also used as the signature description) |
| `--copyright <TEXT>` | Legal copyright text in the version information |
| `--file-version <N.N.N.N>` | Numeric file version, up to four parts (defaults to `1.0.0.0` when version info is used) |
| `--product-version <N.N.N.N>` | Numeric product version (defaults to `--file-version`) |
| `--sign-cert <PFX>` | Authenticode-sign the finished `.exe` with a PFX certificate via `signtool.exe` (the signature covers the stub, payload, and manifest together) |
| `--sign-password <PASSWORD>` | Password for `--sign-cert`; prefer the `HYPERZIP_SFX_SIGN_PASSWORD` environment variable |
| `--sign-thumbprint <SHA1>` | Sign with a certificate from the local store, selected by SHA-1 thumbprint |
| `--timestamp-url <URL>` | RFC 3161 timestamp server URL used with Authenticode signing |
| `--signtool <PATH>` | Explicit `signtool.exe` path (auto-detected in `PATH` and Windows Kits by default, or via `HYPERZIP_SIGNTOOL`) |

Generated `.exe` files open directly as archives in `hzip l` / `hzip t` / `hzip x` and the HyperZip GUI (the trailing manifest locates the exact payload slice, and remains locatable at the same offset even after an Authenticode certificate table is appended); third-party 7z/RAR/ZIP SFX packages still fall back to magic scanning. The stub also supports a headless mode: `setup.exe --silent [-o DIR] [-p PASSWORD] [--no-run]` (exit codes: 0 ok, 2 password missing, 3 extraction failed, 4 run command failed). Extraction defaults to a same-named subfolder and inherits Mark of the Web (`:Zone.Identifier`).

---

## 4.11 Read-Only Drive Mount (`hzip mount` / `unmount` / `mounts`)

Requires WinFsp 2.x (`winfsp-x64.dll` is loaded dynamically at runtime; a clear message is shown if it is missing). Supports `.zip` / `.7z` / `.iso` / `.vhd` / `.vhdx`.

```powershell
# Mount as a read-only drive (without -d, picks the next free drive from Z: downwards)
hzip mount archive.zip -d X

# Encrypted archive: -p for the password (the DPAPI vault is also tried; --no-vault disables it)
hzip mount secret.7z -p "MyPassword" --label "Backup"

# List all registered mounts
hzip mounts

# Press Enter or Ctrl+C in the foreground terminal to unmount; or unmount from another shell by drive or stop-event
hzip unmount X
hzip unmount X:
hzip unmount <stop-event>
```

| Flag | Description |
| :--- | :--- |
| `<ARCHIVE>` | Archive or disk image to mount (`.zip` / `.7z` / `.iso` / `.vhd` / `.vhdx`) |
| `-d` / `--drive <LETTER>` | Drive letter to use (e.g. `X`); when omitted, scans from `Z:` downwards for the first free letter |
| `--label <TEXT>` | Volume label shown in Explorer |
| `-p` / `--password <PASSWORD>` | Archive password (the DPAPI vault is also tried by default) |
| `--no-vault` | Disable automatic DPAPI vault attempts |
| `--encoding <auto\|...>` | Source filename encoding transcoding (default `auto`) |

- **Read-only & performance**: the drive is mounted read-only. Stored ZIP entries, UDF files, raw VHD/VHDX ranges, and empty files are served zero-copy via byte-range reads; compressed or encrypted entries are decompressed once on first read into a bounded memory cache (256 MiB cap).
- **Mount registry**: cross-process records live as JSON files under `%LOCALAPPDATA%\HyperZip\mounts` (drive, archive, stop-event, label, PID) and are shared by `hzip mounts`, `hzip unmount`, and the GUI mount dialog.
- **Unmounting**: press Enter or Ctrl+C in the foreground `hzip mount` terminal; run `hzip unmount <X|X:|stop-event>` from another shell; or use the GUI mount dialog to list and unmount one or all mounts and prune stale records left by exited processes.
- **JSON events**: `--json mount` emits `{"event":"mounted","drive":"X:","archive":"...","label":"...","readonly":true,"stop_event":"..."}`; `--json unmount` emits `{"event":"unmount","target":"...","ok":true}`; `--json mounts` prints the mount-record array.

---

## 4.12 Signed Update Manifest (`hzip update-manifest`)

Release-pipeline helper that builds and signs `update.json` for auto-updates. The file contains `payload` (the exact document) and `signature` (Ed25519 and/or SM2 signatures over the exact payload bytes); clients verify against compile-time pinned keys (`HYPERZIP_UPDATE_ED25519_PUBKEY` / `HYPERZIP_UPDATE_SM2_PUBKEY`) or config keys (`update_ed25519_pubkey` / `update_sm2_pubkey`) and reject updates that no trusted key verifies.

```powershell
# Generate dist\update.json for the portable zip using an Ed25519 secret key (or HYPERZIP_UPDATE_ED25519_SK)
hzip update-manifest --version 2.1.0 --notes "Release notes" --channel stable `
  --base-url https://github.com/ns2250225/hyperZip/releases/download/v2.1.0 `
  --asset dist/HyperZip-win-x64.zip --asset-kind portable-zip `
  --output dist\update.json
```

| Flag | Description |
| :--- | :--- |
| `--version <VER>` | Version string (e.g. `1.2.3` or `v1.2.3`) |
| `--notes <TEXT>` / `--notes-file <PATH>` | Release notes text or file (`--notes-file` wins) |
| `--channel <stable\|beta>` | Release channel (default `stable`) |
| `--published-at <ISO-8601>` | Published-at timestamp (default: now, UTC) |
| `--base-url <URL>` | Base download URL prepended to each asset file name |
| `--asset <PATH>` | Asset file to include (repeatable, at least one) |
| `--asset-kind <portable-zip\|exe\|zip\|msi>` | Asset kind (repeatable, positional to `--asset`; inferred from extension when omitted: `.msi` → `msi`, `.exe` → `exe`, `.zip` → `portable-zip`, otherwise `zip`) |
| `--ed25519-sk <HEX>` | Ed25519 secret key (64 hex chars), defaults to the `HYPERZIP_UPDATE_ED25519_SK` environment variable |
| `--sm2-sk <HEX>` | SM2 secret key (64 hex chars), defaults to the `HYPERZIP_UPDATE_SM2_SK` environment variable |
| `--sm2-dist-id <ID>` | SM2 dist_id (default `1234567812345678`) |
| `-o` / `--output <PATH>` | Output manifest path (default `update.json`) |

- At least one signing key and one asset are required; each asset records its size and SHA-256 plus detached Ed25519 / SM2 signatures for the supplied keys.
- Payload shape: `version`, `channel`, `notes`, `published_at`, `assets[]` (`name`, `kind`, `url`, `size`, `sha256`, `ed25519`, `sm2`).
- On success the command prints a JSON summary: `{"output":"...","version":"...","assets":N,"signed_ed25519":true,"signed_sm2":false}`.

---

## 5. Parallel Hashing & Verification (`hzip hash`)

```powershell
# Compute hashes in parallel and export a .sha256 manifest
hzip hash file1.bin --export checksums.sha256 --algo sha256

# Verify a .sha256 / .blake3 / .crc32 manifest
# When --algo is omitted, the algorithm is inferred from the manifest extension
# (.blake3/.b3 -> BLAKE3, .crc32/.sfv -> CRC32, otherwise SHA-256)
hzip hash --verify checksums.sha256
hzip hash --verify checksums.blake3
```

> `--algo` is used when exporting manifests or to explicitly override verification; omitting it during `--verify` enables extension-based inference, and omitting it during export defaults to `SHA-256`. Without `--export` / `--verify`, `hzip hash <files...>` prints `BLAKE3` / `SHA-256` / `CRC32` for every file. Manifest verification exits with code `2` when any entry fails.

---

## 5.5 SM2 + SM3 Signing & Verification (`hzip sm2`)

GM/T 0003-2012 SM2 + SM3 file signing and verification using `.sm2` signature envelopes:

```powershell
# Generate an SM2 keypair (optional --dist-id, default 1234567812345678)
hzip sm2 keygen

# Sign a file or archive (prefer --key-file, --secret-key-stdin, or HYPERZIP_SM2_SECRET_KEY)
hzip sm2 sign release.zip --key-file ./sm2.key -o release.zip.sm2

# Verify a signature (optional --public-key enforces the signer identity)
hzip sm2 verify release.zip --sig release.zip.sm2 --public-key <SEC1_HEX>
```

---

## 6. PAR2 Recovery Sets (`hzip par2`)

Standard PAR2 2.0 recovery sets (slice-level Reed-Solomon) for long-term archives and repairing files damaged in transit:

```powershell
# Create a 10% redundancy PAR2 set (default output: <first file>.par2)
hzip par2 create backup.zip -r 10

# Custom slice size / source slices / recovery block count and output path
hzip par2 create backup.zip --block-size 1MB --blocks 512 --recovery-blocks 64 -o backup.par2

# Verify data files (exit 0 when complete or damaged-but-repairable; exit 2 when damaged and not repairable)
hzip par2 verify backup.zip.par2

# Repair missing or damaged data files (in place by default, or into -o directory; exit 2 if files remain unverified)
hzip par2 repair backup.zip.par2

# Force CPU-only recovery block generation (disable D3D12 GPU acceleration)
hzip par2 create backup.zip -r 10 --no-gpu
```

> `par2 create -r` accepts `1–100`; `--recovery-blocks` overrides `-r`, and `--blocks` fixes the number of source slices per file.
> Recovery-block generation and repair automatically use D3D12 GPU acceleration when total input ≥ 256 MiB, recovery blocks ≥ 32, and the work thresholds are met (progress events carry a `(GPU)` marker); they fall back to CPU automatically when no suitable GPU is available or any GPU step fails. `--no-gpu` forces the CPU path.

---

## 7. Local DPAPI Password Vault (`hzip vault`)

When the shared config enables `require_windows_hello_for_vault`, every `hzip vault` subcommand, `hzip pw gen --save-label`, and CLI vault auto-try (`x` / `l` / `t` / `d` / `a -u` / `repair` / `diff` / `patch` / `convert`) verifies Windows Hello first and never auto-uses the vault before verification succeeds.

```powershell
# Add a password to the Windows DPAPI vault
hzip vault add --label "Work" --password "secret123"

# List saved password labels (never prints plaintext)
hzip vault list

# Remove a password by its list ID
hzip vault remove 3
```

---

## 7.5 Volume Split & Join (`hzip split` / `hzip join`)

Splits any file into `.001`/`.002`... numbered volumes (`--size` defaults to `100MB`) or joins them back. Archives can also be split directly with `hzip a --split` and opened without manual pre-joining.

```powershell
# Split a large file into 500MB volumes (removing the source file afterwards)
hzip split big.bin --size 500MB --remove-source

# Join volumes starting from the first .001 volume
hzip join big.bin.001 -o big_joined.bin
```

---

## 8. Strong Passwords & Weak-Password Checks (`hzip pw`)

```powershell
# Generate a 24-character high-entropy password (default 20; --no-symbols omits symbols)
# and optionally store it in the DPAPI vault
hzip pw gen --length 24 --save-label "Release backup"

# Evaluate strength, entropy, and common weak-password risk offline
hzip pw check "MyStr0ng!Pass#2026"
```

---

## 9. Benchmark & Format Comparison Report (`hzip bench`)

`hzip bench` runs two parts:
1. **Format / compression-level comparison matrix**: compresses (and optionally extracts) the same corpus for each format × preset/level combination, measuring archive size, ratio (`archive / input`), savings, compression/decompression time and throughput (MB/s), and reporting best-ratio, fastest-compress, and fastest-extract winners.
2. **Engine baseline micro-benchmarks**: keeps the original ZIP Fast compression, parallel vs single-threaded extraction speedup, streaming `tar.zst`, and 32 MB hash-throughput metrics.

By default the corpus is 4,000 synthetic 4 KiB files (text tokens mixed with 25% random bytes to avoid extreme zip-bomb ratios), and the matrix compares `zip,7z,tar.zst,tar.gz` × `fast,balanced,ultra`.

```powershell
# Default format × preset comparison
hzip bench

# Custom formats and presets
hzip bench --formats zip,7z,tar.zst,tar.xz,tar.gz --presets fast,balanced,ultra

# Explicit numeric levels (mutually exclusive with --presets; clamped per codec)
# e.g. ZIP deflate -> 0..9, 7z -> 0..9, tar.zst -> 1..22, tar.br -> 0..11
hzip bench --formats zip,7z,tar.zst --levels 1,5,9,15

# Benchmark your own folder or single file, average 3 rounds, skip extraction timing
hzip bench --input ./src --formats zip,7z,tar.zst --presets fast,balanced --rounds 3 --skip-extract

# Export Markdown, CSV, standalone HTML, and JSON reports at once (--report is repeatable)
hzip bench --small-files 2000 --report bench.md --report bench.csv --report bench.html --report bench.json

# Structured JSON output (legacy baseline keys preserved, plus comparison and reports)
hzip --json bench --formats zip,7z --presets fast,balanced
```

| Flag | Description |
| :--- | :--- |
| `--small-files <N>` | Number of synthetic ~4 KiB files (default `4000`) |
| `--formats <LIST>` | Comma-separated formats (default `zip,7z,tar.zst,tar.gz`). Supports `zip`, `7z`, `tar`, `tar.gz`, `tar.zst`, `tar.xz`, `tar.bz2`, `tar.br`, `tar.lz4` and aliases (`tgz`, `tzst`, ...). Single-stream formats (`.gz`, `.zst`, etc.) require `--input <single file>` |
| `--presets <LIST>` | Comma-separated presets (`fast,balanced,ultra`; default all three). Conflicts with `--levels` |
| `--levels <LIST>` | Comma-separated explicit levels (e.g. `1,5,9`), clamped to each codec's valid range. Conflicts with `--presets` |
| `--input <PATH>` | Use a custom file or directory instead of the synthetic corpus |
| `--rounds <N>` | Rounds per combination; results are averaged (default `1`) |
| `--skip-extract` | Measure compression ratio and compression speed only |
| `--report <PATH>` / `--output <PATH>` | Write report files inferred by extension: `.md`, `.csv`, `.html` (self-contained styled report), or `.json`. Repeat `--report` to write multiple formats |

> `--json` prints one JSON object: legacy fields (`zip_compress_ms`, `parallel_speedup_x`, `tar_zst_stream_ms`, `blake3_32mb_mb_per_sec`, ...) remain unchanged, while `comparison.rows` holds per-combination `format`, `codec`, `preset`, `level`, `archive_bytes`, `ratio_percent`, `savings_percent`, `compress_ms`, `compress_mb_s`, `extract_ms` (`null` when skipped), and `extract_mb_s`. Single-stream formats (such as `.zst`) compress one file only; use `.tar.zst` for multi-file corpora.

---

## 10. Explorer Context Menu & File Associations (`hzip shell`)

Writes only to `HKCU` (no administrator required) to register Windows 10/11 top-level Explorer context menu entries; refuses registry writes in portable mode. The GUI exposes equivalent actions in Settings.

```powershell
# Register context menu entries and associate archive extensions
hzip shell register --associate

# Remove all HKCU registry entries
hzip shell unregister
```

**12 built-in** context menu verbs (all delegate to GUI launch flags, so no console window flashes):

| Built-in verb ID | GUI launch flag | Menu action |
| :--- | :--- | :--- |
| `01_smart_extract` | `--smart-extract` | Smart extract here |
| `02_extract_each` | `--extract-each` | Extract each to a same-named folder |
| `02b_extract_and_delete` | `--extract-and-delete` | Extract and delete the archive (including all volumes) |
| `03_extract_to` | `--extract-to` | Extract to folder… |
| `04_add_zip` | `--add-zip` | Quick compress to `.zip` |
| `04b_add_each_zip` | `--add-each-zip` | Compress each to its own `.zip` |
| `04c_convert_7z` | `--convert-to-7z` | Batch convert to `.7z` |
| `04d_convert_tar_zst` | `--convert-to-tar-zst` | Batch convert to `.tar.zst` |
| `05_add_7z` | `--add-7z` | Ultra compress to `.7z` |
| `06_add_custom` | `--add-dialog` | Add to archive… |
| `07_hash` | `--hash` | Verify hash |
| `08_open_gui` | (none) | Open with HyperZip |

- Menu items can be hidden/adjusted via `shell_builtin_overrides`, or extended with custom entries via `shell_custom_items`.
- The `HyperZip.Archive` ProgID's `shellex\DropHandler` is registered as well: dropping files onto an archive runs `HyperZip.exe --append-to <archive> <files...>` to append them.
- Beyond the flags above, the GUI also accepts `--new-window` (force a new window), `--append-to <ARCHIVE> <FILES...>`, `--add-each-7z`, and more; normally repeat launches forward files as new tabs to the running window over a single-instance named pipe.

---

## 11. JSON / NDJSON Output (`--json`)

Every subcommand accepts the global `--json` flag. Progress events stream to stdout as one JSON object per line:

```json
{"event":"progress","stage":"compress","current_item":"src/main.rs","processed_entries":12,"total_entries":120,"processed_bytes":1048576,"total_bytes":10485760,"speed_bytes_per_sec":52428800.0,"percent":10.0}
```

Completion and query output:

| Subcommand | `--json` output |
| :--- | :--- |
| `a` / `x` / `patch` / `convert` / `par2 create` / `par2 repair` | `{"event":"complete","result":{...}}` |
| `a -u` / `d` | `{"event":"complete","action":"update"}` or `{"event":"complete","action":"delete"}` |
| `l` | `{"info":{...},"entries":[...]}` |
| `t` / `hash --verify` / `repair` / `diff` / `pw check` | JSON for the corresponding report object |
| `split` / `join` | `{"volumes":[...]}` / `{"output":"...","bytes":N}` |
| `info` | Diagnostics plus format-capability JSON |
| `bench` | Engine baseline metrics + `comparison` format/level matrix + `reports` exported paths |
| `vault list` / `pw gen` | Label list / `{"password":"...","strength":{...}}` (plaintext password is emitted) |
| `sfx` | Emits `{"event":"sfx-summary",...}` (composition and risk warnings) first, then `{"event":"complete","result":{...}}` after generation; `--dry-run` emits only `sfx-summary` |
| `mount` / `unmount` / `mounts` | `{"event":"mounted",...}` / `{"event":"unmount","target":"...","ok":true}` / mount-record array |
| `update-manifest` | JSON summary `{"output":"...","version":"...","assets":N,"signed_ed25519":...,"signed_sm2":...}` |

> Without `--json`, progress lines go to stderr and human-readable results go to stdout.
