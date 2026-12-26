use crate::cli::args::{
    CliCodec, CliConflict, CliFaultPolicy, CliHashAlgo, CliPreset, CliSfxLang, CliSfxPayload,
    Par2Cmd, PwCmd, ShellCmd, SignCmd, Sm2Cmd, TemplateCmd, VaultCmd,
};
use clap::Subcommand;
use std::path::PathBuf;

#[allow(clippy::large_enum_variant)]
#[derive(Subcommand)]
pub(crate) enum Commands {
    /// Compress files/folders into an archive (or update existing archive)
    #[command(alias = "add", alias = "compress")]
    A {
        /// Destination archive path (e.g. out.zip, out.7z, out.tar.zst)
        archive: PathBuf,
        /// Input files or directories to compress
        #[arg(required = true)]
        inputs: Vec<PathBuf>,
        /// Compression preset (fast | balanced | ultra | custom)
        #[arg(long, value_enum, default_value_t = CliPreset::Balanced)]
        preset: CliPreset,
        /// Explicit codec override
        #[arg(long, value_enum, default_value_t = CliCodec::Auto)]
        codec: CliCodec,
        /// Compression level override
        #[arg(long)]
        level: Option<i32>,
        /// Dictionary size in MB (for 7z LZMA2/LZMA)
        #[arg(long)]
        dict_mb: Option<u32>,
        /// Block size in MB (for multi-threaded chunked compression)
        #[arg(long)]
        block_mb: Option<u32>,
        /// Auto-switch pre-compressed media/archives to Store (default: enabled)
        #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
        smart_store: bool,
        /// Enable type-clustered solid sorting (default: enabled)
        #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
        solid_cluster: bool,
        /// AES-256 encryption password
        #[arg(short = 'p', long)]
        password: Option<String>,
        /// Encrypt filenames/headers (.7z)
        #[arg(long)]
        encrypt_headers: bool,
        /// Archive comment (.zip)
        #[arg(long)]
        comment: Option<String>,
        /// Split into volumes (e.g. 100MB, 500MB, 2GB, 4GB, fat32)
        #[arg(long)]
        split: Option<String>,
        /// Create a PAR2 recovery set (.par2) with N% redundancy (5..50)
        #[arg(long)]
        recovery: Option<u8>,
        /// Update/append into an existing archive instead of recreating
        #[arg(short = 'u', long)]
        update: bool,
        /// Privacy / Clean Mode: strip timestamps, ACL/owner metadata, and OS junk files
        #[arg(long)]
        privacy: bool,
        /// Delete source files/folders after successful archiving
        #[arg(long)]
        delete_sources: bool,
        /// Exclude patterns (comma-separated or repeatable, e.g. -x target/,node_modules/,.git/,*.tmp)
        #[arg(short = 'x', long = "exclude", value_delimiter = ',')]
        exclude: Vec<String>,
        /// Automatically load `.gitignore` rules from input directories
        #[arg(long)]
        gitignore: bool,
        /// Apply a saved compression template from hyperzip.json
        #[arg(long)]
        template: Option<String>,
        /// Disable large-file ZIP parallel compression: large Zstd entries fall back to
        /// single-frame output (strict third-party ZIP+Zstd compatibility) and large Deflate
        /// entries (>= 16 MiB) skip pigz-style multithreaded chunking
        #[arg(long)]
        no_zip_parallel: bool,
        /// Train and embed a Zstd custom dictionary for many similar small files
        /// (auto-sampled from inputs; applies to .tar.zst / .zst; extraction auto-detects it)
        #[arg(long)]
        zstd_dict: bool,
        /// Maximum Zstd dictionary size in KB (16..=110, default: 110)
        #[arg(long, value_name = "KB")]
        zstd_dict_size_kb: Option<u32>,
        /// `.tar` / `.tar.*` hard-link deduplication: store byte-identical files
        /// after the first one as TAR hard links so the content is written only once
        #[arg(long)]
        tar_hardlink_dedup: bool,
        /// Mixed compression strategy rule for matched files, repeatable (last match wins).
        /// Syntax: PATTERN=CODEC[:LEVEL|:PRESET|:dict=MiB]
        /// e.g. --rule "*.log=zstd:ultra" --rule "*.png=store" --rule "*.db=lzma2"
        /// Applies per file inside .zip and .7z archives; single-stream formats ignore it.
        #[arg(long = "rule", value_name = "PATTERN=SPEC")]
        rule: Vec<String>,
    },

    /// Extract an archive
    #[command(alias = "extract")]
    X {
        /// Archive path to extract
        archive: PathBuf,
        /// Destination directory (default: current directory)
        #[arg(short = 'o', long, default_value = ".")]
        output: PathBuf,
        /// Smart Extract: single root -> direct; multiple loose items -> auto subfolder
        #[arg(long)]
        smart: bool,
        /// Overwrite existing files (default: true)
        #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
        overwrite: bool,
        /// Conflict policy for existing files: overwrite | skip | rename (auto "name (1).ext")
        #[arg(long, value_enum, default_value_t = CliConflict::Overwrite)]
        conflict: CliConflict,
        /// Decryption password
        #[arg(short = 'p', long)]
        password: Option<String>,
        /// Disable automatic DPAPI Password Vault trial
        #[arg(long)]
        no_vault: bool,
        /// Filename encoding: auto | utf-8 | gbk | gb18030 | shift-jis | big5 | euc-kr | windows-1252
        #[arg(long, default_value = "auto")]
        encoding: String,
        /// Fault policy for damaged archives: strict | skip-corrupt | best-effort
        #[arg(long, value_enum, default_value_t = CliFaultPolicy::Strict)]
        fault_policy: CliFaultPolicy,
        /// Extract only specific entry path(s)
        #[arg(long)]
        only: Vec<String>,
        /// Zip Bomb max compression ratio threshold (default: 100.0)
        #[arg(long)]
        max_ratio: Option<f64>,
        /// Disable Mark of the Web (Zone.Identifier) inheritance on extracted files
        #[arg(long)]
        no_motw: bool,
        /// Run Windows Defender (MpCmdRun.exe) scan before extracting
        #[arg(long)]
        defender_scan: bool,
        /// Run Windows AMSI in-memory scan on extracted files
        #[arg(long)]
        amsi_scan: bool,
        /// Block extraction of filenames containing RTLO / bidi override characters
        /// (now on by default; see `--no-block-rtlo` to disable)
        #[arg(long)]
        block_rtlo: bool,
        /// Disable the default RTLO / bidi override hard block during extraction
        #[arg(long)]
        no_block_rtlo: bool,
        /// Skip Windows Defender (MpCmdRun.exe) custom scan even when enabled.
        /// Useful when Defender false-positives on legitimate packed/self-extracting archives.
        #[arg(long)]
        no_defender: bool,
        /// MSI Feature to include (repeatable). Resolved through the MSI Feature tree.
        #[arg(long = "msi-feature", value_name = "FEATURE")]
        msi_features: Vec<String>,
        /// MSI Feature to exclude (repeatable)
        #[arg(long = "msi-exclude-feature", value_name = "FEATURE")]
        msi_exclude_features: Vec<String>,
        /// Do not pull in child features of an included / excluded MSI Feature
        #[arg(long)]
        msi_no_feature_children: bool,
        /// MSI patch package (.msp) applied to the database before extraction
        #[arg(long, value_name = "FILE.MSP")]
        msi_patch: Option<PathBuf>,
        /// MSI transform (.mst) applied before extraction (repeatable, order matters)
        #[arg(long = "msi-transform", value_name = "FILE.MST")]
        msi_transforms: Vec<PathBuf>,
        /// Base MSI used when extracting a standalone .msp / .mst patch
        #[arg(long, value_name = "FILE.MSI")]
        msi_base: Option<PathBuf>,
    },

    /// List archive contents
    #[command(alias = "list")]
    L {
        /// Archive path
        archive: PathBuf,
        /// Filename encoding override
        #[arg(long, default_value = "auto")]
        encoding: String,
        /// Decryption password
        #[arg(short = 'p', long)]
        password: Option<String>,
        /// Filter entries by substring or regex
        #[arg(short = 'f', long)]
        filter: Option<String>,
        /// Disable DPAPI Password Vault auto-trial
        #[arg(long)]
        no_vault: bool,
    },

    /// Test archive integrity and run Security Shield audit
    #[command(alias = "test")]
    T {
        /// Archive path
        archive: PathBuf,
        /// Decryption password
        #[arg(short = 'p', long)]
        password: Option<String>,
        /// Filename encoding override
        #[arg(long, default_value = "auto")]
        encoding: String,
    },

    /// Delete entries from a writable archive (.zip, .7z, .tar.*)
    #[command(alias = "delete")]
    D {
        /// Archive path
        archive: PathBuf,
        /// Entry paths inside the archive to delete
        #[arg(required = true)]
        entries: Vec<String>,
        /// Decryption password (if modifying encrypted .7z)
        #[arg(short = 'p', long)]
        password: Option<String>,
    },

    /// Compute or verify BLAKE3 / SHA-256 / CRC32 hashes and checksum manifests
    Hash {
        /// Files to hash (or manifest file when --verify is set)
        paths: Vec<PathBuf>,
        /// Export manifest to file (e.g. checksums.sha256 or checksums.blake3)
        #[arg(long)]
        export: Option<PathBuf>,
        /// Algorithm for export/verify (verify auto-detects from manifest extension when omitted)
        #[arg(long, value_enum)]
        algo: Option<CliHashAlgo>,
        /// Verify a manifest file (.sha256 / .blake3 / .crc32)
        #[arg(long)]
        verify: Option<PathBuf>,
    },

    /// Repair/salvage a damaged archive (uses sibling .par2 if present, else raw ZIP scavenger)
    Repair {
        /// Damaged archive path
        archive: PathBuf,
        /// Output directory for salvaged files
        #[arg(short = 'o', long, default_value = "recovered")]
        output: PathBuf,
        /// Filename encoding override
        #[arg(long, default_value = "auto")]
        encoding: String,
    },

    /// Compare two archives entry-by-entry (added / removed / modified / identical)
    Diff {
        /// Base (older) archive
        base: PathBuf,
        /// Target (newer) archive
        target: PathBuf,
        /// Password for the base archive
        #[arg(short = 'p', long)]
        base_password: Option<String>,
        /// Password for the target archive
        #[arg(long)]
        target_password: Option<String>,
        /// Disable automatic DPAPI Password Vault trial
        #[arg(long)]
        no_vault: bool,
        /// Filename encoding override
        #[arg(long, default_value = "auto")]
        encoding: String,
        /// Include unchanged (identical) entries in the report
        #[arg(long)]
        include_identical: bool,
    },

    /// Build an incremental patch archive with entries added/changed in target vs base
    Patch {
        /// Base (older) archive
        base: PathBuf,
        /// Target (newer) archive
        target: PathBuf,
        /// Output patch archive path (e.g. patch.zip, patch.7z)
        output: PathBuf,
        /// Password for the base archive
        #[arg(short = 'p', long)]
        base_password: Option<String>,
        /// Password for the target archive
        #[arg(long)]
        target_password: Option<String>,
        /// Disable automatic DPAPI Password Vault trial
        #[arg(long)]
        no_vault: bool,
        /// Compression preset for the patch archive
        #[arg(long, value_enum, default_value_t = CliPreset::Balanced)]
        preset: CliPreset,
        /// Explicit codec override for the patch archive
        #[arg(long, value_enum, default_value_t = CliCodec::Auto)]
        codec: CliCodec,
        /// Compression level override for the patch archive
        #[arg(long)]
        level: Option<i32>,
        /// AES-256 password for the patch archive itself
        #[arg(long)]
        password: Option<String>,
        /// Encrypt patch archive filenames/headers (.7z)
        #[arg(long)]
        encrypt_headers: bool,
    },

    /// Repack a read-only archive (RAR/CAB/ISO/MSI/...) into a writable ZIP/7z/TAR archive
    Convert {
        /// Input archive (any readable format)
        input: PathBuf,
        /// Output archive (.zip, .7z, .tar.zst, ...)
        output: PathBuf,
        /// Password for the input archive
        #[arg(short = 'p', long)]
        password: Option<String>,
        /// Disable automatic DPAPI Password Vault trial for the input archive
        #[arg(long)]
        no_vault: bool,
        /// Compression preset for the output archive
        #[arg(long, value_enum, default_value_t = CliPreset::Balanced)]
        preset: CliPreset,
        /// Explicit codec override for the output archive
        #[arg(long, value_enum, default_value_t = CliCodec::Auto)]
        codec: CliCodec,
        /// Compression level override for the output archive
        #[arg(long)]
        level: Option<i32>,
        /// AES-256 password for the output archive
        #[arg(long = "out-password")]
        out_password: Option<String>,
        /// Encrypt output archive filenames/headers (.7z)
        #[arg(long)]
        encrypt_headers: bool,
        /// Split the output archive into volumes (e.g. 500MB)
        #[arg(long)]
        split: Option<String>,
        /// Create a PAR2 recovery set (.par2) with N% redundancy (5..50)
        #[arg(long)]
        recovery: Option<u8>,
        /// Delete the input archive after a successful conversion
        #[arg(long)]
        delete_source: bool,
    },

    /// Split a file into numbered volumes (.001, .002, ...)
    Split {
        file: PathBuf,
        /// Volume size (e.g. 100MB, 500MB, 2GB, 4GB, fat32)
        #[arg(short = 's', long, default_value = "100MB")]
        size: String,
        /// Delete original file after splitting
        #[arg(long)]
        remove_source: bool,
    },

    /// Recombine split volumes (.001, .002, ...) back into a single file
    Join {
        first_volume: PathBuf,
        #[arg(short = 'o', long)]
        output: PathBuf,
    },

    /// Create, verify, or repair standard PAR2 (.par2) recovery sets
    Par2 {
        #[command(subcommand)]
        action: Par2Cmd,
    },

    /// Manage Windows DPAPI local encrypted Password Vault
    Vault {
        #[command(subcommand)]
        action: VaultCmd,
    },

    /// Strong password generator & offline weak-password checker
    Pw {
        #[command(subcommand)]
        action: PwCmd,
    },

    /// Manage Windows 11/10 Explorer right-click menu & file associations
    Shell {
        #[command(subcommand)]
        action: ShellCmd,
    },

    /// Display CPU SIMD capabilities, P/E hybrid core topology, and supported formats
    Info,

    /// Run format/ratio/speed benchmarks and engine micro-benchmarks
    Bench {
        /// Number of synthetic 4KB files in the benchmark corpus (default: 4000)
        #[arg(long, default_value_t = 4000)]
        small_files: usize,

        /// Comma-separated formats to compare (e.g. zip,7z,tar.zst,tar.gz,tar.xz,tar.bz2)
        #[arg(long, value_delimiter = ',', value_name = "FORMATS")]
        formats: Option<Vec<String>>,

        /// Comma-separated presets to compare: fast, balanced, ultra (default: all three)
        #[arg(long, value_enum, value_delimiter = ',', conflicts_with = "levels")]
        presets: Option<Vec<CliPreset>>,

        /// Comma-separated explicit compression levels (e.g. 1,5,9; clamped per codec)
        #[arg(long, value_delimiter = ',', value_name = "LEVELS")]
        levels: Option<Vec<i32>>,

        /// Benchmark a custom file or directory instead of the synthetic corpus
        #[arg(long, value_name = "PATH")]
        input: Option<PathBuf>,

        /// Number of rounds per format/level combination (reports the average)
        #[arg(long, default_value_t = 1)]
        rounds: usize,

        /// Skip extraction timing (compression ratio and speed only)
        #[arg(long)]
        skip_extract: bool,

        /// Export report file(s); format inferred from extension (.md, .csv, .html, .json). Repeatable
        #[arg(long, visible_alias = "output", value_name = "PATH")]
        report: Vec<PathBuf>,
    },

    /// Chinese national cryptography SM2 (GM/T 0003-2012) + SM3 signing & verification
    Sm2 {
        #[command(subcommand)]
        action: Sm2Cmd,
    },

    /// Rename an entry inside a writable archive (.zip, .7z, .tar.*)
    #[command(alias = "rename", alias = "mv")]
    Rn {
        archive: PathBuf,
        old_path: String,
        new_path: String,
        /// Decryption password (if encrypted)
        #[arg(short = 'p', long)]
        password: Option<String>,
        #[arg(long)]
        no_vault: bool,
    },

    /// Batch-compress each input file/folder into its own separate archive
    #[command(alias = "bc")]
    BatchCompress {
        #[arg(required = true)]
        inputs: Vec<PathBuf>,
        /// Target archive format extension (e.g. zip, 7z, tar.zst)
        #[arg(long, default_value = "zip")]
        to: String,
        /// Output directory (default: next to each input)
        #[arg(short = 'o', long)]
        output: Option<PathBuf>,
        #[arg(long, value_enum, default_value_t = CliPreset::Balanced)]
        preset: CliPreset,
        #[arg(short = 'x', long = "exclude", value_delimiter = ',')]
        exclude: Vec<String>,
        #[arg(long)]
        gitignore: bool,
        #[arg(long)]
        template: Option<String>,
        #[arg(short = 'p', long)]
        password: Option<String>,
    },

    /// Batch-extract each archive concurrently into its own same-named subfolder
    #[command(alias = "bx")]
    BatchExtract {
        #[arg(required = true)]
        archives: Vec<PathBuf>,
        /// Base output directory (default: next to each archive)
        #[arg(short = 'o', long)]
        output: Option<PathBuf>,
        #[arg(long, value_enum, default_value_t = CliConflict::Overwrite)]
        conflict: CliConflict,
        #[arg(short = 'p', long)]
        password: Option<String>,
        #[arg(long)]
        no_vault: bool,
        /// Number of archives to extract concurrently (default: auto, 1..4; overrides global -j)
        #[arg(long)]
        jobs: Option<usize>,
    },

    /// Batch-convert multiple archives into another writable format (e.g. .7z, .tar.zst)
    #[command(alias = "bconv")]
    BatchConvert {
        #[arg(required = true)]
        archives: Vec<PathBuf>,
        /// Target archive format extension (e.g. 7z, zip, tar.zst, tar.gz)
        #[arg(long, default_value = "7z")]
        to: String,
        /// Output directory (default: next to each source archive)
        #[arg(short = 'o', long)]
        output: Option<PathBuf>,
        #[arg(long, value_enum, default_value_t = CliPreset::Balanced)]
        preset: CliPreset,
        /// Source archive decryption password
        #[arg(short = 'p', long)]
        password: Option<String>,
        #[arg(long)]
        no_vault: bool,
        /// Number of archives to convert concurrently (default: auto, 1..2; overrides global -j)
        #[arg(long)]
        jobs: Option<usize>,
        /// Reuse the source archive's password on converted outputs (zip/7z only)
        #[arg(long, conflicts_with = "out_password")]
        keep_password: bool,
        /// Password for the converted output archives (zip/7z only)
        #[arg(long = "out-password", conflicts_with = "keep_password")]
        out_password: Option<String>,
        /// Source filename encoding to transcode (auto, utf8, gbk, shift-jis, big5, ...)
        #[arg(long, default_value = "auto")]
        encoding: String,
    },

    /// View or edit a ZIP archive comment (in-place O(1) update, no rebuild)
    Comment {
        /// ZIP archive path
        archive: PathBuf,
        /// New comment text (omit to print the current comment)
        text: Option<String>,
        /// Clear the archive comment
        #[arg(long, conflicts_with = "text")]
        clear: bool,
    },

    /// Manage shared compression configuration templates (stored in hyperzip.json)
    Template {
        #[command(subcommand)]
        action: TemplateCmd,
    },

    /// Unified file signing & verification (Ed25519 / ECDSA P-256 / SM2)
    Sign {
        #[command(subcommand)]
        action: SignCmd,
    },

    /// Pre-compression smart analysis of the files that would be packed
    /// (duplicate detection, space usage, Zstd dictionary hints, suggested rules)
    Analyze {
        /// Input files or folders to analyse
        #[arg(required = true)]
        inputs: Vec<PathBuf>,
        /// Exclude patterns (comma-separated or repeatable)
        #[arg(short = 'x', long = "exclude", value_delimiter = ',')]
        exclude: Vec<String>,
        /// Automatically load `.gitignore` rules from input directories
        #[arg(long)]
        gitignore: bool,
        /// Privacy / Clean Mode: strip timestamps, ACL/owner metadata, and OS junk files
        #[arg(long)]
        privacy: bool,
        /// Number of top directories / extensions to report (default: 10)
        #[arg(long, default_value_t = 10)]
        top: usize,
        /// Only print the suggested mixed-compression rules
        #[arg(long)]
        rules_only: bool,
    },

    /// Create a single-file self-extracting `.exe` (SFX) with a minimal GUI stub
    Sfx {
        /// Output self-extracting executable path (e.g. setup.exe)
        output: PathBuf,
        /// Input files or directories to pack
        #[arg(required = true)]
        inputs: Vec<PathBuf>,
        /// Inner payload archive format (7z supports AES-256/header encryption; zip is widely compatible)
        #[arg(long = "payload", value_enum, default_value_t = CliSfxPayload::SevenZ)]
        payload: CliSfxPayload,
        /// Default extraction folder shown by the stub (supports %VAR% and {exe_dir}); default: <exe dir>\<exe stem>
        #[arg(long)]
        extract_dir: Option<String>,
        /// Command to run after successful extraction (working dir = extraction folder; supports {dir} / %OUTDIR%)
        #[arg(long)]
        run: Option<String>,
        /// Optional password hint shown beside the password box
        #[arg(long)]
        hint: Option<String>,
        /// Window/package title shown by the stub (default: output file stem)
        #[arg(long)]
        title: Option<String>,
        /// Stub UI language (auto detects the recipient's Windows UI language)
        #[arg(long, value_enum, default_value_t = CliSfxLang::Auto)]
        lang: CliSfxLang,
        /// SFX stub executable path (default: hyperzip-sfx-stub.exe beside hzip or HYPERZIP_SFX_STUB)
        #[arg(long)]
        stub: Option<PathBuf>,
        /// AES-256 password for the inner archive (the stub prompts the recipient for it)
        #[arg(short = 'p', long)]
        password: Option<String>,
        /// Encrypt 7z filenames/headers as well
        #[arg(long)]
        encrypt_headers: bool,
        /// Only print the content composition and risk warnings without creating the .exe
        #[arg(long)]
        dry_run: bool,
        /// Compression preset (fast | balanced | ultra | custom)
        #[arg(long, value_enum, default_value_t = CliPreset::Balanced)]
        preset: CliPreset,
        /// Explicit codec override for the inner payload
        #[arg(long, value_enum, default_value_t = CliCodec::Auto)]
        codec: CliCodec,
        /// Compression level override
        #[arg(long)]
        level: Option<i32>,
        /// Dictionary size in MB (for 7z LZMA2/LZMA)
        #[arg(long)]
        dict_mb: Option<u32>,
        /// Block size in MB (for multi-threaded chunked compression)
        #[arg(long)]
        block_mb: Option<u32>,
        /// Auto-switch pre-compressed media/archives to Store (default: enabled)
        #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
        smart_store: bool,
        /// Enable type-clustered solid sorting (default: enabled)
        #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
        solid_cluster: bool,
        /// Privacy / Clean Mode: strip timestamps, ACL/owner metadata, and OS junk files
        #[arg(long)]
        privacy: bool,
        /// Delete source files/folders after successful SFX creation
        #[arg(long)]
        delete_sources: bool,
        /// Exclude patterns (comma-separated or repeatable, e.g. -x target/,node_modules/,.git/,*.tmp)
        #[arg(short = 'x', long = "exclude", value_delimiter = ',')]
        exclude: Vec<String>,
        /// Automatically load `.gitignore` rules from input directories
        #[arg(long)]
        gitignore: bool,
        /// Disable large-file ZIP parallel compression (ZIP payload only)
        #[arg(long)]
        no_zip_parallel: bool,
        /// Custom .ico icon embedded into the SFX executable (PE RT_ICON / RT_GROUP_ICON)
        #[arg(long)]
        icon: Option<PathBuf>,
        /// Company name in the executable's version information
        #[arg(long)]
        company: Option<String>,
        /// Product name in the executable's version information
        #[arg(long)]
        product: Option<String>,
        /// File description in the version information (also used as the signature description)
        #[arg(long)]
        description: Option<String>,
        /// Legal copyright text in the version information
        #[arg(long)]
        copyright: Option<String>,
        /// Numeric file version, up to four numbers (default 1.0.0.0 when version info is used)
        #[arg(long)]
        file_version: Option<String>,
        /// Numeric product version (defaults to --file-version)
        #[arg(long)]
        product_version: Option<String>,
        /// Sign the finished .exe with Authenticode using a PFX certificate via signtool.exe
        #[arg(long)]
        sign_cert: Option<PathBuf>,
        /// Password for --sign-cert (prefer the HYPERZIP_SFX_SIGN_PASSWORD environment variable)
        #[arg(long, env = "HYPERZIP_SFX_SIGN_PASSWORD", hide_env_values = true)]
        sign_password: Option<String>,
        /// Sign using a certificate in the local store, selected by SHA-1 thumbprint
        #[arg(long)]
        sign_thumbprint: Option<String>,
        /// RFC 3161 timestamp server URL used with Authenticode signing
        #[arg(long)]
        timestamp_url: Option<String>,
        /// Explicit signtool.exe path (auto-detected in PATH / Windows Kits by default)
        #[arg(long)]
        signtool: Option<PathBuf>,
    },

    /// Mount a .zip / .7z / .iso / .vhd as a read-only drive (optional WinFsp runtime)
    Mount {
        /// Archive or disk image to mount
        archive: PathBuf,
        /// Drive letter to use (e.g. X); defaults to the next free drive from Z: downwards
        #[arg(short = 'd', long)]
        drive: Option<char>,
        /// Volume label shown in Explorer
        #[arg(long)]
        label: Option<String>,
        /// Archive password (the DPAPI vault is also tried unless --no-vault)
        #[arg(short = 'p', long)]
        password: Option<String>,
        /// Do not auto-try passwords from the DPAPI Password Vault
        #[arg(long)]
        no_vault: bool,
        /// Source filename encoding to transcode (auto, utf8, gbk, shift-jis, big5, ...)
        #[arg(long, default_value = "auto")]
        encoding: String,
    },

    /// Unmount a HyperZip read-only drive (drive letter or stop-event name)
    Unmount {
        /// Drive letter (X or X:) or the mount stop-event name
        target: String,
    },

    /// List currently registered read-only mounts
    Mounts,

    /// Build a release `update.json` manifest (release pipeline helper)
    UpdateManifest {
        /// Version string (e.g. 1.2.3 or v1.2.3)
        #[arg(long)]
        version: String,
        /// Release notes text
        #[arg(long)]
        notes: Option<String>,
        /// Read release notes from a file (overrides --notes)
        #[arg(long)]
        notes_file: Option<PathBuf>,
        /// Release channel (stable / beta); default stable
        #[arg(long, default_value = "stable")]
        channel: String,
        /// Published-at ISO-8601 timestamp (default: now, UTC)
        #[arg(long)]
        published_at: Option<String>,
        /// Base URL prepended to each asset file name to form the download URL
        #[arg(long)]
        base_url: String,
        /// Asset file to include (repeatable)
        #[arg(long = "asset", required = true)]
        assets: Vec<PathBuf>,
        /// Asset kind (portable-zip | exe | zip | msi); inferred from extension when omitted
        #[arg(long = "asset-kind")]
        asset_kinds: Vec<String>,
        /// Output path for the manifest (default: update.json)
        #[arg(short = 'o', long)]
        output: Option<PathBuf>,
    },
}
