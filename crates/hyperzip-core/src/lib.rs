//! HyperZip Core Engine.
//!
//! Exports the unified `HyperEngine` API, format backends, Security Shield,
//! Smart Engine, PAR2 Recovery Sets, DPAPI Password Vault,
//! Hybrid-Core Lock-Free Pipeline, Encoding Detector, Split Volumes, and Hashing.
//!
//! # Cargo features
//!
//! The engine is compiled in slices so that embedders only pay for what they use:
//!
//! | Feature             | What it enables                                              |
//! |---------------------|--------------------------------------------------------------|
//! | `format-tar`        | `.tar` / `.tar.*` and the single-stream codecs + Zstd dicts   |
//! | `format-readonly`   | RAR / CAB / LZH / AR / DEB / CPIO / RPM                       |
//! | `format-images`     | ISO / WIM / DMG / VHD / VHDX (+ LZFSE, UDF, FAT/exFAT/NTFS)  |
//! | `format-installers` | MSI / MSP / MST, NSIS, Inno Setup                             |
//! | `par2-gpu`          | DX12 compute-shader acceleration for PAR2 recovery sets       |
//! | `mount`             | WinFsp read-only drive mounts                                 |
//! | `updater`           | Signed auto-update manifests and download/apply pipeline      |
//! | `sign`              | Unified file signing (Ed25519 / ECDSA P-256 / SM2)            |
//! | `sfx-build`         | Building self-extracting `.exe` packages                      |
//! | `full` (default)    | All of the above                                              |
//!
//! The `hyperzip-sfx-stub` shell builds against `default-features = false`
//! with no format features at all, so it only links the ZIP / 7z extractors.

pub mod batch;
pub mod composition;
pub mod config;
pub mod content_search;
#[cfg(feature = "format-tar")]
pub mod dict;
pub mod diff;
pub mod encoding;
pub mod engine;
pub mod error;
pub mod formats;
pub mod hash;
pub mod health;
#[cfg(feature = "mount")]
pub mod mount;
pub mod par2;
pub mod password;
pub mod progress;
pub mod scheduler;
pub mod security;
pub mod sfx;
#[cfg(feature = "sfx-build")]
mod sfx_pe;
pub mod sfx_sign;
#[cfg(feature = "sign")]
pub mod sign;
#[cfg(feature = "sign")]
pub mod sm2_sign;
mod sm3_fast;
pub mod smart;
pub mod split;
pub mod strategy;
pub mod theme;
pub mod types;
#[cfg(feature = "updater")]
pub mod updater;
pub mod vault;

pub use batch::{BatchConvertReport, BatchExtractReport, BatchFailure, ConvertPasswordMode};
pub use composition::{
    ArchiveComposition, CompressionAdvice, DuplicateGroup, PreCompressAnalysis, UsageStat,
    DEFAULT_TOP_N,
};
pub use config::{CompressTemplate, HyperConfig, ThemeMode};
pub use diff::{
    build_incremental_patch, diff_archives, ArchiveDiffReport, DiffEntry, DiffKind, DiffOptions,
};
pub use encoding::EncodingChoice;
pub use engine::{CompressReport, HyperEngine, MemoryArchiveEntry};
pub use error::{HyperError, HyperResult};
pub use hash::{FileHashes, HashAlgorithm};
pub use health::{
    corrupt_entries_to_health, file_fingerprint, scan_archive_health_cached, HealthBadEntry,
    HealthCache, HealthCacheEntry, HealthReport,
};
pub use password::{
    evaluate_password_strength, generate_strong_password, PasswordGenOptions, PasswordStrength,
    PasswordStrengthReport,
};
pub use progress::ProgressReader;
pub use security::{
    contains_bidi_override, detect_archive_encryption, format_safe_display_name,
    inspect_entry_risk, is_os_junk_file, is_risk_visible, ArchiveEncryption, FileRiskKind,
    FileRiskReport, RiskLevel, SecurityPolicy,
};
pub use sfx::{
    expand_sfx_command, expand_sfx_placeholders, locate_sfx_stub, SfxManifest, SfxPayloadFormat,
    SfxSpec, SfxVersionInfo,
};
#[cfg(feature = "sfx-build")]
pub use sfx::{write_sfx, SfxBuildReport};
pub use sfx_sign::{locate_signtool, sign_executable, SfxSignOptions, SIGNTOOL_ENV_VAR};
#[cfg(feature = "sign")]
pub use sign::{
    generate_keypair as generate_sign_keypair, sign_file, verify_file, SignAlgorithm,
    UnifiedKeyPair, UnifiedSignatureFile, UnifiedVerifyReport,
};
#[cfg(feature = "sign")]
pub use sm2_sign::{
    der_to_signature_hex, generate_sm2_keypair, sign_file_sm2, sign_file_sm2_der,
    signature_hex_to_der, sm2_sign_bytes, sm2_verify_bytes, verify_file_sm2, verify_file_sm2_der,
    Sm2KeyPair, Sm2SignatureFile, Sm2VerifyReport, DEFAULT_DIST_ID,
};
pub use strategy::{parse_rules, CompressRule, FileStrategy};
pub use types::{
    ArchiveEntry, ArchiveFormat, ArchiveInfo, CancelToken, CodecChoice, CompressOptions,
    CompressionPreset, CorruptEntryReport, ExtractOptions, ExtractReport, FaultPolicy,
    MsiFeatureFilter, OverwritePolicy, ProgressCallback, ProgressEvent, RepairReport, TestReport,
};
#[cfg(feature = "updater")]
pub use updater::{
    apply_update, build_update_asset, check_for_update, cleanup_stale_executables,
    download_and_verify, is_newer_version, manifest_url_for_config, select_asset, AppVersion,
    ApplyOutcome, InstallKind, UpdateAsset, UpdateCheckResult, UpdatePayload, VerifiedDownload,
};
pub use vault::{PasswordVault, Sm2KeySummary, VaultEntrySummary};
