//! Archive Integrity Health Dashboard (PRD Section 8).
//!
//! When a `.zip` / `.7z` archive is opened in the GUI, a background scan
//! verifies every entry's stored CRC32 without writing anything to disk. The
//! resulting report powers the "X% integrity health" dashboard tile and the
//! one-click PAR2 recovery-set creation / repair actions.

use crate::error::{HyperError, HyperResult};
use crate::formats::zip_engine;
use crate::par2;
use crate::types::{
    ArchiveFormat, CancelToken, CorruptEntryReport, ExtractOptions, ProgressCallback, ProgressEvent,
};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::Instant;

/// One damaged entry as shown on the health dashboard.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthBadEntry {
    pub path: String,
    /// "crc32" | "blake3" | "decrypt" | "decode"
    pub kind: String,
    pub detail: String,
}

/// Default per-entry size cap for the automatic (background) health scan:
/// entries larger than this are skipped so opening a multi-GB archive stays
/// responsive. A manual re-check always verifies every entry.
pub const AUTO_SCAN_ENTRY_LIMIT_BYTES: u64 = 32 * 1024 * 1024;

/// Default total decompression budget for the automatic health scan. Without
/// it, an archive made of many medium-sized entries (each below the per-entry
/// cap) would still take seconds to minutes to verify.
pub const AUTO_SCAN_TOTAL_LIMIT_BYTES: u64 = 256 * 1024 * 1024;

/// Full health report returned by [`scan_archive_health`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthReport {
    pub archive_path: PathBuf,
    pub format: ArchiveFormat,
    /// Entries whose CRC32 could be verified (directories excluded).
    pub checked_entries: usize,
    /// Entries not verified because they exceed the caller's size limit.
    #[serde(default)]
    pub skipped_entries: usize,
    pub corrupted_entries: Vec<HealthBadEntry>,
    /// 0.0 ..= 1.0 — share of checked entries that failed verification.
    pub corrupted_ratio: f32,
    /// Pre-computed integrity percentage ready for the health tile ("95%").
    pub health_percent_text: String,
    /// Whole-archive digest. Always `None`: the health scan verifies per-entry
    /// CRC32 only (use the Hash dialog for an archive-level BLAKE3).
    pub blake3: Option<String>,
    /// Whether a sibling `<archive>.par2` recovery set exists on disk.
    pub has_recovery_record: bool,
    /// Whether the archive contains encrypted entries (scan ran vault
    /// passwords; entries without a usable password are skipped, not failed).
    pub has_encrypted_entries: bool,
    pub elapsed_ms: u64,
    /// True when this report was served from the on-disk health cache
    /// (file fingerprint matched a previous full scan) instead of re-scanning.
    #[serde(default)]
    pub from_cache: bool,
}

/// Create the default health-scan `ExtractOptions` (best-effort, no disk writes).
fn health_scan_opts() -> ExtractOptions {
    ExtractOptions::default()
}

/// Scan every file entry of a `.zip` / `.7z` archive in the background:
/// decompress each entry and verify its stored CRC32.
///
/// This is intentionally non-destructive: nothing is extracted to disk.
/// Encrypted entries are checked against the supplied password list; entries
/// that still cannot be decrypted are reported as `encrypted_skipped` instead
/// of being counted as corruption.
///
/// Per-entry verification only: every scheduled entry is decompressed and its
/// stored CRC32 re-checked. No whole-archive digest pass is performed (that
/// would read the entire multi-GB file again); use the Hash dialog when an
/// archive-level BLAKE3 digest is needed.
///
/// `max_entry_bytes` / `max_total_bytes` bound the work: when `Some(limit)`,
/// entries whose uncompressed size exceeds `max_entry_bytes` — and any entry
/// past the cumulative `max_total_bytes` decompression budget — are not
/// decompressed (they are counted in [`HealthReport::skipped_entries`]).
/// Pass `None` for both for a full verification.
pub fn scan_archive_health(
    archive_path: &Path,
    password: Option<&str>,
    use_vault: bool,
    max_entry_bytes: Option<u64>,
    max_total_bytes: Option<u64>,
    cancel: &CancelToken,
    progress: Option<&ProgressCallback>,
) -> HyperResult<HealthReport> {
    let start = Instant::now();
    let topo = hyperzip_win::cpu::detect_cpu_topology();
    let _thread_guard = cancel.thread_registration_guard(&topo);
    let format = ArchiveFormat::detect(archive_path)
        .ok_or_else(|| HyperError::UnsupportedFormat(archive_path.display().to_string()))?;

    // Reuse the proven TestReport machinery for zip / 7z (CRC32 verified
    // during streaming decompression). Other formats fall through to a
    // structural listing only.
    let mut opts = health_scan_opts();
    opts.password = password.map(|s| s.to_string());
    opts.use_password_vault = use_vault;

    let has_recovery = par2::has_par2_set(archive_path);

    match format {
        ArchiveFormat::Zip | ArchiveFormat::SevenZ => {
            let passwords = crate::engine::gather_candidate_passwords(password, use_vault);
            let test = match format {
                ArchiveFormat::Zip => zip_engine::test_zip(
                    archive_path,
                    &opts,
                    &passwords,
                    cancel,
                    max_entry_bytes,
                    max_total_bytes,
                    progress,
                ),
                ArchiveFormat::SevenZ => crate::formats::sevenz_engine::test_7z(
                    archive_path,
                    &opts,
                    &passwords,
                    cancel,
                    max_entry_bytes,
                    max_total_bytes,
                    progress,
                ),
                _ => unreachable!(),
            };

            let test = match test {
                Ok(t) => t,
                Err(e) => {
                    // A fully damaged archive (bad central directory) still
                    // deserves a health dashboard entry — report it as 100%
                    // corruption rather than an error modal.
                    return Ok(HealthReport {
                        archive_path: archive_path.to_path_buf(),
                        format,
                        checked_entries: 0,
                        skipped_entries: 0,
                        corrupted_entries: vec![HealthBadEntry {
                            path: "".into(),
                            kind: "structural".into(),
                            detail: e.to_string(),
                        }],
                        corrupted_ratio: 1.0,
                        health_percent_text: "0%".into(),
                        blake3: None,
                        has_recovery_record: has_recovery,
                        has_encrypted_entries: false,
                        elapsed_ms: start.elapsed().as_millis() as u64,
                        from_cache: false,
                    });
                }
            };

            let checked = test.checked_entries;
            let corrupted: Vec<HealthBadEntry> = test
                .corrupted_entries
                .iter()
                .map(|c| HealthBadEntry {
                    path: c.entry_path.clone(),
                    kind: kind_for_reason(&c.reason),
                    detail: c.reason.clone(),
                })
                .collect();
            let bad = corrupted.len();
            let ratio = if checked > 0 {
                (bad as f32 / checked as f32).min(1.0)
            } else if bad > 0 {
                1.0
            } else {
                0.0
            };

            // Nothing was verified (all entries exceeded the size cap): report
            // "—" instead of a misleading 100%.
            let health_percent_text = if checked == 0 && test.skipped_entries > 0 {
                "—".to_string()
            } else {
                format_health_percent(checked, bad)
            };

            Ok(HealthReport {
                archive_path: archive_path.to_path_buf(),
                format,
                checked_entries: checked,
                skipped_entries: test.skipped_entries,
                corrupted_entries: corrupted,
                corrupted_ratio: ratio,
                health_percent_text,
                blake3: None,
                has_recovery_record: has_recovery,
                has_encrypted_entries: test.security_alerts.iter().any(|s| s.contains("encrypt")),
                elapsed_ms: start.elapsed().as_millis() as u64,
                from_cache: false,
            })
        }
        _ => {
            // Read-only / single-stream formats: structural listing only (no
            // payload verification is possible without a codec).
            emit_health_progress(progress, "health", 0, 1);
            let list = crate::engine::HyperEngine::list(
                archive_path,
                crate::encoding::EncodingChoice::Auto,
                password,
                use_vault,
            );
            let (checked, has_encrypted) = match list {
                Ok((_info, entries)) => {
                    let files = entries.iter().filter(|e| !e.is_dir).count();
                    let enc = entries.iter().any(|e| e.encrypted);
                    (files, enc)
                }
                Err(_) => (0, false),
            };
            emit_health_progress(progress, "health", 1, 1);
            Ok(HealthReport {
                archive_path: archive_path.to_path_buf(),
                format,
                checked_entries: checked,
                skipped_entries: 0,
                corrupted_entries: Vec::new(),
                corrupted_ratio: 0.0,
                health_percent_text: "—".into(),
                blake3: None,
                has_recovery_record: has_recovery,
                has_encrypted_entries: has_encrypted,
                elapsed_ms: start.elapsed().as_millis() as u64,
                from_cache: false,
            })
        }
    }
}

/// Map a `CorruptEntryReport` reason into a stable dashboard category.
fn kind_for_reason(reason: &str) -> String {
    let r = reason.to_ascii_lowercase();
    if r.contains("crc") {
        "crc32".into()
    } else if r.contains("password") {
        "decrypt".into()
    } else if r.contains("deflate") || r.contains("decode") || r.contains("stream") {
        "decode".into()
    } else {
        "io".into()
    }
}

/// Format health percentage with one decimal place when needed, never
/// reporting "100%" when at least one entry is corrupted or "0%" when at least
/// one entry passed.
pub fn format_health_percent(checked: usize, bad: usize) -> String {
    if bad == 0 {
        return "100%".to_string();
    }
    if checked == 0 || bad >= checked {
        return "0%".to_string();
    }
    let pct = ((checked - bad) as f64 / checked as f64) * 100.0;
    let clamped = pct.clamp(0.1, 99.9);
    let rounded = (clamped * 10.0).round() / 10.0;
    if (rounded.fract()).abs() < f64::EPSILON {
        format!("{:.0}%", rounded)
    } else {
        format!("{rounded:.1}%")
    }
}

/// Emit a `hyperzip://health-progress` style event through the generic progress
/// channel so the GUI can animate the background scan without blocking.
pub fn emit_health_progress(
    progress: Option<&ProgressCallback>,
    stage: &str,
    processed: usize,
    total: usize,
) {
    if let Some(cb) = progress {
        cb(ProgressEvent {
            stage: stage.to_string(),
            current_item: String::new(),
            processed_entries: processed,
            total_entries: total,
            processed_bytes: 0,
            total_bytes: 0,
            speed_bytes_per_sec: 0.0,
            percent: if total > 0 {
                (processed as f32 / total as f32 * 100.0).min(100.0)
            } else {
                0.0
            },
            current_volume: 1,
            total_volumes: 1,
        });
    }
}

/// Convert a raw `CorruptEntryReport` list into dashboard rows (used by the
/// GUI when it only has the legacy test report on hand).
pub fn corrupt_entries_to_health(entries: &[CorruptEntryReport]) -> Vec<HealthBadEntry> {
    entries
        .iter()
        .map(|c| HealthBadEntry {
            path: c.entry_path.clone(),
            kind: kind_for_reason(&c.reason),
            detail: c.reason.clone(),
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Large-archive health cache
// ---------------------------------------------------------------------------
//
// A full integrity scan of a multi-GB archive is expensive. For large files we
// record a cheap fingerprint (mtime + size + head/tail quick hash) next to the
// resulting HealthReport; when the same path is opened again and the fingerprint
// still matches, the previous report is reused and no re-scan is performed.

/// Bytes hashed from each end of the file for the quick fingerprint.
const FINGERPRINT_CHUNK: usize = 64 * 1024;

/// Cheap file identity used to decide whether a cached health report is still valid.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileFingerprint {
    pub mtime_ms: u64,
    pub size: u64,
    pub head_hash: u64,
    pub tail_hash: u64,
}

/// One cached health result keyed by the normalized archive path.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthCacheEntry {
    pub fingerprint: FileFingerprint,
    pub report: HealthReport,
    /// Unix timestamp (seconds) when this entry was written.
    pub saved_at: u64,
}

/// On-disk cache file (JSON map: normalized path → entry).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HealthCache {
    #[serde(default)]
    pub entries: std::collections::BTreeMap<String, HealthCacheEntry>,
}

/// Maximum number of cached reports retained (oldest evicted first).
const HEALTH_CACHE_MAX: usize = 256;

/// Path of the persistent health cache file.
pub fn health_cache_path() -> PathBuf {
    crate::config::data_dir().join("health_cache.json")
}

fn normalize_cache_key(path: &Path) -> String {
    path.to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase()
}

fn fnv1a64(bytes: &[u8]) -> u64 {
    const OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0000_0100_0000_01b3;
    let mut h = OFFSET;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(PRIME);
    }
    h
}

/// Compute a cheap (mtime, size, head/tail hash) fingerprint of `path`.
/// Returns `None` when the file cannot be stat'ed / read.
pub fn file_fingerprint(path: &Path) -> Option<FileFingerprint> {
    use std::io::{Read, Seek, SeekFrom};
    let meta = std::fs::metadata(path).ok()?;
    let size = meta.len();
    let mtime_ms = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);

    let mut f = std::fs::File::open(path).ok()?;
    let mut head = vec![0u8; FINGERPRINT_CHUNK.min(size as usize)];
    let head_hash = if head.is_empty() {
        0
    } else {
        match f.read_exact(&mut head) {
            Ok(()) => fnv1a64(&head),
            Err(_) => return None,
        }
    };

    let tail_hash = if size > FINGERPRINT_CHUNK as u64 {
        let tail_len = FINGERPRINT_CHUNK;
        let mut tail = vec![0u8; tail_len];
        match f
            .seek(SeekFrom::End(-(tail_len as i64)))
            .and_then(|_| f.read_exact(&mut tail))
        {
            Ok(()) => fnv1a64(&tail),
            Err(_) => return None,
        }
    } else {
        // Small file: head already covered the whole content.
        head_hash
    };

    Some(FileFingerprint {
        mtime_ms,
        size,
        head_hash,
        tail_hash,
    })
}

impl HealthCache {
    /// Load the persistent cache; returns an empty cache on any error.
    pub fn load() -> Self {
        let path = health_cache_path();
        std::fs::read_to_string(&path)
            .ok()
            .and_then(|t| serde_json::from_str::<Self>(&t).ok())
            .unwrap_or_default()
    }

    /// Persist the cache (best-effort; parent dir is created as needed).
    pub fn save(&self) {
        let path = health_cache_path();
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(json) = serde_json::to_string_pretty(self) {
            let _ = std::fs::write(path, json);
        }
    }

    /// Look up a report for `path` whose fingerprint still matches `fp`.
    pub fn lookup(&self, path: &Path, fp: &FileFingerprint) -> Option<&HealthReport> {
        let key = normalize_cache_key(path);
        self.entries
            .get(&key)
            .filter(|e| &e.fingerprint == fp)
            .map(|e| &e.report)
    }

    /// Insert / replace a report for `path`, evicting the oldest entries past the cap.
    pub fn store(&mut self, path: &Path, fp: FileFingerprint, mut report: HealthReport) {
        report.from_cache = false;
        let key = normalize_cache_key(path);
        let saved_at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        self.entries.insert(
            key,
            HealthCacheEntry {
                fingerprint: fp,
                report,
                saved_at,
            },
        );
        // Evict oldest when over capacity.
        while self.entries.len() > HEALTH_CACHE_MAX {
            let oldest = self
                .entries
                .iter()
                .min_by_key(|(_, e)| e.saved_at)
                .map(|(k, _)| k.clone());
            match oldest {
                Some(k) => {
                    self.entries.remove(&k);
                }
                None => break,
            }
        }
    }

    /// Drop any entry for `path`.
    pub fn invalidate(&mut self, path: &Path) {
        self.entries.remove(&normalize_cache_key(path));
    }
}

/// Scan with health-cache support: when the file fingerprint matches a previous
/// scan the cached report is returned (with `from_cache = true`); otherwise a
/// fresh scan runs and its result is persisted for next time.
///
/// Cache reuse is only attempted for archives at least 32 MiB — re-scanning
/// tiny archives is cheap and always fresher.
pub const HEALTH_CACHE_MIN_SIZE: u64 = 32 * 1024 * 1024;

pub fn scan_archive_health_cached(
    archive_path: &Path,
    password: Option<&str>,
    use_vault: bool,
    max_entry_bytes: Option<u64>,
    max_total_bytes: Option<u64>,
    cancel: &CancelToken,
    progress: Option<&ProgressCallback>,
) -> HyperResult<HealthReport> {
    let fp = file_fingerprint(archive_path);
    let use_cache = fp
        .as_ref()
        .map(|f| f.size >= HEALTH_CACHE_MIN_SIZE)
        .unwrap_or(false);

    if use_cache {
        if let Some(fp_ref) = fp.as_ref() {
            let cache = HealthCache::load();
            if let Some(rep) = cache.lookup(archive_path, fp_ref) {
                let mut rep = rep.clone();
                rep.from_cache = true;
                return Ok(rep);
            }
        }
    }

    let report = scan_archive_health(
        archive_path,
        password,
        use_vault,
        max_entry_bytes,
        max_total_bytes,
        cancel,
        progress,
    )?;

    if use_cache {
        if let Some(fp) = fp {
            let mut cache = HealthCache::load();
            cache.store(archive_path, fp, report.clone());
            cache.save();
        }
    }
    Ok(report)
}
