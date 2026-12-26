//! Persistent history and workflow helpers for computed file hashes.
//!
//! Stores computed digests (BLAKE3, SHA-256, SM3, CRC32) under
//! `<data_dir>/hash_history.json` so results survive app restarts, and
//! provides one-click export to standard `<file>.<algo>` checksum files.

use crate::app::{ActiveDialog, HashAlgorithm, HyperZipApp, Path, PathBuf};
use serde::{Deserialize, Serialize};

const MAX_HISTORY_ENTRIES: usize = 200;

/// One persisted hash computation record.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct HashHistoryEntry {
    pub path: PathBuf,
    pub algo: String,
    pub digest: String,
    pub computed_at: String,
}

pub(crate) fn hash_history_path() -> PathBuf {
    hyperzip_core::config::data_dir().join("hash_history.json")
}

pub(crate) fn load_hash_history() -> Vec<HashHistoryEntry> {
    let path = hash_history_path();
    let Ok(raw) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    serde_json::from_str(&raw).unwrap_or_default()
}

pub(crate) fn save_hash_history(entries: &[HashHistoryEntry]) {
    let path = hash_history_path();
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(json) = serde_json::to_string_pretty(entries) {
        let _ = std::fs::write(path, json);
    }
}

pub(crate) fn parse_hash_algorithm(s: &str) -> Option<HashAlgorithm> {
    match s.trim().to_ascii_lowercase().as_str() {
        "blake3" => Some(HashAlgorithm::Blake3),
        "sha256" | "sha-256" => Some(HashAlgorithm::Sha256),
        "sm3" => Some(HashAlgorithm::Sm3),
        "crc32" => Some(HashAlgorithm::Crc32),
        _ => None,
    }
}

/// Write a standard checksum sidecar file `<path>.<algo>` containing
/// `<digest>  <filename>\n` (compatible with CLI checksum tools and
/// `hyperzip_core::hash::verify_manifest`).
pub(crate) fn write_single_checksum_file(
    target_path: &Path,
    algo: HashAlgorithm,
    digest: &str,
) -> Result<PathBuf, String> {
    let mut sidecar = target_path.as_os_str().to_os_string();
    sidecar.push(".");
    sidecar.push(algo.as_str());
    let out_path = PathBuf::from(sidecar);
    let file_name = target_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| target_path.display().to_string());
    let content = format!("{}  {}\n", digest.trim(), file_name);
    std::fs::write(&out_path, content).map_err(|e| e.to_string())?;
    Ok(out_path)
}

impl HyperZipApp {
    /// Record a completed hash result in memory and persist it to disk.
    pub(crate) fn record_hash_history(
        &mut self,
        path: PathBuf,
        algo: HashAlgorithm,
        digest: String,
    ) {
        let digest = digest.trim().to_string();
        if digest.is_empty() {
            return;
        }
        let algo_str = algo.as_str().to_string();
        // Deduplicate identical (path, algo, digest) and keep newest first.
        self.hash_history.retain(|e| {
            !(e.path == path
                && e.algo.eq_ignore_ascii_case(&algo_str)
                && e.digest.eq_ignore_ascii_case(&digest))
        });
        let computed_at = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
        self.hash_history.insert(
            0,
            HashHistoryEntry {
                path,
                algo: algo_str,
                digest,
                computed_at,
            },
        );
        if self.hash_history.len() > MAX_HISTORY_ENTRIES {
            self.hash_history.truncate(MAX_HISTORY_ENTRIES);
        }
        save_hash_history(&self.hash_history);
    }

    pub(crate) fn clear_hash_history(&mut self) {
        self.hash_history.clear();
        save_hash_history(&self.hash_history);
    }

    /// Open the full Hash & SM2 workflow dialog pre-filled with the given file and algorithm.
    pub(crate) fn open_hash_workflow(&mut self, path: PathBuf, algo: HashAlgorithm) {
        self.hash_target = path.display().to_string();
        self.hash_export_algo = algo;
        self.dialog = ActiveDialog::Hash;
    }
}
