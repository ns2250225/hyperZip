use super::{
    collect_input_files_with_excludes, gather_candidate_passwords, normalize_entry_rel_path,
    HyperEngine,
};
use crate::error::{HyperError, HyperResult};
#[cfg(feature = "format-tar")]
use crate::formats::tar_stream;
use crate::formats::{sevenz_engine, zip_engine};
use crate::par2::{self, default_par2_path};
use crate::smart::InputFile;
use crate::types::{
    ArchiveFormat, CancelToken, CompressOptions, ExtractOptions, ProgressCallback, RepairReport,
};
use std::path::{Path, PathBuf};

impl HyperEngine {
    /// Modify a writable archive (add/replace files, delete entries, or edit comment).
    #[allow(clippy::too_many_arguments)]
    pub fn modify(
        archive_path: &Path,
        add_inputs: &[PathBuf],
        delete_paths: &[String],
        new_comment: Option<Option<&str>>,
        opts: &CompressOptions,
        explicit_password: Option<&str>,
        use_vault: bool,
        cancel: &CancelToken,
        progress: Option<&ProgressCallback>,
    ) -> HyperResult<()> {
        Self::modify_in_dir(
            archive_path,
            "",
            add_inputs,
            delete_paths,
            new_comment,
            opts,
            explicit_password,
            use_vault,
            cancel,
            progress,
        )
    }

    /// Like [`Self::modify`], but places every added file/folder under `target_dir`
    /// inside the archive (empty / `/` = archive root). Used by "paste / drop into
    /// the currently browsed folder" flows (clipboard paste, Explorer drag & drop).
    #[allow(clippy::too_many_arguments)]
    pub fn modify_in_dir(
        archive_path: &Path,
        target_dir: &str,
        add_inputs: &[PathBuf],
        delete_paths: &[String],
        new_comment: Option<Option<&str>>,
        opts: &CompressOptions,
        explicit_password: Option<&str>,
        use_vault: bool,
        cancel: &CancelToken,
        progress: Option<&ProgressCallback>,
    ) -> HyperResult<()> {
        let format = ArchiveFormat::detect(archive_path)
            .ok_or_else(|| HyperError::UnsupportedFormat(archive_path.display().to_string()))?;
        let raw_target = target_dir.replace('\\', "/");
        let trimmed_target = raw_target.trim_matches('/');
        let target_norm = if trimmed_target.is_empty() {
            String::new()
        } else {
            normalize_entry_rel_path(trimmed_target)?
        };
        let mut add_files = collect_input_files_with_excludes(add_inputs, &opts.exclude_patterns)?;
        if !target_norm.is_empty() {
            for f in &mut add_files {
                let rel = f.archive_path.replace('\\', "/");
                let rel = rel.trim_matches('/');
                f.archive_path = format!("{target_norm}/{rel}");
            }
        }
        let passwords = gather_candidate_passwords(explicit_password, use_vault);

        match format {
            ArchiveFormat::Zip => zip_engine::modify_zip(
                archive_path,
                &add_files,
                delete_paths,
                new_comment,
                opts,
                cancel,
                progress,
            ),
            ArchiveFormat::SevenZ => sevenz_engine::modify_7z(
                archive_path,
                &add_files,
                delete_paths,
                opts,
                &passwords,
                cancel,
                progress,
            ),
            #[cfg(feature = "format-tar")]
            f if tar_stream::is_tar_family(f) => tar_stream::modify_tar(
                archive_path,
                f,
                &add_files,
                delete_paths,
                opts,
                cancel,
                progress,
            ),
            other => Err(HyperError::ReadOnlyFormat(other.display_name().to_string())),
        }
    }

    /// Repair a damaged archive:
    /// 1. If a sibling `.par2` recovery set exists, reconstruct damaged bytes mathematically first.
    /// 2. Otherwise (or for damaged ZIP), run raw `PK\x03\x04` local header salvage into `output_dir`.
    pub fn repair(
        archive_path: &Path,
        output_dir: &Path,
        opts: &ExtractOptions,
        cancel: &CancelToken,
    ) -> HyperResult<RepairReport> {
        let start = std::time::Instant::now();
        if par2::has_par2_set(archive_path) {
            let index = default_par2_path(archive_path);
            let par2_path = if index.exists() {
                index
            } else {
                archive_path.to_path_buf()
            };
            if let Ok(rep) = par2::repair_par2(&par2_path, None, cancel, None) {
                return Ok(RepairReport {
                    source_archive: archive_path.to_path_buf(),
                    output_path: archive_path.to_path_buf(),
                    recovered_entries: rep.repaired_files,
                    corrupted_entries: Vec::new(),
                    total_recovered_bytes: std::fs::metadata(archive_path)
                        .map(|m| m.len())
                        .unwrap_or(0),
                    used_recovery_record: true,
                    elapsed_ms: start.elapsed().as_millis() as u64,
                });
            }
        }

        // Fall back to raw ZIP local-header scavenger
        zip_engine::salvage_damaged_zip(archive_path, output_dir, opts, cancel)
    }

    /// Rename a single file or directory entry inside a writable archive (ZIP / 7z / TAR family).
    #[allow(clippy::too_many_arguments)]
    pub fn rename_entry(
        archive_path: &Path,
        old_path: &str,
        new_path: &str,
        opts: &CompressOptions,
        explicit_password: Option<&str>,
        use_vault: bool,
        cancel: &CancelToken,
        progress: Option<&ProgressCallback>,
    ) -> HyperResult<()> {
        Self::rename_entries(
            archive_path,
            &[(old_path.to_string(), new_path.to_string())],
            opts,
            explicit_password,
            use_vault,
            cancel,
            progress,
        )
    }

    /// Rename / move multiple entries inside a writable archive in **one pass**.
    /// For `.zip`, all file data (including renamed & AES-encrypted entries) is raw-copied with
    /// zero recompression; 7z and TAR rebuild once for the whole batch instead of per entry.
    #[allow(clippy::too_many_arguments)]
    pub fn rename_entries(
        archive_path: &Path,
        mappings: &[(String, String)],
        opts: &CompressOptions,
        explicit_password: Option<&str>,
        use_vault: bool,
        cancel: &CancelToken,
        progress: Option<&ProgressCallback>,
    ) -> HyperResult<()> {
        let format = ArchiveFormat::detect(archive_path)
            .ok_or_else(|| HyperError::UnsupportedFormat(archive_path.display().to_string()))?;
        let rules: Vec<(String, String)> = mappings
            .iter()
            .map(|(o, n)| Ok((normalize_entry_rel_path(o)?, normalize_entry_rel_path(n)?)))
            .collect::<HyperResult<Vec<_>>>()?
            .into_iter()
            .filter(|(o, n)| o != n)
            .collect();
        if rules.is_empty() {
            return Ok(());
        }
        let passwords = gather_candidate_passwords(explicit_password, use_vault);

        match format {
            ArchiveFormat::Zip => {
                zip_engine::rename_zip_entries(archive_path, &rules, cancel, progress)
            }
            ArchiveFormat::SevenZ => sevenz_engine::rename_7z_entries(
                archive_path,
                &rules,
                opts,
                &passwords,
                cancel,
                progress,
            ),
            #[cfg(feature = "format-tar")]
            f if tar_stream::is_tar_family(f) => {
                tar_stream::rename_tar_entries(archive_path, f, &rules, opts, cancel, progress)
            }
            other => Err(HyperError::ReadOnlyFormat(other.display_name().to_string())),
        }
    }

    /// Move multiple entries into `target_dir` (empty or `/` = archive root) in a single pass.
    #[allow(clippy::too_many_arguments)]
    pub fn move_entries(
        archive_path: &Path,
        entry_paths: &[String],
        target_dir: &str,
        opts: &CompressOptions,
        explicit_password: Option<&str>,
        use_vault: bool,
        cancel: &CancelToken,
        progress: Option<&ProgressCallback>,
    ) -> HyperResult<()> {
        let trimmed = target_dir.trim().replace('\\', "/");
        let target_norm = if trimmed.trim_matches('/').is_empty() {
            String::new()
        } else {
            normalize_entry_rel_path(&trimmed)?
        };
        let mut mappings: Vec<(String, String)> = Vec::with_capacity(entry_paths.len());
        for raw in entry_paths {
            let norm = normalize_entry_rel_path(raw)?;
            let file_name = norm.rsplit('/').next().unwrap_or(norm.as_str());
            let dst = if target_norm.is_empty() {
                file_name.to_string()
            } else {
                format!("{target_norm}/{file_name}")
            };
            if dst != norm {
                mappings.push((norm, dst));
            }
        }
        Self::rename_entries(
            archive_path,
            &mappings,
            opts,
            explicit_password,
            use_vault,
            cancel,
            progress,
        )
    }

    /// Set or clear the archive comment. `.zip` uses `O(1)` in-place EOCD patching whenever
    /// possible (zero entry copying, zero recompression); other formats are unsupported.
    pub fn set_archive_comment(archive_path: &Path, comment: Option<&str>) -> HyperResult<()> {
        let format = ArchiveFormat::detect(archive_path)
            .ok_or_else(|| HyperError::UnsupportedFormat(archive_path.display().to_string()))?;
        match format {
            ArchiveFormat::Zip => {
                zip_engine::set_zip_comment(archive_path, comment, &CancelToken::new(), None)
            }
            other => Err(HyperError::InvalidArgument(format!(
                "Archive comment editing is only supported for .zip (got {})",
                other.display_name()
            ))),
        }
    }

    /// Add or replace entries inside a writable archive directly from memory (ZIP / 7z / TAR).
    ///
    /// Each [`MemoryArchiveEntry`] carries its final archive-relative path, raw file bytes
    /// (or an empty-directory marker), so callers such as cross-archive drag & drop can
    /// place entries at arbitrary paths without materializing a staging directory tree on
    /// disk. Existing entries at the same path are replaced (same semantics as adding files).
    #[allow(clippy::too_many_arguments)]
    pub fn modify_entries_from_memory(
        archive_path: &Path,
        add_entries: &[MemoryArchiveEntry],
        delete_paths: &[String],
        opts: &CompressOptions,
        explicit_password: Option<&str>,
        use_vault: bool,
        cancel: &CancelToken,
        progress: Option<&ProgressCallback>,
    ) -> HyperResult<()> {
        let format = ArchiveFormat::detect(archive_path)
            .ok_or_else(|| HyperError::UnsupportedFormat(archive_path.display().to_string()))?;
        #[cfg(feature = "format-tar")]
        let is_tar_family = tar_stream::is_tar_family(format);
        #[cfg(not(feature = "format-tar"))]
        let is_tar_family = false;
        if !matches!(format, ArchiveFormat::Zip | ArchiveFormat::SevenZ) && !is_tar_family {
            return Err(HyperError::ReadOnlyFormat(
                format.display_name().to_string(),
            ));
        }
        if add_entries.is_empty() && delete_paths.is_empty() {
            return Ok(());
        }

        let tmp_dir = tempfile::tempdir()?;
        let mut add_files: Vec<InputFile> = Vec::with_capacity(add_entries.len());
        for (idx, entry) in add_entries.iter().enumerate() {
            let norm = normalize_entry_rel_path(&entry.archive_path)?;
            let disk_path = tmp_dir.path().join(format!("item-{idx}"));
            if entry.is_dir {
                std::fs::create_dir_all(&disk_path)?;
            } else {
                std::fs::write(&disk_path, &entry.bytes)?;
            }
            add_files.push(InputFile {
                disk_path,
                archive_path: norm,
                size: if entry.is_dir {
                    0
                } else {
                    entry.bytes.len() as u64
                },
                is_dir: entry.is_dir,
            });
        }

        let passwords = gather_candidate_passwords(explicit_password, use_vault);
        match format {
            ArchiveFormat::Zip => zip_engine::modify_zip(
                archive_path,
                &add_files,
                delete_paths,
                None,
                opts,
                cancel,
                progress,
            ),
            ArchiveFormat::SevenZ => sevenz_engine::modify_7z(
                archive_path,
                &add_files,
                delete_paths,
                opts,
                &passwords,
                cancel,
                progress,
            ),
            #[cfg(feature = "format-tar")]
            f if tar_stream::is_tar_family(f) => tar_stream::modify_tar(
                archive_path,
                f,
                &add_files,
                delete_paths,
                opts,
                cancel,
                progress,
            ),
            other => Err(HyperError::ReadOnlyFormat(other.display_name().to_string())),
        }
    }

    /// Replace an existing file entry's contents inside a writable archive directly from memory
    /// (used by the GUI preview editor to save edited text files back into the archive).
    #[allow(clippy::too_many_arguments)]
    pub fn replace_entry_bytes(
        archive_path: &Path,
        entry_path: &str,
        new_bytes: &[u8],
        opts: &CompressOptions,
        explicit_password: Option<&str>,
        use_vault: bool,
        cancel: &CancelToken,
        progress: Option<&ProgressCallback>,
    ) -> HyperResult<()> {
        let norm_path = normalize_entry_rel_path(entry_path)?;
        Self::modify_entries_from_memory(
            archive_path,
            &[MemoryArchiveEntry {
                archive_path: norm_path,
                bytes: new_bytes.to_vec(),
                is_dir: false,
            }],
            &[],
            opts,
            explicit_password,
            use_vault,
            cancel,
            progress,
        )
    }
}

/// One in-memory entry to add/replace inside an archive via
/// [`HyperEngine::modify_entries_from_memory`].
#[derive(Debug, Clone)]
pub struct MemoryArchiveEntry {
    /// Archive-relative path (e.g. `docs/notes.txt` or `assets/`).
    pub archive_path: String,
    /// Raw uncompressed file bytes (ignored for directories).
    pub bytes: Vec<u8>,
    /// When true, creates an empty directory entry at `archive_path`.
    pub is_dir: bool,
}
