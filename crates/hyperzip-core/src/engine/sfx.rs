//! Single-file self-extracting executable (SFX) creation.

use super::{collect_input_files_for_options, HyperEngine};
use crate::composition::{ArchiveComposition, PreCompressAnalysis, DEFAULT_TOP_N};
use crate::error::{HyperError, HyperResult};
#[cfg(feature = "sfx-build")]
use crate::sfx::{write_sfx, SfxBuildReport, SfxSpec};
use crate::types::CompressOptions;
#[cfg(feature = "sfx-build")]
use crate::types::{CancelToken, ProgressCallback};
#[cfg(feature = "sfx-build")]
use std::path::Path;
use std::path::PathBuf;
#[cfg(feature = "sfx-build")]
use std::time::Instant;

impl HyperEngine {
    /// Build a single-file self-extracting `.exe` from input files/folders.
    ///
    /// The inputs are compressed into an inner `.7z` (default) or `.zip` payload using
    /// `compress_opts` (honouring preset/codec/password/exclusions/privacy settings), then
    /// packed behind `stub_bytes` together with a [`crate::sfx::SfxManifest`] trailer.
    ///
    /// Split volumes and PAR2 recovery sets do not apply to single-file SFX output and are
    /// ignored. `delete_sources_after_compress` only takes effect after the executable has
    /// been assembled successfully.
    #[cfg(feature = "sfx-build")]
    #[allow(clippy::too_many_arguments)]
    pub fn create_sfx(
        output_path: &Path,
        inputs: &[PathBuf],
        compress_opts: &CompressOptions,
        spec: &SfxSpec,
        stub_bytes: &[u8],
        cancel: &CancelToken,
        progress: Option<&ProgressCallback>,
    ) -> HyperResult<SfxBuildReport> {
        let start = Instant::now();
        if inputs.is_empty() {
            return Err(HyperError::InvalidArgument(
                "at least one input file or folder is required to create an SFX".into(),
            ));
        }
        if stub_bytes.len() < 64 || &stub_bytes[0..2] != b"MZ" {
            return Err(HyperError::InvalidArgument(
                "SFX stub must be a Windows PE executable (MZ header)".into(),
            ));
        }

        // Snapshot file-type composition before compression (also reused for the manifest).
        let composition = Self::summarize_inputs(inputs, compress_opts)?;

        let payload_format = spec.payload_format;
        let mut opts = compress_opts.clone();
        opts.format = Some(payload_format.archive_format());
        opts.split_volume_size = None;
        opts.recovery_percent = None;
        let delete_sources = opts.delete_sources_after_compress;
        opts.delete_sources_after_compress = false;

        // Inner payload archive lives in a private temp dir and is removed afterwards.
        let tmp_dir = tempfile::tempdir()?;
        let payload_path = tmp_dir
            .path()
            .join(format!("payload.{}", payload_format.extension()));
        let compress_progress =
            crate::progress::scale_progress(progress, "sfx-compress", 0.0, 95.0);
        Self::compress(
            &payload_path,
            inputs,
            &opts,
            cancel,
            compress_progress.as_ref(),
        )?;
        cancel.check()?;

        let mut effective_spec = spec.clone();
        effective_spec.composition = Some(composition);
        effective_spec.encrypted = compress_opts
            .password
            .as_deref()
            .is_some_and(|p| !p.is_empty());
        if effective_spec
            .title
            .as_deref()
            .map(str::trim)
            .unwrap_or("")
            .is_empty()
        {
            effective_spec.title = output_path
                .file_stem()
                .map(|s| s.to_string_lossy().into_owned())
                .filter(|s| !s.is_empty());
        }

        if let Some(cb) = progress {
            cb(crate::types::ProgressEvent {
                stage: "sfx-assemble".to_string(),
                current_item: output_path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default(),
                processed_entries: 0,
                total_entries: 0,
                processed_bytes: 0,
                total_bytes: 0,
                speed_bytes_per_sec: 0.0,
                percent: 96.0,
                current_volume: 0,
                total_volumes: 0,
            });
        }
        let mut report = write_sfx(stub_bytes, &payload_path, output_path, &effective_spec)?;
        report.elapsed_ms = start.elapsed().as_millis() as u64;

        if delete_sources {
            for input in inputs {
                if !input.exists() {
                    continue;
                }
                if input.is_dir() {
                    let _ = std::fs::remove_dir_all(input);
                } else {
                    let _ = std::fs::remove_file(input);
                }
            }
        }

        if let Some(cb) = progress {
            cb(crate::types::ProgressEvent {
                stage: "sfx-complete".to_string(),
                current_item: output_path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default(),
                processed_entries: 0,
                total_entries: 0,
                processed_bytes: report.total_bytes,
                total_bytes: report.total_bytes,
                speed_bytes_per_sec: 0.0,
                percent: 100.0,
                current_volume: 0,
                total_volumes: 0,
            });
        }
        Ok(report)
    }

    /// Summarize the file-type composition (documents / images / media / archives /
    /// executables-scripts / other, plus double-extension & RTLO findings) of the files
    /// that would be packed from `inputs` under `opts`.
    ///
    /// Used by the CLI/GUI to warn before creating `.exe` SFX packages and by the SFX
    /// generator to snapshot the composition into the manifest.
    pub fn summarize_inputs(
        inputs: &[PathBuf],
        opts: &CompressOptions,
    ) -> HyperResult<ArchiveComposition> {
        if inputs.is_empty() {
            return Err(HyperError::InvalidArgument(
                "at least one input file or folder is required".into(),
            ));
        }
        let files = collect_input_files_for_options(inputs, opts)?;
        let paths: Vec<&str> = files
            .iter()
            .filter(|f| !f.is_dir)
            .map(|f| f.archive_path.as_str())
            .collect();
        Ok(ArchiveComposition::from_paths(paths))
    }

    /// Pre-compression smart analysis for the files that would be packed from `inputs`
    /// under `opts`: duplicate files via parallel BLAKE3, space-usage Top-N directories
    /// and extensions, small structured-text (JSON/log/code) hints for Zstd dictionaries,
    /// and suggested mixed-compression rules.
    pub fn analyze_inputs(
        inputs: &[PathBuf],
        opts: &CompressOptions,
    ) -> HyperResult<PreCompressAnalysis> {
        if inputs.is_empty() {
            return Err(HyperError::InvalidArgument(
                "at least one input file or folder is required".into(),
            ));
        }
        let files = collect_input_files_for_options(inputs, opts)?;
        Ok(PreCompressAnalysis::from_input_files(&files, DEFAULT_TOP_N))
    }
}
