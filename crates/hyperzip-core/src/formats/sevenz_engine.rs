//! Full R/W `.7z` engine powered by `sevenz-rust2`:
//! - Codecs: LZMA2 (multi-threaded), LZMA, BZip2, PPMd, Zstd, Deflate, Copy
//! - AES-256 encryption + encrypted headers/filenames (`set_encrypt_header`)
//! - Type-clustered solid sorting (`cluster_files_for_solid`) + Smart Store
//! - Password Vault silent auto-unlock, Zip Slip / Zip Bomb protection, add/delete modification

use crate::error::{HyperError, HyperResult};
use crate::scheduler::{
    build_hybrid_thread_pool, flush_buffered_writes, BufferedExtractFile,
    PARALLEL_WRITE_BATCH_BYTES, PARALLEL_WRITE_BATCH_FILES, PARALLEL_WRITE_MAX_FILE_BYTES,
};
use crate::security::{sanitize_archive_path, ZipBombGuard};
use crate::smart::{cluster_files_for_solid, InputFile};
use crate::split::MultiVolumeReader;
use crate::strategy::{effective_level, resolve_file_strategy};
use crate::types::{
    ArchiveEntry, ArchiveFormat, ArchiveInfo, CancelToken, CodecChoice, CompressOptions,
    CompressionPreset, CorruptEntryReport, ExtractOptions, ExtractReport, FaultPolicy,
    OverwritePolicy, ProgressCallback, ProgressEvent, TestReport,
};
use sevenz_rust2::encoder_options::{
    AesEncoderOptions, Bzip2Options, DeflateOptions, EncoderOptions, Lzma2Options, LzmaOptions,
    PpmdOptions, ZstandardOptions,
};
use sevenz_rust2::{
    ArchiveEntry as SzEntry, ArchiveReader, ArchiveWriter, BlockDecoder, EncoderConfiguration,
    EncoderMethod, EntryDecision, Password, SourceReader,
};
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

fn open_7z_reader(
    path: &Path,
    passwords: &[String],
) -> HyperResult<(ArchiveReader<MultiVolumeReader>, Option<String>)> {
    // Try empty password first
    let mv = MultiVolumeReader::open(path)?;
    if let Ok(reader) = ArchiveReader::new(mv, Password::empty()) {
        return Ok((reader, None));
    }

    // Try candidate passwords (explicit + DPAPI vault)
    for pwd in passwords {
        let mv = MultiVolumeReader::open(path)?;
        if let Ok(reader) = ArchiveReader::new(mv, Password::from(pwd.as_str())) {
            return Ok((reader, Some(pwd.clone())));
        }
    }

    if passwords.is_empty() {
        Err(HyperError::PasswordRequired)
    } else {
        Err(HyperError::WrongPassword)
    }
}

/// List all entries in a `.7z` archive (supports encrypted headers via password candidates).
pub fn list_7z(path: &Path, passwords: &[String]) -> HyperResult<(ArchiveInfo, Vec<ArchiveEntry>)> {
    let mv_meta = MultiVolumeReader::open(path)?;
    let vol_count = mv_meta.volume_count();
    let archive_size = mv_meta.total_len();
    drop(mv_meta);

    let (reader, _) = open_7z_reader(path, passwords)?;
    let arc = reader.archive();

    let mut entries = Vec::with_capacity(arc.files.len());
    let mut total_uncompressed = 0u64;
    let mut has_encrypted = false;

    for (idx, f) in arc.files.iter().enumerate() {
        let encrypted = arc.is_file_encrypted(idx);
        if encrypted {
            has_encrypted = true;
        }
        let size = f.size();
        total_uncompressed = total_uncompressed.saturating_add(size);

        let modified = if f.has_last_modified_date {
            Some(format!("{:?}", f.last_modified_date()))
        } else {
            None
        };

        entries.push(ArchiveEntry {
            index: idx,
            path: f.name().replace('\\', "/"),
            raw_name: f.name().as_bytes().to_vec(),
            is_dir: f.is_directory(),
            is_symlink: false,
            symlink_target: None,
            size,
            compressed_size: 0,
            modified,
            crc32: if f.has_crc { Some(f.crc as u32) } else { None },
            encrypted,
            method: "7z".to_string(),
            comment: None,
        });
    }

    let total_compressed: u64 = arc.pack_sizes().iter().copied().sum();

    let info = ArchiveInfo {
        path: path.to_path_buf(),
        format: ArchiveFormat::SevenZ,
        archive_size,
        entry_count: entries.len(),
        total_uncompressed,
        total_compressed,
        has_encrypted_entries: has_encrypted,
        comment: None,
        detected_encoding: "UTF-16LE (7z)".to_string(),
        is_split: vol_count > 1,
        volume_count: vol_count,
        has_recovery_record: crate::par2::has_par2_set(path),
    };

    Ok((info, entries))
}

/// Build `sevenz-rust2` encoder method pipeline (codec + optional AES-256 encryption).
struct CancelReader<R> {
    inner: R,
    cancel: CancelToken,
}

impl<R: Read> Read for CancelReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.cancel.wait_if_paused().is_err() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Interrupted,
                "cancelled",
            ));
        }
        self.inner.read(buf)
    }
}

/// Concrete 7z encoding setup for one group of files. Used as the grouping key in
/// solid mode so files with the same effective strategy share a solid block while
/// different strategies (e.g. `*.png=store` vs `*.db=lzma2`) get separate folders
/// with their own codec — the mixed compression 7z natively supports.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct SevenZPlan {
    codec: CodecChoice,
    preset: CompressionPreset,
    level: Option<i32>,
    dict_size_mb: Option<u32>,
}

impl SevenZPlan {
    /// Canonical plan for files without a matching rule; preserves the archive-wide
    /// codec/preset/level semantics exactly (`auto` canonicalises to `lzma2`).
    fn for_options(opts: &CompressOptions) -> Self {
        let codec = match opts.codec {
            CodecChoice::Auto => CodecChoice::Lzma2,
            other => other,
        };
        let level = default_plan_level(codec, opts.preset, opts.level);
        Self {
            codec,
            preset: opts.preset,
            level: Some(level),
            dict_size_mb: opts.dict_size_mb,
        }
    }

    /// Resolve the plan for one archive entry: last matching rule wins, otherwise
    /// fall back to the archive-wide plan.
    fn resolve(opts: &CompressOptions, archive_path: &str) -> Self {
        match resolve_file_strategy(opts, archive_path) {
            Some(strategy) => Self {
                codec: match strategy.codec {
                    CodecChoice::Auto => CodecChoice::Lzma2,
                    other => other,
                },
                preset: strategy.preset,
                level: Some(effective_level(&strategy).clamp(0, 22)),
                dict_size_mb: strategy.dict_size_mb,
            },
            None => Self::for_options(opts),
        }
    }
}

/// Legacy level selection for archive-wide options (kept byte-compatible with the
/// pre-rule behaviour: only LZMA2 derives its default level from the preset).
fn default_plan_level(codec: CodecChoice, preset: CompressionPreset, level: Option<i32>) -> i32 {
    match codec {
        CodecChoice::Store => 0,
        CodecChoice::Lzma2 | CodecChoice::Auto => match preset {
            CompressionPreset::Fast => level.unwrap_or(1),
            CompressionPreset::Balanced => level.unwrap_or(5),
            CompressionPreset::Ultra => level.unwrap_or(9),
            CompressionPreset::Custom => level.unwrap_or(6),
        },
        CodecChoice::Lzma | CodecChoice::Deflate | CodecChoice::BZip2 | CodecChoice::Ppmd => {
            level.unwrap_or(6)
        }
        CodecChoice::Zstd => level.unwrap_or(9),
    }
}

/// Build the 7z encoder pipeline for one concrete plan (codec + level + dictionary + AES).
fn build_7z_methods_raw(
    opts: &CompressOptions,
    codec: CodecChoice,
    preset: CompressionPreset,
    level: Option<i32>,
    dict_size_mb: Option<u32>,
    cancel: &CancelToken,
) -> Vec<EncoderConfiguration> {
    let threads = opts
        .threads
        .unwrap_or_else(|| {
            std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(4)
        })
        .clamp(1, 64) as u32;

    let chunk_bytes = (opts.block_size_mb.unwrap_or(match preset {
        CompressionPreset::Ultra => 64,
        _ => 16,
    }) as u64)
        * 1024
        * 1024;

    let codec_cfg = match codec {
        CodecChoice::Store => EncoderConfiguration::new(EncoderMethod::COPY),
        CodecChoice::Deflate => {
            let lv = level.unwrap_or(6).clamp(1, 9) as u32;
            EncoderConfiguration::new(EncoderMethod::DEFLATE)
                .with_options(EncoderOptions::Deflate(DeflateOptions::from_level(lv)))
        }
        CodecChoice::BZip2 => {
            let lv = level.unwrap_or(6).clamp(1, 9) as u32;
            EncoderConfiguration::new(EncoderMethod::BZIP2)
                .with_options(EncoderOptions::Bzip2(Bzip2Options::from_level(lv)))
        }
        CodecChoice::Zstd => {
            let lv = level.unwrap_or(9).clamp(1, 22) as u32;
            EncoderConfiguration::new(EncoderMethod::ZSTD)
                .with_options(EncoderOptions::Zstd(ZstandardOptions::from_level(lv)))
        }
        CodecChoice::Ppmd => {
            let lv = level.unwrap_or(6).clamp(1, 9) as u32;
            EncoderConfiguration::new(EncoderMethod::PPMD)
                .with_options(EncoderOptions::Ppmd(PpmdOptions::from_level(lv)))
        }
        CodecChoice::Lzma => {
            let lv = level.unwrap_or(6).clamp(0, 9) as u32;
            let mut lz = LzmaOptions::from_level(lv);
            if let Some(dict_mb) = dict_size_mb {
                lz.set_dictionary_size(
                    dict_mb
                        .saturating_mul(1024 * 1024)
                        .clamp(65536, 256 * 1024 * 1024),
                );
            }
            EncoderConfiguration::new(EncoderMethod::LZMA).with_options(EncoderOptions::Lzma(lz))
        }
        CodecChoice::Lzma2 | CodecChoice::Auto => {
            let lv = match preset {
                CompressionPreset::Fast => level.unwrap_or(1).clamp(0, 9) as u32,
                CompressionPreset::Balanced => level.unwrap_or(5).clamp(0, 9) as u32,
                CompressionPreset::Ultra => level.unwrap_or(9).clamp(0, 9) as u32,
                CompressionPreset::Custom => level.unwrap_or(6).clamp(0, 9) as u32,
            };
            let mut lz2 = Lzma2Options::from_level_mt(lv, threads, chunk_bytes);
            lz2.set_cancellation(cancel.flag());
            if let Some(dict_mb) = dict_size_mb {
                lz2.set_dictionary_size(
                    dict_mb
                        .saturating_mul(1024 * 1024)
                        .clamp(65536, 256 * 1024 * 1024),
                );
            } else if lv <= 1 {
                // Match 7-Zip -mx1 dictionary size (64 KiB) for fast throughput and header parity.
                lz2.set_dictionary_size(64 * 1024);
            } else if lv == 2 {
                lz2.set_dictionary_size(256 * 1024);
            }
            EncoderConfiguration::new(EncoderMethod::LZMA2).with_options(EncoderOptions::Lzma2(lz2))
        }
    };

    let mut methods = vec![codec_cfg];
    if let Some(ref pwd) = opts.password {
        if !pwd.is_empty() {
            methods.push(
                EncoderConfiguration::new(EncoderMethod::AES256_SHA256).with_options(
                    EncoderOptions::Aes(AesEncoderOptions::new(Password::from(pwd.as_str()))),
                ),
            );
        }
    }
    methods
}

fn build_7z_methods_for_plan(
    opts: &CompressOptions,
    plan: &SevenZPlan,
    cancel: &CancelToken,
) -> Vec<EncoderConfiguration> {
    build_7z_methods_raw(
        opts,
        plan.codec,
        plan.preset,
        plan.level,
        plan.dict_size_mb,
        cancel,
    )
}

fn build_7z_methods(opts: &CompressOptions, cancel: &CancelToken) -> Vec<EncoderConfiguration> {
    build_7z_methods_for_plan(opts, &SevenZPlan::for_options(opts), cancel)
}

/// Create a `.7z` archive with optional solid type clustering, multi-threaded LZMA2,
/// AES-256 encryption, and encrypted filenames/headers.
pub fn create_7z(
    output_path: &Path,
    files: &[InputFile],
    opts: &CompressOptions,
    cancel: &CancelToken,
    progress: Option<&ProgressCallback>,
) -> HyperResult<u64> {
    let start = Instant::now();
    if let Some(parent) = output_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }

    let mut ordered = files.to_vec();
    if opts.solid_type_cluster {
        cluster_files_for_solid(&mut ordered);
    }

    let mut writer = ArchiveWriter::create(output_path)
        .map_err(|e| HyperError::Codec(format!("7z create failed: {e}")))?;

    let methods = build_7z_methods(opts, cancel);
    writer.set_content_methods(methods);
    if opts.encrypt_headers && opts.password.as_deref().is_some_and(|p| !p.is_empty()) {
        writer.set_encrypt_header(true);
    }

    let total_entries = ordered.len();
    let total_bytes: u64 = ordered.iter().map(|f| f.size).sum();
    let mut processed_bytes = 0u64;

    if opts.solid_type_cluster && opts.codec != CodecChoice::Store {
        // Solid compression via `push_archive_entries`: pack directories/empty files first,
        // then stream non-empty files lazily into solid blocks (capped at 256 MiB per block)
        // so cross-file redundancy is eliminated without opening thousands of handles at once.
        const SOLID_BLOCK_MAX_BYTES: u64 = 256 * 1024 * 1024;

        struct LazySolidReader {
            path: std::path::PathBuf,
            arc_name: String,
            file: Option<File>,
            done: bool,
            cancel: CancelToken,
            block_read: Arc<AtomicU64>,
            block_base_bytes: u64,
            entries_base: usize,
            total_entries: usize,
            total_bytes: u64,
            start: Instant,
            last_emit: Arc<Mutex<Option<Instant>>>,
            progress: Option<ProgressCallback>,
        }

        impl Read for LazySolidReader {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.done {
                    return Ok(0);
                }
                if self.cancel.wait_if_paused().is_err() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::Interrupted,
                        "cancelled",
                    ));
                }
                if self.file.is_none() {
                    self.file = Some(hyperzip_win::fs_io::open_sequential_read(&self.path)?);
                }
                let n = self.file.as_mut().unwrap().read(buf)?;
                if n == 0 {
                    self.file = None;
                    self.done = true;
                } else if let Some(cb) = &self.progress {
                    let read_in_block =
                        self.block_read.fetch_add(n as u64, Ordering::Relaxed) + n as u64;
                    let now = Instant::now();
                    let mut emit_now = false;
                    {
                        let mut guard = self.last_emit.lock().unwrap();
                        let due = match *guard {
                            None => true,
                            Some(t) => {
                                now.duration_since(t) >= crate::progress::PROGRESS_EMIT_INTERVAL
                            }
                        };
                        if due {
                            *guard = Some(now);
                            emit_now = true;
                        }
                    }
                    if emit_now {
                        let processed_bytes = self.block_base_bytes.saturating_add(read_in_block);
                        let elapsed = self.start.elapsed().as_secs_f64().max(0.001);
                        cb(ProgressEvent {
                            stage: "compress-7z".to_string(),
                            current_item: self.arc_name.clone(),
                            processed_entries: self.entries_base.min(self.total_entries),
                            total_entries: self.total_entries,
                            processed_bytes,
                            total_bytes: self.total_bytes,
                            speed_bytes_per_sec: (processed_bytes as f64) / elapsed,
                            percent: if self.total_bytes > 0 {
                                (processed_bytes as f32 / self.total_bytes as f32 * 100.0)
                                    .min(100.0)
                            } else {
                                (self.entries_base as f32 / self.total_entries.max(1) as f32
                                    * 100.0)
                                    .min(100.0)
                            },
                            current_volume: 0,
                            total_volumes: 0,
                        });
                    }
                }
                Ok(n)
            }
        }

        let mut block_entries: Vec<SzEntry> = Vec::new();
        let mut block_readers: Vec<SourceReader<LazySolidReader>> = Vec::new();
        let mut block_bytes = 0u64;
        let mut block_read: Arc<AtomicU64>;
        let mut block_last_emit: Arc<Mutex<Option<Instant>>>;
        let mut entries_done = 0usize;

        let flush_block = |writer: &mut ArchiveWriter<File>,
                           block_entries: &mut Vec<SzEntry>,
                           block_readers: &mut Vec<SourceReader<LazySolidReader>>,
                           block_bytes: &mut u64,
                           processed_bytes: &mut u64,
                           entries_done: &mut usize|
         -> HyperResult<()> {
            if block_entries.is_empty() {
                return Ok(());
            }
            cancel.check()?;
            let count = block_entries.len();
            let bytes = *block_bytes;
            let entries = std::mem::take(block_entries);
            let readers = std::mem::take(block_readers);
            *block_bytes = 0;

            writer.push_archive_entries(entries, readers).map_err(|e| {
                if cancel.is_cancelled() {
                    HyperError::Cancelled
                } else {
                    HyperError::Codec(format!("7z solid block failed: {e}"))
                }
            })?;

            *processed_bytes = processed_bytes.saturating_add(bytes);
            *entries_done += count;
            if let Some(cb) = progress {
                let elapsed = start.elapsed().as_secs_f64().max(0.001);
                cb(ProgressEvent {
                    stage: "compress-7z".to_string(),
                    current_item: format!("solid block ({count} files)"),
                    processed_entries: *entries_done,
                    total_entries,
                    processed_bytes: *processed_bytes,
                    total_bytes,
                    speed_bytes_per_sec: (*processed_bytes as f64) / elapsed,
                    percent: if total_bytes > 0 {
                        (*processed_bytes as f32 / total_bytes as f32 * 100.0).min(100.0)
                    } else {
                        (*entries_done as f32 / total_entries.max(1) as f32 * 100.0).min(100.0)
                    },
                    current_volume: 0,
                    total_volumes: 0,
                });
            }
            Ok(())
        };

        // Directories and empty files are written first (unchanged); non-empty files are
        // bucketed by resolved encoding plan so each plan becomes its own solid folder with
        // its own codec (mixed-codec 7z), while files sharing a plan stay in one solid block.
        let mut groups: Vec<(SevenZPlan, Vec<&InputFile>)> = Vec::new();
        let mut group_index: HashMap<SevenZPlan, usize> = HashMap::new();
        for item in &ordered {
            cancel.check()?;
            let arc_name = item.archive_path.replace('\\', "/");

            if item.is_dir || item.size == 0 {
                let mut entry = if item.is_dir {
                    SzEntry::new_directory(&arc_name)
                } else if opts.privacy_mode {
                    SzEntry::new_file(&arc_name)
                } else {
                    SzEntry::from_path(&item.disk_path, arc_name.clone())
                };
                if opts.privacy_mode {
                    entry.has_last_modified_date = false;
                    entry.has_creation_date = false;
                    entry.has_access_date = false;
                    entry.has_windows_attributes = false;
                }
                writer
                    .push_archive_entry::<&[u8]>(entry, None)
                    .map_err(|e| HyperError::Codec(format!("7z add entry failed: {e}")))?;
                entries_done += 1;
            } else {
                let plan = SevenZPlan::resolve(opts, &item.archive_path);
                let pos = *group_index.entry(plan.clone()).or_insert_with(|| {
                    groups.push((plan, Vec::new()));
                    groups.len() - 1
                });
                groups[pos].1.push(item);
            }
        }

        for (plan, items) in &groups {
            cancel.check()?;
            writer.set_content_methods(build_7z_methods_for_plan(opts, plan, cancel));
            block_read = Arc::new(AtomicU64::new(0));
            block_last_emit = Arc::new(Mutex::new(None::<Instant>));
            for item in items {
                cancel.check()?;
                let arc_name = item.archive_path.replace('\\', "/");
                if !block_entries.is_empty()
                    && block_bytes.saturating_add(item.size) > SOLID_BLOCK_MAX_BYTES
                {
                    flush_block(
                        &mut writer,
                        &mut block_entries,
                        &mut block_readers,
                        &mut block_bytes,
                        &mut processed_bytes,
                        &mut entries_done,
                    )?;
                    block_read = Arc::new(AtomicU64::new(0));
                    block_last_emit = Arc::new(Mutex::new(None::<Instant>));
                }
                let mut entry = if opts.privacy_mode {
                    SzEntry::new_file(&arc_name)
                } else {
                    SzEntry::from_path(&item.disk_path, arc_name.clone())
                };
                if opts.privacy_mode {
                    entry.has_last_modified_date = false;
                    entry.has_creation_date = false;
                    entry.has_access_date = false;
                    entry.has_windows_attributes = false;
                }
                block_entries.push(entry);
                block_readers.push(SourceReader::new(LazySolidReader {
                    path: item.disk_path.clone(),
                    arc_name: arc_name.clone(),
                    file: None,
                    done: false,
                    cancel: cancel.clone(),
                    block_read: Arc::clone(&block_read),
                    block_base_bytes: processed_bytes,
                    entries_base: entries_done,
                    total_entries,
                    total_bytes,
                    start,
                    last_emit: Arc::clone(&block_last_emit),
                    progress: progress.cloned(),
                }));
                block_bytes = block_bytes.saturating_add(item.size);
            }
            flush_block(
                &mut writer,
                &mut block_entries,
                &mut block_readers,
                &mut block_bytes,
                &mut processed_bytes,
                &mut entries_done,
            )?;
        }
    } else {
        // Non-solid mode: each file is its own 7z folder, so the encoder can be switched
        // per entry according to the matched strategy rule.
        let mut last_plan: Option<SevenZPlan> = None;
        for (idx, item) in ordered.iter().enumerate() {
            cancel.check()?;
            let arc_name = item.archive_path.replace('\\', "/");

            if item.is_dir {
                let mut entry = SzEntry::new_directory(&arc_name);
                if opts.privacy_mode {
                    entry.has_last_modified_date = false;
                    entry.has_creation_date = false;
                    entry.has_access_date = false;
                    entry.has_windows_attributes = false;
                }
                writer
                    .push_archive_entry::<&[u8]>(entry, None)
                    .map_err(|e| HyperError::Codec(format!("7z add dir failed: {e}")))?;
            } else {
                let plan = SevenZPlan::resolve(opts, &item.archive_path);
                if last_plan.as_ref() != Some(&plan) {
                    writer.set_content_methods(build_7z_methods_for_plan(opts, &plan, cancel));
                    last_plan = Some(plan);
                }
                let mut entry = if opts.privacy_mode {
                    SzEntry::new_file(&arc_name)
                } else {
                    SzEntry::from_path(&item.disk_path, arc_name.clone())
                };
                if opts.privacy_mode {
                    entry.has_last_modified_date = false;
                    entry.has_creation_date = false;
                    entry.has_access_date = false;
                    entry.has_windows_attributes = false;
                }
                let file = hyperzip_win::fs_io::open_sequential_read(&item.disk_path)?;
                // Throttled streaming progress: a single huge file would otherwise
                // emit its progress event only after the whole entry is compressed.
                let reader = crate::progress::ProgressReader::new(
                    CancelReader {
                        inner: file,
                        cancel: cancel.clone(),
                    },
                    progress,
                    "compress-7z",
                    &arc_name,
                    idx + 1,
                    total_entries,
                    processed_bytes,
                    total_bytes,
                    start,
                );
                writer
                    .push_archive_entry(entry, Some(reader))
                    .map_err(|e| {
                        if cancel.is_cancelled() {
                            HyperError::Cancelled
                        } else {
                            HyperError::Codec(format!("7z add file failed: {e}"))
                        }
                    })?;
                processed_bytes += item.size;
            }

            if let Some(cb) = progress {
                let elapsed = start.elapsed().as_secs_f64().max(0.001);
                cb(ProgressEvent {
                    stage: "compress-7z".to_string(),
                    current_item: arc_name,
                    processed_entries: idx + 1,
                    total_entries,
                    processed_bytes,
                    total_bytes,
                    speed_bytes_per_sec: (processed_bytes as f64) / elapsed,
                    percent: if total_bytes > 0 {
                        (processed_bytes as f32 / total_bytes as f32 * 100.0).min(100.0)
                    } else {
                        ((idx + 1) as f32 / total_entries.max(1) as f32 * 100.0).min(100.0)
                    },
                    current_volume: 0,
                    total_volumes: 0,
                });
            }
        }
    }

    let out_file = writer
        .finish()
        .map_err(|e| HyperError::Codec(format!("7z finish failed: {e}")))?;
    Ok(out_file.metadata()?.len())
}

/// Extract a `.7z` archive with Security Shield, Password Vault auto-unlock,
/// and `SetEndOfFile` NTFS preallocation.
pub fn extract_7z(
    archive_path: &Path,
    dest_root: &Path,
    opts: &ExtractOptions,
    passwords: &[String],
    cancel: &CancelToken,
    progress: Option<&ProgressCallback>,
) -> HyperResult<ExtractReport> {
    let start = Instant::now();
    std::fs::create_dir_all(dest_root)?;

    // Pre-compute volume boundaries so progress can show "正在读取第 X/N 卷".
    let vol_count = crate::split::discover_volumes(archive_path).len();
    let vol_ends: Vec<u64> = {
        let mut acc = 0u64;
        crate::split::discover_volumes(archive_path)
            .into_iter()
            .map(|p| {
                acc = acc.saturating_add(std::fs::metadata(&p).map(|m| m.len()).unwrap_or(0));
                acc
            })
            .collect()
    };

    let (mut reader, _) = open_7z_reader(archive_path, passwords)?;
    if let Some(t) = opts.threads {
        reader.set_thread_count(t.clamp(1, 64) as u32);
    }

    let total_entries = reader.archive().files.len();
    let total_bytes_expected: u64 = reader.archive().files.iter().map(|f| f.size()).sum();
    // Cumulative uncompressed size of files visited so far, used as a rough stream position proxy.
    let mut cum_uncompressed = 0u64;
    let mut last_stream_emit: Option<Instant> = None;

    let selected_set: HashSet<String> = opts
        .selected_entries
        .iter()
        .map(|s| s.replace('\\', "/").trim_matches('/').to_string())
        .collect();

    // Pre-create every output directory once (deduplicated) from the 7z header so the
    // streaming extraction loop skips repeated NTFS directory lookups per file.
    let precreate_dirs: Vec<PathBuf> = reader
        .archive()
        .files
        .iter()
        .filter_map(|f| {
            let name = f.name().replace('\\', "/");
            let trimmed = name.trim_matches('/');
            if trimmed.is_empty() || (!selected_set.is_empty() && !selected_set.contains(trimmed)) {
                return None;
            }
            let out = sanitize_archive_path(&name, dest_root, &opts.security).ok()?;
            if f.is_directory() {
                Some(out)
            } else {
                out.parent().map(Path::to_path_buf)
            }
        })
        .collect();
    let _ = hyperzip_win::fs_io::precreate_directories(precreate_dirs);

    let guard = ZipBombGuard::new(opts.security.clone());
    let policy = OverwritePolicy::from_options(opts);
    let mut extracted_files = 0usize;
    let mut extracted_dirs = 0usize;
    let mut skipped_existing = 0usize;
    let mut processed_bytes = 0u64;
    let mut processed_entries = 0usize;
    let mut skipped_corrupt: Vec<CorruptEntryReport> = Vec::new();
    let mut fatal_err: Option<HyperError> = None;
    let write_pool = build_hybrid_thread_pool(opts.threads, opts.core_mode)?;
    let mut write_batch: Vec<BufferedExtractFile> = Vec::new();
    let mut write_batch_bytes = 0usize;

    let loop_res = reader.for_each_entries(|entry, data_reader| {
        if cancel.is_cancelled() {
            fatal_err = Some(HyperError::Cancelled);
            return Ok(false);
        }

        let name = entry.name().replace('\\', "/");
        let trimmed = name.trim_matches('/');
        processed_entries += 1;

        if trimmed.is_empty() || (!selected_set.is_empty() && !selected_set.contains(trimmed)) {
            // Drain stream for solid blocks if needed
            let _ = std::io::copy(data_reader, &mut std::io::sink());
            return Ok(true);
        }

        let out_path = match sanitize_archive_path(&name, dest_root, &opts.security) {
            Ok(p) => p,
            Err(e) => {
                fatal_err = Some(e);
                return Ok(false);
            }
        };

        if let Err(e) = guard.check_entry_header(&name, 0, entry.size()) {
            fatal_err = Some(e);
            return Ok(false);
        }

        if entry.is_directory() {
            if let Err(e) = std::fs::create_dir_all(&out_path) {
                fatal_err = Some(HyperError::Io(e));
                return Ok(false);
            }
            extracted_dirs += 1;
            return Ok(true);
        }

        let Some(out_path) = policy.resolve(&out_path) else {
            skipped_existing += 1;
            let _ = std::io::copy(data_reader, &mut std::io::sink());
            return Ok(true);
        };

        let buffered = entry.size() <= PARALLEL_WRITE_MAX_FILE_BYTES;
        let mut out_file = if buffered {
            None
        } else {
            match hyperzip_win::fs_io::create_preallocated_file(&out_path, entry.size()) {
                Ok(f) => Some(f),
                Err(e) => {
                    fatal_err = Some(HyperError::Io(e));
                    return Ok(false);
                }
            }
        };
        let mut data_buf: Vec<u8> = if buffered {
            Vec::with_capacity(entry.size() as usize)
        } else {
            Vec::new()
        };

        let mut buf = [0u8; 256 * 1024];
        let mut entry_written = 0u64;
        loop {
            if let Err(e) = cancel.check() {
                fatal_err = Some(e);
                return Ok(false);
            }
            match data_reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    entry_written += n as u64;
                    if let Err(e) = guard.record_written_bytes(&name, n as u64, entry_written, 0) {
                        fatal_err = Some(e);
                        return Ok(false);
                    }
                    if let Some(out_file) = out_file.as_mut() {
                        if let Err(e) = out_file.write_all(&buf[..n]) {
                            fatal_err = Some(HyperError::Io(e));
                            return Ok(false);
                        }
                    } else {
                        data_buf.extend_from_slice(&buf[..n]);
                    }
                    crate::progress::emit_streaming_progress(
                        progress,
                        &mut last_stream_emit,
                        "extract-7z",
                        &name,
                        processed_entries,
                        total_entries,
                        processed_bytes.saturating_add(entry_written),
                        total_bytes_expected,
                        start,
                    );
                }
                Err(e) => {
                    if opts.fault_policy == FaultPolicy::Strict {
                        fatal_err = Some(HyperError::CorruptedArchive(format!(
                            "7z stream error on '{}': {e}",
                            name
                        )));
                        return Ok(false);
                    } else {
                        skipped_corrupt.push(CorruptEntryReport {
                            entry_path: name.clone(),
                            reason: e.to_string(),
                            offset: None,
                        });
                        return Ok(true);
                    }
                }
            }
        }

        if buffered {
            write_batch_bytes += data_buf.len();
            write_batch.push(BufferedExtractFile {
                path: out_path,
                size: entry_written,
                data: data_buf,
            });
            if write_batch.len() >= PARALLEL_WRITE_BATCH_FILES
                || write_batch_bytes >= PARALLEL_WRITE_BATCH_BYTES
            {
                if let Err(e) = flush_buffered_writes(&write_pool, &mut write_batch) {
                    fatal_err = Some(e);
                    return Ok(false);
                }
                write_batch_bytes = 0;
            }
        }

        extracted_files += 1;
        processed_bytes += entry_written;
        cum_uncompressed = cum_uncompressed.saturating_add(entry.size());

        if let Some(cb) = progress {
            let elapsed = start.elapsed().as_secs_f64().max(0.001);
            // Map the approximate stream position (cumulative uncompressed bytes) onto a volume.
            let (cur_vol, total_vols) = if vol_count > 1 && total_bytes_expected > 0 {
                let pos_est = (cum_uncompressed as u128
                    * vol_ends.last().copied().unwrap_or(0) as u128
                    / total_bytes_expected as u128) as u64;
                let idx = vol_ends
                    .iter()
                    .position(|&end| pos_est < end)
                    .unwrap_or(vol_count - 1);
                (idx + 1, vol_count)
            } else {
                (0, 0)
            };
            cb(ProgressEvent {
                stage: "extract-7z".to_string(),
                current_item: name,
                processed_entries,
                total_entries,
                processed_bytes,
                total_bytes: total_bytes_expected,
                speed_bytes_per_sec: (processed_bytes as f64) / elapsed,
                percent: if total_bytes_expected > 0 {
                    (processed_bytes as f32 / total_bytes_expected as f32 * 100.0).min(100.0)
                } else {
                    (processed_entries as f32 / total_entries.max(1) as f32 * 100.0).min(100.0)
                },
                current_volume: cur_vol,
                total_volumes: total_vols,
            });
        }

        Ok(true)
    });

    if let Some(err) = fatal_err {
        return Err(err);
    }
    flush_buffered_writes(&write_pool, &mut write_batch)?;
    if let Err(e) = loop_res {
        let msg = e.to_string();
        if msg.to_ascii_lowercase().contains("password") {
            return Err(HyperError::WrongPassword);
        }
        if opts.fault_policy == FaultPolicy::Strict {
            return Err(HyperError::CorruptedArchive(msg));
        }
        skipped_corrupt.push(CorruptEntryReport {
            entry_path: "<7z block>".to_string(),
            reason: msg,
            offset: None,
        });
    }

    Ok(ExtractReport {
        output_dir: dest_root.to_path_buf(),
        extracted_files,
        extracted_dirs,
        total_bytes: processed_bytes,
        skipped_corrupt,
        warnings: Vec::new(),
        elapsed_ms: start.elapsed().as_millis() as u64,
        smart_subfolder_created: false,
        skipped_existing,
    })
}

/// Read a single entry from `.7z` into memory for GUI preview / virtual drag-and-drop.
///
/// Targets only the compression block containing the requested entry via
/// [`BlockDecoder`] instead of sequentially decompressing every preceding block
/// in the archive, and stops immediately once the entry is read.
pub fn read_7z_entry_bytes(
    archive_path: &Path,
    entry_path: &str,
    passwords: &[String],
    max_bytes: usize,
) -> HyperResult<Vec<u8>> {
    let (reader, used_pwd) = open_7z_reader(archive_path, passwords)?;
    let target = entry_path.replace('\\', "/").trim_matches('/').to_string();

    let (file_index, target_raw, has_stream, entry_size) = {
        let arc = reader.archive();
        let Some((idx, entry)) = arc
            .files
            .iter()
            .enumerate()
            .find(|(_, f)| f.name().replace('\\', "/").trim_matches('/') == target)
        else {
            return Err(HyperError::InvalidArgument(format!(
                "Entry '{entry_path}' not found in 7z archive"
            )));
        };
        (
            idx,
            entry.name().to_string(),
            entry.has_stream,
            entry.size(),
        )
    };

    if !has_stream || entry_size == 0 || max_bytes == 0 {
        return Ok(Vec::new());
    }

    let Some(block_index) = reader
        .archive()
        .stream_map
        .file_block_index
        .get(file_index)
        .copied()
        .flatten()
    else {
        return Ok(Vec::new());
    };

    let archive = reader.archive().clone();
    let mut source = reader.into_inner();
    let password = used_pwd
        .as_deref()
        .map(Password::from)
        .unwrap_or_else(Password::empty);
    let threads = std::thread::available_parallelism()
        .map(|n| n.get() as u32)
        .unwrap_or(1)
        .clamp(1, 64);

    let mut found: Option<Vec<u8>> = None;
    let decoder = BlockDecoder::new(threads, block_index, &archive, &password, &mut source);
    decoder
        .for_each_entries(&mut |entry, data| {
            if entry.name() == target_raw {
                let cap = entry_size.min(max_bytes as u64) as usize;
                let mut buf = Vec::with_capacity(cap.min(1024 * 1024));
                let mut limited = data.take(max_bytes as u64);
                limited.read_to_end(&mut buf)?;
                found = Some(buf);
                return Ok(false);
            }
            if entry.size() > 0 {
                let _ = std::io::copy(data, &mut std::io::sink());
            }
            Ok(true)
        })
        .map_err(|e| HyperError::CorruptedArchive(e.to_string()))?;

    found.ok_or_else(|| {
        HyperError::InvalidArgument(format!("Entry '{entry_path}' not found in 7z archive"))
    })
}

/// Test `.7z` archive integrity and security policy compliance.
///
/// `max_entry_bytes` / `max_total_bytes` bound the work: when set, entries
/// larger than the per-entry cap and every entry past the cumulative
/// decompression budget are skipped (counted in `skipped_entries`).
pub fn test_7z(
    archive_path: &Path,
    opts: &ExtractOptions,
    passwords: &[String],
    cancel: &CancelToken,
    max_entry_bytes: Option<u64>,
    max_total_bytes: Option<u64>,
    progress: Option<&ProgressCallback>,
) -> HyperResult<TestReport> {
    let start = Instant::now();
    let (mut reader, _) = open_7z_reader(archive_path, passwords)?;
    // Multi-core LZMA2 decoding for the verification stream.
    let threads = opts.threads.unwrap_or_else(|| {
        std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
    });
    reader.set_thread_count(threads.clamp(1, 64) as u32);
    let total_entries = reader.archive().files.len();
    let guard = ZipBombGuard::new(opts.security.clone());
    let dummy_root = Path::new(".");

    let mut checked = 0usize;
    let mut skipped = 0usize;
    let mut verified_bytes = 0u64;
    let mut corrupted = Vec::new();
    let mut security_alerts = Vec::new();

    let mut skipped_by_limit = false;
    let res = reader.for_each_entries_with_decision(|entry, data| {
        if cancel.is_cancelled() {
            return Ok(EntryDecision::Stop);
        }
        let name = entry.name().replace('\\', "/");
        if let Err(e) = sanitize_archive_path(&name, dummy_root, &opts.security) {
            security_alerts.push(e.to_string());
        }
        if let Err(e) = guard.check_entry_header(&name, 0, entry.size()) {
            security_alerts.push(e.to_string());
        }
        if max_total_bytes.is_some_and(|limit| verified_bytes >= limit) {
            skipped_by_limit = true;
            skipped += 1;
            crate::health::emit_health_progress(
                progress,
                "health",
                checked + skipped,
                total_entries,
            );
            return Ok(EntryDecision::Stop);
        }
        if max_entry_bytes.is_some_and(|limit| entry.size() > limit) {
            skipped_by_limit = true;
            skipped += 1;
            crate::health::emit_health_progress(
                progress,
                "health",
                checked + skipped,
                total_entries,
            );
            // Must return SkipBlock (not Continue): `sevenz-rust2` drains and
            // verifies unread data whenever a callback returns Continue, which
            // would still decompress the entire oversized entry.
            return Ok(EntryDecision::SkipBlock);
        }
        checked += 1;
        let mut guarded = GuardedSink {
            guard: &guard,
            entry_path: &name,
            written: 0,
            cancel,
        };
        let mut decision = EntryDecision::Continue;
        match std::io::copy(data, &mut guarded) {
            Ok(n) => {
                verified_bytes = verified_bytes.saturating_add(n);
            }
            Err(e) => {
                if e.get_ref()
                    .is_some_and(|r| r.to_string().contains("cancelled"))
                {
                    return Ok(EntryDecision::Stop);
                }
                let msg = e.to_string();
                if msg.contains("limit") || msg.contains("ratio") {
                    security_alerts.push(msg);
                } else {
                    corrupted.push(CorruptEntryReport {
                        entry_path: name,
                        reason: msg,
                        offset: None,
                    });
                }
                decision = EntryDecision::SkipBlock;
            }
        }
        crate::health::emit_health_progress(progress, "health", checked + skipped, total_entries);
        Ok(decision)
    });

    cancel.check()?;
    if let Err(e) = res {
        corrupted.push(CorruptEntryReport {
            entry_path: "<7z stream>".to_string(),
            reason: e.to_string(),
            offset: None,
        });
    } else if skipped_by_limit {
        // SkipBlock / Stop abandon remaining entries in the current block or
        // archive without invoking the callback for them; account for all
        // unverified entries in `skipped_entries`.
        skipped = total_entries.saturating_sub(checked);
    }

    Ok(TestReport {
        archive_path: archive_path.to_path_buf(),
        format: ArchiveFormat::SevenZ,
        ok: corrupted.is_empty() && security_alerts.is_empty(),
        checked_entries: checked,
        skipped_entries: skipped,
        corrupted_entries: corrupted,
        security_alerts,
        elapsed_ms: start.elapsed().as_millis() as u64,
    })
}

fn norm_7z_path(path: &str) -> String {
    path.replace('\\', "/").trim_matches('/').to_string()
}

fn apply_7z_rename_rules(raw: &str, rules: &[(String, String)]) -> String {
    let norm = norm_7z_path(raw);
    for (old, new) in rules {
        if norm == *old {
            return new.clone();
        }
        if let Some(rest) = norm.strip_prefix(old).and_then(|r| r.strip_prefix('/')) {
            return format!("{new}/{rest}");
        }
    }
    raw.replace('\\', "/")
}

/// Fast path for `modify_7z`: copies every unaffected block verbatim with
/// `push_raw_block` (zero decode, zero re-encode, zero temp disk) and only
/// decodes/re-encodes blocks that actually contain deleted or replaced entries.
/// Returns `Ok(false)` when the archive cannot safely take this path (e.g.
/// split volumes or missing sub-stream CRCs), so the caller falls back to the
/// full rebuild path.
#[allow(clippy::too_many_arguments)]
fn try_modify_7z_raw_blocks(
    archive_path: &Path,
    add_files: &[InputFile],
    delete_set: &HashSet<String>,
    replace_set: &HashSet<String>,
    opts: &CompressOptions,
    passwords: &[String],
    cancel: &CancelToken,
    progress: Option<&ProgressCallback>,
) -> HyperResult<bool> {
    let mv_meta = MultiVolumeReader::open(archive_path)?;
    if mv_meta.volume_count() > 1 {
        return Ok(false);
    }
    drop(mv_meta);

    let (reader, matched_pwd) = open_7z_reader(archive_path, passwords)?;
    let archive = reader.archive().clone();
    let src_encrypted = (0..archive.files.len()).any(|i| archive.is_file_encrypted(i));
    if src_encrypted {
        // Keep encryption handling simple & safe: only take raw-copy path when
        // the caller didn't ask to change password/encryption semantics.
        if opts.password.as_deref().is_some_and(|p| !p.is_empty()) {
            return Ok(false);
        }
    }
    drop(reader);

    let num_blocks = archive.blocks.len();
    let mut dirty_blocks = vec![false; num_blocks];
    for (idx, entry) in archive.files.iter().enumerate() {
        if !entry.has_stream {
            continue;
        }
        let norm = norm_7z_path(entry.name());
        if delete_set.contains(&norm) || replace_set.contains(&norm) {
            if let Some(Some(bi)) = archive.stream_map.file_block_index.get(idx) {
                if *bi < num_blocks {
                    dirty_blocks[*bi] = true;
                }
            }
        }
    }

    let parent = archive_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let tmp_out = tempfile::NamedTempFile::new_in(parent)?;
    let tmp_out_path = tmp_out.path().to_path_buf();
    let out_file = File::create(&tmp_out_path)?;
    let mut writer = ArchiveWriter::new(out_file)
        .map_err(|e| HyperError::Codec(format!("7z writer init failed: {e}")))?;

    let mut methods = build_7z_methods(opts, cancel);
    if opts.password.is_none() && matched_pwd.is_none() {
        writer.set_content_methods(methods);
    } else {
        if let Some(ref pwd) = matched_pwd {
            methods.push(AesEncoderOptions::new(Password::from(pwd.as_str())).into());
        }
        writer.set_content_methods(methods);
    }

    let mut source = File::open(archive_path)?;
    let sz_pwd = matched_pwd
        .as_deref()
        .map(Password::from)
        .unwrap_or_else(Password::empty);
    let threads = opts
        .threads
        .unwrap_or_else(|| {
            std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(4)
        })
        .clamp(1, 64) as u32;

    let total_bytes: u64 = archive
        .files
        .iter()
        .map(|f| f.size())
        .sum::<u64>()
        .saturating_add(add_files.iter().map(|f| f.size).sum::<u64>());
    let total_entries = archive.files.len() + add_files.len();
    let mut processed_bytes = 0u64;
    let mut processed_entries = 0usize;
    let start = Instant::now();
    let mut last_emit: Option<Instant> = None;

    for (bi, &dirty) in dirty_blocks.iter().enumerate() {
        cancel.check()?;
        if !dirty {
            let mut block_bytes = 0u64;
            let mut block_entries = 0usize;
            for (e, b) in archive
                .files
                .iter()
                .zip(&archive.stream_map.file_block_index)
            {
                if e.has_stream && *b == Some(bi) {
                    block_bytes = block_bytes.saturating_add(e.size());
                    block_entries += 1;
                }
            }
            if writer
                .push_raw_block(&archive, bi, &mut source, |e| e.name.clone())
                .is_err()
            {
                // Missing sub-stream CRC or unmapped block: discard temp file
                // and let caller fall back to the full rebuild path.
                return Ok(false);
            }
            processed_bytes = processed_bytes.saturating_add(block_bytes);
            processed_entries = processed_entries.saturating_add(block_entries);
            crate::progress::emit_streaming_progress(
                progress,
                &mut last_emit,
                "modify-raw",
                &format!("block {}/{}", bi + 1, num_blocks),
                processed_entries,
                total_entries,
                processed_bytes,
                total_bytes,
                start,
            );
        } else {
            let mut fatal: Option<HyperError> = None;
            let decoder = BlockDecoder::new(threads, bi, &archive, &sz_pwd, &mut source);
            let res = decoder.for_each_entries(&mut |entry, data_reader| {
                if let Err(e) = cancel.check() {
                    fatal = Some(e);
                    return Ok(false);
                }
                let norm = norm_7z_path(entry.name());
                if delete_set.contains(&norm) || replace_set.contains(&norm) {
                    processed_entries += 1;
                    processed_bytes = processed_bytes.saturating_add(entry.size());
                    return Ok(true);
                }
                let reader = crate::progress::ProgressReader::new(
                    CancelReader {
                        inner: data_reader,
                        cancel: cancel.clone(),
                    },
                    progress,
                    "modify-repack",
                    entry.name(),
                    processed_entries + 1,
                    total_entries,
                    processed_bytes,
                    total_bytes,
                    start,
                );
                if let Err(e) = writer.push_archive_entry(entry.clone(), Some(reader)) {
                    fatal = Some(if cancel.is_cancelled() {
                        HyperError::Cancelled
                    } else {
                        HyperError::Codec(format!("7z repack entry failed: {e}"))
                    });
                    return Ok(false);
                }
                processed_entries += 1;
                processed_bytes = processed_bytes.saturating_add(entry.size());
                Ok(true)
            });
            if let Some(err) = fatal {
                return Err(err);
            }
            if let Err(e) = res {
                return Err(HyperError::CorruptedArchive(format!(
                    "7z block {bi} decode failed: {e}"
                )));
            }
        }
    }

    // Preserve empty files and directories that were not deleted/replaced.
    for entry in archive.files.iter().filter(|e| !e.has_stream) {
        cancel.check()?;
        let norm = norm_7z_path(entry.name());
        if delete_set.contains(&norm) || replace_set.contains(&norm) {
            continue;
        }
        writer
            .push_archive_entry::<&[u8]>(entry.clone(), None)
            .map_err(|e| HyperError::Codec(format!("7z add empty/dir entry failed: {e}")))?;
        processed_entries += 1;
    }

    // Append newly added or replacement entries.
    for item in add_files {
        cancel.check()?;
        let arc_name = item.archive_path.replace('\\', "/");
        if item.is_dir {
            let entry = SzEntry::new_directory(&arc_name);
            writer
                .push_archive_entry::<&[u8]>(entry, None)
                .map_err(|e| HyperError::Codec(format!("7z add dir failed: {e}")))?;
        } else {
            let plan = SevenZPlan::resolve(opts, &item.archive_path);
            let mut methods = build_7z_methods_for_plan(opts, &plan, cancel);
            if opts.password.is_none() {
                if let Some(ref pwd) = matched_pwd {
                    methods.push(AesEncoderOptions::new(Password::from(pwd.as_str())).into());
                }
            }
            writer.set_content_methods(methods);
            let entry = SzEntry::from_path(&item.disk_path, arc_name.clone());
            let file = hyperzip_win::fs_io::open_sequential_read(&item.disk_path)?;
            let reader = crate::progress::ProgressReader::new(
                CancelReader {
                    inner: file,
                    cancel: cancel.clone(),
                },
                progress,
                "modify-add",
                &arc_name,
                processed_entries + 1,
                total_entries,
                processed_bytes,
                total_bytes,
                start,
            );
            writer
                .push_archive_entry(entry, Some(reader))
                .map_err(|e| {
                    if cancel.is_cancelled() {
                        HyperError::Cancelled
                    } else {
                        HyperError::Codec(format!("7z add file failed: {e}"))
                    }
                })?;
            processed_bytes = processed_bytes.saturating_add(item.size);
        }
        processed_entries += 1;
    }

    let out = writer
        .finish()
        .map_err(|e| HyperError::Codec(format!("7z finish failed: {e}")))?;
    drop(out);
    drop(source);

    tmp_out
        .persist(archive_path)
        .map_err(|e| HyperError::Io(e.error))?;
    Ok(true)
}

/// Fast path for `rename_7z_entries`: rewrites headers and copies every block
/// verbatim via `push_raw_block` with zero decompression and zero recompression.
fn try_rename_7z_raw_blocks(
    archive_path: &Path,
    rules: &[(String, String)],
    passwords: &[String],
    cancel: &CancelToken,
    progress: Option<&ProgressCallback>,
) -> HyperResult<bool> {
    let mv_meta = MultiVolumeReader::open(archive_path)?;
    if mv_meta.volume_count() > 1 {
        return Ok(false);
    }
    drop(mv_meta);

    let (reader, _) = open_7z_reader(archive_path, passwords)?;
    let archive = reader.archive().clone();
    drop(reader);

    let num_blocks = archive.blocks.len();
    let parent = archive_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let tmp_out = tempfile::NamedTempFile::new_in(parent)?;
    let tmp_out_path = tmp_out.path().to_path_buf();
    let out_file = File::create(&tmp_out_path)?;
    let mut writer = ArchiveWriter::new(out_file)
        .map_err(|e| HyperError::Codec(format!("7z writer init failed: {e}")))?;
    let mut source = File::open(archive_path)?;

    let total_bytes: u64 = archive.files.iter().map(|f| f.size()).sum();
    let total_entries = archive.files.len();
    let mut processed_bytes = 0u64;
    let mut processed_entries = 0usize;
    let start = Instant::now();
    let mut last_emit: Option<Instant> = None;

    for bi in 0..num_blocks {
        cancel.check()?;
        let mut block_bytes = 0u64;
        let mut block_entries = 0usize;
        for (e, b) in archive
            .files
            .iter()
            .zip(&archive.stream_map.file_block_index)
        {
            if e.has_stream && *b == Some(bi) {
                block_bytes = block_bytes.saturating_add(e.size());
                block_entries += 1;
            }
        }
        if writer
            .push_raw_block(&archive, bi, &mut source, |e| {
                apply_7z_rename_rules(e.name(), rules)
            })
            .is_err()
        {
            return Ok(false);
        }
        processed_bytes = processed_bytes.saturating_add(block_bytes);
        processed_entries = processed_entries.saturating_add(block_entries);
        crate::progress::emit_streaming_progress(
            progress,
            &mut last_emit,
            "rename-raw",
            &format!("block {}/{}", bi + 1, num_blocks),
            processed_entries,
            total_entries,
            processed_bytes,
            total_bytes,
            start,
        );
    }

    for entry in archive.files.iter().filter(|e| !e.has_stream) {
        cancel.check()?;
        let mut renamed = entry.clone();
        renamed.name = apply_7z_rename_rules(entry.name(), rules);
        writer
            .push_archive_entry::<&[u8]>(renamed, None)
            .map_err(|e| HyperError::Codec(format!("7z add renamed empty/dir failed: {e}")))?;
    }

    let out = writer
        .finish()
        .map_err(|e| HyperError::Codec(format!("7z finish failed: {e}")))?;
    drop(out);
    drop(source);
    tmp_out
        .persist(archive_path)
        .map_err(|e| HyperError::Io(e.error))?;
    Ok(true)
}

/// Modify an existing `.7z` archive (add/delete entries).
///
/// Uses a zero-recompress raw-block copy fast path for unaffected blocks and
/// streams only affected blocks; falls back to full temp-dir rebuild when the
/// archive is split or lacks per-sub-stream CRCs.
pub fn modify_7z(
    archive_path: &Path,
    add_files: &[InputFile],
    delete_paths: &[String],
    opts: &CompressOptions,
    passwords: &[String],
    cancel: &CancelToken,
    progress: Option<&ProgressCallback>,
) -> HyperResult<()> {
    let delete_set: HashSet<String> = delete_paths.iter().map(|s| norm_7z_path(s)).collect();
    let replace_set: HashSet<String> = add_files
        .iter()
        .map(|f| norm_7z_path(&f.archive_path))
        .collect();

    if try_modify_7z_raw_blocks(
        archive_path,
        add_files,
        &delete_set,
        &replace_set,
        opts,
        passwords,
        cancel,
        progress,
    )? {
        return Ok(());
    }

    let tmp_dir = tempfile::tempdir()?;
    let extract_opts = ExtractOptions::default();
    let extract_prog = crate::progress::scale_progress(progress, "modify", 0.0, 50.0);
    extract_7z(
        archive_path,
        tmp_dir.path(),
        &extract_opts,
        passwords,
        cancel,
        extract_prog.as_ref(),
    )?;

    let mut rebuilt_files: Vec<InputFile> = Vec::new();
    for entry in walkdir::WalkDir::new(tmp_dir.path()).into_iter().flatten() {
        if entry.path() == tmp_dir.path() {
            continue;
        }
        let rel = entry
            .path()
            .strip_prefix(tmp_dir.path())
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        let norm = rel.trim_matches('/').to_string();
        if delete_set.contains(&norm) || replace_set.contains(&norm) {
            continue;
        }
        let meta = entry.metadata()?;
        rebuilt_files.push(InputFile {
            disk_path: entry.path().to_path_buf(),
            archive_path: rel,
            size: if meta.is_file() { meta.len() } else { 0 },
            is_dir: meta.is_dir(),
        });
    }
    rebuilt_files.extend_from_slice(add_files);

    let parent = archive_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let tmp_out = tempfile::NamedTempFile::new_in(parent)?;
    let tmp_out_path = tmp_out.path().to_path_buf();
    let create_prog = crate::progress::scale_progress(progress, "modify", 50.0, 50.0);
    create_7z(
        &tmp_out_path,
        &rebuilt_files,
        opts,
        cancel,
        create_prog.as_ref(),
    )?;
    tmp_out
        .persist(archive_path)
        .map_err(|e| HyperError::Io(e.error))?;
    Ok(())
}

/// Rename a single file or directory entry inside a `.7z` archive.
pub fn rename_7z_entry(
    archive_path: &Path,
    old_path: &str,
    new_path: &str,
    opts: &CompressOptions,
    passwords: &[String],
    cancel: &CancelToken,
    progress: Option<&ProgressCallback>,
) -> HyperResult<()> {
    rename_7z_entries(
        archive_path,
        &[(old_path.to_string(), new_path.to_string())],
        opts,
        passwords,
        cancel,
        progress,
    )
}

/// Rename and/or move multiple entries inside a `.7z` archive with only one extraction
/// and one archive rebuild (instead of rebuilding once per selected entry).
/// Preserves source encryption password on the rebuilt archive when it was encrypted.
pub fn rename_7z_entries(
    archive_path: &Path,
    mappings: &[(String, String)],
    opts: &CompressOptions,
    passwords: &[String],
    cancel: &CancelToken,
    progress: Option<&ProgressCallback>,
) -> HyperResult<()> {
    let rules: Vec<(String, String)> = mappings
        .iter()
        .map(|(o, n)| {
            (
                o.replace('\\', "/").trim_matches('/').to_string(),
                n.replace('\\', "/").trim_matches('/').to_string(),
            )
        })
        .filter(|(o, n)| !o.is_empty() && !n.is_empty() && o != n)
        .collect();
    if rules.is_empty() {
        return Ok(());
    }

    // Fast path: raw-copy every block while rewriting names in place.
    if try_rename_7z_raw_blocks(archive_path, &rules, passwords, cancel, progress)? {
        return Ok(());
    }

    // Detect source encryption so we never strip or unexpectedly add passwords.
    let (src_info, _) = list_7z(archive_path, passwords)?;
    let matched_pwd = open_7z_reader(archive_path, passwords)
        .ok()
        .and_then(|(_, p)| p);

    let tmp_dir = tempfile::tempdir()?;
    let extract_prog = crate::progress::scale_progress(progress, "rename", 0.0, 50.0);
    extract_7z(
        archive_path,
        tmp_dir.path(),
        &ExtractOptions::default(),
        passwords,
        cancel,
        extract_prog.as_ref(),
    )?;

    crate::formats::apply_extracted_renames(tmp_dir.path(), &rules)?;

    let mut rebuilt_files: Vec<InputFile> = Vec::new();
    for entry in walkdir::WalkDir::new(tmp_dir.path()).into_iter().flatten() {
        cancel.check()?;
        if entry.path() == tmp_dir.path() {
            continue;
        }
        let rel = entry
            .path()
            .strip_prefix(tmp_dir.path())
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        let meta = entry.metadata()?;
        rebuilt_files.push(InputFile {
            disk_path: entry.path().to_path_buf(),
            archive_path: rel,
            size: if meta.is_file() { meta.len() } else { 0 },
            is_dir: meta.is_dir(),
        });
    }

    let mut rebuild_opts = opts.clone();
    if rebuild_opts
        .password
        .as_deref()
        .map(|p| p.is_empty())
        .unwrap_or(true)
    {
        rebuild_opts.password = None;
        if src_info.has_encrypted_entries {
            if let Some(pwd) = matched_pwd.or_else(|| passwords.first().cloned()) {
                rebuild_opts.password = Some(pwd);
            }
        } else {
            rebuild_opts.encrypt_headers = false;
        }
    }

    let parent = archive_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let tmp_out = tempfile::NamedTempFile::new_in(parent)?;
    let tmp_out_path = tmp_out.path().to_path_buf();
    let create_prog = crate::progress::scale_progress(progress, "rename", 50.0, 50.0);
    create_7z(
        &tmp_out_path,
        &rebuilt_files,
        &rebuild_opts,
        cancel,
        create_prog.as_ref(),
    )?;
    tmp_out
        .persist(archive_path)
        .map_err(|e| HyperError::Io(e.error))?;
    Ok(())
}

struct GuardedSink<'a> {
    guard: &'a ZipBombGuard,
    entry_path: &'a str,
    written: u64,
    cancel: &'a CancelToken,
}

impl std::io::Write for GuardedSink<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.cancel.is_cancelled() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Interrupted,
                "operation cancelled",
            ));
        }
        let n = buf.len() as u64;
        self.written = self.written.saturating_add(n);
        self.guard
            .record_written_bytes(self.entry_path, n, self.written, 0)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
