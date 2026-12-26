//! Format-specific builders for the read-only mount tree.
//!
//! Each backend converts a flat archive listing into [`TreeEntry`] values carrying a
//! [`DataSource`] that supports either zero-copy offset reads or one-time
//! decompression. Nothing here touches Win32; the WinFsp layer lives in `hyperzip-win`.

use std::collections::HashMap;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use zip::{CompressionMethod, ZipArchive};

use super::{DataSource, Extent, LoadedVolume, MountOptions, TreeEntry};
use crate::engine::{gather_candidate_passwords, HyperEngine};
use crate::error::{HyperError, HyperResult};
use crate::formats::udf::{UdfExtent, UdfRecord};
use crate::split::MultiVolumeReader;
use crate::types::ArchiveFormat;

fn stem_label(path: &Path) -> String {
    path.file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "HyperZip".to_string())
}

pub(crate) fn load(
    path: &Path,
    format: ArchiveFormat,
    opts: &MountOptions,
) -> HyperResult<LoadedVolume> {
    match format {
        ArchiveFormat::Zip => load_zip(path, opts),
        ArchiveFormat::SevenZ => load_7z(path, opts),
        ArchiveFormat::Iso => load_iso(path, opts),
        ArchiveFormat::Vhd | ArchiveFormat::Vhdx => load_vhd(path, format),
        other => Err(HyperError::UnsupportedFormat(format!(
            "Read-only mounting supports .zip / .7z / .iso / .vhd / .vhdx, not {}",
            other.display_name()
        ))),
    }
}

// ---------------------------------------------------------------------------
// ZIP: Stored entries are exposed as direct byte ranges in the archive file.
// ---------------------------------------------------------------------------

fn load_zip(path: &Path, opts: &MountOptions) -> HyperResult<LoadedVolume> {
    let (info, entries) = HyperEngine::list(
        path,
        opts.encoding,
        opts.password.as_deref(),
        opts.use_vault,
    )?;
    let passwords = gather_candidate_passwords(opts.password.as_deref(), opts.use_vault);

    let mut direct: HashMap<usize, u64> = HashMap::new();
    // A split ZIP is presented through MultiVolumeReader's virtual address space, so
    // its `data_start()` values are not physical file offsets — skip the fast path.
    if !info.is_split {
        if let Ok(mv) = MultiVolumeReader::open(path) {
            if let Ok(mut za) = ZipArchive::new(mv) {
                for entry in &entries {
                    if entry.is_dir {
                        continue;
                    }
                    if let Ok(f) = za.by_index_raw(entry.index) {
                        if f.compression() == CompressionMethod::Stored && !f.encrypted() {
                            direct.insert(entry.index, f.data_start());
                        }
                    }
                }
            }
        }
    }

    let mut out = Vec::with_capacity(entries.len());
    for e in entries {
        let source = if e.is_dir {
            DataSource::None
        } else if let Some(&offset) = direct.get(&e.index) {
            DataSource::Raw {
                offset,
                length: e.size,
            }
        } else {
            // Deflate / Zstd / AES entries: decompress once, then serve from cache.
            DataSource::Zip { index: e.index }
        };
        out.push(TreeEntry {
            path: e.path,
            is_dir: e.is_dir,
            size: e.size,
            source,
            modified: e.modified,
        });
    }
    Ok(LoadedVolume {
        label: stem_label(path),
        format: ArchiveFormat::Zip,
        total_size: info.archive_size,
        entries: out,
        passwords,
    })
}

// ---------------------------------------------------------------------------
// 7z: solid blocks prevent direct seeking; entries are decoded once and cached.
// ---------------------------------------------------------------------------

fn load_7z(path: &Path, opts: &MountOptions) -> HyperResult<LoadedVolume> {
    let (info, entries) = HyperEngine::list(
        path,
        opts.encoding,
        opts.password.as_deref(),
        opts.use_vault,
    )?;
    let passwords = gather_candidate_passwords(opts.password.as_deref(), opts.use_vault);
    let out = entries
        .into_iter()
        .map(|e| TreeEntry {
            path: e.path,
            is_dir: e.is_dir,
            size: e.size,
            source: if e.is_dir {
                DataSource::None
            } else {
                DataSource::SevenZ
            },
            modified: e.modified,
        })
        .collect();
    Ok(LoadedVolume {
        label: stem_label(path),
        format: ArchiveFormat::SevenZ,
        total_size: info.archive_size,
        entries: out,
        passwords,
    })
}

// ---------------------------------------------------------------------------
// ISO: UDF extents are directly addressable; ISO9660 falls back to cached reads.
// ---------------------------------------------------------------------------

fn load_iso(path: &Path, opts: &MountOptions) -> HyperResult<LoadedVolume> {
    if let Ok((label, records)) = crate::formats::udf::parse_udf_records(path) {
        if !records.is_empty() {
            let total = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
            let entries = records.into_iter().map(udf_to_entry).collect::<Vec<_>>();
            return Ok(LoadedVolume {
                label: label
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| stem_label(path)),
                format: ArchiveFormat::Iso,
                total_size: total,
                entries,
                passwords: Vec::new(),
            });
        }
    }

    // No UDF anchor (plain ISO9660 / Joliet): use the existing reader.
    let (info, entries) = HyperEngine::list(
        path,
        opts.encoding,
        opts.password.as_deref(),
        opts.use_vault,
    )?;
    let out = entries
        .into_iter()
        .map(|e| TreeEntry {
            path: e.path,
            is_dir: e.is_dir,
            size: e.size,
            source: if e.is_dir {
                DataSource::None
            } else {
                DataSource::IsoEntry
            },
            modified: e.modified,
        })
        .collect();
    Ok(LoadedVolume {
        label: stem_label(path),
        format: ArchiveFormat::Iso,
        total_size: info.archive_size,
        entries: out,
        passwords: Vec::new(),
    })
}

fn udf_to_entry(r: UdfRecord) -> TreeEntry {
    let extents = r
        .extents
        .into_iter()
        .map(|e| match e {
            UdfExtent::Disk { offset, length } => Extent::Disk { offset, length },
            UdfExtent::Inline { data } => Extent::Inline(data),
        })
        .collect::<Vec<_>>();
    TreeEntry {
        path: r.path,
        is_dir: r.is_dir,
        size: r.size,
        source: if r.is_dir || extents.is_empty() {
            DataSource::None
        } else {
            DataSource::Extents(extents)
        },
        modified: None,
    }
}

// ---------------------------------------------------------------------------
// VHD / VHDX: expose the disk payload and MBR partitions as raw byte ranges.
// There is no filesystem parser for these containers yet, so the mounted volume
// shows the raw partition images (ideal for `dd`-style random reads / analysis).
// ---------------------------------------------------------------------------

fn load_vhd(path: &Path, format: ArchiveFormat) -> HyperResult<LoadedVolume> {
    let mut f = std::fs::File::open(path)?;
    let file_len = std::fs::metadata(path)?.len();
    let mut out = Vec::new();

    if format == ArchiveFormat::Vhdx {
        if file_len < 65536 || !has_signature(&mut f, 0, b"vhdxfile")? {
            return Err(HyperError::CorruptedArchive(
                "Invalid VHDX signature (expected 'vhdxfile')".into(),
            ));
        }
        out.push(raw_entry(
            "vhdx/header_identifier.bin",
            0,
            4096.min(file_len),
        ));
        out.push(raw_entry(
            "vhdx/region_table.bin",
            192 * 1024,
            (64 * 1024).min(file_len.saturating_sub(192 * 1024)),
        ));
        out.push(raw_entry("vhdx/full_image.bin", 0, file_len));
        return Ok(LoadedVolume {
            label: stem_label(path),
            format,
            total_size: file_len,
            entries: out,
            passwords: Vec::new(),
        });
    }

    if file_len < 512 {
        return Err(HyperError::CorruptedArchive(
            "File too small to be a valid VHD image".into(),
        ));
    }
    if !has_signature(&mut f, file_len - 512, b"conectix")? {
        return Err(HyperError::CorruptedArchive(
            "Invalid VHD footer signature (expected 'conectix')".into(),
        ));
    }
    let mut footer = [0u8; 64];
    f.seek(SeekFrom::Start(file_len - 512 + 40))?;
    f.read_exact(&mut footer)?;
    let disk_type = u32::from_be_bytes(footer[20..24].try_into().unwrap_or([0; 4]));

    if disk_type == 2 && file_len >= 1024 {
        let mut mbr = [0u8; 512];
        f.seek(SeekFrom::Start(0))?;
        f.read_exact(&mut mbr)?;
        if mbr[510] == 0x55 && mbr[511] == 0xAA {
            for i in 0..4 {
                let off = 446 + i * 16;
                let ptype = mbr[off + 4];
                if ptype == 0 {
                    continue;
                }
                let lba =
                    u32::from_le_bytes(mbr[off + 8..off + 12].try_into().unwrap_or([0; 4])) as u64;
                let sectors =
                    u32::from_le_bytes(mbr[off + 12..off + 16].try_into().unwrap_or([0; 4])) as u64;
                let fs_label = match ptype {
                    0x07 => "NTFS-exFAT",
                    0x0B | 0x0C => "FAT32",
                    0x83 => "Linux",
                    0xEE => "GPT-Protective",
                    _ => "Partition",
                };
                let offset = lba.saturating_mul(512);
                let length = sectors
                    .saturating_mul(512)
                    .min(file_len.saturating_sub(offset));
                if length > 0 {
                    out.push(raw_entry(
                        &format!("partition_{}_{}.img", i + 1, fs_label),
                        offset,
                        length,
                    ));
                }
            }
        }
    }
    if out.is_empty() {
        out.push(raw_entry(
            "vhd/disk_image.raw",
            0,
            file_len.saturating_sub(512),
        ));
    }
    out.push(raw_entry("vhd/conectix_footer.bin", file_len - 512, 512));

    Ok(LoadedVolume {
        label: stem_label(path),
        format,
        total_size: file_len,
        entries: out,
        passwords: Vec::new(),
    })
}

fn raw_entry(path: &str, offset: u64, length: u64) -> TreeEntry {
    TreeEntry {
        path: path.to_string(),
        is_dir: false,
        size: length,
        source: DataSource::Raw { offset, length },
        modified: None,
    }
}

fn has_signature(f: &mut std::fs::File, offset: u64, sig: &[u8]) -> HyperResult<bool> {
    let mut buf = vec![0u8; sig.len()];
    f.seek(SeekFrom::Start(offset))?;
    if f.read(&mut buf)? != sig.len() {
        return Ok(false);
    }
    Ok(buf == sig)
}
