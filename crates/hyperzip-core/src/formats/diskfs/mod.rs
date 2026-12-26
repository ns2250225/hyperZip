//! Read-only filesystem readers (FAT12/16/32, exFAT, NTFS) for disk images.
//!
//! All parsers operate on a logical [`DiskReader`] presenting linear bytes of a
//! virtual disk or partition. They only build metadata trees and lazily read file
//! contents on demand so browsing huge images stays fast.

mod exfat;
mod fat;
mod ntfs;

use crate::error::{HyperError, HyperResult};
use std::sync::Arc;

/// Linear random-access byte source used by image and filesystem readers.
pub trait DiskReader: Send + Sync {
    fn size(&self) -> u64;
    /// Fill `buf` starting at `offset`. Reads outside the disk are zero-filled.
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> HyperResult<()>;
}

/// A bounded window into another disk (used for MBR/GPT partitions).
pub struct OwnedWindowDisk {
    inner: Arc<dyn DiskReader>,
    base: u64,
    len: u64,
}

impl OwnedWindowDisk {
    pub fn new(inner: Arc<dyn DiskReader>, base: u64, len: u64) -> Self {
        Self { inner, base, len }
    }
}

impl DiskReader for OwnedWindowDisk {
    fn size(&self) -> u64 {
        self.len
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> HyperResult<()> {
        if buf.is_empty() {
            return Ok(());
        }
        if offset >= self.len {
            buf.fill(0);
            return Ok(());
        }
        let avail = (self.len - offset).min(buf.len() as u64) as usize;
        self.inner
            .read_at(self.base.saturating_add(offset), &mut buf[..avail])?;
        if avail < buf.len() {
            buf[avail..].fill(0);
        }
        Ok(())
    }
}

pub(crate) fn read_vec_at(disk: &dyn DiskReader, offset: u64, len: usize) -> HyperResult<Vec<u8>> {
    let mut buf = vec![0u8; len];
    disk.read_at(offset, &mut buf)?;
    Ok(buf)
}

/// Sanitize a single filename/path component so it is safe on Windows and for
/// `sanitize_archive_path`.
pub fn sanitize_component(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.chars().take(120) {
        let bad = ch == '/'
            || ch == '\\'
            || ch == '\0'
            || (ch as u32) < 0x20
            || matches!(ch, '<' | '>' | ':' | '"' | '|' | '?' | '*');
        if bad {
            out.push('_');
        } else {
            out.push(ch);
        }
    }
    let trimmed = out.trim_end_matches([' ', '.']);
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        "item".to_string()
    } else {
        trimmed.to_string()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FsKind {
    Fat12,
    Fat16,
    Fat32,
    ExFat,
    Ntfs,
}

impl FsKind {
    pub fn display_name(self) -> &'static str {
        match self {
            FsKind::Fat12 => "FAT12",
            FsKind::Fat16 => "FAT16",
            FsKind::Fat32 => "FAT32",
            FsKind::ExFat => "exFAT",
            FsKind::Ntfs => "NTFS",
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct NtfsRun {
    pub lcn: Option<u64>,
    pub clusters: u64,
}

#[derive(Debug, Clone)]
pub enum NodeLocator {
    Dir,
    FatFile {
        first_cluster: u32,
        size: u64,
    },
    ExFatFile {
        first_cluster: u32,
        size: u64,
        no_fat_chain: bool,
    },
    NtfsResident {
        data: Vec<u8>,
    },
    NtfsRuns {
        runs: Vec<NtfsRun>,
        size: u64,
    },
}

#[derive(Debug, Clone)]
pub enum FsGeometry {
    Fat {
        fat_type: u8,
        fat_start: u64,
        data_start: u64,
        cluster_size: u64,
        root_dir_start: u64,
        root_dir_len: u64,
        root_cluster: u32,
    },
    ExFat {
        fat_start: u64,
        heap_start: u64,
        cluster_size: u64,
    },
    Ntfs {
        cluster_size: u64,
        record_size: u64,
    },
}

#[derive(Debug, Clone)]
pub struct FsNode {
    /// Path relative to the volume root, using `/` separators.
    pub path: String,
    pub is_dir: bool,
    pub size: u64,
    pub locator: NodeLocator,
}

pub struct FsVolume {
    pub kind: FsKind,
    pub label: String,
    pub disk: Arc<dyn DiskReader>,
    pub geometry: FsGeometry,
    pub nodes: Vec<FsNode>,
}

impl FsVolume {
    pub fn scan(disk: Arc<dyn DiskReader>) -> Option<FsVolume> {
        if disk.size() < 512 {
            return None;
        }
        if let Some(vol) = ntfs::scan(disk.clone()) {
            return Some(vol);
        }
        if let Some(vol) = exfat::scan(disk.clone()) {
            return Some(vol);
        }
        fat::scan(disk)
    }

    pub fn find_node(&self, rel_path: &str) -> Option<&FsNode> {
        let target = rel_path.replace('\\', "/");
        let target = target.trim_matches('/');
        self.nodes.iter().find(|n| n.path == target)
    }

    pub fn read_node_bytes(&self, node: &FsNode, max_bytes: usize) -> HyperResult<Vec<u8>> {
        if node.is_dir {
            return Ok(Vec::new());
        }
        if let NodeLocator::NtfsResident { data } = &node.locator {
            let n = data.len().min(max_bytes);
            return Ok(data[..n].to_vec());
        }
        let mut out = Vec::new();
        self.copy_node_to(node, max_bytes as u64, |chunk| {
            out.extend_from_slice(chunk);
            Ok(())
        })?;
        Ok(out)
    }

    pub fn copy_node_to<F>(&self, node: &FsNode, max_bytes: u64, mut emit: F) -> HyperResult<u64>
    where
        F: FnMut(&[u8]) -> HyperResult<()>,
    {
        if node.is_dir {
            return Ok(0);
        }
        match &node.locator {
            NodeLocator::Dir => Ok(0),
            NodeLocator::FatFile {
                first_cluster,
                size,
            } => {
                let (fat_type, fat_start, data_start, cluster_size) = match self.geometry {
                    FsGeometry::Fat {
                        fat_type,
                        fat_start,
                        data_start,
                        cluster_size,
                        ..
                    } => (fat_type, fat_start, data_start, cluster_size),
                    _ => return Ok(0),
                };
                let mut remaining = (*size).min(max_bytes);
                let mut emitted = 0u64;
                if remaining == 0 {
                    return Ok(0);
                }
                if *first_cluster < 2 {
                    return Err(HyperError::CorruptedArchive(
                        "FAT file has invalid first cluster".into(),
                    ));
                }
                let mut cluster = *first_cluster;
                let mut guard = 0u64;
                while remaining > 0 {
                    if cluster < 2 {
                        return Err(HyperError::CorruptedArchive(
                            "FAT cluster chain contains invalid cluster".into(),
                        ));
                    }
                    let to_read = remaining.min(cluster_size) as usize;
                    let off = data_start
                        .saturating_add((cluster as u64 - 2).saturating_mul(cluster_size));
                    let mut buf = vec![0u8; to_read];
                    self.disk.read_at(off, &mut buf)?;
                    emit(&buf)?;
                    emitted = emitted.saturating_add(to_read as u64);
                    remaining -= to_read as u64;
                    if remaining == 0 {
                        break;
                    }
                    match fat::fat_next(&*self.disk, fat_type, fat_start, cluster)? {
                        Some(next) if next >= 2 && next != cluster => cluster = next,
                        _ => {
                            return Err(HyperError::CorruptedArchive(
                                "FAT cluster chain ended before file size".into(),
                            ))
                        }
                    }
                    guard += 1;
                    if guard > (1u64 << 24) {
                        return Err(HyperError::CorruptedArchive(
                            "FAT cluster chain loop detected".into(),
                        ));
                    }
                }
                Ok(emitted)
            }
            NodeLocator::ExFatFile {
                first_cluster,
                size,
                no_fat_chain,
            } => {
                let (fat_start, heap_start, cluster_size) = match self.geometry {
                    FsGeometry::ExFat {
                        fat_start,
                        heap_start,
                        cluster_size,
                    } => (fat_start, heap_start, cluster_size),
                    _ => return Ok(0),
                };
                let mut remaining = (*size).min(max_bytes);
                let mut emitted = 0u64;
                if remaining == 0 {
                    return Ok(0);
                }
                if *first_cluster < 2 {
                    return Err(HyperError::CorruptedArchive(
                        "exFAT file has invalid first cluster".into(),
                    ));
                }
                let mut cluster = *first_cluster;
                let mut guard = 0u64;
                while remaining > 0 {
                    if cluster < 2 {
                        return Err(HyperError::CorruptedArchive(
                            "exFAT cluster chain contains invalid cluster".into(),
                        ));
                    }
                    let to_read = remaining.min(cluster_size) as usize;
                    let off = heap_start
                        .saturating_add((cluster as u64 - 2).saturating_mul(cluster_size));
                    let mut buf = vec![0u8; to_read];
                    self.disk.read_at(off, &mut buf)?;
                    emit(&buf)?;
                    emitted = emitted.saturating_add(to_read as u64);
                    remaining -= to_read as u64;
                    if remaining == 0 {
                        break;
                    }
                    if *no_fat_chain {
                        cluster = cluster.checked_add(1).ok_or_else(|| {
                            HyperError::CorruptedArchive("exFAT cluster overflow".into())
                        })?;
                    } else {
                        match exfat::exfat_next(&*self.disk, fat_start, cluster)? {
                            Some(next) if next >= 2 && next != cluster => cluster = next,
                            _ => {
                                return Err(HyperError::CorruptedArchive(
                                    "exFAT cluster chain ended before file size".into(),
                                ))
                            }
                        }
                    }
                    guard += 1;
                    if guard > (1u64 << 24) {
                        return Err(HyperError::CorruptedArchive(
                            "exFAT cluster chain loop detected".into(),
                        ));
                    }
                }
                Ok(emitted)
            }
            NodeLocator::NtfsResident { data } => {
                let n = data.len().min(max_bytes.min(usize::MAX as u64) as usize);
                if n > 0 {
                    emit(&data[..n])?;
                }
                Ok(n as u64)
            }
            NodeLocator::NtfsRuns { runs, size } => {
                let cluster_size = match self.geometry {
                    FsGeometry::Ntfs { cluster_size, .. } => cluster_size,
                    _ => return Ok(0),
                };
                let limit = (*size).min(max_bytes);
                if limit == 0 {
                    return Ok(0);
                }
                let mut emitted = 0u64;
                let zero_chunk = vec![0u8; 64 * 1024];
                for run in runs {
                    let run_bytes = run.clusters.saturating_mul(cluster_size);
                    let mut run_off = 0u64;
                    while run_off < run_bytes && emitted < limit {
                        let want =
                            (run_bytes - run_off).min(limit - emitted).min(64 * 1024) as usize;
                        if want == 0 {
                            break;
                        }
                        if let Some(lcn) = run.lcn {
                            let off = lcn.saturating_mul(cluster_size).saturating_add(run_off);
                            let mut buf = vec![0u8; want];
                            self.disk.read_at(off, &mut buf)?;
                            emit(&buf)?;
                        } else {
                            emit(&zero_chunk[..want])?;
                        }
                        run_off += want as u64;
                        emitted += want as u64;
                    }
                    if emitted >= limit {
                        break;
                    }
                }
                Ok(emitted)
            }
        }
    }
}
