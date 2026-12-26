use super::{
    read_vec_at, sanitize_component, DiskReader, FsGeometry, FsKind, FsNode, FsVolume, NodeLocator,
};
use crate::error::{HyperError, HyperResult};
use std::collections::HashSet;
use std::sync::Arc;

const MAX_NODES: usize = 300_000;

pub(super) fn scan(disk: Arc<dyn DiskReader>) -> Option<FsVolume> {
    try_scan(disk).ok()
}

fn try_scan(disk: Arc<dyn DiskReader>) -> HyperResult<FsVolume> {
    if disk.size() < 512 {
        return Err(HyperError::CorruptedArchive("exFAT: disk too small".into()));
    }
    let boot = read_vec_at(&*disk, 0, 512)?;
    if &boot[3..11] != b"EXFAT   " {
        return Err(HyperError::CorruptedArchive(
            "exFAT: missing signature".into(),
        ));
    }
    if boot[510] != 0x55 || boot[511] != 0xAA {
        return Err(HyperError::CorruptedArchive(
            "exFAT: missing boot signature".into(),
        ));
    }
    let bps_shift = boot[108];
    let spc_shift = boot[109];
    if !(9..=12).contains(&bps_shift) || spc_shift > 16 {
        return Err(HyperError::CorruptedArchive(
            "exFAT: bad sector/cluster shift".into(),
        ));
    }
    let bps = 1u64 << bps_shift;
    let cluster_size = bps << spc_shift;
    if cluster_size == 0 || cluster_size > 32 * 1024 * 1024 {
        return Err(HyperError::CorruptedArchive(
            "exFAT: bad cluster size".into(),
        ));
    }
    let volume_length = u64::from_le_bytes([
        boot[72], boot[73], boot[74], boot[75], boot[76], boot[77], boot[78], boot[79],
    ]);
    let fat_offset = u32::from_le_bytes([boot[80], boot[81], boot[82], boot[83]]) as u64;
    let fat_length = u32::from_le_bytes([boot[84], boot[85], boot[86], boot[87]]) as u64;
    let cluster_heap_offset = u32::from_le_bytes([boot[88], boot[89], boot[90], boot[91]]) as u64;
    let cluster_count = u32::from_le_bytes([boot[92], boot[93], boot[94], boot[95]]) as u64;
    let root_cluster = u32::from_le_bytes([boot[96], boot[97], boot[98], boot[99]]);
    if volume_length == 0
        || volume_length.saturating_mul(bps) > disk.size()
        || fat_offset == 0
        || fat_length == 0
        || cluster_heap_offset == 0
        || cluster_count == 0
        || root_cluster < 2
        || (root_cluster as u64) >= cluster_count + 2
    {
        return Err(HyperError::CorruptedArchive(
            "exFAT: invalid BPB fields".into(),
        ));
    }
    let fat_start = fat_offset.saturating_mul(bps);
    let fat_bytes = fat_length.saturating_mul(bps);
    let heap_start = cluster_heap_offset.saturating_mul(bps);
    if fat_start.saturating_add(fat_bytes) > disk.size()
        || heap_start.saturating_add(cluster_count.saturating_mul(cluster_size)) > disk.size()
    {
        return Err(HyperError::CorruptedArchive(
            "exFAT: regions exceed disk".into(),
        ));
    }
    let geometry = FsGeometry::ExFat {
        fat_start,
        heap_start,
        cluster_size,
    };

    let root_bytes = read_exfat_chain(
        &*disk,
        fat_start,
        heap_start,
        cluster_size,
        root_cluster,
        false,
        32 * 1024 * 1024,
    )?;
    let mut nodes = Vec::new();
    let mut label = String::new();
    let mut visited = HashSet::new();
    visited.insert(root_cluster);
    walk_exfat_dir(
        &*disk,
        fat_start,
        heap_start,
        cluster_size,
        &root_bytes,
        "",
        true,
        &mut label,
        &mut visited,
        &mut nodes,
        0,
    )?;

    Ok(FsVolume {
        kind: FsKind::ExFat,
        label: if label.is_empty() {
            "exFAT".to_string()
        } else {
            label
        },
        disk,
        geometry,
        nodes,
    })
}

pub(super) fn exfat_next(
    disk: &dyn DiskReader,
    fat_start: u64,
    cluster: u32,
) -> HyperResult<Option<u32>> {
    let off = fat_start.saturating_add((cluster as u64).saturating_mul(4));
    let b = read_vec_at(disk, off, 4)?;
    let next = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
    if !(2..0xFFFF_FFF8).contains(&next) || next == 0xFFFF_FFF7 {
        Ok(None)
    } else {
        Ok(Some(next))
    }
}

fn read_exfat_chain(
    disk: &dyn DiskReader,
    fat_start: u64,
    heap_start: u64,
    cluster_size: u64,
    first_cluster: u32,
    no_fat_chain: bool,
    max_bytes: usize,
) -> HyperResult<Vec<u8>> {
    let mut out = Vec::new();
    let mut cluster = first_cluster;
    let mut seen = HashSet::new();
    while cluster >= 2 && (out.len() as u64) < max_bytes as u64 {
        if !seen.insert(cluster) {
            break;
        }
        let want = cluster_size.min((max_bytes as u64) - out.len() as u64) as usize;
        if want == 0 {
            break;
        }
        let off = heap_start.saturating_add((cluster as u64 - 2).saturating_mul(cluster_size));
        if off >= disk.size() {
            break;
        }
        let mut buf = vec![0u8; want];
        disk.read_at(off, &mut buf)?;
        out.extend_from_slice(&buf);
        if no_fat_chain {
            cluster = match cluster.checked_add(1) {
                Some(c) => c,
                None => break,
            };
        } else {
            match exfat_next(disk, fat_start, cluster)? {
                Some(next) if next >= 2 && next != cluster => cluster = next,
                _ => break,
            }
        }
        if seen.len() > (1usize << 22) {
            break;
        }
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn walk_exfat_dir(
    disk: &dyn DiskReader,
    fat_start: u64,
    heap_start: u64,
    cluster_size: u64,
    dir_bytes: &[u8],
    prefix: &str,
    is_root: bool,
    label: &mut String,
    visited: &mut HashSet<u32>,
    nodes: &mut Vec<FsNode>,
    depth: usize,
) -> HyperResult<()> {
    if depth > 32 || nodes.len() >= MAX_NODES {
        return Ok(());
    }
    let mut i = 0usize;
    while i + 32 <= dir_bytes.len() {
        if nodes.len() >= MAX_NODES {
            break;
        }
        let et = dir_bytes[i];
        if et == 0x00 {
            break;
        }
        if et == 0x83 {
            if is_root && label.is_empty() {
                let count = (dir_bytes[i + 1] as usize).min(11);
                let mut units = Vec::with_capacity(count);
                for k in 0..count {
                    units.push(u16::from_le_bytes([
                        dir_bytes[i + 2 + 2 * k],
                        dir_bytes[i + 3 + 2 * k],
                    ]));
                }
                let mut name = String::from_utf16_lossy(&units);
                if let Some(pos) = name.find('\0') {
                    name.truncate(pos);
                }
                let trimmed = name.trim().to_string();
                if !trimmed.is_empty() {
                    *label = trimmed;
                }
            }
            i += 32;
            continue;
        }
        if et != 0x85 {
            i += 32;
            continue;
        }
        let sec_count = dir_bytes[i + 1] as usize;
        if sec_count == 0 || sec_count > 20 || i + 32 * (1 + sec_count) > dir_bytes.len() {
            i += 32;
            continue;
        }
        let attrs = u16::from_le_bytes([dir_bytes[i + 4], dir_bytes[i + 5]]);
        let mut flags = 0u8;
        let mut name_len = 0usize;
        let mut first_cluster = 0u32;
        let mut data_len = 0u64;
        let mut units: Vec<u16> = Vec::new();
        for s in 0..sec_count {
            let base = i + 32 * (1 + s);
            let se = &dir_bytes[base..base + 32];
            match se[0] {
                0xC0 => {
                    flags = se[1];
                    name_len = se[3] as usize;
                    first_cluster = u32::from_le_bytes([se[20], se[21], se[22], se[23]]);
                    data_len = u64::from_le_bytes([
                        se[24], se[25], se[26], se[27], se[28], se[29], se[30], se[31],
                    ]);
                }
                0xC1 => {
                    for k in 0..15 {
                        units.push(u16::from_le_bytes([se[2 + 2 * k], se[3 + 2 * k]]));
                    }
                }
                _ => {}
            }
        }
        i += 32 * (1 + sec_count);
        if name_len == 0 || name_len > 255 || units.len() < name_len {
            continue;
        }
        let name = String::from_utf16_lossy(&units[..name_len]);
        if name.is_empty() || name == "." || name == ".." {
            continue;
        }
        let clean = sanitize_component(&name);
        if clean.is_empty() {
            continue;
        }
        let full_path = if prefix.is_empty() {
            clean
        } else {
            format!("{prefix}/{clean}")
        };
        let is_dir = attrs & 0x10 != 0;
        let no_fat_chain = flags & 0x02 != 0;
        if is_dir {
            nodes.push(FsNode {
                path: full_path.clone(),
                is_dir: true,
                size: 0,
                locator: NodeLocator::Dir,
            });
            if first_cluster >= 2 && visited.insert(first_cluster) {
                let cap = if data_len == 0 {
                    16 * 1024 * 1024
                } else {
                    data_len.min(16 * 1024 * 1024) as usize
                };
                let sub = read_exfat_chain(
                    disk,
                    fat_start,
                    heap_start,
                    cluster_size,
                    first_cluster,
                    no_fat_chain,
                    cap.max(32 * 1024),
                )?;
                walk_exfat_dir(
                    disk,
                    fat_start,
                    heap_start,
                    cluster_size,
                    &sub,
                    &full_path,
                    false,
                    label,
                    visited,
                    nodes,
                    depth + 1,
                )?;
            }
        } else {
            nodes.push(FsNode {
                path: full_path,
                is_dir: false,
                size: data_len,
                locator: NodeLocator::ExFatFile {
                    first_cluster,
                    size: data_len,
                    no_fat_chain,
                },
            });
        }
    }
    Ok(())
}
