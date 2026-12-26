use super::{
    read_vec_at, sanitize_component, DiskReader, FsGeometry, FsKind, FsNode, FsVolume, NodeLocator,
};
use crate::error::{HyperError, HyperResult};
use std::collections::HashSet;
use std::sync::Arc;

const MAX_NODES: usize = 300_000;

#[derive(Clone, Copy)]
struct FatCtx {
    fat_type: u8,
    fat_start: u64,
    data_start: u64,
    cluster_size: u64,
}

pub(super) fn scan(disk: Arc<dyn DiskReader>) -> Option<FsVolume> {
    try_scan(disk).ok()
}

fn try_scan(disk: Arc<dyn DiskReader>) -> HyperResult<FsVolume> {
    if disk.size() < 512 {
        return Err(HyperError::CorruptedArchive("FAT: disk too small".into()));
    }
    let boot = read_vec_at(&*disk, 0, 512)?;
    if boot[510] != 0x55 || boot[511] != 0xAA {
        return Err(HyperError::CorruptedArchive(
            "FAT: missing boot signature".into(),
        ));
    }
    if &boot[3..11] == b"NTFS    " || &boot[3..11] == b"EXFAT   " {
        return Err(HyperError::CorruptedArchive("FAT: other filesystem".into()));
    }
    let bps = u16::from_le_bytes([boot[11], boot[12]]) as u64;
    if !(512..=4096).contains(&bps) || !bps.is_power_of_two() {
        return Err(HyperError::CorruptedArchive(
            "FAT: bad bytes per sector".into(),
        ));
    }
    let spc = boot[13] as u64;
    if spc == 0 || spc > 128 || !spc.is_power_of_two() {
        return Err(HyperError::CorruptedArchive(
            "FAT: bad sectors per cluster".into(),
        ));
    }
    let reserved = u16::from_le_bytes([boot[14], boot[15]]) as u64;
    let num_fats = boot[16] as u64;
    let root_entries = u16::from_le_bytes([boot[17], boot[18]]) as u64;
    let total16 = u16::from_le_bytes([boot[19], boot[20]]) as u64;
    let fat_sz16 = u16::from_le_bytes([boot[22], boot[23]]) as u64;
    let total32 = u32::from_le_bytes([boot[32], boot[33], boot[34], boot[35]]) as u64;
    let fat_sz32 = u32::from_le_bytes([boot[36], boot[37], boot[38], boot[39]]) as u64;
    let root_cluster = u32::from_le_bytes([boot[44], boot[45], boot[46], boot[47]]);
    let total = if total16 != 0 { total16 } else { total32 };
    let fat_sz = if fat_sz16 != 0 { fat_sz16 } else { fat_sz32 };
    if reserved == 0 || num_fats == 0 || fat_sz == 0 || total == 0 {
        return Err(HyperError::CorruptedArchive(
            "FAT: invalid BPB fields".into(),
        ));
    }
    let total_bytes = total.saturating_mul(bps);
    if total_bytes > disk.size() || total_bytes < bps * 8 {
        return Err(HyperError::CorruptedArchive(
            "FAT: invalid total sector count".into(),
        ));
    }
    let root_dir_sectors = root_entries.saturating_mul(32).div_ceil(bps);
    let first_data_sector = reserved
        .checked_add(num_fats.saturating_mul(fat_sz))
        .and_then(|v| v.checked_add(root_dir_sectors))
        .ok_or_else(|| HyperError::CorruptedArchive("FAT: BPB overflow".into()))?;
    if total <= first_data_sector {
        return Err(HyperError::CorruptedArchive("FAT: no data region".into()));
    }
    let data_sectors = total - first_data_sector;
    let cluster_count = data_sectors / spc;
    if cluster_count == 0 || cluster_count > 0x0FFF_FFF5 {
        return Err(HyperError::CorruptedArchive(
            "FAT: invalid cluster count".into(),
        ));
    }
    let fat_type: u8 = if cluster_count < 4085 {
        12
    } else if cluster_count < 65525 {
        16
    } else {
        32
    };
    if fat_type != 32 && root_entries == 0 {
        return Err(HyperError::CorruptedArchive(
            "FAT: missing root entries".into(),
        ));
    }
    let fat_start = reserved.saturating_mul(bps);
    let fat_bytes = fat_sz.saturating_mul(bps);
    if fat_start.saturating_add(fat_bytes) > disk.size() {
        return Err(HyperError::CorruptedArchive(
            "FAT: FAT extends past disk".into(),
        ));
    }
    let root_dir_start = reserved
        .saturating_add(num_fats.saturating_mul(fat_sz))
        .saturating_mul(bps);
    let root_dir_len = root_dir_sectors.saturating_mul(bps);
    let data_start = root_dir_start.saturating_add(root_dir_len);
    if data_start > disk.size() {
        return Err(HyperError::CorruptedArchive(
            "FAT: root directory beyond disk".into(),
        ));
    }
    let cluster_size = spc.saturating_mul(bps);
    let ctx = FatCtx {
        fat_type,
        fat_start,
        data_start,
        cluster_size,
    };
    let geometry = FsGeometry::Fat {
        fat_type,
        fat_start,
        data_start,
        cluster_size,
        root_dir_start,
        root_dir_len,
        root_cluster,
    };

    let root_bytes = if fat_type == 32 {
        if root_cluster < 2 {
            return Err(HyperError::CorruptedArchive(
                "FAT32: invalid root cluster".into(),
            ));
        }
        let mut v = Vec::new();
        read_fat_chain_into(&*disk, ctx, root_cluster, 32 * 1024 * 1024, &mut v)?;
        v
    } else {
        if root_dir_len == 0 || root_dir_len > 16 * 1024 * 1024 {
            return Err(HyperError::CorruptedArchive(
                "FAT: invalid root dir size".into(),
            ));
        }
        read_vec_at(&*disk, root_dir_start, root_dir_len as usize)?
    };

    let mut nodes = Vec::new();
    let mut label = String::new();
    let mut visited = HashSet::new();
    if fat_type == 32 {
        visited.insert(root_cluster);
    }
    walk_fat_dir(
        &*disk,
        ctx,
        &root_bytes,
        "",
        true,
        &mut label,
        &mut visited,
        &mut nodes,
        0,
    )?;

    let kind = match fat_type {
        12 => FsKind::Fat12,
        16 => FsKind::Fat16,
        _ => FsKind::Fat32,
    };
    let default_label = kind.display_name().to_string();
    Ok(FsVolume {
        kind,
        label: if label.is_empty() {
            default_label
        } else {
            label
        },
        disk,
        geometry,
        nodes,
    })
}

pub(super) fn fat_next(
    disk: &dyn DiskReader,
    fat_type: u8,
    fat_start: u64,
    cluster: u32,
) -> HyperResult<Option<u32>> {
    match fat_type {
        12 => {
            let off = fat_start
                .saturating_add(cluster as u64)
                .saturating_add((cluster as u64) / 2);
            let b = read_vec_at(disk, off, 2)?;
            let v = u16::from_le_bytes([b[0], b[1]]) as u32;
            let next = if cluster & 1 != 0 { v >> 4 } else { v & 0x0FFF };
            if !(2..0x0FF8).contains(&next) {
                Ok(None)
            } else {
                Ok(Some(next))
            }
        }
        16 => {
            let off = fat_start.saturating_add((cluster as u64).saturating_mul(2));
            let b = read_vec_at(disk, off, 2)?;
            let next = u16::from_le_bytes([b[0], b[1]]) as u32;
            if !(2..0xFFF8).contains(&next) {
                Ok(None)
            } else {
                Ok(Some(next))
            }
        }
        _ => {
            let off = fat_start.saturating_add((cluster as u64).saturating_mul(4));
            let b = read_vec_at(disk, off, 4)?;
            let next = u32::from_le_bytes([b[0], b[1], b[2], b[3]]) & 0x0FFF_FFFF;
            if !(2..0x0FFF_FFF8).contains(&next) || next == 0x0FFF_FFF7 {
                Ok(None)
            } else {
                Ok(Some(next))
            }
        }
    }
}

fn read_fat_chain_into(
    disk: &dyn DiskReader,
    ctx: FatCtx,
    first_cluster: u32,
    max_bytes: usize,
    out: &mut Vec<u8>,
) -> HyperResult<()> {
    let mut cluster = first_cluster;
    let mut seen = HashSet::new();
    while cluster >= 2 && (out.len() as u64) < max_bytes as u64 {
        if !seen.insert(cluster) {
            break;
        }
        let want = ctx.cluster_size.min((max_bytes as u64) - out.len() as u64) as usize;
        if want == 0 {
            break;
        }
        let off = ctx
            .data_start
            .saturating_add((cluster as u64 - 2).saturating_mul(ctx.cluster_size));
        let mut buf = vec![0u8; want];
        disk.read_at(off, &mut buf)?;
        out.extend_from_slice(&buf);
        match fat_next(disk, ctx.fat_type, ctx.fat_start, cluster)? {
            Some(next) if next >= 2 && next != cluster => cluster = next,
            _ => break,
        }
        if seen.len() > (1usize << 22) {
            break;
        }
    }
    Ok(())
}

fn assemble_lfn(entries: &[(u8, [u16; 13])]) -> String {
    if entries.is_empty() {
        return String::new();
    }
    let max_seq = entries.iter().map(|(s, _)| *s).max().unwrap_or(0).min(20) as usize;
    if max_seq == 0 {
        return String::new();
    }
    let mut units = vec![0u16; max_seq * 13];
    for (seq, chars) in entries {
        let s = *seq as usize;
        if s >= 1 && s <= max_seq {
            let base = (s - 1) * 13;
            if base + 13 <= units.len() {
                units[base..(base + 13)].copy_from_slice(&chars[..13]);
            }
        }
    }
    let mut end = units.len();
    for (i, &u) in units.iter().enumerate() {
        if u == 0x0000 {
            end = i;
            break;
        }
    }
    let filtered: Vec<u16> = units[..end]
        .iter()
        .copied()
        .filter(|&c| c != 0xFFFF)
        .collect();
    String::from_utf16_lossy(&filtered)
}

#[allow(clippy::too_many_arguments)]
fn walk_fat_dir(
    disk: &dyn DiskReader,
    ctx: FatCtx,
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
    let mut lfn: Vec<(u8, [u16; 13])> = Vec::new();
    let mut offset = 0usize;
    while offset + 32 <= dir_bytes.len() {
        if nodes.len() >= MAX_NODES {
            break;
        }
        let e = &dir_bytes[offset..offset + 32];
        offset += 32;
        if e[0] == 0x00 {
            break;
        }
        if e[0] == 0xE5 {
            lfn.clear();
            continue;
        }
        let attr = e[11];
        if attr == 0x0F {
            let seq = e[0] & 0x1F;
            if seq == 0 || seq > 20 {
                lfn.clear();
                continue;
            }
            if e[0] & 0x40 != 0 {
                lfn.clear();
            }
            let mut chars = [0u16; 13];
            for i in 0..5 {
                chars[i] = u16::from_le_bytes([e[1 + 2 * i], e[2 + 2 * i]]);
            }
            for i in 0..6 {
                chars[5 + i] = u16::from_le_bytes([e[14 + 2 * i], e[15 + 2 * i]]);
            }
            for i in 0..2 {
                chars[11 + i] = u16::from_le_bytes([e[28 + 2 * i], e[29 + 2 * i]]);
            }
            lfn.push((seq, chars));
            continue;
        }

        let lfn_name = assemble_lfn(&lfn);
        lfn.clear();

        let mut short = [0u8; 11];
        short.copy_from_slice(&e[0..11]);
        if short[0] == 0x05 {
            short[0] = 0xE5;
        }
        let base_raw = String::from_utf8_lossy(&short[0..8]);
        let base_trim = base_raw.trim_end().to_string();
        let ext_raw = String::from_utf8_lossy(&short[8..11]);
        let ext_trim = ext_raw.trim_end().to_string();
        let nt_res = e[12];
        let base = if nt_res & 0x08 != 0 {
            base_trim.to_ascii_lowercase()
        } else {
            base_trim
        };
        let ext = if nt_res & 0x10 != 0 {
            ext_trim.to_ascii_lowercase()
        } else {
            ext_trim
        };
        let short_name = if ext.is_empty() {
            base
        } else {
            format!("{base}.{ext}")
        };
        let name = if lfn_name.is_empty() {
            short_name
        } else {
            lfn_name
        };

        if attr & 0x08 != 0 {
            if is_root && label.is_empty() && !name.is_empty() {
                let cleaned = name.trim().trim_end_matches('\0').to_string();
                if !cleaned.is_empty() {
                    *label = cleaned;
                }
            }
            continue;
        }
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

        let is_dir = attr & 0x10 != 0;
        let cluster_low = u16::from_le_bytes([e[26], e[27]]) as u32;
        let cluster = if ctx.fat_type == 32 {
            cluster_low | ((u16::from_le_bytes([e[20], e[21]]) as u32) << 16)
        } else {
            cluster_low
        };
        let size = u32::from_le_bytes([e[28], e[29], e[30], e[31]]) as u64;

        if is_dir {
            nodes.push(FsNode {
                path: full_path.clone(),
                is_dir: true,
                size: 0,
                locator: NodeLocator::Dir,
            });
            if cluster >= 2 && visited.insert(cluster) {
                let mut sub = Vec::new();
                read_fat_chain_into(disk, ctx, cluster, 16 * 1024 * 1024, &mut sub)?;
                walk_fat_dir(
                    disk,
                    ctx,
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
                size,
                locator: NodeLocator::FatFile {
                    first_cluster: cluster,
                    size,
                },
            });
        }
    }
    Ok(())
}
