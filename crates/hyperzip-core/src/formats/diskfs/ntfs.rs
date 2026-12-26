use super::{
    read_vec_at, sanitize_component, DiskReader, FsGeometry, FsKind, FsNode, FsVolume, NodeLocator,
    NtfsRun,
};
use crate::error::{HyperError, HyperResult};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

const MAX_NODES: usize = 300_000;

fn le_u16(b: &[u8], o: usize) -> u16 {
    if o + 2 <= b.len() {
        u16::from_le_bytes([b[o], b[o + 1]])
    } else {
        0
    }
}

fn le_u32(b: &[u8], o: usize) -> u32 {
    if o + 4 <= b.len() {
        u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
    } else {
        0
    }
}

fn le_u64(b: &[u8], o: usize) -> u64 {
    if o + 8 <= b.len() {
        u64::from_le_bytes([
            b[o],
            b[o + 1],
            b[o + 2],
            b[o + 3],
            b[o + 4],
            b[o + 5],
            b[o + 6],
            b[o + 7],
        ])
    } else {
        0
    }
}

pub(super) fn scan(disk: Arc<dyn DiskReader>) -> Option<FsVolume> {
    try_scan(disk).ok()
}

struct ParsedAttr {
    type_id: u32,
    name_len: u8,
    non_resident: bool,
    low_vcn: u64,
    data_size: u64,
    resident_value: Option<Vec<u8>>,
    runs: Vec<NtfsRun>,
}

struct ParsedRecord {
    in_use: bool,
    is_dir: bool,
    attrs: Vec<ParsedAttr>,
    parent_ref: u64,
    name: String,
    has_name: bool,
}

enum FileData {
    None,
    Resident(Vec<u8>),
    Runs { runs: Vec<NtfsRun>, size: u64 },
}

struct NtfsEntryRec {
    rec_num: u64,
    name: String,
    is_dir: bool,
    size: u64,
    locator: NodeLocator,
}

fn apply_fixup(rec: &mut [u8], record_size: usize) -> bool {
    if rec.len() < 48 || &rec[0..4] != b"FILE" {
        return false;
    }
    let usa_off = le_u16(rec, 4) as usize;
    let usa_cnt = le_u16(rec, 6) as usize;
    if usa_cnt < 2 {
        return true;
    }
    if usa_off + usa_cnt * 2 > record_size {
        return false;
    }
    let usn = [rec[usa_off], rec[usa_off + 1]];
    for i in 1..usa_cnt {
        let sector_end = i * 512;
        if sector_end > record_size || sector_end < 2 {
            return false;
        }
        let check_pos = sector_end - 2;
        if rec[check_pos] != usn[0] || rec[check_pos + 1] != usn[1] {
            return false;
        }
        let val_pos = usa_off + 2 * i;
        rec[check_pos] = rec[val_pos];
        rec[check_pos + 1] = rec[val_pos + 1];
    }
    true
}

fn decode_runlist(bytes: &[u8], runs: &mut Vec<NtfsRun>) {
    let mut pos = 0usize;
    let mut lcn: i64 = 0;
    while pos < bytes.len() && runs.len() < 65536 {
        let hdr = bytes[pos];
        pos += 1;
        if hdr == 0 {
            break;
        }
        let len_sz = (hdr & 0x0F) as usize;
        let off_sz = (hdr >> 4) as usize;
        if len_sz == 0 || len_sz > 8 || off_sz > 8 {
            break;
        }
        if pos + len_sz + off_sz > bytes.len() {
            break;
        }
        let mut clusters = 0u64;
        for i in 0..len_sz {
            clusters |= (bytes[pos + i] as u64) << (8 * i);
        }
        pos += len_sz;
        if clusters == 0 {
            break;
        }
        if off_sz == 0 {
            runs.push(NtfsRun {
                lcn: None,
                clusters,
            });
        } else {
            let mut raw = 0u64;
            for i in 0..off_sz {
                raw |= (bytes[pos + i] as u64) << (8 * i);
            }
            let delta = if off_sz < 8 {
                let sign_bit = 1u64 << (off_sz * 8 - 1);
                if raw & sign_bit != 0 {
                    (raw | (!0u64 << (off_sz * 8))) as i64
                } else {
                    raw as i64
                }
            } else {
                raw as i64
            };
            pos += off_sz;
            lcn = match lcn.checked_add(delta) {
                Some(v) if v >= 0 => v,
                _ => break,
            };
            runs.push(NtfsRun {
                lcn: Some(lcn as u64),
                clusters,
            });
        }
    }
}

fn parse_record(raw: &[u8]) -> Option<ParsedRecord> {
    if raw.len() < 48 || &raw[0..4] != b"FILE" {
        return None;
    }
    let record_size = raw.len();
    let mut buf = raw.to_vec();
    if !apply_fixup(&mut buf, record_size) {
        return None;
    }
    let flags = le_u16(&buf, 22);
    let in_use = flags & 1 != 0;
    let is_dir = flags & 2 != 0;
    let attrs_off = le_u16(&buf, 20) as usize;
    let used_size = (le_u32(&buf, 24) as usize).min(record_size);
    let end = if used_size > attrs_off && used_size <= record_size {
        used_size
    } else {
        record_size
    };
    let mut attrs = Vec::new();
    if in_use && attrs_off >= 48 && attrs_off < end {
        let mut pos = attrs_off;
        while pos + 8 <= end {
            let type_id = le_u32(&buf, pos);
            if type_id == 0xFFFF_FFFF {
                break;
            }
            let alen = le_u32(&buf, pos + 4) as usize;
            if alen < 16 || pos + alen > end {
                break;
            }
            let non_resident = buf[pos + 8] != 0;
            let name_len = buf[pos + 9];
            if non_resident {
                if alen >= 64 {
                    let low_vcn = le_u64(&buf, pos + 16);
                    let data_size = le_u64(&buf, pos + 48);
                    let mp_off = le_u16(&buf, pos + 32) as usize;
                    let mut runs = Vec::new();
                    if mp_off >= 40 && mp_off < alen {
                        decode_runlist(&buf[pos + mp_off..pos + alen], &mut runs);
                    }
                    attrs.push(ParsedAttr {
                        type_id,
                        name_len,
                        non_resident: true,
                        low_vcn,
                        data_size,
                        resident_value: None,
                        runs,
                    });
                }
            } else if alen >= 24 {
                let vlen = le_u32(&buf, pos + 16) as usize;
                let voff = le_u16(&buf, pos + 20) as usize;
                let mut value = None;
                if voff >= 24 && voff <= alen && vlen <= alen - voff {
                    value = Some(buf[pos + voff..pos + voff + vlen].to_vec());
                }
                attrs.push(ParsedAttr {
                    type_id,
                    name_len,
                    non_resident: false,
                    low_vcn: 0,
                    data_size: vlen as u64,
                    resident_value: value,
                    runs: Vec::new(),
                });
            }
            pos += alen;
        }
    }

    let mut best_name = String::new();
    let mut best_parent = 0u64;
    let mut best_score = 0u8;
    let mut best_len = 0usize;
    let mut has_name = false;
    for a in &attrs {
        if a.type_id != 0x30 || a.non_resident {
            continue;
        }
        let Some(v) = &a.resident_value else {
            continue;
        };
        if v.len() < 66 {
            continue;
        }
        let nlen = v[64] as usize;
        let namespace = v[65];
        if nlen == 0 || 66 + nlen * 2 > v.len() {
            continue;
        }
        let parent_ref = le_u64(v, 0);
        let mut units = Vec::with_capacity(nlen);
        for k in 0..nlen {
            units.push(le_u16(v, 66 + 2 * k));
        }
        let name = String::from_utf16_lossy(&units);
        let score: u8 = match namespace {
            1 | 3 => 3,
            0 => 2,
            2 => 1,
            _ => 1,
        };
        let name_len = name.chars().count();
        if !name.is_empty() && (score > best_score || (score == best_score && name_len > best_len))
        {
            best_name = name;
            best_parent = parent_ref;
            best_score = score;
            best_len = name_len;
            has_name = true;
        }
    }

    Some(ParsedRecord {
        in_use,
        is_dir,
        attrs,
        parent_ref: best_parent,
        name: best_name,
        has_name,
    })
}

fn extract_data(attrs: &[ParsedAttr]) -> FileData {
    let mut list: Vec<&ParsedAttr> = attrs
        .iter()
        .filter(|a| a.type_id == 0x80 && a.name_len == 0)
        .collect();
    if list.is_empty() {
        return FileData::None;
    }
    list.sort_by_key(|a| a.low_vcn);
    if let Some(res) = list.iter().find(|a| !a.non_resident) {
        return FileData::Resident(res.resident_value.clone().unwrap_or_default());
    }
    let mut runs = Vec::new();
    let mut size = 0u64;
    for a in &list {
        if a.low_vcn == 0 {
            size = a.data_size;
        }
        runs.extend_from_slice(&a.runs);
    }
    if size == 0 {
        size = list.iter().map(|a| a.data_size).max().unwrap_or(0);
    }
    FileData::Runs { runs, size }
}

fn read_mft_stream(
    disk: &dyn DiskReader,
    runs: &[NtfsRun],
    cluster_size: u64,
    offset: u64,
    out: &mut [u8],
) -> HyperResult<()> {
    out.fill(0);
    if out.is_empty() {
        return Ok(());
    }
    let req_start = offset;
    let req_end = offset.saturating_add(out.len() as u64);
    let mut stream_pos = 0u64;
    for run in runs {
        let run_bytes = run.clusters.saturating_mul(cluster_size);
        if run_bytes == 0 {
            continue;
        }
        let run_start = stream_pos;
        let run_end = stream_pos.saturating_add(run_bytes);
        if run_end > req_start && run_start < req_end {
            let copy_start = req_start.max(run_start);
            let copy_end = req_end.min(run_end);
            let dst_off = (copy_start - req_start) as usize;
            let len = (copy_end - copy_start) as usize;
            if let Some(lcn) = run.lcn {
                let disk_off = lcn
                    .saturating_mul(cluster_size)
                    .saturating_add(copy_start - run_start);
                disk.read_at(disk_off, &mut out[dst_off..dst_off + len])?;
            }
        }
        stream_pos = run_end;
        if stream_pos >= req_end {
            break;
        }
    }
    Ok(())
}

fn try_scan(disk: Arc<dyn DiskReader>) -> HyperResult<FsVolume> {
    if disk.size() < 512 {
        return Err(HyperError::CorruptedArchive("NTFS: disk too small".into()));
    }
    let boot = read_vec_at(&*disk, 0, 512)?;
    if &boot[3..11] != b"NTFS    " || boot[510] != 0x55 || boot[511] != 0xAA {
        return Err(HyperError::CorruptedArchive(
            "NTFS: missing boot signature".into(),
        ));
    }
    let bps = le_u16(&boot, 11) as u64;
    if !(512..=4096).contains(&bps) || !bps.is_power_of_two() {
        return Err(HyperError::CorruptedArchive(
            "NTFS: bad bytes per sector".into(),
        ));
    }
    let spc_raw = boot[13];
    if spc_raw == 0 {
        return Err(HyperError::CorruptedArchive(
            "NTFS: bad sectors per cluster".into(),
        ));
    }
    let cluster_size = if spc_raw <= 128 {
        bps.saturating_mul(spc_raw as u64)
    } else {
        1u64 << (256u32 - spc_raw as u32)
    };
    if !(512..=2 * 1024 * 1024).contains(&cluster_size) || !cluster_size.is_power_of_two() {
        return Err(HyperError::CorruptedArchive(
            "NTFS: bad cluster size".into(),
        ));
    }
    let total_sectors = le_u64(&boot, 24);
    if total_sectors == 0 || total_sectors.saturating_mul(bps) > disk.size() {
        return Err(HyperError::CorruptedArchive(
            "NTFS: invalid volume size".into(),
        ));
    }
    let mft_lcn = le_u64(&boot, 32);
    if mft_lcn == 0 || mft_lcn.saturating_mul(cluster_size) >= disk.size() {
        return Err(HyperError::CorruptedArchive("NTFS: invalid MFT LCN".into()));
    }
    let rec_raw = boot[64] as i8;
    let record_size = if rec_raw > 0 {
        cluster_size.saturating_mul(rec_raw as u64)
    } else if rec_raw < 0 {
        1u64 << (-(rec_raw as i32) as u32)
    } else {
        1024
    };
    if !(512..=65536).contains(&record_size) || !record_size.is_power_of_two() {
        return Err(HyperError::CorruptedArchive(
            "NTFS: bad MFT record size".into(),
        ));
    }
    let geometry = FsGeometry::Ntfs {
        cluster_size,
        record_size,
    };

    // Parse MFT record 0 to locate the (possibly fragmented) $MFT data stream.
    let mft_start = mft_lcn.saturating_mul(cluster_size);
    let rec0_buf = read_vec_at(&*disk, mft_start, record_size as usize)?;
    let rec0 = parse_record(&rec0_buf);
    let (mft_runs, mft_size) = match rec0.as_ref().map(|r| extract_data(&r.attrs)) {
        Some(FileData::Runs { runs, size }) if !runs.is_empty() && size > 0 => (runs, size),
        _ => {
            let avail = disk.size().saturating_sub(mft_start);
            let clusters = avail / cluster_size;
            if clusters == 0 {
                return Err(HyperError::CorruptedArchive(
                    "NTFS: cannot locate $MFT".into(),
                ));
            }
            (
                vec![NtfsRun {
                    lcn: Some(mft_lcn),
                    clusters,
                }],
                avail,
            )
        }
    };
    let total_records = (mft_size / record_size).min(4_000_000);
    if total_records == 0 {
        return Err(HyperError::CorruptedArchive("NTFS: empty MFT".into()));
    }

    let mut records: Vec<NtfsEntryRec> = Vec::new();
    let mut children: HashMap<u64, Vec<usize>> = HashMap::new();
    let mut label = String::new();
    let mut buf = vec![0u8; record_size as usize];

    for rec_num in 0..total_records {
        read_mft_stream(
            &*disk,
            &mft_runs,
            cluster_size,
            rec_num.saturating_mul(record_size),
            &mut buf,
        )?;
        if buf.len() < 48 || &buf[0..4] != b"FILE" {
            continue;
        }
        let Some(parsed) = parse_record(&buf) else {
            continue;
        };
        if !parsed.in_use {
            continue;
        }
        if rec_num == 3 && label.is_empty() {
            for a in &parsed.attrs {
                if a.type_id == 0x60 && !a.non_resident {
                    if let Some(v) = &a.resident_value {
                        let mut units = Vec::new();
                        let mut i = 0usize;
                        while i + 1 < v.len() {
                            let u = u16::from_le_bytes([v[i], v[i + 1]]);
                            if u == 0 {
                                break;
                            }
                            units.push(u);
                            i += 2;
                        }
                        let name = String::from_utf16_lossy(&units).trim().to_string();
                        if !name.is_empty() {
                            label = name;
                        }
                    }
                }
            }
        }
        if rec_num < 16 || !parsed.has_name {
            continue;
        }
        let clean = sanitize_component(&parsed.name);
        if clean.is_empty() {
            continue;
        }
        let parent = parsed.parent_ref & 0x0000_FFFF_FFFF_FFFF;
        let (locator, size, is_dir) = if parsed.is_dir {
            (NodeLocator::Dir, 0u64, true)
        } else {
            match extract_data(&parsed.attrs) {
                FileData::Resident(data) => {
                    let sz = data.len() as u64;
                    (NodeLocator::NtfsResident { data }, sz, false)
                }
                FileData::Runs { runs, size } => {
                    (NodeLocator::NtfsRuns { runs, size }, size, false)
                }
                FileData::None => (NodeLocator::NtfsResident { data: Vec::new() }, 0u64, false),
            }
        };
        let idx = records.len();
        records.push(NtfsEntryRec {
            rec_num,
            name: clean,
            is_dir,
            size,
            locator,
        });
        children.entry(parent).or_default().push(idx);
    }

    let mut nodes = Vec::new();
    let mut stack: Vec<(u64, String)> = vec![(5u64, String::new())];
    let mut visited_dirs: HashSet<u64> = HashSet::new();
    visited_dirs.insert(5);
    let mut guard = 0usize;
    while let Some((dir_rec, prefix)) = stack.pop() {
        guard += 1;
        if guard > 2_000_000 {
            break;
        }
        let Some(kids) = children.get(&dir_rec) else {
            continue;
        };
        for &idx in kids {
            if nodes.len() >= MAX_NODES {
                break;
            }
            let rec = &records[idx];
            let full = if prefix.is_empty() {
                rec.name.clone()
            } else {
                format!("{prefix}/{}", rec.name)
            };
            if rec.is_dir {
                nodes.push(FsNode {
                    path: full.clone(),
                    is_dir: true,
                    size: 0,
                    locator: NodeLocator::Dir,
                });
                if visited_dirs.insert(rec.rec_num) {
                    stack.push((rec.rec_num, full));
                }
            } else {
                nodes.push(FsNode {
                    path: full,
                    is_dir: false,
                    size: rec.size,
                    locator: rec.locator.clone(),
                });
            }
        }
    }

    Ok(FsVolume {
        kind: FsKind::Ntfs,
        label: if label.is_empty() {
            "NTFS".to_string()
        } else {
            label
        },
        disk,
        geometry,
        nodes,
    })
}
