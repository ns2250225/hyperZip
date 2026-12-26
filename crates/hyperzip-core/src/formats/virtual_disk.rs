//! Virtual disk image readers: raw regions, Microsoft VHD (fixed/dynamic),
//! Microsoft VHDX, plus MBR/GPT partition table discovery.

use super::diskfs::DiskReader;
use crate::error::{HyperError, HyperResult};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::sync::{Arc, Mutex};

pub struct DiskImageInfo {
    pub disk: Arc<dyn DiskReader>,
    pub description: String,
    pub logical_sector_size: u64,
    pub method: String,
}

pub struct RawFileDisk {
    file: Mutex<File>,
    base: u64,
    len: u64,
}

impl RawFileDisk {
    pub fn open(path: &Path, base: u64, len: u64) -> HyperResult<Self> {
        let file = File::open(path)?;
        Ok(Self {
            file: Mutex::new(file),
            base,
            len,
        })
    }
}

fn read_file_at(file: &Mutex<File>, offset: u64, out: &mut [u8]) -> HyperResult<()> {
    if out.is_empty() {
        return Ok(());
    }
    let mut f = file
        .lock()
        .map_err(|_| HyperError::Io(std::io::Error::other("disk image lock poisoned")))?;
    f.seek(SeekFrom::Start(offset))?;
    let mut done = 0usize;
    while done < out.len() {
        match f.read(&mut out[done..]) {
            Ok(0) => {
                out[done..].fill(0);
                break;
            }
            Ok(n) => done += n,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

impl DiskReader for RawFileDisk {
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
        let n = (self.len - offset).min(buf.len() as u64) as usize;
        read_file_at(&self.file, self.base.saturating_add(offset), &mut buf[..n])?;
        if n < buf.len() {
            buf[n..].fill(0);
        }
        Ok(())
    }
}

// ================================ VHD ================================

struct VhdDynamicDisk {
    file: Mutex<File>,
    size: u64,
    block_size: u64,
    blocks: Vec<Option<u64>>,
}

impl DiskReader for VhdDynamicDisk {
    fn size(&self) -> u64 {
        self.size
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> HyperResult<()> {
        if buf.is_empty() {
            return Ok(());
        }
        if offset >= self.size {
            buf.fill(0);
            return Ok(());
        }
        let end = offset.saturating_add(buf.len() as u64).min(self.size);
        let mut pos = offset;
        while pos < end {
            let block = (pos / self.block_size) as usize;
            let within = pos % self.block_size;
            let n = (self.block_size - within).min(end - pos) as usize;
            let dst = (pos - offset) as usize;
            match self.blocks.get(block).copied().flatten() {
                Some(file_off) => read_file_at(
                    &self.file,
                    file_off.saturating_add(within),
                    &mut buf[dst..dst + n],
                )?,
                None => buf[dst..dst + n].fill(0),
            }
            pos += n as u64;
        }
        let filled = (end - offset) as usize;
        if filled < buf.len() {
            buf[filled..].fill(0);
        }
        Ok(())
    }
}

fn be_u64(b: &[u8], o: usize) -> Option<u64> {
    b.get(o..o + 8)
        .and_then(|s| s.try_into().ok())
        .map(u64::from_be_bytes)
}

fn be_u32(b: &[u8], o: usize) -> Option<u32> {
    b.get(o..o + 4)
        .and_then(|s| s.try_into().ok())
        .map(u32::from_be_bytes)
}

pub fn open_vhd(path: &Path) -> HyperResult<DiskImageInfo> {
    let mut f = File::open(path)?;
    let len = f.metadata()?.len();
    if len < 512 {
        return Err(HyperError::CorruptedArchive(
            "File too small to be a valid VHD image".into(),
        ));
    }
    f.seek(SeekFrom::End(-512))?;
    let mut footer = [0u8; 512];
    f.read_exact(&mut footer)?;
    if &footer[0..8] != b"conectix" {
        return Err(HyperError::CorruptedArchive(
            "Invalid VHD footer signature (expected 'conectix')".into(),
        ));
    }
    let current_size = be_u64(&footer, 48)
        .ok_or_else(|| HyperError::CorruptedArchive("Truncated VHD disk size".into()))?;
    let disk_type = be_u32(&footer, 60)
        .ok_or_else(|| HyperError::CorruptedArchive("Truncated VHD disk type".into()))?;
    if current_size == 0 || current_size > (1u64 << 50) {
        return Err(HyperError::CorruptedArchive(
            "VHD: invalid virtual disk size".into(),
        ));
    }
    match disk_type {
        2 => {
            let data_avail = len.saturating_sub(512);
            if current_size > data_avail {
                return Err(HyperError::CorruptedArchive(
                    "VHD: fixed disk data is truncated".into(),
                ));
            }
            let disk = RawFileDisk::open(path, 0, current_size)?;
            Ok(DiskImageInfo {
                disk: Arc::new(disk),
                description: format!("Fixed VHD (Virtual capacity: {current_size} bytes)"),
                logical_sector_size: 512,
                method: "VHD".to_string(),
            })
        }
        3 => {
            let data_offset = be_u64(&footer, 16)
                .ok_or_else(|| HyperError::CorruptedArchive("Truncated VHD data offset".into()))?;
            if data_offset.saturating_add(1024) > len {
                return Err(HyperError::CorruptedArchive(
                    "VHD: dynamic header out of range".into(),
                ));
            }
            f.seek(SeekFrom::Start(data_offset))?;
            let mut dynhdr = [0u8; 1024];
            f.read_exact(&mut dynhdr)?;
            if &dynhdr[0..8] != b"cxsparse" {
                return Err(HyperError::CorruptedArchive(
                    "Invalid VHD dynamic header signature".into(),
                ));
            }
            let table_offset = be_u64(&dynhdr, 16)
                .ok_or_else(|| HyperError::CorruptedArchive("Truncated VHD BAT offset".into()))?;
            let max_entries = be_u32(&dynhdr, 28)
                .ok_or_else(|| HyperError::CorruptedArchive("Truncated VHD BAT size".into()))?
                as u64;
            let block_size = be_u32(&dynhdr, 32)
                .ok_or_else(|| HyperError::CorruptedArchive("Truncated VHD block size".into()))?
                as u64;
            if !(512..=64 * 1024 * 1024).contains(&block_size) || !block_size.is_power_of_two() {
                return Err(HyperError::CorruptedArchive(
                    "VHD: invalid block size".into(),
                ));
            }
            if max_entries == 0 || max_entries > 16_000_000 {
                return Err(HyperError::CorruptedArchive(
                    "VHD: invalid BAT entry count".into(),
                ));
            }
            let table_bytes = max_entries
                .checked_mul(4)
                .ok_or_else(|| HyperError::CorruptedArchive("VHD: BAT size overflow".into()))?;
            if table_offset.saturating_add(table_bytes) > len {
                return Err(HyperError::CorruptedArchive(
                    "VHD: BAT extends past file".into(),
                ));
            }
            f.seek(SeekFrom::Start(table_offset))?;
            let mut bat_raw = vec![0u8; table_bytes as usize];
            f.read_exact(&mut bat_raw)?;
            let needed_blocks = current_size.div_ceil(block_size) as usize;
            if needed_blocks as u64 > max_entries || needed_blocks > 16_000_000 {
                return Err(HyperError::CorruptedArchive(
                    "VHD: BAT too small for disk size".into(),
                ));
            }
            let mut blocks = Vec::with_capacity(needed_blocks);
            for i in 0..needed_blocks {
                let off = i * 4;
                let entry = u32::from_be_bytes([
                    bat_raw[off],
                    bat_raw[off + 1],
                    bat_raw[off + 2],
                    bat_raw[off + 3],
                ]);
                if entry == 0xFFFF_FFFF {
                    blocks.push(None);
                } else {
                    let file_off = (entry as u64).saturating_mul(512);
                    if file_off.saturating_add(block_size) > len {
                        blocks.push(None);
                    } else {
                        blocks.push(Some(file_off));
                    }
                }
            }
            let disk = VhdDynamicDisk {
                file: Mutex::new(File::open(path)?),
                size: current_size,
                block_size,
                blocks,
            };
            Ok(DiskImageInfo {
                disk: Arc::new(disk),
                description: format!(
                    "Dynamic VHD (Virtual capacity: {current_size} bytes, block {block_size} bytes)"
                ),
                logical_sector_size: 512,
                method: "VHD".to_string(),
            })
        }
        4 => Err(HyperError::UnsupportedFormat(
            "Differencing VHD requires a parent image".into(),
        )),
        _ => Err(HyperError::CorruptedArchive(
            "VHD: unknown disk type".into(),
        )),
    }
}

// ================================ VHDX ================================

struct VhdxDisk {
    file: Mutex<File>,
    file_len: u64,
    size: u64,
    block_size: u64,
    chunk_ratio: u64,
    bat: Vec<u64>,
}

impl DiskReader for VhdxDisk {
    fn size(&self) -> u64 {
        self.size
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> HyperResult<()> {
        if buf.is_empty() {
            return Ok(());
        }
        if offset >= self.size {
            buf.fill(0);
            return Ok(());
        }
        let end = offset.saturating_add(buf.len() as u64).min(self.size);
        let mut pos = offset;
        while pos < end {
            let block = pos / self.block_size;
            let within = pos % self.block_size;
            let n = (self.block_size - within).min(end - pos) as usize;
            let dst = (pos - offset) as usize;
            let chunk = block / self.chunk_ratio;
            let slot = chunk
                .saturating_mul(self.chunk_ratio.saturating_add(1))
                .saturating_add(1)
                .saturating_add(block % self.chunk_ratio);
            let entry = if slot <= usize::MAX as u64 {
                self.bat.get(slot as usize).copied()
            } else {
                None
            };
            let state = entry.map(|e| e & 0x7).unwrap_or(0);
            if state == 6 {
                let file_off = entry.map(|e| e & 0xFFFF_FFFF_FFF0_0000).unwrap_or(0);
                if file_off > 0 && file_off.saturating_add(within) < self.file_len {
                    read_file_at(
                        &self.file,
                        file_off.saturating_add(within),
                        &mut buf[dst..dst + n],
                    )?;
                } else {
                    buf[dst..dst + n].fill(0);
                }
            } else {
                buf[dst..dst + n].fill(0);
            }
            pos += n as u64;
        }
        let filled = (end - offset) as usize;
        if filled < buf.len() {
            buf[filled..].fill(0);
        }
        Ok(())
    }
}

const GUID_METADATA_REGION: [u8; 16] = [
    0x06, 0xa2, 0x7c, 0x8b, 0x90, 0x47, 0x9a, 0x4b, 0xb8, 0xfe, 0x57, 0x5f, 0x05, 0x0f, 0x88, 0x6e,
];
const GUID_BAT_REGION: [u8; 16] = [
    0x66, 0x77, 0xc2, 0x2d, 0x23, 0xf6, 0x00, 0x42, 0x9d, 0x64, 0x11, 0x5e, 0x9b, 0xfd, 0x4a, 0x08,
];
const GUID_META_FILE_PARAMS: [u8; 16] = [
    0x37, 0x67, 0xa1, 0xca, 0x36, 0xfa, 0x43, 0x4d, 0xb3, 0xb6, 0x33, 0xf0, 0xaa, 0x44, 0xe7, 0x6b,
];
const GUID_META_VIRTUAL_SIZE: [u8; 16] = [
    0x24, 0x42, 0xa5, 0x2f, 0x1b, 0xcd, 0x76, 0x48, 0xb2, 0x11, 0x5d, 0xbe, 0xd8, 0x3b, 0xf4, 0xb8,
];
const GUID_META_LOGICAL_SECTOR: [u8; 16] = [
    0x1d, 0xbf, 0x41, 0x81, 0x6f, 0xa9, 0x09, 0x47, 0xba, 0x47, 0xf2, 0x33, 0xa8, 0xfa, 0xab, 0x5f,
];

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

pub fn open_vhdx(path: &Path) -> HyperResult<DiskImageInfo> {
    let mut f = File::open(path)?;
    let file_len = f.metadata()?.len();
    if file_len < 65536 {
        return Err(HyperError::CorruptedArchive(
            "File too small to be a valid VHDX image".into(),
        ));
    }
    f.seek(SeekFrom::Start(0))?;
    let mut sig = [0u8; 8];
    f.read_exact(&mut sig)?;
    if &sig != b"vhdxfile" {
        return Err(HyperError::CorruptedArchive(
            "Invalid VHDX signature (expected 'vhdxfile')".into(),
        ));
    }

    // Select the valid header with the highest sequence number.
    let mut best_seq: Option<u64> = None;
    for off in [64u64 * 1024, 128u64 * 1024] {
        if off + 4096 > file_len {
            continue;
        }
        f.seek(SeekFrom::Start(off))?;
        let mut hdr = [0u8; 4096];
        f.read_exact(&mut hdr)?;
        if &hdr[0..4] == b"head" {
            let seq = le_u64(&hdr, 8);
            if best_seq.map(|s| seq > s).unwrap_or(true) {
                best_seq = Some(seq);
            }
        }
    }
    if best_seq.is_none() {
        return Err(HyperError::CorruptedArchive(
            "VHDX: no valid header found".into(),
        ));
    }

    // Locate metadata & BAT regions from region table 1 (or backup table 2).
    let mut meta_region: Option<(u64, u64)> = None;
    let mut bat_region: Option<(u64, u64)> = None;
    for off in [192u64 * 1024, 256u64 * 1024] {
        if off + 65536 > file_len {
            continue;
        }
        f.seek(SeekFrom::Start(off))?;
        let mut rt = vec![0u8; 65536];
        f.read_exact(&mut rt)?;
        if &rt[0..4] != b"regi" {
            continue;
        }
        let count = le_u32(&rt, 8) as usize;
        if count == 0 || count > 2048 {
            continue;
        }
        let mut found_meta = None;
        let mut found_bat = None;
        for i in 0..count {
            let base = 16 + i * 32;
            if base + 32 > rt.len() {
                break;
            }
            let guid = &rt[base..base + 16];
            let region_off = le_u64(&rt, base + 16);
            let region_len = le_u32(&rt, base + 24) as u64;
            if region_off.saturating_add(region_len) > file_len || region_len == 0 {
                continue;
            }
            if guid == GUID_METADATA_REGION {
                found_meta = Some((region_off, region_len));
            } else if guid == GUID_BAT_REGION {
                found_bat = Some((region_off, region_len));
            }
        }
        if found_meta.is_some() && found_bat.is_some() {
            meta_region = found_meta;
            bat_region = found_bat;
            break;
        }
        if meta_region.is_none() && found_meta.is_some() {
            meta_region = found_meta;
        }
        if bat_region.is_none() && found_bat.is_some() {
            bat_region = found_bat;
        }
    }
    let (meta_off, meta_len) = meta_region
        .ok_or_else(|| HyperError::CorruptedArchive("VHDX: metadata region not found".into()))?;
    let (bat_off, bat_len) = bat_region
        .ok_or_else(|| HyperError::CorruptedArchive("VHDX: BAT region not found".into()))?;

    let mt_len = meta_len.min(16 * 1024 * 1024) as usize;
    if mt_len < 32 {
        return Err(HyperError::CorruptedArchive(
            "VHDX: metadata region too small".into(),
        ));
    }
    f.seek(SeekFrom::Start(meta_off))?;
    let mut mt = vec![0u8; mt_len];
    f.read_exact(&mut mt)?;
    if &mt[0..8] != b"metadata" {
        return Err(HyperError::CorruptedArchive(
            "VHDX: invalid metadata table".into(),
        ));
    }
    let item_count = le_u16(&mt, 10) as usize;
    if item_count > 4096 {
        return Err(HyperError::CorruptedArchive(
            "VHDX: too many metadata items".into(),
        ));
    }
    let mut block_size = 0u64;
    let mut virtual_size = 0u64;
    let mut logical_sector = 512u64;
    for i in 0..item_count {
        let base = 32 + i * 32;
        if base + 32 > mt.len() {
            break;
        }
        let guid = &mt[base..base + 16];
        let item_off = le_u32(&mt, base + 16) as u64;
        let item_len = le_u32(&mt, base + 20) as u64;
        if item_off.saturating_add(item_len) > meta_len || item_off > meta_len {
            continue;
        }
        let ident = if guid == GUID_META_FILE_PARAMS {
            0u8
        } else if guid == GUID_META_VIRTUAL_SIZE {
            1
        } else if guid == GUID_META_LOGICAL_SECTOR {
            2
        } else {
            255
        };
        if ident == 255 {
            continue;
        }
        let abs = meta_off.saturating_add(item_off);
        if abs.saturating_add(item_len) > file_len || item_len > 64 {
            continue;
        }
        f.seek(SeekFrom::Start(abs))?;
        let mut val = vec![0u8; item_len as usize];
        f.read_exact(&mut val)?;
        match ident {
            0 if val.len() >= 8 => {
                block_size = le_u32(&val, 0) as u64;
            }
            1 if val.len() >= 8 => {
                virtual_size = le_u64(&val, 0);
            }
            2 if val.len() >= 4 => {
                let ls = le_u32(&val, 0) as u64;
                if ls.is_power_of_two() && (512..=4096).contains(&ls) {
                    logical_sector = ls;
                }
            }
            _ => {}
        }
    }
    if !(4096..=512 * 1024 * 1024).contains(&block_size)
        || !block_size.is_power_of_two()
        || virtual_size == 0
    {
        return Err(HyperError::CorruptedArchive(
            "VHDX: invalid metadata values".into(),
        ));
    }
    let chunk_ratio = ((1u64 << 23).saturating_mul(logical_sector)) / block_size;
    if chunk_ratio == 0 {
        return Err(HyperError::CorruptedArchive(
            "VHDX: invalid chunk ratio".into(),
        ));
    }
    let total_blocks = virtual_size.div_ceil(block_size);
    let chunks = total_blocks.div_ceil(chunk_ratio);
    let bat_entries = chunks
        .checked_mul(chunk_ratio.saturating_add(1))
        .ok_or_else(|| HyperError::CorruptedArchive("VHDX: BAT size overflow".into()))?;
    if bat_entries == 0 || bat_entries > 16_000_000 {
        return Err(HyperError::CorruptedArchive(
            "VHDX: unsupported BAT entry count".into(),
        ));
    }
    let bat_bytes = bat_entries
        .checked_mul(8)
        .ok_or_else(|| HyperError::CorruptedArchive("VHDX: BAT bytes overflow".into()))?;
    if bat_bytes > bat_len || bat_off.saturating_add(bat_bytes) > file_len {
        return Err(HyperError::CorruptedArchive(
            "VHDX: BAT region too small".into(),
        ));
    }
    f.seek(SeekFrom::Start(bat_off))?;
    let mut bat_raw = vec![0u8; bat_bytes as usize];
    f.read_exact(&mut bat_raw)?;
    let mut bat = Vec::with_capacity(bat_entries as usize);
    for i in 0..bat_entries as usize {
        bat.push(u64::from_le_bytes([
            bat_raw[i * 8],
            bat_raw[i * 8 + 1],
            bat_raw[i * 8 + 2],
            bat_raw[i * 8 + 3],
            bat_raw[i * 8 + 4],
            bat_raw[i * 8 + 5],
            bat_raw[i * 8 + 6],
            bat_raw[i * 8 + 7],
        ]));
    }

    let disk = VhdxDisk {
        file: Mutex::new(File::open(path)?),
        file_len,
        size: virtual_size,
        block_size,
        chunk_ratio,
        bat,
    };
    Ok(DiskImageInfo {
        disk: Arc::new(disk),
        description: format!(
            "Microsoft VHDX (capacity {virtual_size} bytes, block {block_size} bytes)"
        ),
        logical_sector_size: logical_sector,
        method: "VHDX".to_string(),
    })
}

// ================================ Partition tables ================================

pub struct PartitionInfo {
    pub base: u64,
    pub len: u64,
    pub label: String,
}

pub fn detect_partitions(disk: &dyn DiskReader, sector_size: u64) -> Vec<PartitionInfo> {
    let mut sec0 = [0u8; 512];
    if disk.read_at(0, &mut sec0).is_err() {
        return Vec::new();
    }
    if sec0[510] != 0x55 || sec0[511] != 0xAA {
        return Vec::new();
    }
    let mut has_protective = false;
    for i in 0..4 {
        if sec0[446 + i * 16 + 4] == 0xEE {
            has_protective = true;
        }
    }
    if has_protective {
        let mut sector_candidates: Vec<u64> = Vec::new();
        for s in [sector_size, 512, 4096] {
            if s >= 512 && !sector_candidates.contains(&s) {
                sector_candidates.push(s);
            }
        }
        for sec in sector_candidates {
            let mut hdr = [0u8; 92];
            if disk.read_at(sec, &mut hdr).is_err() {
                continue;
            }
            if &hdr[0..8] != b"EFI PART" {
                continue;
            }
            let entry_lba = le_u64(&hdr, 72);
            let num_entries = le_u32(&hdr, 80);
            let entry_size = le_u32(&hdr, 84) as usize;
            if !(128..=1024).contains(&entry_size) || num_entries == 0 || num_entries > 4096 {
                continue;
            }
            let total = (num_entries as usize).saturating_mul(entry_size);
            if total > 16 * 1024 * 1024 {
                continue;
            }
            let mut entries = vec![0u8; total];
            if disk
                .read_at(entry_lba.saturating_mul(sec), &mut entries)
                .is_err()
            {
                continue;
            }
            let mut out = Vec::new();
            for i in 0..num_entries as usize {
                let e = &entries[i * entry_size..(i + 1) * entry_size];
                if e[0..16].iter().all(|&b| b == 0) {
                    continue;
                }
                let first = le_u64(e, 32);
                let last = le_u64(e, 40);
                if last < first {
                    continue;
                }
                let base = first.saturating_mul(sec);
                if base >= disk.size() {
                    continue;
                }
                let len = (last - first + 1)
                    .saturating_mul(sec)
                    .min(disk.size() - base);
                if len == 0 {
                    continue;
                }
                let mut units = Vec::new();
                for k in 0..36 {
                    let o = 56 + 2 * k;
                    if o + 2 > e.len() {
                        break;
                    }
                    let u = u16::from_le_bytes([e[o], e[o + 1]]);
                    if u == 0 {
                        break;
                    }
                    units.push(u);
                }
                let mut label = String::from_utf16_lossy(&units).trim().to_string();
                if label.is_empty() {
                    label = format!("partition_{}", i + 1);
                }
                out.push(PartitionInfo { base, len, label });
            }
            return out;
        }
    }
    let mut parts = Vec::new();
    for i in 0..4 {
        let off = 446 + i * 16;
        let ptype = sec0[off + 4];
        if ptype == 0 || ptype == 0x05 || ptype == 0x0F || ptype == 0x85 || ptype == 0xEE {
            continue;
        }
        let lba = le_u32(&sec0, off + 8) as u64;
        let sectors = le_u32(&sec0, off + 12) as u64;
        if lba == 0 || sectors == 0 {
            continue;
        }
        let base = lba.saturating_mul(512);
        if base >= disk.size() {
            continue;
        }
        let len = sectors
            .saturating_mul(512)
            .min(disk.size().saturating_sub(base));
        if len == 0 {
            continue;
        }
        parts.push(PartitionInfo {
            base,
            len,
            label: format!("partition_{}", i + 1),
        });
    }
    parts
}
