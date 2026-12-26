//! Apple UDIF `.dmg` container parser + per-partition compressed block reader.
//!
//! Parses the `koly` trailer, the XML plist `resource-fork.blkx` block tables,
//! and exposes each BLKX sector range as a [`DiskReader`] that transparently
//! decompresses raw / zlib / bzip2 / LZFSE chunks on demand.

use super::diskfs::DiskReader;
use crate::error::{HyperError, HyperResult};
use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::sync::{Arc, Mutex};

pub struct DmgSection {
    pub name: String,
    pub offset: u64,
    pub size: u64,
}

fn read_u64_be(buf: &[u8], off: usize) -> Option<u64> {
    buf.get(off..off + 8)
        .and_then(|s| s.try_into().ok())
        .map(u64::from_be_bytes)
}

fn read_u32_be(buf: &[u8], off: usize) -> Option<u32> {
    buf.get(off..off + 4)
        .and_then(|s| s.try_into().ok())
        .map(u32::from_be_bytes)
}

/// Legacy metadata/payload section view, retained as a fallback for images
/// without `blkx` tables.
pub fn parse_dmg_sections(path: &Path) -> HyperResult<Vec<DmgSection>> {
    let mut f = File::open(path)?;
    let file_len = f.metadata()?.len();
    if file_len < 512 {
        return Err(HyperError::CorruptedArchive(
            "File too small to be a valid Apple DMG image".into(),
        ));
    }
    f.seek(SeekFrom::End(-512))?;
    let mut koly = [0u8; 512];
    f.read_exact(&mut koly)?;
    if &koly[0..4] != b"koly" {
        return Err(HyperError::CorruptedArchive(
            "Invalid Apple UDIF DMG signature (expected 'koly' trailer)".into(),
        ));
    }
    let data_fork_offset = read_u64_be(&koly, 24)
        .ok_or_else(|| HyperError::CorruptedArchive("Truncated DMG header field".into()))?;
    let data_fork_length = read_u64_be(&koly, 32)
        .ok_or_else(|| HyperError::CorruptedArchive("Truncated DMG header field".into()))?;
    let xml_offset = read_u64_be(&koly, 216)
        .ok_or_else(|| HyperError::CorruptedArchive("Truncated DMG header field".into()))?;
    let xml_length = read_u64_be(&koly, 224)
        .ok_or_else(|| HyperError::CorruptedArchive("Truncated DMG header field".into()))?;

    let mut sections = Vec::new();
    if xml_length > 0 && xml_offset.saturating_add(xml_length) <= file_len {
        sections.push(DmgSection {
            name: "metadata/udif_plist.xml".to_string(),
            offset: xml_offset,
            size: xml_length,
        });
    }
    if data_fork_length > 0 && data_fork_offset.saturating_add(data_fork_length) <= file_len {
        sections.push(DmgSection {
            name: "payload/disk_data_fork.img".to_string(),
            offset: data_fork_offset,
            size: data_fork_length,
        });
    }
    Ok(sections)
}

#[allow(dead_code)]
pub struct DmgPartition {
    pub name: String,
    pub id: String,
    pub sector_start: u64,
    pub sector_count: u64,
    pub disk: Arc<dyn DiskReader>,
    pub method: String,
}

#[derive(Clone, Copy)]
struct DmgChunk {
    ctype: u32,
    sector_start: u64,
    sectors: u64,
    offset: u64,
    comp_len: u64,
}

#[derive(Clone, Copy)]
struct RawChunk {
    ctype: u32,
    sector_start: u64,
    sectors: u64,
    comp_off: u64,
    comp_len: u64,
}

struct DmgCache {
    map: HashMap<usize, Arc<Vec<u8>>>,
    order: VecDeque<usize>,
    bytes: usize,
    max_bytes: usize,
}

struct DmgRegionDisk {
    file: Mutex<File>,
    file_len: u64,
    size: u64,
    chunks: Vec<DmgChunk>,
    cache: Mutex<DmgCache>,
}

impl DmgRegionDisk {
    fn new(file: File, file_len: u64, size: u64, mut chunks: Vec<DmgChunk>) -> Self {
        chunks.sort_by_key(|c| c.sector_start);
        Self {
            file: Mutex::new(file),
            file_len,
            size,
            chunks,
            cache: Mutex::new(DmgCache {
                map: HashMap::new(),
                order: VecDeque::new(),
                bytes: 0,
                max_bytes: 64 * 1024 * 1024,
            }),
        }
    }

    fn decompress_chunk(&self, idx: usize) -> HyperResult<Arc<Vec<u8>>> {
        {
            let cache = self
                .cache
                .lock()
                .map_err(|_| HyperError::Io(std::io::Error::other("DMG cache lock poisoned")))?;
            if let Some(v) = cache.map.get(&idx) {
                return Ok(v.clone());
            }
        }
        let chunk = *self
            .chunks
            .get(idx)
            .ok_or_else(|| HyperError::CorruptedArchive("DMG chunk index out of range".into()))?;
        let expected_u64 = chunk
            .sectors
            .checked_mul(512)
            .ok_or_else(|| HyperError::CorruptedArchive("DMG chunk size overflow".into()))?;
        if expected_u64 > 512 * 1024 * 1024 {
            return Err(HyperError::CorruptedArchive(
                "DMG chunk exceeds safe decompression limit".into(),
            ));
        }
        let expected = expected_u64 as usize;
        if expected == 0 {
            return Ok(Arc::new(Vec::new()));
        }
        if chunk.comp_len > 512 * 1024 * 1024 {
            return Err(HyperError::CorruptedArchive(
                "DMG compressed chunk too large".into(),
            ));
        }
        let comp_len = chunk.comp_len as usize;
        let mut comp = vec![0u8; comp_len];
        if comp_len > 0 {
            if chunk.offset.saturating_add(chunk.comp_len) > self.file_len {
                return Err(HyperError::CorruptedArchive(
                    "DMG compressed chunk extends past image file".into(),
                ));
            }
            {
                let mut f = self
                    .file
                    .lock()
                    .map_err(|_| HyperError::Io(std::io::Error::other("DMG file lock poisoned")))?;
                f.seek(SeekFrom::Start(chunk.offset))?;
                f.read_exact(&mut comp)?;
            }
        }
        let mut out = match chunk.ctype {
            1 => {
                let mut v = comp;
                if v.len() < expected {
                    v.resize(expected, 0);
                } else if v.len() > expected {
                    v.truncate(expected);
                }
                v
            }
            2 => {
                let mut dec = flate2::read::ZlibDecoder::new(&comp[..]).take(expected as u64);
                let mut v = Vec::with_capacity(expected.min(16 * 1024 * 1024));
                dec.read_to_end(&mut v).map_err(|e| {
                    HyperError::CorruptedArchive(format!("DMG zlib chunk decode failed: {e}"))
                })?;
                if v.len() < expected {
                    v.resize(expected, 0);
                } else if v.len() > expected {
                    v.truncate(expected);
                }
                v
            }
            0x8000_0005 => {
                let mut dec = bzip2::read::MultiBzDecoder::new(&comp[..]).take(expected as u64);
                let mut v = Vec::new();
                dec.read_to_end(&mut v).map_err(|e| {
                    HyperError::CorruptedArchive(format!("DMG bzip2 chunk decode failed: {e}"))
                })?;
                if v.len() < expected {
                    v.resize(expected, 0);
                } else if v.len() > expected {
                    v.truncate(expected);
                }
                v
            }
            0x8000_0006 => {
                let mut v = super::lzfse::decompress(&comp, expected)?;
                if v.len() < expected {
                    v.resize(expected, 0);
                } else if v.len() > expected {
                    v.truncate(expected);
                }
                v
            }
            _ => vec![0u8; expected],
        };
        if out.len() != expected {
            out.resize(expected, 0);
        }
        let arc = Arc::new(out);
        if expected <= 64 * 1024 * 1024 {
            let mut cache = self
                .cache
                .lock()
                .map_err(|_| HyperError::Io(std::io::Error::other("DMG cache lock poisoned")))?;
            if let Some(existing) = cache.map.get(&idx) {
                return Ok(existing.clone());
            }
            while cache.order.len() >= 32
                || (!cache.order.is_empty()
                    && cache.bytes.saturating_add(expected) > cache.max_bytes)
            {
                let Some(old) = cache.order.pop_front() else {
                    break;
                };
                if let Some(oldv) = cache.map.remove(&old) {
                    cache.bytes = cache.bytes.saturating_sub(oldv.len());
                }
            }
            cache.bytes = cache.bytes.saturating_add(expected);
            cache.map.insert(idx, arc.clone());
            cache.order.push_back(idx);
        }
        Ok(arc)
    }
}

impl DiskReader for DmgRegionDisk {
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
            let sector = pos / 512;
            let within = (pos % 512) as usize;
            let idx = self
                .chunks
                .partition_point(|c| c.sector_start.saturating_add(c.sectors) <= sector);
            let dst_off = (pos - offset) as usize;
            if idx < self.chunks.len() {
                let c = self.chunks[idx];
                let chunk_sectors_end = c.sector_start.saturating_add(c.sectors);
                if sector >= c.sector_start && sector < chunk_sectors_end {
                    let chunk_end_byte = chunk_sectors_end.saturating_mul(512);
                    let copy_end = end.min(chunk_end_byte);
                    let want = (copy_end - pos) as usize;
                    let data = self.decompress_chunk(idx)?;
                    let byte_in_chunk = ((sector - c.sector_start) as usize)
                        .saturating_mul(512)
                        .saturating_add(within);
                    if byte_in_chunk < data.len() {
                        let avail = (data.len() - byte_in_chunk).min(want);
                        buf[dst_off..dst_off + avail]
                            .copy_from_slice(&data[byte_in_chunk..byte_in_chunk + avail]);
                        if avail < want {
                            buf[dst_off + avail..dst_off + want].fill(0);
                        }
                    } else {
                        buf[dst_off..dst_off + want].fill(0);
                    }
                    pos += want as u64;
                    continue;
                }
                let next_start = c.sector_start.saturating_mul(512);
                let gap_end = next_start.min(end);
                let n = gap_end.saturating_sub(pos).max(1).min(end - pos) as usize;
                buf[dst_off..dst_off + n].fill(0);
                pos += n as u64;
            } else {
                let n = (end - pos) as usize;
                buf[dst_off..dst_off + n].fill(0);
                pos = end;
            }
        }
        let filled = end.saturating_sub(offset) as usize;
        if filled < buf.len() {
            buf[filled..].fill(0);
        }
        Ok(())
    }
}

fn decode_base64(input: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for b in input.bytes() {
        if b.is_ascii_whitespace() {
            continue;
        }
        if b == b'=' {
            break;
        }
        let v = match b {
            b'A'..=b'Z' => (b - b'A') as u32,
            b'a'..=b'z' => (b - b'a') as u32 + 26,
            b'0'..=b'9' => (b - b'0') as u32 + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xFF) as u8);
        }
    }
    Some(out)
}

fn xml_unescape(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

fn extract_plist_value(dict: &str, key: &str) -> Option<String> {
    let key_tag = format!("<key>{key}</key>");
    let key_pos = dict.find(&key_tag)?;
    let rest = &dict[key_pos + key_tag.len()..];
    let lt = rest.find('<')?;
    let after = &rest[lt..];
    let gt = after.find('>')?;
    let tag_content = after[1..gt].trim();
    if tag_content.is_empty() || tag_content.starts_with('/') || tag_content.ends_with('/') {
        return None;
    }
    let tag_name = tag_content.split_whitespace().next().unwrap_or("");
    if tag_name.is_empty() {
        return None;
    }
    let content_start = lt + gt + 1;
    let end_tag = format!("</{tag_name}>");
    let end_rel = rest[content_start..].find(&end_tag)?;
    let raw = &rest[content_start..content_start + end_rel];
    Some(xml_unescape(raw.trim()))
}

struct BlkxPlistEntry {
    name: String,
    id: String,
    mish: Vec<u8>,
}

fn parse_blkx_entries(xml: &str) -> Vec<BlkxPlistEntry> {
    let Some(key_pos) = xml.find("<key>blkx</key>") else {
        return Vec::new();
    };
    let after_key = &xml[key_pos..];
    let Some(arr_rel) = after_key.find("<array>") else {
        return Vec::new();
    };
    let arr_start = arr_rel + "<array>".len();
    let rest = &after_key[arr_start..];
    let arr_end = rest.find("</array>").unwrap_or(rest.len());
    let array_str = &rest[..arr_end];

    let mut entries = Vec::new();
    let mut p = 0usize;
    while let Some(ds) = array_str[p..].find("<dict>") {
        let dstart = p + ds + "<dict>".len();
        let Some(de) = array_str[dstart..].find("</dict>") else {
            break;
        };
        let dict = &array_str[dstart..dstart + de];
        p = dstart + de + "</dict>".len();
        let Some(data_b64) = extract_plist_value(dict, "Data") else {
            continue;
        };
        let Some(mish) = decode_base64(&data_b64) else {
            continue;
        };
        let name = extract_plist_value(dict, "Name")
            .or_else(|| extract_plist_value(dict, "CFName"))
            .unwrap_or_default();
        let id = extract_plist_value(dict, "ID").unwrap_or_default();
        entries.push(BlkxPlistEntry { name, id, mish });
    }
    entries
}

fn chunk_magic_ok(ctype: u32, head: &[u8]) -> bool {
    match ctype {
        2 => {
            if head.len() >= 2 {
                let cmf = head[0];
                let flg = head[1];
                (cmf & 0x0F) == 8
                    && (cmf >> 4) <= 7
                    && (((cmf as u16) << 8) | flg as u16).is_multiple_of(31)
            } else {
                false
            }
        }
        0x8000_0005 => head.len() >= 3 && &head[0..3] == b"BZh",
        0x8000_0006 => {
            head.len() >= 4 && matches!(&head[0..4], b"bvx2" | b"bvx1" | b"bvxn" | b"bvx-")
        }
        _ => true,
    }
}

fn parse_mish(
    data: &[u8],
    file_len: u64,
    fork_offset: u64,
    probe: &mut File,
) -> Option<(u64, u64, Vec<DmgChunk>)> {
    if data.len() < 64 || &data[0..4] != b"mish" {
        return None;
    }
    let sector_start = read_u64_be(data, 8)?;
    let sector_count = read_u64_be(data, 16)?;
    let mish_data_offset = read_u64_be(data, 24)?;
    let chunk_count = read_u32_be(data, 36)? as usize;
    if chunk_count > 100_000 || 64usize.checked_add(chunk_count.checked_mul(40)?)? > data.len() {
        return None;
    }
    let mut raw_chunks = Vec::new();
    for i in 0..chunk_count {
        let base = 64 + i * 40;
        let ctype = read_u32_be(data, base)?;
        if ctype == 0xFFFF_FFFF {
            break;
        }
        let c_sector = read_u64_be(data, base + 8)?;
        let c_sectors = read_u64_be(data, base + 16)?;
        let c_off = read_u64_be(data, base + 24)?;
        let c_len = read_u64_be(data, base + 32)?;
        if c_sectors == 0 {
            continue;
        }
        raw_chunks.push(RawChunk {
            ctype,
            sector_start: c_sector,
            sectors: c_sectors,
            comp_off: c_off,
            comp_len: c_len,
        });
    }
    if raw_chunks.is_empty() && sector_count == 0 {
        return None;
    }
    let mut candidates: Vec<u64> = Vec::new();
    for c in [
        fork_offset.wrapping_add(mish_data_offset),
        mish_data_offset,
        fork_offset,
        0,
    ] {
        if !candidates.contains(&c) {
            candidates.push(c);
        }
    }
    let mut best_base = candidates[0];
    let mut best_score = i64::MIN;
    let mut head = [0u8; 4];
    for base in candidates {
        let mut score = 0i64;
        for c in &raw_chunks {
            let Some(abs) = base.checked_add(c.comp_off) else {
                score -= 100_000;
                continue;
            };
            if c.ctype == 1 || c.ctype == 0 {
                if abs.saturating_add(c.comp_len) <= file_len {
                    score += 1;
                } else {
                    score -= 1000;
                }
                continue;
            }
            if abs.saturating_add(c.comp_len) > file_len {
                score -= 1000;
                continue;
            }
            let nread = if probe.seek(SeekFrom::Start(abs)).is_ok() {
                probe.read(&mut head).unwrap_or(0)
            } else {
                0
            };
            if nread >= 3 && chunk_magic_ok(c.ctype, &head[..nread]) {
                score += 10;
            } else {
                score -= 5;
            }
        }
        if score > best_score {
            best_score = score;
            best_base = base;
        }
    }
    let chunks = raw_chunks
        .into_iter()
        .filter_map(|c| {
            let abs = best_base.checked_add(c.comp_off)?;
            Some(DmgChunk {
                ctype: c.ctype,
                sector_start: c.sector_start,
                sectors: c.sectors,
                offset: abs,
                comp_len: c.comp_len,
            })
        })
        .collect::<Vec<_>>();
    Some((sector_start, sector_count, chunks))
}

/// Parse all `blkx` partitions from a DMG. Returns an empty vector when the
/// image carries no usable `blkx` tables (caller falls back to legacy view).
pub fn parse_dmg_partitions(path: &Path) -> HyperResult<Vec<DmgPartition>> {
    let file_len = std::fs::metadata(path)?.len();
    if file_len < 512 {
        return Err(HyperError::CorruptedArchive(
            "File too small to be a valid Apple DMG image".into(),
        ));
    }
    let mut f = File::open(path)?;
    f.seek(SeekFrom::End(-512))?;
    let mut koly = [0u8; 512];
    f.read_exact(&mut koly)?;
    if &koly[0..4] != b"koly" {
        return Err(HyperError::CorruptedArchive(
            "Invalid Apple UDIF DMG signature (expected 'koly' trailer)".into(),
        ));
    }
    let data_fork_offset = read_u64_be(&koly, 24)
        .ok_or_else(|| HyperError::CorruptedArchive("Truncated DMG header field".into()))?;
    let xml_offset = read_u64_be(&koly, 216)
        .ok_or_else(|| HyperError::CorruptedArchive("Truncated DMG header field".into()))?;
    let xml_length = read_u64_be(&koly, 224)
        .ok_or_else(|| HyperError::CorruptedArchive("Truncated DMG header field".into()))?;
    if xml_offset == 0
        || xml_length == 0
        || xml_offset.saturating_add(xml_length) > file_len
        || xml_length > 64 * 1024 * 1024
    {
        return Ok(Vec::new());
    }
    f.seek(SeekFrom::Start(xml_offset))?;
    let mut raw_xml = vec![0u8; xml_length as usize];
    f.read_exact(&mut raw_xml)?;
    let xml_bytes = if raw_xml.first().map(|b| b & 0x0F) == Some(8) && raw_xml.len() >= 2 {
        let mut dec = flate2::read::ZlibDecoder::new(&raw_xml[..]).take(128 * 1024 * 1024);
        let mut out = Vec::new();
        if dec.read_to_end(&mut out).is_ok() && !out.is_empty() {
            out
        } else {
            raw_xml
        }
    } else {
        raw_xml
    };
    let xml = String::from_utf8_lossy(&xml_bytes);
    let entries = parse_blkx_entries(&xml);
    if entries.is_empty() {
        return Ok(Vec::new());
    }

    let mut probe = File::open(path)?;
    let mut partitions = Vec::new();
    for (idx, entry) in entries.into_iter().enumerate() {
        let Some((sector_start, sector_count, chunks)) =
            parse_mish(&entry.mish, file_len, data_fork_offset, &mut probe)
        else {
            continue;
        };
        if sector_count == 0 {
            continue;
        }
        let region_size = sector_count.saturating_mul(512);
        let method = if chunks.iter().any(|c| c.ctype == 0x8000_0006) {
            "DMG-LZFSE"
        } else if chunks.iter().any(|c| c.ctype == 0x8000_0005) {
            "DMG-BZIP2"
        } else if chunks.iter().any(|c| c.ctype == 2) {
            "DMG-ZLIB"
        } else {
            "DMG-RAW"
        };
        let mut name = entry.name.trim().to_string();
        if name.is_empty() {
            name = if entry.id.is_empty() {
                format!("partition_{}", idx + 1)
            } else {
                format!("partition_{}", entry.id)
            };
        }
        let disk_file = File::open(path)?;
        let disk = DmgRegionDisk::new(disk_file, file_len, region_size, chunks);
        partitions.push(DmgPartition {
            name,
            id: entry.id,
            sector_start,
            sector_count,
            disk: Arc::new(disk),
            method: method.to_string(),
        });
    }
    Ok(partitions)
}
