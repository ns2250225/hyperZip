//! Inno Setup external `.bin` slice discovery, validation, ordered reading and merge.
//!
//! When an Inno Setup installer is built with disk spanning, `setup-1.bin` payload bytes
//! live in numbered slice files beside the executable:
//! - one slice per disk: `<base>-1.bin`, `<base>-2.bin`, ...
//! - multiple slices per disk: `<base>-1a.bin`, `<base>-1b.bin`, ...
//!
//! Each slice starts with an 8-byte magic (`idska16\x1a` / `idska32\x1a` / `idskb32\x1a`)
//! followed by the file's total size (u32 for `a*`, u64 for `b*`). Integrity validation
//! checks magic, header length, declared size == actual file size and contiguous numbering
//! from slice 0 to the last slice referenced by the installer's location table.

use crate::error::{HyperError, HyperResult};
use inno::Inno;
use std::collections::HashMap;
use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

const SLICE_MAGICS_A16: &[u8; 8] = b"idska16\x1a";
const SLICE_MAGICS_A32: &[u8; 8] = b"idska32\x1a";
const SLICE_MAGIC_B32: &[u8; 8] = b"idskb32\x1a";

/// Description of one discovered slice file.
#[derive(Debug, Clone)]
pub struct InnoSliceInfo {
    pub index: u32,
    pub path: PathBuf,
    pub header_len: u64,
    pub declared_size: u64,
    pub actual_size: u64,
    pub valid: bool,
    pub error: Option<String>,
}

/// Result of scanning and validating an installer's external `.bin` slices.
#[derive(Debug, Clone, Default)]
pub struct InnoSliceReport {
    pub installer: PathBuf,
    /// Highest slice index required by the installer (or highest found when unavailable).
    pub expected_last_index: Option<u32>,
    pub slices: Vec<InnoSliceInfo>,
    pub corrupt: Vec<InnoSliceInfo>,
    pub missing: Vec<u32>,
    pub missing_names: Vec<String>,
    pub total_payload_bytes: u64,
    pub warnings: Vec<String>,
}

impl InnoSliceReport {
    pub fn is_complete(&self) -> bool {
        self.corrupt.is_empty() && self.missing.is_empty() && !self.slices.is_empty()
    }

    pub fn valid_slice_count(&self) -> usize {
        self.slices.iter().filter(|s| s.valid).count()
    }

    pub fn to_error(&self) -> Option<HyperError> {
        if !self.corrupt.is_empty() {
            let details = self
                .corrupt
                .iter()
                .map(|s| {
                    format!(
                        "{} ({})",
                        s.path.display(),
                        s.error.as_deref().unwrap_or("integrity check failed")
                    )
                })
                .collect::<Vec<_>>()
                .join("; ");
            return Some(HyperError::CorruptedArchive(format!(
                "Corrupt Inno Setup external slice(s): {details}"
            )));
        }
        if !self.missing.is_empty() {
            let names = if self.missing_names.is_empty() {
                self.missing
                    .iter()
                    .map(|i| i.to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            } else {
                self.missing_names.join(", ")
            };
            return Some(HyperError::MissingVolume(format!(
                "Missing Inno Setup external slice(s) beside '{}': {names}",
                self.installer.display()
            )));
        }
        if self.slices.is_empty() {
            return Some(HyperError::MissingVolume(format!(
                "Inno Setup external data slices not found beside '{}'",
                self.installer.display()
            )));
        }
        None
    }
}

/// Result of merging (concatenating) all payload bytes of external slices.
#[derive(Debug, Clone)]
pub struct InnoSliceMergeReport {
    pub output_path: PathBuf,
    pub slice_count: usize,
    pub payload_bytes: u64,
    pub slice_report: InnoSliceReport,
}

#[derive(Debug, Clone)]
pub(crate) struct ValidatedSlices {
    by_index: HashMap<u32, InnoSliceInfo>,
    pub report: InnoSliceReport,
}

impl ValidatedSlices {
    fn get(&self, index: u32) -> Option<&InnoSliceInfo> {
        self.by_index.get(&index)
    }

    /// Reads `len` bytes starting at `offset` in slice `first`, seamlessly continuing
    /// into slice `first+1`..=`last` (skipping each following slice's header).
    pub(crate) fn read_chunk(
        &self,
        first_slice: u32,
        last_slice: u32,
        offset: u64,
        len: u64,
    ) -> HyperResult<Vec<u8>> {
        if len == 0 {
            return Ok(Vec::new());
        }
        if last_slice < first_slice {
            return Err(HyperError::CorruptedArchive(format!(
                "Inno Setup chunk has invalid slice range {first_slice}..={last_slice}"
            )));
        }
        let mut out = Vec::with_capacity(usize::try_from(len).unwrap_or(0).min(64 * 1024 * 1024));
        let mut remaining = len;
        let mut slice_idx = first_slice;
        let mut pos = offset;
        let mut opened: Option<(u32, File)> = None;

        while remaining > 0 {
            if slice_idx > last_slice {
                return Err(HyperError::CorruptedArchive(format!(
                    "Inno Setup chunk runs past declared last slice {last_slice} (needed {} more bytes)",
                    remaining
                )));
            }
            let info = self.get(slice_idx).ok_or_else(|| {
                HyperError::MissingVolume(format!(
                    "Missing Inno Setup external slice #{slice_idx} beside '{}'",
                    self.report.installer.display()
                ))
            })?;
            if !info.valid {
                return Err(HyperError::CorruptedArchive(format!(
                    "Inno Setup slice '{}' is corrupt: {}",
                    info.path.display(),
                    info.error.as_deref().unwrap_or("integrity check failed")
                )));
            }
            // Every slice after the first is entered just past its own header.
            if slice_idx != first_slice && pos < info.header_len {
                pos = info.header_len;
            }
            if pos < info.header_len {
                return Err(HyperError::CorruptedArchive(format!(
                    "Inno Setup chunk offset {pos} falls inside slice header ({} bytes) of '{}'",
                    info.header_len,
                    info.path.display()
                )));
            }
            if pos >= info.declared_size {
                // Chunk begins exactly at the end of a slice and continues in the next one.
                let next = slice_idx.checked_add(1).ok_or_else(|| {
                    HyperError::CorruptedArchive("Inno Setup slice index overflow".into())
                })?;
                slice_idx = next;
                pos = 0;
                opened = None;
                continue;
            }
            let available = info.declared_size - pos;
            let take = remaining.min(available);

            if !opened.as_ref().is_some_and(|(idx, _)| *idx == slice_idx) {
                let mut f = File::open(&info.path).map_err(|e| {
                    HyperError::MissingVolume(format!(
                        "Unable to open Inno Setup slice '{}': {e}",
                        info.path.display()
                    ))
                })?;
                f.seek(SeekFrom::Start(pos))?;
                opened = Some((slice_idx, f));
            }

            let expected_pos = pos;
            let (_, file) = opened.as_mut().expect("slice just opened");
            let mut left = take;
            let mut buf = vec![0u8; 1024 * 1024];
            while left > 0 {
                let want = left.min(buf.len() as u64) as usize;
                let n = file.read(&mut buf[..want])?;
                if n == 0 {
                    return Err(HyperError::CorruptedArchive(format!(
                        "Inno Setup slice '{}' truncated while reading at offset {expected_pos}",
                        info.path.display()
                    )));
                }
                out.extend_from_slice(&buf[..n]);
                left -= n as u64;
            }
            remaining -= take;
            pos += take;
            // Continue in the next slice if this one is exhausted.
            if pos >= info.declared_size && remaining > 0 {
                let next = slice_idx.checked_add(1).ok_or_else(|| {
                    HyperError::CorruptedArchive("Inno Setup slice index overflow".into())
                })?;
                slice_idx = next;
                pos = 0;
                opened = None;
            }
        }
        Ok(out)
    }
}

fn slice_magic_and_size(slice: &[u8]) -> Option<(u64, u64)> {
    if slice.len() < 12 {
        return None;
    }
    let magic = &slice[..8];
    if magic == SLICE_MAGICS_A16 || magic == SLICE_MAGICS_A32 {
        let declared = u32::from_le_bytes(slice[8..12].try_into().ok()?) as u64;
        Some((12, declared))
    } else if magic == SLICE_MAGIC_B32 {
        if slice.len() < 16 {
            return None;
        }
        let declared = u64::from_le_bytes(slice[8..16].try_into().ok()?);
        Some((16, declared))
    } else {
        None
    }
}

fn expected_slice_name(base: &str, index: u32, slices_per_disk: u32) -> String {
    let spd = slices_per_disk.max(1);
    if spd == 1 {
        format!("{base}-{}.bin", index + 1)
    } else {
        let disk = index / spd + 1;
        let letter = (b'a' + (index % spd) as u8) as char;
        format!("{base}-{disk}{letter}.bin")
    }
}

fn candidate_bases(installer_path: &Path, header_base: Option<&str>) -> Vec<String> {
    let mut bases = Vec::new();
    if let Some(stem) = installer_path.file_stem().and_then(|s| s.to_str()) {
        if !stem.is_empty() {
            bases.push(stem.to_string());
        }
    }
    if let Some(raw) = header_base {
        let clean: String = raw
            .trim()
            .chars()
            .map(|c| {
                if c == '/' || c == '\\' || c == ':' {
                    '_'
                } else {
                    c
                }
            })
            .collect();
        let clean = clean.trim_end_matches(".exe").trim_end_matches(".EXE");
        if !clean.is_empty() && !bases.iter().any(|b| b.eq_ignore_ascii_case(clean)) {
            bases.push(clean.to_string());
        }
    }
    bases
}

fn parse_slice_number(middle: &str, slices_per_disk: u32) -> Option<u32> {
    if middle.is_empty() {
        return None;
    }
    if middle.bytes().all(|b| b.is_ascii_digit()) {
        let n = middle.parse::<u32>().ok()?;
        if n == 0 {
            return None;
        }
        return n.checked_sub(1);
    }
    let spd = slices_per_disk.max(1);
    if spd > 1 {
        let last = middle.as_bytes().last().copied()?;
        if last.is_ascii_lowercase() {
            let disk_part = &middle[..middle.len() - 1];
            if !disk_part.is_empty() && disk_part.bytes().all(|b| b.is_ascii_digit()) {
                let disk = disk_part.parse::<u32>().ok()?;
                let letter = (last - b'a') as u32;
                if disk >= 1 && letter < spd {
                    return Some((disk - 1) * spd + letter);
                }
            }
        }
    }
    None
}

fn scan_slices(
    installer_path: &Path,
    header_base: Option<&str>,
    slices_per_disk: u32,
) -> (Vec<InnoSliceInfo>, Vec<String>) {
    let dir = installer_path.parent().unwrap_or_else(|| Path::new("."));
    let bases = candidate_bases(installer_path, header_base);
    let mut warnings = Vec::new();
    let mut chosen: HashMap<u32, (usize, PathBuf)> = HashMap::new();

    let Ok(read_dir) = std::fs::read_dir(dir) else {
        return (
            Vec::new(),
            vec!["Unable to read installer directory for .bin slices".into()],
        );
    };
    for entry in read_dir.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        let lower = name.to_ascii_lowercase();
        if !lower.ends_with(".bin") {
            continue;
        }
        for (priority, base) in bases.iter().enumerate() {
            let prefix = format!("{}-", base.to_ascii_lowercase());
            if !lower.starts_with(&prefix) {
                continue;
            }
            let middle = &lower[prefix.len()..lower.len() - 4];
            if let Some(index) = parse_slice_number(middle, slices_per_disk) {
                match chosen.get(&index) {
                    Some((existing_prio, existing_path)) if *existing_prio <= priority => {
                        if !existing_path
                            .as_os_str()
                            .eq_ignore_ascii_case(path.as_os_str())
                        {
                            warnings.push(format!(
                                "Duplicate Inno Setup slice #{index} ignored: {} (using {})",
                                path.display(),
                                existing_path.display()
                            ));
                        }
                    }
                    _ => {
                        chosen.insert(index, (priority, path));
                    }
                }
                break;
            }
        }
    }

    let mut indices: Vec<u32> = chosen.keys().copied().collect();
    indices.sort_unstable();
    let mut slices = Vec::with_capacity(indices.len());
    for index in indices {
        let path = chosen.remove(&index).expect("index came from map").1;
        let actual_size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        let mut header = [0u8; 16];
        let mut nread = 0usize;
        if let Ok(mut f) = File::open(&path) {
            nread = f.read(&mut header).unwrap_or(0);
        }
        let parsed = slice_magic_and_size(&header[..nread]);
        let info = match parsed {
            None => InnoSliceInfo {
                index,
                path: path.clone(),
                header_len: 0,
                declared_size: 0,
                actual_size,
                valid: false,
                error: Some(if nread < 8 {
                    format!("slice header truncated ({nread} bytes)")
                } else {
                    "unrecognized slice magic (expected idska16/idska32/idskb32)".to_string()
                }),
            },
            Some((header_len, declared_size)) => {
                let mut error = None;
                if declared_size < header_len {
                    error = Some(format!(
                        "declared size {declared_size} is smaller than {header_len}-byte header"
                    ));
                } else if declared_size != actual_size {
                    error = Some(format!(
                        "slice header declares {declared_size} bytes but file is {actual_size} bytes"
                    ));
                }
                InnoSliceInfo {
                    index,
                    path,
                    header_len,
                    declared_size,
                    actual_size,
                    valid: error.is_none(),
                    error,
                }
            }
        };
        slices.push(info);
    }
    (slices, warnings)
}

/// Discovers, sorts and validates slices for an already-parsed installer.
pub(crate) fn validate_inno_slices(
    inno: &Inno<BufReader<File>>,
    installer_path: &Path,
) -> HyperResult<ValidatedSlices> {
    let header = inno.header();
    let base = header.base_filename();
    let spd = header.slices_per_disk();
    let max_referenced = inno
        .file_locations()
        .iter()
        .map(|loc| loc.chunk().last_slice())
        .max();
    let (slices, mut warnings) = scan_slices(installer_path, base, spd);

    let expected_last = max_referenced.or_else(|| slices.iter().map(|s| s.index).max());
    let mut by_index = HashMap::new();
    let mut corrupt = Vec::new();
    for s in slices {
        if s.valid {
            by_index.insert(s.index, s.clone());
        } else {
            corrupt.push(s.clone());
        }
    }
    let mut missing = Vec::new();
    let mut missing_names = Vec::new();
    if let Some(last) = expected_last {
        let base_for_names = candidate_bases(installer_path, base)
            .into_iter()
            .next()
            .unwrap_or_else(|| "setup".to_string());
        let mut i = 0u32;
        while i <= last {
            if !by_index.contains_key(&i) {
                // Only treat absent indices as missing if they are not already reported corrupt.
                if !corrupt.iter().any(|c| c.index == i) {
                    missing.push(i);
                    missing_names.push(expected_slice_name(&base_for_names, i, spd));
                }
            }
            if i == u32::MAX {
                break;
            }
            i += 1;
        }
    }
    let total_payload_bytes = by_index
        .values()
        .map(|s| s.declared_size.saturating_sub(s.header_len))
        .sum();
    if corrupt.is_empty() && missing.is_empty() && by_index.is_empty() {
        // Keep warning informative when caller asked for external data but nothing was found.
        warnings.push(format!(
            "No Inno Setup .bin slices found beside '{}'",
            installer_path.display()
        ));
    }
    let report = InnoSliceReport {
        installer: installer_path.to_path_buf(),
        expected_last_index: expected_last,
        slices: {
            let mut all: Vec<InnoSliceInfo> = by_index.values().cloned().collect();
            all.extend(corrupt.iter().cloned());
            all.sort_by_key(|s| s.index);
            all
        },
        corrupt,
        missing,
        missing_names,
        total_payload_bytes,
        warnings,
    };
    if let Some(err) = report.to_error() {
        return Err(err);
    }
    Ok(ValidatedSlices { by_index, report })
}

/// Public inspection API: report slice discovery/integrity without extracting the installer.
pub fn inspect_inno_slices(installer_path: &Path) -> HyperResult<InnoSliceReport> {
    let mut header_base = None;
    let mut spd = 1u32;
    let mut max_referenced = None;
    if let Ok(inno) = Inno::open(installer_path) {
        header_base = inno.header().base_filename().map(str::to_string);
        spd = inno.header().slices_per_disk();
        max_referenced = inno
            .file_locations()
            .iter()
            .map(|loc| loc.chunk().last_slice())
            .max();
    }
    let (slices, mut warnings) = scan_slices(installer_path, header_base.as_deref(), spd);
    let expected_last = max_referenced.or_else(|| slices.iter().map(|s| s.index).max());
    let mut by_index = HashMap::new();
    let mut corrupt = Vec::new();
    for s in slices {
        if s.valid {
            by_index.insert(s.index, s);
        } else {
            corrupt.push(s);
        }
    }
    let mut missing = Vec::new();
    let mut missing_names = Vec::new();
    if let Some(last) = expected_last {
        let base_for_names = candidate_bases(installer_path, header_base.as_deref())
            .into_iter()
            .next()
            .unwrap_or_else(|| "setup".to_string());
        for i in 0..=last {
            if !by_index.contains_key(&i) && !corrupt.iter().any(|c| c.index == i) {
                missing.push(i);
                missing_names.push(expected_slice_name(&base_for_names, i, spd));
            }
        }
    }
    let total_payload_bytes = by_index
        .values()
        .map(|s| s.declared_size.saturating_sub(s.header_len))
        .sum();
    if by_index.is_empty() && corrupt.is_empty() && missing.is_empty() {
        warnings.push(format!(
            "No Inno Setup .bin slices found beside '{}'",
            installer_path.display()
        ));
    }
    let mut all: Vec<InnoSliceInfo> = by_index.into_values().collect();
    all.extend(corrupt.iter().cloned());
    all.sort_by_key(|s| s.index);
    Ok(InnoSliceReport {
        installer: installer_path.to_path_buf(),
        expected_last_index: expected_last,
        slices: all,
        corrupt,
        missing,
        missing_names,
        total_payload_bytes,
        warnings,
    })
}

fn write_merged_slices(slices: &ValidatedSlices, output_path: &Path) -> HyperResult<u64> {
    if let Some(parent) = output_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let mut out = BufWriter::new(File::create(output_path)?);
    let mut total = 0u64;
    let mut infos: Vec<&InnoSliceInfo> = slices.by_index.values().collect();
    infos.sort_by_key(|s| s.index);
    for info in infos {
        let payload_len = info.declared_size.saturating_sub(info.header_len);
        let mut src = BufReader::new(File::open(&info.path)?);
        src.seek(SeekFrom::Start(info.header_len))?;
        let copied = std::io::copy(&mut src.take(payload_len), &mut out)?;
        if copied != payload_len {
            let _ = std::fs::remove_file(output_path);
            return Err(HyperError::CorruptedArchive(format!(
                "Inno Setup slice '{}' changed while merging: expected {payload_len} payload bytes, read {copied}",
                info.path.display()
            )));
        }
        total += copied;
    }
    out.flush()?;
    Ok(total)
}

/// Merges all external `.bin` slices beside `installer_path` into one contiguous
/// payload stream at `output_path` (slice headers stripped), validating integrity first.
pub fn merge_inno_slices(
    installer_path: &Path,
    output_path: &Path,
) -> HyperResult<InnoSliceMergeReport> {
    let inno = Inno::open(installer_path).map_err(|e| {
        HyperError::UnsupportedFormat(format!(
            "Not a readable Inno Setup installer '{}': {e}",
            installer_path.display()
        ))
    })?;
    let validated = validate_inno_slices(&inno, installer_path)?;
    let payload_bytes = write_merged_slices(&validated, output_path)?;
    Ok(InnoSliceMergeReport {
        output_path: output_path.to_path_buf(),
        slice_count: validated.by_index.len(),
        payload_bytes,
        slice_report: validated.report,
    })
}
