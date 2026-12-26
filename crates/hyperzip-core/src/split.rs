//! Split Volume Compression (`.001`, `.002`, ...) and Zero-Temp-File Multi-Volume Reader (PRD Section 4.3.2).

use crate::error::{HyperError, HyperResult};
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

/// Preset volume sizes (PRD Section 4.3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum VolumePreset {
    Mb100,
    Mb500,
    Gb2,
    Gb4,
    /// FAT32 max single file size (4 GiB - 1 MiB safety margin).
    Fat32,
    Custom(u64),
}

impl VolumePreset {
    pub fn bytes(&self) -> u64 {
        match self {
            Self::Mb100 => 100 * 1024 * 1024,
            Self::Mb500 => 500 * 1024 * 1024,
            Self::Gb2 => 2 * 1024 * 1024 * 1024,
            Self::Gb4 => 4 * 1024 * 1024 * 1024,
            Self::Fat32 => 4095 * 1024 * 1024,
            Self::Custom(b) => *b,
        }
    }

    pub fn parse_size_str(s: &str) -> HyperResult<u64> {
        let lower = s.trim().to_ascii_lowercase();
        if lower == "fat32" {
            return Ok(Self::Fat32.bytes());
        }
        let (num_part, mult) =
            if let Some(n) = lower.strip_suffix("gb").or_else(|| lower.strip_suffix('g')) {
                (n, 1024u64 * 1024 * 1024)
            } else if let Some(n) = lower.strip_suffix("mb").or_else(|| lower.strip_suffix('m')) {
                (n, 1024u64 * 1024)
            } else if let Some(n) = lower.strip_suffix("kb").or_else(|| lower.strip_suffix('k')) {
                (n, 1024u64)
            } else if let Some(n) = lower.strip_suffix('b') {
                (n, 1u64)
            } else {
                (lower.as_str(), 1u64)
            };
        let val: u64 = num_part.trim().parse().map_err(|_| {
            HyperError::InvalidArgument(format!("Invalid volume size specification: '{s}'"))
        })?;
        if val == 0 {
            return Err(HyperError::InvalidArgument(
                "Volume size must be greater than zero".into(),
            ));
        }
        Ok(val.saturating_mul(mult))
    }
}

/// Split an archive file into numbered volumes (`archive.7z.001`, `archive.7z.002`, ...)
/// using NTFS preallocation for optimal sequential NVMe throughput.
pub fn split_file(
    source: &Path,
    volume_size: u64,
    remove_source: bool,
) -> HyperResult<Vec<PathBuf>> {
    if volume_size == 0 {
        return Err(HyperError::InvalidArgument(
            "Volume size must be > 0".into(),
        ));
    }

    let mut src = hyperzip_win::fs_io::open_sequential_read(source)?;
    let total_size = src.metadata()?.len();
    let mut volumes = Vec::new();
    let mut buf = vec![0u8; 1024 * 1024]; // 1 MiB bounded I/O buffer
    let mut remaining_total = total_size;
    let mut part_idx = 1usize;

    while remaining_total > 0 || part_idx == 1 {
        let part_len = remaining_total.min(volume_size);
        let mut vol_os = source.as_os_str().to_os_string();
        vol_os.push(format!(".{part_idx:03}"));
        let vol_path = PathBuf::from(vol_os);

        let mut dst = hyperzip_win::fs_io::create_preallocated_file(&vol_path, part_len)?;
        let mut left_in_part = part_len;
        while left_in_part > 0 {
            let chunk = (left_in_part as usize).min(buf.len());
            let n = src.read(&mut buf[..chunk])?;
            if n == 0 {
                break;
            }
            dst.write_all(&buf[..n])?;
            left_in_part -= n as u64;
            remaining_total -= n as u64;
        }
        dst.flush()?;
        volumes.push(vol_path);
        part_idx += 1;
        if remaining_total == 0 {
            break;
        }
    }

    drop(src);
    if remove_source {
        let _ = std::fs::remove_file(source);
    }

    Ok(volumes)
}

/// Matched split-volume naming scheme for a path.
#[allow(dead_code)]
#[derive(Debug, Clone)]
enum SplitPattern {
    /// `<base>.001`, `<base>.002`, ...
    Numeric {
        base: String,
        pad: usize,
        current: usize,
    },
    /// `<base>.part1.rar` / `<base>.part01.rar` / ...
    RarPart {
        base: String,
        pad: usize,
        current: usize,
    },
    /// Legacy RAR `<base>.rar`, `<base>.r00`, `<base>.r01`, ...
    RarLegacy {
        base: String,
        current: Option<usize>,
    },
    /// Legacy split ZIP `<base>.z01`, `<base>.z02`, ..., `<base>.zip` (final part).
    ZipSpanned {
        base: String,
        current: Option<usize>,
    },
}

fn parse_split_pattern(path: &Path) -> Option<SplitPattern> {
    let name = path.file_name()?.to_str()?;
    let lower = name.to_ascii_lowercase();

    // 1. `<base>.001` .. `<base>.9999`
    if let Some(dot) = name.rfind('.') {
        let suffix = &name[dot + 1..];
        if suffix.len() >= 3 && suffix.len() <= 4 && suffix.chars().all(|c| c.is_ascii_digit()) {
            let current = suffix.parse::<usize>().ok()?;
            if current >= 1 {
                return Some(SplitPattern::Numeric {
                    base: name[..dot].to_string(),
                    pad: suffix.len(),
                    current,
                });
            }
        }
    }

    // 2. RAR5 `<base>.part1.rar` / `<base>.part01.rar` / ...
    if lower.ends_with(".rar") {
        let without_rar = &name[..name.len() - 4];
        if let Some(dot) = without_rar.rfind('.') {
            let tag = &without_rar[dot + 1..];
            let tag_lower = tag.to_ascii_lowercase();
            if let Some(digits) = tag_lower.strip_prefix("part") {
                if !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit()) {
                    if let Ok(current) = digits.parse::<usize>() {
                        if current >= 1 {
                            return Some(SplitPattern::RarPart {
                                base: without_rar[..dot].to_string(),
                                pad: digits.len(),
                                current,
                            });
                        }
                    }
                }
            }
        }
        // legacy `<base>.rar`
        return Some(SplitPattern::RarLegacy {
            base: name[..name.len() - 4].to_string(),
            current: None,
        });
    }

    // 3. Legacy RAR `<base>.r00`, `<base>.r01`, ...
    if let Some(dot) = lower.rfind('.') {
        let ext = &lower[dot + 1..];
        if ext.len() == 3 && ext.starts_with('r') && ext[1..].chars().all(|c| c.is_ascii_digit()) {
            return Some(SplitPattern::RarLegacy {
                base: name[..dot].to_string(),
                current: ext[1..].parse::<usize>().ok(),
            });
        }
    }

    // 4. Split ZIP `<base>.z01`, `<base>.z02`, ...
    if let Some(dot) = lower.rfind('.') {
        let ext = &lower[dot + 1..];
        if ext.len() == 3 && ext.starts_with('z') && ext[1..].chars().all(|c| c.is_ascii_digit()) {
            return Some(SplitPattern::ZipSpanned {
                base: name[..dot].to_string(),
                current: ext[1..].parse::<usize>().ok(),
            });
        }
        if lower == "zip" || ext.is_empty() {
            // handled below for `.zip` when sibling `.z01` exists
        }
    }
    if lower.ends_with(".zip") {
        return Some(SplitPattern::ZipSpanned {
            base: name[..name.len() - 4].to_string(),
            current: None,
        });
    }

    None
}

fn collect_present_indices(parent: &Path, prefix: &str, digits: usize, min: usize) -> Vec<usize> {
    let mut out = Vec::new();
    let prefix_lower = prefix.to_ascii_lowercase();
    if let Ok(rd) = std::fs::read_dir(parent) {
        for entry in rd.flatten() {
            let fname = entry.file_name().to_string_lossy().to_ascii_lowercase();
            if let Some(rest) = fname.strip_prefix(&prefix_lower) {
                if rest.len() == digits && rest.chars().all(|c| c.is_ascii_digit()) {
                    if let Ok(n) = rest.parse::<usize>() {
                        if n >= min {
                            out.push(n);
                        }
                    }
                }
            }
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

fn zero_padded(prefix: &str, idx: usize, pad: usize, suffix: &str) -> String {
    format!("{prefix}{idx:0pad$}{suffix}")
}

fn missing_volume_io(
    missing: &Path,
    expected_part: usize,
    max_part: usize,
    origin: &Path,
) -> io::Error {
    io::Error::new(
        io::ErrorKind::NotFound,
        format!(
            "missing split volume '{}' (expected part {expected_part}/{max_part} of {})",
            missing.display(),
            origin.display()
        ),
    )
}

fn missing_volume_io_plain(missing: &Path, origin: &Path) -> io::Error {
    io::Error::new(
        io::ErrorKind::NotFound,
        format!(
            "missing split volume '{}' (part of {})",
            missing.display(),
            origin.display()
        ),
    )
}

/// Discover all contiguous volumes belonging to `first_volume`:
/// - Numeric split sets: `foo.zip.001`, `foo.zip.002`, ...
/// - RAR5 modern sets: `foo.part1.rar`, `foo.part2.rar`, ... (or zero-padded `part01.rar`, `part001.rar`)
/// - RAR legacy sets: `foo.rar`, `foo.r00`, `foo.r01`, ...
/// - ZIP spanned sets: `foo.z01`, `foo.z02`, ..., `foo.zip`
pub fn discover_volumes(path: &Path) -> Vec<PathBuf> {
    let Some(pattern) = parse_split_pattern(path) else {
        return vec![path.to_path_buf()];
    };
    let parent = path.parent().unwrap_or_else(|| Path::new("."));

    match pattern {
        SplitPattern::Numeric { base, pad, .. } => {
            let mut list = Vec::new();
            for i in 1..=9999 {
                let candidate = parent.join(zero_padded(&format!("{base}."), i, pad, ""));
                if candidate.exists() {
                    list.push(candidate);
                } else {
                    break;
                }
            }
            if list.is_empty() {
                vec![path.to_path_buf()]
            } else {
                list
            }
        }
        SplitPattern::RarPart { base, pad, .. } => {
            let mut list = Vec::new();
            for i in 1..=9999 {
                let candidate = parent.join(format!(
                    "{}.rar",
                    zero_padded(&format!("{base}.part"), i, pad, "")
                ));
                if candidate.exists() {
                    list.push(candidate);
                } else {
                    break;
                }
            }
            if list.is_empty() {
                vec![path.to_path_buf()]
            } else {
                list
            }
        }
        SplitPattern::RarLegacy { base, .. } => {
            let first = parent.join(format!("{base}.rar"));
            let has_r00 = parent.join(format!("{base}.r00")).exists();
            if !has_r00
                && first.exists()
                && matches!(
                    parse_split_pattern(path),
                    Some(SplitPattern::RarLegacy { current: None, .. })
                )
            {
                return vec![path.to_path_buf()];
            }
            let mut list = Vec::new();
            if first.exists() {
                list.push(first);
            }
            for i in 0..=99 {
                let candidate = parent.join(format!("{base}.r{i:02}"));
                if candidate.exists() {
                    list.push(candidate);
                } else {
                    break;
                }
            }
            if list.is_empty() {
                vec![path.to_path_buf()]
            } else {
                list
            }
        }
        SplitPattern::ZipSpanned { base, .. } => {
            let mut zvols = Vec::new();
            for i in 1..=99 {
                let candidate = parent.join(format!("{base}.z{i:02}"));
                if candidate.exists() {
                    zvols.push(candidate);
                } else {
                    break;
                }
            }
            if zvols.is_empty() {
                return vec![path.to_path_buf()];
            }
            let final_zip = parent.join(format!("{base}.zip"));
            zvols.push(final_zip);
            zvols
        }
    }
}

/// Recombine numbered volumes back into a single file.
pub fn join_volumes(first_volume: &Path, output: &Path) -> HyperResult<u64> {
    let vols = discover_volumes(first_volume);
    if vols.is_empty() {
        return Err(HyperError::InvalidArgument("No volumes found".into()));
    }
    let total_size: u64 = vols
        .iter()
        .map(|p| std::fs::metadata(p).map(|m| m.len()).unwrap_or(0))
        .sum();
    let mut dst = hyperzip_win::fs_io::create_preallocated_file(output, total_size)?;
    let mut buf = vec![0u8; 1024 * 1024];
    let mut written = 0u64;

    for vol in &vols {
        let mut src = hyperzip_win::fs_io::open_sequential_read(vol)?;
        loop {
            let n = src.read(&mut buf)?;
            if n == 0 {
                break;
            }
            dst.write_all(&buf[..n])?;
            written += n as u64;
        }
    }
    dst.flush()?;
    Ok(written)
}

/// Virtual `Read + Seek` stream over a sequence of split volume files (`.001`, `.002`, ...)
/// with zero temporary file concatenation on disk.
pub struct MultiVolumeReader {
    volumes: Vec<VolumeSegment>,
    total_len: u64,
    pos: u64,
    current_idx: usize,
    current_file: Option<File>,
}

struct VolumeSegment {
    path: PathBuf,
    start_offset: u64,
    len: u64,
}

/// Discover all contiguous volumes belonging to `first_volume`, returning an
/// error naming the exact missing file (inside single quotes) when a numbering
/// gap is detected:
/// - `<base>.001` .. `<base>.NNN`
/// - RAR5 `<base>.part1.rar` / `<base>.part01.rar`
/// - Legacy RAR `<base>.rar`, `<base>.r00`, `<base>.r01`, ...
/// - Spanned ZIP `<base>.z01`, `<base>.z02`, ..., `<base>.zip`
pub fn discover_volumes_checked(path: &Path) -> io::Result<Vec<PathBuf>> {
    let Some(pattern) = parse_split_pattern(path) else {
        return Ok(vec![path.to_path_buf()]);
    };
    let parent = path.parent().unwrap_or_else(|| Path::new("."));

    match pattern {
        SplitPattern::Numeric { base, pad, .. } => {
            let present = collect_present_indices(parent, &format!("{base}."), pad, 1);
            let Some(&max_idx) = present.iter().max() else {
                return Ok(vec![path.to_path_buf()]);
            };
            let mut list = Vec::with_capacity(max_idx);
            for i in 1..=max_idx {
                let candidate = parent.join(zero_padded(&format!("{base}."), i, pad, ""));
                if candidate.exists() {
                    list.push(candidate);
                } else {
                    return Err(missing_volume_io(&candidate, i, max_idx, path));
                }
            }
            Ok(list)
        }
        SplitPattern::RarPart { base, pad, .. } => {
            let prefix = format!("{base}.part");
            let mut present: Vec<usize> = Vec::new();
            if let Ok(rd) = std::fs::read_dir(parent) {
                let prefix_lower = prefix.to_ascii_lowercase();
                for entry in rd.flatten() {
                    let fname_lower = entry.file_name().to_string_lossy().to_ascii_lowercase();
                    if let Some(rest) = fname_lower
                        .strip_prefix(&prefix_lower)
                        .and_then(|s| s.strip_suffix(".rar"))
                    {
                        if rest.len() == pad && rest.chars().all(|c| c.is_ascii_digit()) {
                            if let Ok(n) = rest.parse::<usize>() {
                                if n >= 1 {
                                    present.push(n);
                                }
                            }
                        }
                    }
                }
            }
            let Some(&max_idx) = present.iter().max() else {
                return Ok(vec![path.to_path_buf()]);
            };
            let mut list = Vec::with_capacity(max_idx);
            for i in 1..=max_idx {
                let candidate = parent.join(format!("{}.rar", zero_padded(&prefix, i, pad, "")));
                if candidate.exists() {
                    list.push(candidate);
                } else {
                    return Err(missing_volume_io(&candidate, i, max_idx, path));
                }
            }
            Ok(list)
        }
        SplitPattern::RarLegacy { base, current } => {
            let first = parent.join(format!("{base}.rar"));
            let r_present = collect_present_indices(parent, &format!("{base}.r"), 2, 0);
            if r_present.is_empty() && current.is_none() {
                // Plain single-file RAR (no legacy companions).
                return Ok(vec![path.to_path_buf()]);
            }
            if !first.exists() {
                return Err(missing_volume_io_plain(&first, path));
            }
            let mut list = vec![first];
            if let Some(&max_idx) = r_present.iter().max() {
                for i in 0..=max_idx {
                    let candidate = parent.join(format!("{base}.r{i:02}"));
                    if candidate.exists() {
                        list.push(candidate);
                    } else {
                        return Err(missing_volume_io(&candidate, i + 1, max_idx + 1, path));
                    }
                }
            }
            Ok(list)
        }
        SplitPattern::ZipSpanned { base, .. } => {
            let z_present = collect_present_indices(parent, &format!("{base}.z"), 2, 1);
            if z_present.is_empty() {
                return Ok(vec![path.to_path_buf()]);
            }
            let final_zip = parent.join(format!("{base}.zip"));
            let max_idx = *z_present.iter().max().unwrap();
            let mut list = Vec::with_capacity(max_idx + 1);
            for i in 1..=max_idx {
                let candidate = parent.join(format!("{base}.z{i:02}"));
                if candidate.exists() {
                    list.push(candidate);
                } else {
                    return Err(missing_volume_io(&candidate, i, max_idx, path));
                }
            }
            if !final_zip.exists() {
                return Err(missing_volume_io_plain(&final_zip, path));
            }
            list.push(final_zip);
            Ok(list)
        }
    }
}

/// Best-effort candidate path for the next (potentially missing) volume in the
/// same split set as `path`. Used to turn generic "could not open next volume"
/// backend errors into a concrete missing filename.
pub fn next_split_volume_candidate(path: &Path) -> Option<PathBuf> {
    let pattern = parse_split_pattern(path)?;
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    match pattern {
        SplitPattern::Numeric { base, pad, .. } => {
            let present = collect_present_indices(parent, &format!("{base}."), pad, 1);
            let next = present.iter().max().copied().unwrap_or(1) + 1;
            Some(parent.join(zero_padded(&format!("{base}."), next, pad, "")))
        }
        SplitPattern::RarPart { base, pad, .. } => {
            let prefix = format!("{base}.part");
            let mut present: Vec<usize> = Vec::new();
            if let Ok(rd) = std::fs::read_dir(parent) {
                let prefix_lower = prefix.to_ascii_lowercase();
                for entry in rd.flatten() {
                    let fname_lower = entry.file_name().to_string_lossy().to_ascii_lowercase();
                    if let Some(rest) = fname_lower
                        .strip_prefix(&prefix_lower)
                        .and_then(|s| s.strip_suffix(".rar"))
                    {
                        if rest.len() == pad && rest.chars().all(|c| c.is_ascii_digit()) {
                            if let Ok(n) = rest.parse::<usize>() {
                                if n >= 1 {
                                    present.push(n);
                                }
                            }
                        }
                    }
                }
            }
            let next = present.iter().max().copied().unwrap_or(1) + 1;
            Some(parent.join(format!("{}.rar", zero_padded(&prefix, next, pad, ""))))
        }
        SplitPattern::RarLegacy { base, current } => {
            let present = collect_present_indices(parent, &format!("{base}.r"), 2, 0);
            let next = present
                .iter()
                .max()
                .copied()
                .map(|m| m + 1)
                .or_else(|| current.map(|c| c + 1))
                .unwrap_or(0);
            Some(parent.join(format!("{base}.r{next:02}")))
        }
        SplitPattern::ZipSpanned { base, .. } => {
            let present = collect_present_indices(parent, &format!("{base}.z"), 2, 1);
            if let Some(&max_idx) = present.iter().max() {
                Some(parent.join(format!("{base}.z{:02}", max_idx + 1)))
            } else {
                Some(parent.join(format!("{base}.zip")))
            }
        }
    }
}

/// Delete an archive together with every split volume belonging to its set.
///
/// Returns the number of files actually removed. Missing files are ignored;
/// the first real removal error (e.g. access denied / file in use) is returned.
pub fn delete_archive_and_volumes(path: &Path) -> io::Result<usize> {
    let volumes = discover_volumes(path);
    let mut removed = 0usize;
    let mut first_err: Option<io::Error> = None;
    for vol in &volumes {
        match std::fs::remove_file(vol) {
            Ok(()) => removed += 1,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => {
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }
    }
    if let Some(err) = first_err {
        return Err(err);
    }
    if removed == 0 {
        // Path did not exist in any discovered set; surface a normal NotFound.
        return std::fs::remove_file(path).map(|_| 1usize);
    }
    Ok(removed)
}

impl MultiVolumeReader {
    pub fn open(first_or_any_volume: &Path) -> io::Result<Self> {
        let paths = discover_volumes_checked(first_or_any_volume)?;
        let is_multi_volume = paths.len() > 1;
        let mut volumes = Vec::with_capacity(paths.len());
        let mut offset = 0u64;
        for p in &paths {
            let len = match std::fs::metadata(p) {
                Ok(m) => m.len(),
                Err(e) if !is_multi_volume => {
                    return Err(e);
                }
                Err(e) => {
                    return Err(io::Error::new(
                        e.kind(),
                        format!(
                            "missing split volume '{}' (expected next part of {first_or_any_volume:?})",
                            p.display()
                        ),
                    ));
                }
            };
            volumes.push(VolumeSegment {
                path: p.clone(),
                start_offset: offset,
                len,
            });
            offset += len;
        }
        let first_file = if !volumes.is_empty() {
            Some(hyperzip_win::fs_io::open_sequential_read(&volumes[0].path)?)
        } else {
            None
        };
        Ok(Self {
            volumes,
            total_len: offset,
            pos: 0,
            current_idx: 0,
            current_file: first_file,
        })
    }

    pub fn volume_count(&self) -> usize {
        self.volumes.len()
    }

    pub fn total_len(&self) -> u64 {
        self.total_len
    }

    /// Index (0-based) of the volume file currently serving reads. Useful for
    /// "正在读取第 X/N 卷" progress display. Resolved lazily on first read.
    pub fn current_volume_index(&self) -> usize {
        self.current_idx.min(self.volumes.len().saturating_sub(1))
    }

    /// Snapshot of the discovered volume paths, in order.
    pub fn volume_paths(&self) -> Vec<PathBuf> {
        self.volumes.iter().map(|v| v.path.clone()).collect()
    }

    fn locate_segment(&mut self, global_pos: u64) -> io::Result<Option<(usize, u64)>> {
        if global_pos >= self.total_len {
            return Ok(None);
        }
        let idx = self
            .volumes
            .partition_point(|seg| seg.start_offset + seg.len <= global_pos);
        if idx >= self.volumes.len() {
            return Ok(None);
        }
        let local_offset = global_pos - self.volumes[idx].start_offset;
        if self.current_idx != idx || self.current_file.is_none() {
            self.current_file = Some(hyperzip_win::fs_io::open_sequential_read(
                &self.volumes[idx].path,
            )?);
            self.current_idx = idx;
        }
        if let Some(ref mut f) = self.current_file {
            f.seek(SeekFrom::Start(local_offset))?;
        }
        Ok(Some((idx, local_offset)))
    }
}

impl Read for MultiVolumeReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() || self.pos >= self.total_len {
            return Ok(0);
        }
        let Some((idx, local_offset)) = self.locate_segment(self.pos)? else {
            return Ok(0);
        };
        let remaining_in_seg = (self.volumes[idx].len - local_offset) as usize;
        let to_read = buf.len().min(remaining_in_seg);
        let n = self
            .current_file
            .as_mut()
            .unwrap()
            .read(&mut buf[..to_read])?;
        self.pos += n as u64;
        Ok(n)
    }
}

impl Seek for MultiVolumeReader {
    fn seek(&mut self, style: SeekFrom) -> io::Result<u64> {
        let new_pos: i128 = match style {
            SeekFrom::Start(p) => p as i128,
            SeekFrom::End(delta) => (self.total_len as i128) + (delta as i128),
            SeekFrom::Current(delta) => (self.pos as i128) + (delta as i128),
        };
        if new_pos < 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Cannot seek before start of multi-volume stream",
            ));
        }
        self.pos = new_pos as u64;
        Ok(self.pos)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discover_volumes_checked_detects_missing_gap() {
        let dir = tempfile::tempdir().unwrap();
        let v1 = dir.path().join("archive.7z.001");
        let v3 = dir.path().join("archive.7z.003");
        std::fs::write(&v1, b"part1").unwrap();
        std::fs::write(&v3, b"part3").unwrap();

        let err = discover_volumes_checked(&v1).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("missing split volume"),
            "unexpected err: {msg}"
        );
        assert!(msg.contains("archive.7z.002"), "unexpected err: {msg}");
    }

    #[test]
    fn discover_volumes_checked_accepts_contiguous_set() {
        let dir = tempfile::tempdir().unwrap();
        let v1 = dir.path().join("archive.zip.001");
        let v2 = dir.path().join("archive.zip.002");
        let v3 = dir.path().join("archive.zip.003");
        std::fs::write(&v1, b"1").unwrap();
        std::fs::write(&v2, b"2").unwrap();
        std::fs::write(&v3, b"3").unwrap();

        let list = discover_volumes_checked(&v1).unwrap();
        assert_eq!(list.len(), 3);
    }

    #[test]
    fn discover_volumes_checked_detects_rar_part_gap() {
        let dir = tempfile::tempdir().unwrap();
        let p1 = dir.path().join("data.part1.rar");
        let p3 = dir.path().join("data.part3.rar");
        std::fs::write(&p1, b"1").unwrap();
        std::fs::write(&p3, b"3").unwrap();

        let err = discover_volumes_checked(&p1).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("missing split volume"),
            "unexpected err: {msg}"
        );
        assert!(msg.contains("data.part2.rar"), "unexpected err: {msg}");
    }
}
