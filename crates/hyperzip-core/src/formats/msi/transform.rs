//! MSI patch package (`.msp`) and transform (`.mst`) inspection/application.
//!
//! * Inspecting and unpacking `.msp` payloads is pure Rust (structured storage via `cfb`,
//!   embedded cabinets via `cab`).
//! * Applying `.mst` transforms / `.msp` patch transforms to an MSI database uses the
//!   Windows Installer API (`MsiDatabaseApplyTransformW`) on a temporary copy so the
//!   original `.msi` is never modified.

use crate::error::{HyperError, HyperResult};
use crate::types::{ArchiveEntry, ArchiveFormat, ArchiveInfo, ExtractOptions};
use std::fs::File;
use std::io::{Cursor, Read, Write};
use std::path::{Path, PathBuf};

/// CLSID of a Windows Installer transform (`.mst`).
const MST_CLSID: &str = "000c1082-0000-0000-c000-000000000046";

pub(crate) fn is_msp_path(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case("msp"))
        .unwrap_or(false)
}

pub(crate) fn is_mst_path(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case("mst"))
        .unwrap_or(false)
}

/// A transform substorage embedded in an `.msp` patch package.
#[derive(Debug, Clone)]
pub(super) struct MspTransformInfo {
    /// Storage path relative to the CFB root (without leading slash).
    pub storage: String,
    /// `true` for the patch metadata transform (substorage name starts with `#`).
    pub metadata: bool,
    /// Total uncompressed byte size of the streams inside the substorage.
    pub size: u64,
}

/// Result of inspecting an `.msp` patch package.
#[derive(Debug, Clone, Default)]
#[allow(dead_code)]
pub(super) struct MspInspection {
    pub transforms: Vec<MspTransformInfo>,
    /// Raw CFB stream paths (with leading `/`) that start with the `MSCF` cabinet magic.
    pub cab_streams: Vec<String>,
    /// All non-storage CFB stream paths (with leading `/`).
    pub other_streams: Vec<String>,
}

/// A prepared temporary copy of an MSI database with transforms/patches applied.
pub(super) struct PreparedMsi {
    /// Keeps the temporary directory alive for the duration of the extraction.
    pub tempdir: Option<tempfile::TempDir>,
    pub msi_path: PathBuf,
    pub cab_base_dir: Option<PathBuf>,
    pub warnings: Vec<String>,
}

fn cfb_err(context: &str, e: impl std::fmt::Display) -> HyperError {
    HyperError::CorruptedArchive(format!("{context}: {e}"))
}

/// Decode an MSI-encoded stream leaf name and derive a filesystem-friendly stem.
fn cab_stream_stem(raw_stream_path: &str) -> String {
    let clean = raw_stream_path.trim_start_matches('/');
    let leaf_raw = clean.rsplit('/').next().unwrap_or(clean);
    let decoded = crate::formats::installer::decode_msi_stream_name(leaf_raw);
    let leaf = decoded.rsplit('/').next().unwrap_or(&decoded);
    Path::new(leaf)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(leaf)
        .to_string()
}

fn collect_entries(comp: &cfb::CompoundFile<File>) -> Vec<(String, bool, u64)> {
    comp.walk()
        .filter_map(|e| {
            let raw = e.path().to_string_lossy().replace('\\', "/");
            let trimmed = raw.trim_matches('/');
            if trimmed.is_empty() {
                None
            } else {
                Some((trimmed.to_string(), e.is_storage(), e.len()))
            }
        })
        .collect()
}

pub(super) fn inspect_msp(path: &Path) -> HyperResult<MspInspection> {
    let f = File::open(path)?;
    let mut comp =
        cfb::CompoundFile::open(f).map_err(|e| cfb_err("Invalid OLE/MSI patch file", e))?;
    let entries = collect_entries(&comp);

    let mut transforms: Vec<MspTransformInfo> = Vec::new();
    for (rel, is_storage, _) in &entries {
        if !*is_storage || rel.contains('/') {
            continue;
        }
        let prefix = format!("{rel}/");
        let size: u64 = entries
            .iter()
            .filter(|(r, is_dir, _)| !*is_dir && r.starts_with(&prefix))
            .map(|(_, _, len)| *len)
            .sum();
        transforms.push(MspTransformInfo {
            storage: rel.clone(),
            metadata: rel.starts_with('#'),
            size,
        });
    }

    let mut cab_streams = Vec::new();
    let mut other_streams = Vec::new();
    for (rel, is_storage, _) in &entries {
        if *is_storage {
            continue;
        }
        let raw_path = format!("/{rel}");
        let mut is_cab = false;
        if let Ok(mut s) = comp.open_stream(&raw_path) {
            let mut magic = [0u8; 4];
            is_cab = s.read_exact(&mut magic).is_ok() && &magic == b"MSCF";
        }
        if is_cab {
            cab_streams.push(raw_path);
        } else {
            other_streams.push(raw_path);
        }
    }

    Ok(MspInspection {
        transforms,
        cab_streams,
        other_streams,
    })
}

/// Copy the streams of transform substorage `storage` into `out_path` as a
/// standalone `.mst` compound file (with the Windows Installer transform CLSID).
pub(super) fn extract_transform_storage(
    src_path: &Path,
    storage: &str,
    out_path: &Path,
) -> HyperResult<()> {
    let storage = storage.trim_matches('/');
    let f = File::open(src_path)?;
    let mut src =
        cfb::CompoundFile::open(f).map_err(|e| cfb_err("Invalid OLE/MSI patch file", e))?;
    let prefix = format!("/{storage}/");
    let mut entries: Vec<(String, bool)> = Vec::new();
    for e in src.walk() {
        let raw = e.path().to_string_lossy().replace('\\', "/");
        if let Some(rel) = raw.strip_prefix(&prefix) {
            let rel = rel.trim_matches('/');
            if !rel.is_empty() {
                entries.push((rel.to_string(), e.is_storage()));
            }
        }
    }
    if let Some(parent) = out_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let _ = std::fs::remove_file(out_path);
    let mut dest = cfb::create(out_path)?;
    let mut dirs: Vec<String> = entries
        .iter()
        .filter(|(_, is_dir)| *is_dir)
        .map(|(rel, _)| rel.clone())
        .collect();
    dirs.sort_by_key(|d| d.matches('/').count());
    for d in &dirs {
        dest.create_storage_all(format!("/{d}"))?;
    }
    for (rel, is_dir) in &entries {
        if *is_dir {
            continue;
        }
        let src_stream_path = format!("/{storage}/{rel}");
        let mut s = src.open_stream(&src_stream_path).map_err(|e| {
            HyperError::CorruptedArchive(format!("MSI transform stream error: {e}"))
        })?;
        let mut data = Vec::new();
        s.read_to_end(&mut data)?;
        let mut ds = dest
            .create_stream(format!("/{rel}"))
            .map_err(HyperError::Io)?;
        ds.write_all(&data)?;
        ds.flush()?;
    }
    if let Ok(u) = uuid::Uuid::parse_str(MST_CLSID) {
        let _ = dest.set_storage_clsid("/", u);
    }
    dest.flush()?;
    Ok(())
}

/// Build the standalone `.mst` bytes for transform substorage `storage` in memory.
pub(super) fn build_transform_bytes(src_path: &Path, storage: &str) -> HyperResult<Vec<u8>> {
    let storage = storage.trim_matches('/');
    let f = File::open(src_path)?;
    let mut src =
        cfb::CompoundFile::open(f).map_err(|e| cfb_err("Invalid OLE/MSI patch file", e))?;
    let prefix = format!("/{storage}/");
    let mut entries: Vec<(String, bool)> = Vec::new();
    for e in src.walk() {
        let raw = e.path().to_string_lossy().replace('\\', "/");
        if let Some(rel) = raw.strip_prefix(&prefix) {
            let rel = rel.trim_matches('/');
            if !rel.is_empty() {
                entries.push((rel.to_string(), e.is_storage()));
            }
        }
    }
    let mut dest = cfb::CompoundFile::create(Cursor::new(Vec::new())).map_err(HyperError::Io)?;
    let mut dirs: Vec<String> = entries
        .iter()
        .filter(|(_, is_dir)| *is_dir)
        .map(|(rel, _)| rel.clone())
        .collect();
    dirs.sort_by_key(|d| d.matches('/').count());
    for d in &dirs {
        dest.create_storage_all(format!("/{d}"))?;
    }
    for (rel, is_dir) in &entries {
        if *is_dir {
            continue;
        }
        let src_stream_path = format!("/{storage}/{rel}");
        let mut s = src.open_stream(&src_stream_path).map_err(|e| {
            HyperError::CorruptedArchive(format!("MSI transform stream error: {e}"))
        })?;
        let mut data = Vec::new();
        s.read_to_end(&mut data)?;
        let mut ds = dest
            .create_stream(format!("/{rel}"))
            .map_err(HyperError::Io)?;
        ds.write_all(&data)?;
        ds.flush()?;
    }
    if let Ok(u) = uuid::Uuid::parse_str(MST_CLSID) {
        let _ = dest.set_storage_clsid("/", u);
    }
    dest.flush()?;
    let cursor = dest.into_inner();
    Ok(cursor.into_inner())
}

/// Enumerate an `.msp` patch package as archive entries: files inside embedded
/// patch CAB streams under `[MSP-Contents]/<cab_stem>/...` and transform
/// substorages under `[MSP-Transforms]/<storage>.mst`.
pub(crate) fn list_msp(
    path: &Path,
    archive_size: u64,
) -> HyperResult<(ArchiveInfo, Vec<ArchiveEntry>)> {
    let insp = inspect_msp(path)?;
    let mut entries: Vec<ArchiveEntry> = Vec::new();
    let mut total_uncompressed = 0u64;

    let f = File::open(path)?;
    let mut comp =
        cfb::CompoundFile::open(f).map_err(|e| cfb_err("Invalid OLE/MSI patch file", e))?;

    for cab_stream in &insp.cab_streams {
        let mut stream = comp
            .open_stream(cab_stream)
            .map_err(|e| HyperError::CorruptedArchive(format!("MSP stream error: {e}")))?;
        let mut data = Vec::new();
        stream.read_to_end(&mut data)?;
        let stem = cab_stream_stem(cab_stream);
        match cab::Cabinet::new(Cursor::new(&data)) {
            Ok(cabinet) => {
                for fe in cabinet.folder_entries().flat_map(|fl| fl.file_entries()) {
                    let norm = fe.name().replace('\\', "/");
                    let size = fe.uncompressed_size() as u64;
                    total_uncompressed = total_uncompressed.saturating_add(size);
                    entries.push(ArchiveEntry {
                        index: entries.len(),
                        path: format!("[MSP-Contents]/{stem}/{norm}"),
                        raw_name: fe.name().as_bytes().to_vec(),
                        is_dir: false,
                        is_symlink: false,
                        symlink_target: None,
                        size,
                        compressed_size: 0,
                        modified: None,
                        crc32: None,
                        encrypted: false,
                        method: "MSP-CAB-Payload".to_string(),
                        comment: Some(format!(
                            "Patch payload from embedded CAB stream '{}'",
                            cab_stream.trim_start_matches('/')
                        )),
                    });
                }
            }
            Err(_) => {
                let size = data.len() as u64;
                total_uncompressed = total_uncompressed.saturating_add(size);
                entries.push(ArchiveEntry {
                    index: entries.len(),
                    path: format!("[MSP-Contents]/{stem}.cab"),
                    raw_name: format!("{stem}.cab").into_bytes(),
                    is_dir: false,
                    is_symlink: false,
                    symlink_target: None,
                    size,
                    compressed_size: size,
                    modified: None,
                    crc32: None,
                    encrypted: false,
                    method: "MSP-Stream".to_string(),
                    comment: Some(
                        "Embedded patch CAB stream (cabinet parse failed; raw stream exposed)"
                            .to_string(),
                    ),
                });
            }
        }
    }

    for t in &insp.transforms {
        let label = format!("[MSP-Transforms]/{}.mst", t.storage.replace('/', "_"));
        total_uncompressed = total_uncompressed.saturating_add(t.size);
        entries.push(ArchiveEntry {
            index: entries.len(),
            path: label,
            raw_name: t.storage.as_bytes().to_vec(),
            is_dir: false,
            is_symlink: false,
            symlink_target: None,
            size: t.size,
            compressed_size: 0,
            modified: None,
            crc32: None,
            encrypted: false,
            method: "MSP-Transform".to_string(),
            comment: Some(if t.metadata {
                "Patch metadata transform (substorage name starts with '#')".to_string()
            } else {
                "Patch database transform; apply to target MSI via msi_base".to_string()
            }),
        });
    }

    let info = ArchiveInfo {
        path: path.to_path_buf(),
        format: ArchiveFormat::Msi,
        archive_size,
        entry_count: entries.len(),
        total_uncompressed,
        total_compressed: archive_size,
        has_encrypted_entries: false,
        comment: Some(format!(
            "MSI Patch Package (.msp): {} transform(s), {} CAB payload stream(s)",
            insp.transforms.len(),
            insp.cab_streams.len()
        )),
        detected_encoding: "UTF-16 / MSI".to_string(),
        is_split: false,
        volume_count: 1,
        has_recovery_record: crate::par2::has_par2_set(path),
    };
    Ok((info, entries))
}

/// Read a virtual `.msp` entry (`[MSP-Contents]/...` or `[MSP-Transforms]/...`)
/// without going through the MSI table layout.
pub(crate) fn try_read_msp_entry_bytes(
    path: &Path,
    entry_path: &str,
    max_bytes: usize,
) -> HyperResult<Option<Vec<u8>>> {
    let target = entry_path.replace('\\', "/");
    let target = target.trim_matches('/');

    if let Some(rest) = target.strip_prefix("[MSP-Transforms]/") {
        let name = rest.trim_end_matches(".mst");
        let insp = inspect_msp(path)?;
        let Some(t) = insp
            .transforms
            .iter()
            .find(|t| t.storage.replace('/', "_") == name)
        else {
            return Ok(None);
        };
        let mut bytes = build_transform_bytes(path, &t.storage)?;
        bytes.truncate(max_bytes);
        return Ok(Some(bytes));
    }

    let Some(rest) = target.strip_prefix("[MSP-Contents]/") else {
        return Ok(None);
    };
    let (stem, file) = match rest.split_once('/') {
        Some((s, f)) => (s.to_string(), Some(f.to_string())),
        None => (rest.trim_end_matches(".cab").to_string(), None),
    };
    let f = File::open(path)?;
    let mut comp =
        cfb::CompoundFile::open(f).map_err(|e| cfb_err("Invalid OLE/MSI patch file", e))?;
    let streams: Vec<String> = comp
        .walk()
        .filter(|e| !e.is_storage())
        .map(|e| e.path().to_string_lossy().replace('\\', "/"))
        .collect();
    for sp in streams {
        if cab_stream_stem(&sp) != stem {
            continue;
        }
        let mut stream = comp
            .open_stream(&sp)
            .map_err(|e| HyperError::CorruptedArchive(format!("MSP stream error: {e}")))?;
        let mut data = Vec::new();
        stream.read_to_end(&mut data)?;
        let Some(file) = file.as_deref() else {
            data.truncate(max_bytes);
            return Ok(Some(data));
        };
        let mut cabinet = cab::Cabinet::new(Cursor::new(&data))
            .map_err(|e| cfb_err("Invalid CAB stream in MSP", e))?;
        let names: Vec<String> = cabinet
            .folder_entries()
            .flat_map(|fl| {
                fl.file_entries()
                    .map(|fe| fe.name().to_string())
                    .collect::<Vec<_>>()
            })
            .collect();
        let actual = names
            .iter()
            .find(|n| n.as_str() == file || n.replace('\\', "/").eq_ignore_ascii_case(file));
        let Some(actual) = actual else {
            return Ok(None);
        };
        let mut out = Vec::new();
        cabinet
            .read_file(actual)
            .map_err(|e| {
                HyperError::CorruptedArchive(format!("MSP CAB entry '{actual}' error: {e}"))
            })?
            .take(max_bytes as u64)
            .read_to_end(&mut out)?;
        return Ok(Some(out));
    }
    Ok(None)
}

fn copy_and_apply(
    base: &Path,
    transforms: &[PathBuf],
    patch: Option<&Path>,
) -> HyperResult<PreparedMsi> {
    let tempdir = tempfile::tempdir()?;
    let copy = tempdir.path().join("effective.msi");
    std::fs::copy(base, &copy)?;
    let mut warnings = Vec::new();
    apply_transforms_in_place(&copy, transforms, patch, &mut warnings)?;
    Ok(PreparedMsi {
        tempdir: Some(tempdir),
        msi_path: copy,
        cab_base_dir: base.parent().map(Path::to_path_buf),
        warnings,
    })
}

/// Prepare the effective MSI database for extraction.
///
/// * When extracting a standalone `.msp` / `.mst` with `opts.msi_base` set, the patch
///   transforms or transform file are applied to a temporary copy of the base MSI.
/// * When extracting an `.msi` with `opts.msi_patch` / `opts.msi_transforms`, those are
///   applied to a temporary copy before layout reconstruction.
/// * Returns `Ok(None)` when no transformation is requested (the caller keeps using
///   the original path, preserving legacy behavior for standalone `.msp` / `.mst`).
pub(super) fn prepare_msi_for_extract(
    path: &Path,
    opts: &ExtractOptions,
) -> HyperResult<Option<PreparedMsi>> {
    let is_msp = is_msp_path(path);
    let is_mst = is_mst_path(path);
    if is_msp || is_mst {
        let Some(base) = opts.msi_base.as_deref() else {
            return Ok(None);
        };
        if !base.is_file() {
            return Err(HyperError::InvalidArgument(format!(
                "MSI base file not found: {}",
                base.display()
            )));
        }
        let mut transforms: Vec<PathBuf> = opts.msi_transforms.clone();
        if is_mst {
            transforms.push(path.to_path_buf());
        }
        let patch: Option<&Path> = if is_msp {
            Some(path)
        } else {
            opts.msi_patch.as_deref()
        };
        return Ok(Some(copy_and_apply(base, &transforms, patch)?));
    }
    if opts.msi_patch.is_some() || !opts.msi_transforms.is_empty() {
        if !path.is_file() {
            return Err(HyperError::InvalidArgument(format!(
                "MSI base file not found: {}",
                path.display()
            )));
        }
        return Ok(Some(copy_and_apply(
            path,
            &opts.msi_transforms,
            opts.msi_patch.as_deref(),
        )?));
    }
    Ok(None)
}

fn apply_single_transform(
    copy: &Path,
    transform: &Path,
    warnings: &mut Vec<String>,
) -> HyperResult<()> {
    if !transform.is_file() {
        return Err(HyperError::InvalidArgument(format!(
            "MSI transform file not found: {}",
            transform.display()
        )));
    }
    #[cfg(windows)]
    {
        super::native_msi::apply_transform_file(copy, transform, 0).map_err(|e| {
            HyperError::CorruptedArchive(format!(
                "Failed to apply MSI transform '{}': {e}",
                transform.display()
            ))
        })?;
        warnings.push(format!("Applied MSI transform '{}'", transform.display()));
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = (copy, warnings);
        Err(HyperError::UnsupportedFormat(format!(
            "Applying MSI transform '{}' requires the Windows Installer API",
            transform.display()
        )))
    }
}

fn apply_patch_transforms(
    copy: &Path,
    patch: &Path,
    warnings: &mut Vec<String>,
) -> HyperResult<()> {
    let insp = inspect_msp(patch)?;
    let candidates: Vec<&MspTransformInfo> =
        insp.transforms.iter().filter(|t| !t.metadata).collect();
    if candidates.is_empty() {
        return Err(HyperError::CorruptedArchive(format!(
            "MSI patch '{}' contains no applicable (non-metadata) transform substorage",
            patch.display()
        )));
    }
    #[cfg(windows)]
    {
        let snapshot = std::fs::read(copy)?;
        let tdir = tempfile::tempdir()?;
        let mut last_err = String::new();
        for (i, t) in candidates.iter().enumerate() {
            std::fs::write(copy, &snapshot)?;
            let mst_path = tdir.path().join(format!("candidate_{i}.mst"));
            if let Err(e) = extract_transform_storage(patch, &t.storage, &mst_path) {
                last_err = format!(
                    "failed to materialize transform substorage '{}': {e}",
                    t.storage
                );
                continue;
            }
            match super::native_msi::apply_transform_file(copy, &mst_path, 0) {
                Ok(()) => {
                    warnings.push(format!(
                        "Applied MSI patch '{}' transform substorage '{}'",
                        patch.display(),
                        t.storage
                    ));
                    return Ok(());
                }
                Err(e) => {
                    last_err = e;
                }
            }
        }
        let _ = std::fs::write(copy, &snapshot);
        Err(HyperError::CorruptedArchive(format!(
            "Failed to apply MSI patch '{}' ({} transform candidate(s) tried): {last_err}",
            patch.display(),
            candidates.len()
        )))
    }
    #[cfg(not(windows))]
    {
        let _ = (copy, warnings);
        Err(HyperError::UnsupportedFormat(format!(
            "Applying MSI patch '{}' requires the Windows Installer API",
            patch.display()
        )))
    }
}

fn apply_transforms_in_place(
    copy: &Path,
    transforms: &[PathBuf],
    patch: Option<&Path>,
    warnings: &mut Vec<String>,
) -> HyperResult<()> {
    for t in transforms {
        if !t.is_file() {
            return Err(HyperError::InvalidArgument(format!(
                "MSI transform file not found: {}",
                t.display()
            )));
        }
        if is_msp_path(t) {
            apply_patch_transforms(copy, t, warnings)?;
        } else {
            apply_single_transform(copy, t, warnings)?;
        }
    }
    if let Some(p) = patch {
        if !p.is_file() {
            return Err(HyperError::InvalidArgument(format!(
                "MSI patch file not found: {}",
                p.display()
            )));
        }
        if is_mst_path(p) {
            apply_single_transform(copy, p, warnings)?;
        } else {
            apply_patch_transforms(copy, p, warnings)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_synthetic_msp(path: &Path) {
        let mut comp = cfb::create(path).unwrap();
        comp.create_storage("/update").unwrap();
        {
            let mut s = comp.create_stream("/update/data").unwrap();
            s.write_all(b"TRANSFORM-STREAM-DATA").unwrap();
            s.flush().unwrap();
        }
        comp.create_storage("/#meta").unwrap();
        {
            let mut s = comp.create_stream("/#meta/data").unwrap();
            s.write_all(b"META").unwrap();
            s.flush().unwrap();
        }
        {
            let mut s = comp.create_stream("/payload.cab").unwrap();
            s.write_all(b"MSCF-not-a-real-cabinet").unwrap();
            s.flush().unwrap();
        }
        comp.flush().unwrap();
    }

    #[test]
    fn inspect_and_extract_msp_transform_storage() {
        let tmp = tempfile::tempdir().unwrap();
        let msp = tmp.path().join("demo.msp");
        build_synthetic_msp(&msp);

        let insp = inspect_msp(&msp).unwrap();
        assert_eq!(insp.transforms.len(), 2);
        let meta = insp
            .transforms
            .iter()
            .find(|t| t.storage == "#meta")
            .expect("metadata transform storage");
        assert!(meta.metadata);
        assert_eq!(meta.size, 4);
        let update = insp
            .transforms
            .iter()
            .find(|t| t.storage == "update")
            .expect("update transform storage");
        assert!(!update.metadata);
        assert_eq!(update.size, b"TRANSFORM-STREAM-DATA".len() as u64);
        assert!(insp.cab_streams.iter().any(|s| s.ends_with("payload.cab")));

        let out_mst = tmp.path().join("update.mst");
        extract_transform_storage(&msp, "update", &out_mst).unwrap();
        let bytes = build_transform_bytes(&msp, "update").unwrap();
        assert!(!bytes.is_empty());
        let f = File::open(&out_mst).unwrap();
        let mut comp = cfb::CompoundFile::open(f).unwrap();
        let mut stream = comp.open_stream("/data").unwrap();
        let mut content = Vec::new();
        stream.read_to_end(&mut content).unwrap();
        assert_eq!(content, b"TRANSFORM-STREAM-DATA");
    }

    #[test]
    fn path_classification() {
        assert!(is_msp_path(Path::new("a/b/Patch.MSP")));
        assert!(is_mst_path(Path::new("update.Mst")));
        assert!(!is_msp_path(Path::new("setup.msi")));
        assert!(!is_mst_path(Path::new("setup.msi")));
    }
}
