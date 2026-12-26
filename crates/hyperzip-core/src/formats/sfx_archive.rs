//! Self-Extracting (SFX) executable payload support.
//!
//! Split out of [`crate::formats::installer`] so that the minimal SFX runtime
//! (the `hyperzip-sfx-stub` shell) only has to link the ZIP / 7z extractors and
//! never pulls in the MSI / NSIS / Inno stack.
//!
//! Handles both HyperZip-generated SFX (exact payload bounds from the manifest
//! trailer) and legacy third-party SFX (heuristic signature scanning).

use crate::encoding::EncodingChoice;
use crate::error::{HyperError, HyperResult};
use crate::formats::{sevenz_engine, zip_engine};
use crate::sfx::SfxManifest;
use crate::types::{
    ArchiveEntry, ArchiveFormat, ArchiveInfo, CancelToken, ExtractOptions, ExtractReport,
    ProgressCallback, TestReport,
};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SfxKind {
    SevenZ,
    Rar,
    Zip,
}

/// Detailed SFX payload location. Generated HyperZip SFX executables carry a manifest
/// trailer with exact payload bounds; legacy third-party SFX executables fall back to
/// magic-byte scanning (`size == None`, payload extends to end of file).
#[derive(Debug, Clone)]
pub struct SfxLocation {
    pub kind: SfxKind,
    pub offset: u64,
    pub size: Option<u64>,
    pub manifest: Option<SfxManifest>,
}

/// Locate the embedded payload of an SFX executable, preferring HyperZip's manifest
/// trailer over heuristic signature scanning.
pub fn detect_sfx_location(path: &Path) -> Option<SfxLocation> {
    if let Some(manifest) = SfxManifest::from_path(path) {
        let kind = match manifest.payload_format {
            crate::sfx::SfxPayloadFormat::SevenZ => SfxKind::SevenZ,
            crate::sfx::SfxPayloadFormat::Zip => SfxKind::Zip,
        };
        return Some(SfxLocation {
            kind,
            offset: manifest.payload_offset,
            size: Some(manifest.payload_size),
            manifest: Some(manifest),
        });
    }
    let (kind, offset) = detect_sfx_payload_legacy(path)?;
    Some(SfxLocation {
        kind,
        offset,
        size: None,
        manifest: None,
    })
}

/// Scan a PE executable (`.exe`) for an embedded 7z, RAR4/RAR5, or ZIP archive payload.
/// Returns `(kind, byte_offset)` if a valid SFX stub is found.
pub fn detect_sfx_payload(path: &Path) -> Option<(SfxKind, u64)> {
    detect_sfx_location(path).map(|loc| (loc.kind, loc.offset))
}

fn detect_sfx_payload_legacy(path: &Path) -> Option<(SfxKind, u64)> {
    let mut f = File::open(path).ok()?;
    let file_len = f.metadata().ok()?.len();
    if file_len < 64 {
        return None;
    }
    let mut mz = [0u8; 2];
    f.read_exact(&mut mz).ok()?;
    if &mz != b"MZ" {
        return None;
    }

    // Scan up to the first 16 MiB for the SFX archive header (typical SFX stubs are 100KB–2MB)
    let scan_len = file_len.min(16 * 1024 * 1024) as usize;
    let mut buf = vec![0u8; scan_len];
    f.seek(SeekFrom::Start(0)).ok()?;
    f.read_exact(&mut buf).ok()?;

    // 1. 7z SFX signature
    if let Some(pos) = find_bytes(&buf, b"7z\xBC\xAF\x27\x1C") {
        if pos >= 64 {
            return Some((SfxKind::SevenZ, pos as u64));
        }
    }

    // 2. RAR5 / RAR4 SFX signature
    if let Some(pos) = find_bytes(&buf, b"Rar!\x1A\x07\x01\x00") {
        if pos >= 64 {
            return Some((SfxKind::Rar, pos as u64));
        }
    }
    if let Some(pos) = find_bytes(&buf, b"Rar!\x1A\x07\x00") {
        if pos >= 64 {
            return Some((SfxKind::Rar, pos as u64));
        }
    }

    // 3. ZIP SFX (must also have an End of Central Directory `PK\x05\x06` near the end of file)
    if let Some(pos) = find_bytes(&buf, b"PK\x03\x04") {
        if pos >= 64 {
            let tail_len = file_len.min(65558) as usize;
            let mut tail = vec![0u8; tail_len];
            if f.seek(SeekFrom::End(-(tail_len as i64))).is_ok()
                && f.read_exact(&mut tail).is_ok()
                && find_bytes(&tail, b"PK\x05\x06").is_some()
            {
                return Some((SfxKind::Zip, pos as u64));
            }
        }
    }

    None
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn materialize_sfx_slice(
    path: &Path,
    offset: u64,
    size: Option<u64>,
    ext: &str,
) -> HyperResult<tempfile::NamedTempFile> {
    let mut src = File::open(path)?;
    src.seek(SeekFrom::Start(offset))?;
    let mut tmp = tempfile::Builder::new()
        .prefix("hyperzip_sfx_")
        .suffix(ext)
        .tempfile()?;
    match size {
        Some(len) => {
            std::io::copy(&mut src.take(len), tmp.as_file_mut())?;
        }
        None => {
            std::io::copy(&mut src, tmp.as_file_mut())?;
        }
    }
    tmp.as_file_mut().flush()?;
    Ok(tmp)
}

fn sfx_payload_error() -> HyperError {
    HyperError::UnsupportedFormat("Executable does not contain a supported SFX payload".into())
}

pub fn list_sfx(
    path: &Path,
    encoding: EncodingChoice,
    passwords: &[String],
) -> HyperResult<(ArchiveInfo, Vec<ArchiveEntry>)> {
    let loc = detect_sfx_location(path).ok_or_else(sfx_payload_error)?;
    let (mut info, entries) = match loc.kind {
        SfxKind::Zip => match loc.size {
            Some(_) => {
                let tmp = materialize_sfx_slice(path, loc.offset, loc.size, ".zip")?;
                zip_engine::list_zip(tmp.path(), encoding)?
            }
            None => zip_engine::list_zip(path, encoding)?,
        },
        SfxKind::SevenZ => {
            let tmp = materialize_sfx_slice(path, loc.offset, loc.size, ".7z")?;
            sevenz_engine::list_7z(tmp.path(), passwords)?
        }
        SfxKind::Rar => {
            #[cfg(feature = "format-readonly")]
            {
                let tmp = materialize_sfx_slice(path, loc.offset, loc.size, ".rar")?;
                crate::formats::readonly_archives::list_rar(tmp.path(), passwords)?
            }
            #[cfg(not(feature = "format-readonly"))]
            {
                let _ = passwords;
                return Err(HyperError::UnsupportedFormat(
                    "RAR SFX payloads require the 'format-readonly' feature".into(),
                ));
            }
        }
    };
    info.path = path.to_path_buf();
    info.format = ArchiveFormat::Sfx;
    let mut comment = format!("SFX {:?} payload at offset 0x{:x}", loc.kind, loc.offset);
    if let Some(m) = &loc.manifest {
        comment.push_str(" (HyperZip manifest");
        if m.encrypted {
            comment.push_str(", encrypted");
        }
        if let Some(dir) = &m.default_dir {
            comment.push_str(&format!(", default_dir={dir}"));
        }
        if let Some(cmd) = &m.run_command {
            comment.push_str(&format!(", run_command={cmd}"));
        }
        comment.push(')');
    }
    info.comment = Some(comment);
    Ok((info, entries))
}

pub fn extract_sfx(
    path: &Path,
    dest_root: &Path,
    opts: &ExtractOptions,
    passwords: &[String],
    cancel: &CancelToken,
) -> HyperResult<ExtractReport> {
    let loc = detect_sfx_location(path).ok_or_else(sfx_payload_error)?;
    match loc.kind {
        SfxKind::Zip => match loc.size {
            Some(_) => {
                let tmp = materialize_sfx_slice(path, loc.offset, loc.size, ".zip")?;
                zip_engine::extract_zip(tmp.path(), dest_root, opts, passwords, cancel, None)
            }
            None => zip_engine::extract_zip(path, dest_root, opts, passwords, cancel, None),
        },
        SfxKind::SevenZ => {
            let tmp = materialize_sfx_slice(path, loc.offset, loc.size, ".7z")?;
            sevenz_engine::extract_7z(tmp.path(), dest_root, opts, passwords, cancel, None)
        }
        SfxKind::Rar => {
            #[cfg(feature = "format-readonly")]
            {
                let tmp = materialize_sfx_slice(path, loc.offset, loc.size, ".rar")?;
                crate::formats::readonly_archives::extract_rar(
                    tmp.path(),
                    dest_root,
                    opts,
                    passwords,
                    cancel,
                )
            }
            #[cfg(not(feature = "format-readonly"))]
            {
                let _ = (dest_root, opts, passwords, cancel);
                Err(HyperError::UnsupportedFormat(
                    "RAR SFX payloads require the 'format-readonly' feature".into(),
                ))
            }
        }
    }
}

pub fn read_sfx_entry_bytes(
    path: &Path,
    entry: &ArchiveEntry,
    passwords: &[String],
    max_bytes: usize,
) -> HyperResult<Vec<u8>> {
    let loc = detect_sfx_location(path).ok_or_else(sfx_payload_error)?;
    match loc.kind {
        SfxKind::Zip => match loc.size {
            Some(_) => {
                let tmp = materialize_sfx_slice(path, loc.offset, loc.size, ".zip")?;
                zip_engine::read_zip_entry_bytes(tmp.path(), entry.index, passwords, max_bytes)
            }
            None => zip_engine::read_zip_entry_bytes(path, entry.index, passwords, max_bytes),
        },
        SfxKind::SevenZ => {
            let tmp = materialize_sfx_slice(path, loc.offset, loc.size, ".7z")?;
            sevenz_engine::read_7z_entry_bytes(tmp.path(), &entry.path, passwords, max_bytes)
        }
        SfxKind::Rar => {
            #[cfg(feature = "format-readonly")]
            {
                let tmp = materialize_sfx_slice(path, loc.offset, loc.size, ".rar")?;
                crate::formats::readonly_archives::read_rar_entry_bytes(
                    tmp.path(),
                    &entry.path,
                    passwords,
                    max_bytes,
                )
            }
            #[cfg(not(feature = "format-readonly"))]
            {
                let _ = (entry, passwords, max_bytes);
                Err(HyperError::UnsupportedFormat(
                    "RAR SFX payloads require the 'format-readonly' feature".into(),
                ))
            }
        }
    }
}

/// Test SFX payload integrity (materializes the exact payload slice and delegates to the
/// underlying archive tester).
pub fn test_sfx(
    path: &Path,
    opts: &ExtractOptions,
    passwords: &[String],
    cancel: &CancelToken,
    progress: Option<&ProgressCallback>,
) -> HyperResult<TestReport> {
    let loc = detect_sfx_location(path).ok_or_else(sfx_payload_error)?;
    let mut report = match loc.kind {
        SfxKind::Zip => {
            let tmp = materialize_sfx_slice(path, loc.offset, loc.size, ".zip")?;
            zip_engine::test_zip(tmp.path(), opts, passwords, cancel, None, None, progress)?
        }
        SfxKind::SevenZ => {
            let tmp = materialize_sfx_slice(path, loc.offset, loc.size, ".7z")?;
            sevenz_engine::test_7z(tmp.path(), opts, passwords, cancel, None, None, progress)?
        }
        SfxKind::Rar => {
            #[cfg(feature = "format-readonly")]
            {
                let tmp = materialize_sfx_slice(path, loc.offset, loc.size, ".rar")?;
                crate::formats::readonly_archives::test_readonly_archive(
                    tmp.path(),
                    ArchiveFormat::Rar,
                    opts,
                    passwords,
                )?
            }
            #[cfg(not(feature = "format-readonly"))]
            {
                let _ = (opts, passwords, cancel, progress);
                return Err(HyperError::UnsupportedFormat(
                    "RAR SFX payloads require the 'format-readonly' feature".into(),
                ));
            }
        }
    };
    report.archive_path = path.to_path_buf();
    report.format = ArchiveFormat::Sfx;
    Ok(report)
}
