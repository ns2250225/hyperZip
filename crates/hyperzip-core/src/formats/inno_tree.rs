//! Inno Setup per-file directory tree reconstruction.
//!
//! Uses the pure-Rust `inno` parser for version-aware header and location tables,
//! supports password-protected installers (6.4+ PBKDF2-HMAC-SHA256 + XChaCha20 and
//! legacy RC4), external `.bin` slices (validated / ordered / read across slice
//! boundaries), and streams Stored / Zlib / BZip2 / LZMA1 / LZMA2 payloads with
//! instruction-filter decoding and per-file checksum verification.

use crate::error::{HyperError, HyperResult};
use crate::formats::inno_crypto as crypto;
use crate::formats::inno_slices::{self, ValidatedSlices};
use crate::security::{sanitize_archive_path, ZipBombGuard};
use crate::types::{
    ArchiveEntry, ArchiveFormat, ArchiveInfo, CancelToken, CorruptEntryReport, ExtractOptions,
    ExtractReport, OverwritePolicy,
};
use bzip2::read::BzDecoder;
use inno::entry::file::FileFlags;
use inno::entry::location::FileLocation;
use inno::header::HeaderFlags;
use inno::Inno;
use std::collections::{BTreeSet, HashSet};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::time::Instant;

#[allow(dead_code)]
struct InnoRecord {
    index: usize,
    path: String,
    size: u64,
    method: String,
    comment: String,
    encrypted: bool,
    compression: String,
    is_bzip2: bool,
    location: FileLocation,
}

struct InnoLayout {
    dirs: Vec<String>,
    files: Vec<InnoRecord>,
    version: String,
    app_name: String,
    has_encrypted: bool,
}

struct InnoCryptoContext {
    modern: bool,
    key: Option<crypto::XKey>,
    base_nonce: Option<crypto::XNonce>,
    legacy_password: Option<String>,
    use_sha1: bool,
    unicode: bool,
}

impl InnoCryptoContext {
    fn plaintext(modern: bool, use_sha1: bool, unicode: bool) -> Self {
        Self {
            modern,
            key: None,
            base_nonce: None,
            legacy_password: None,
            use_sha1,
            unicode,
        }
    }
}

#[derive(Default)]
struct InnoChunkCache {
    key: Option<(u32, u32, u64, u64)>,
    data: Vec<u8>,
}

/// Map an Inno `DestName` / directory target to a safe relative extraction path:
/// `{app}` becomes the extraction root, and other constants such as `{tmp}` or `{sys}`
/// become `_tmp/...`, `_sys/...` so distinct destinations never silently merge.
fn inno_rel_path(destination: &str, used: Option<&mut HashSet<String>>) -> Option<String> {
    let normalized = destination.trim().replace('\\', "/");
    if normalized.is_empty() {
        return None;
    }
    let rel = if let Some(rest) = strip_const_prefix(&normalized, "app") {
        rest
    } else if normalized.starts_with('{') {
        if let Some(close) = normalized.find('}') {
            let const_name = normalized[1..close].trim().to_ascii_lowercase();
            let tail = normalized[close + 1..].trim_start_matches('/');
            if tail.is_empty() {
                return None;
            }
            let dir = if const_name.is_empty() {
                "_other".to_string()
            } else {
                format!("_{const_name}")
            };
            format!("{dir}/{tail}")
        } else {
            normalized.trim_start_matches('/').to_string()
        }
    } else {
        normalized.trim_start_matches('/').to_string()
    };

    let mut cleaned = Vec::new();
    for seg in rel.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        let seg = if seg == ".." {
            "_".to_string()
        } else {
            seg.replace(':', "_")
        };
        if seg.bytes().any(|b| b < 0x20) {
            return None;
        }
        cleaned.push(seg);
    }
    let rel = cleaned.join("/");
    if rel.is_empty() {
        return None;
    }
    let clean = sanitize_archive_path(&rel, Path::new(""), &Default::default())
        .ok()?
        .to_string_lossy()
        .replace('\\', "/");
    if clean.is_empty() {
        return None;
    }
    match used {
        Some(used) => Some(dedup_inno_path(&clean, used)),
        None => Some(clean),
    }
}

fn strip_const_prefix(normalized: &str, name: &str) -> Option<String> {
    if normalized.len() < name.len() + 2 || !normalized.starts_with('{') {
        return None;
    }
    let close = normalized.find('}')?;
    if !normalized[1..close].eq_ignore_ascii_case(name) {
        return None;
    }
    Some(normalized[close + 1..].trim_start_matches('/').to_string())
}

fn dedup_inno_path(candidate: &str, used: &mut HashSet<String>) -> String {
    if used.insert(candidate.to_ascii_lowercase()) {
        return candidate.to_string();
    }
    let p = Path::new(candidate);
    let stem = p.file_stem().and_then(|s| s.to_str()).unwrap_or("file");
    let ext = p.extension().and_then(|s| s.to_str()).unwrap_or("");
    let parent = p
        .parent()
        .map(|s| s.to_string_lossy().replace('\\', "/"))
        .unwrap_or_default();
    for n in 2..=10_000usize {
        let name = if ext.is_empty() {
            format!("{stem} ({n})")
        } else {
            format!("{stem} ({n}).{ext}")
        };
        let alt = if parent.is_empty() {
            name
        } else {
            format!("{parent}/{name}")
        };
        if used.insert(alt.to_ascii_lowercase()) {
            return alt;
        }
    }
    candidate.to_string()
}

fn add_ancestors(dir: &str, dirs: &mut BTreeSet<String>) {
    let parts: Vec<&str> = dir.split('/').filter(|s| !s.is_empty()).collect();
    for i in 1..=parts.len() {
        dirs.insert(parts[..i].join("/"));
    }
}

fn build_inno_layout(inno: &Inno<io::BufReader<File>>) -> InnoLayout {
    let mut used_files = HashSet::new();
    let mut dir_set = BTreeSet::new();
    let mut files = Vec::new();
    let mut has_encrypted = false;

    for dir in inno.directories() {
        if let Some(name) = dir.name() {
            if let Some(rel) = inno_rel_path(name, None) {
                dir_set.insert(rel);
            }
        }
    }

    for (index, file) in inno.file_entries().iter().enumerate() {
        if file.flags().contains(FileFlags::DONT_COPY) {
            continue;
        }
        let Some(location) = inno.file_locations().get(file.location() as usize).copied() else {
            continue;
        };
        let Some(dest) = file.destination() else {
            continue;
        };
        let Some(path) = inno_rel_path(dest, Some(&mut used_files)) else {
            continue;
        };
        if let Some(parent) = Path::new(&path)
            .parent()
            .map(|p| p.to_string_lossy().replace('\\', "/"))
        {
            if !parent.is_empty() {
                add_ancestors(&parent, &mut dir_set);
            }
        }

        let chunk = location.chunk();
        let encrypted = chunk.is_encrypted();
        has_encrypted |= encrypted;
        let compression = chunk.compression().as_str().to_string();
        let is_bzip2 = compression == "BZip2";
        let source_name = file
            .source()
            .and_then(|s| s.rsplit(['\\', '/']).next())
            .unwrap_or("");
        let method = format!("Inno-{compression}");
        files.push(InnoRecord {
            index,
            path: path.clone(),
            size: location.file().size(),
            method,
            comment: format!(
                "Inno [Files] entry (source: {source_name}, location #{})",
                file.location()
            ),
            encrypted,
            compression,
            is_bzip2,
            location,
        });
    }

    let dirs = dir_set
        .into_iter()
        .filter(|d| !used_files.contains(&d.to_ascii_lowercase()))
        .collect();
    InnoLayout {
        dirs,
        files,
        version: format!("{:?}", inno.version()),
        app_name: inno.header().app_name().unwrap_or("Inno Setup").to_string(),
        has_encrypted,
    }
}

fn selected_path(path: &str, selected: &HashSet<String>) -> bool {
    if selected.is_empty() || selected.contains(path) {
        return true;
    }
    path.match_indices('/')
        .any(|(i, _)| selected.contains(&path[..i]))
}

fn dir_entry(index: usize, path: &str) -> ArchiveEntry {
    ArchiveEntry {
        index,
        path: path.to_string(),
        raw_name: path.as_bytes().to_vec(),
        is_dir: true,
        is_symlink: false,
        symlink_target: None,
        size: 0,
        compressed_size: 0,
        modified: None,
        crc32: None,
        encrypted: false,
        method: "Inno-Directory-Reconstructed".to_string(),
        comment: None,
    }
}

fn has_external_data(inno: &Inno<io::BufReader<File>>) -> bool {
    inno.setup_loader().data_offset() <= 0
}

fn load_validated_slices(
    inno: &Inno<io::BufReader<File>>,
    path: &Path,
) -> HyperResult<Option<ValidatedSlices>> {
    if !has_external_data(inno) {
        return Ok(None);
    }
    Ok(Some(inno_slices::validate_inno_slices(inno, path)?))
}

fn first_encrypted_file_index(inno: &Inno<io::BufReader<File>>) -> Option<usize> {
    inno.file_entries()
        .iter()
        .enumerate()
        .find_map(|(idx, file)| {
            let loc = inno.file_locations().get(file.location() as usize)?;
            loc.chunk().is_encrypted().then_some(idx)
        })
}

fn resolve_inno_crypto(
    inno: &Inno<io::BufReader<File>>,
    installer_path: &Path,
    slices: Option<&ValidatedSlices>,
    passwords: &[String],
) -> HyperResult<InnoCryptoContext> {
    let version = inno.version();
    let modern = version >= (6, 4, 0);
    let has_password_flag = inno.header().flags.contains(HeaderFlags::PASSWORD);
    let any_encrypted = inno
        .file_locations()
        .iter()
        .any(|loc| loc.chunk().is_encrypted());
    let needs_password = has_password_flag || any_encrypted;
    let use_sha1 = version >= (5, 3, 9);
    let unicode = version.is_unicode();

    if !needs_password {
        return Ok(InnoCryptoContext::plaintext(modern, use_sha1, unicode));
    }
    if passwords.is_empty() {
        return Err(HyperError::PasswordRequired);
    }

    if modern {
        let enc = inno.encryption_header().ok_or_else(|| {
            HyperError::CorruptedArchive(
                "Inno Setup installer is password-protected but has no encryption header".into(),
            )
        })?;
        let salt: [u8; 16] = enc.kdf_salt().into_inner();
        let iterations = enc.kdf_iterations();
        let nonce_val = enc.base_nonce();
        let base_nonce = crypto::base_nonce_bytes(
            nonce_val.random_xor_start_offset(),
            nonce_val.random_xor_first_slice(),
            nonce_val.remaining_random(),
        );
        let expected = enc.password_test();
        for pwd in passwords {
            let key = crypto::derive_modern_key(pwd, &salt, iterations);
            if crypto::password_test_verifier(&key, &base_nonce) == expected {
                return Ok(InnoCryptoContext {
                    modern: true,
                    key: Some(key),
                    base_nonce: Some(base_nonce),
                    legacy_password: None,
                    use_sha1,
                    unicode,
                });
            }
        }
        return Err(HyperError::WrongPassword);
    }

    // Legacy pre-6.4 password: the `inno` parser discards the stored hash, so verify
    // candidates by decrypting + decompressing the first encrypted file payload.
    if let Some(rec_idx) = first_encrypted_file_index(inno) {
        let mut last_non_password_error: Option<HyperError> = None;
        for pwd in passwords {
            let ctx = InnoCryptoContext {
                modern: false,
                key: None,
                base_nonce: None,
                legacy_password: Some(pwd.clone()),
                use_sha1,
                unicode,
            };
            let mut cache = InnoChunkCache::default();
            match read_record_bytes_with_cache(
                inno,
                installer_path,
                slices,
                &ctx,
                rec_idx,
                u64::MAX,
                &mut cache,
            ) {
                Ok(_) => return Ok(ctx),
                Err(HyperError::Codec(_)) => continue,
                Err(HyperError::CorruptedArchive(msg)) => {
                    if msg.contains("checksum") {
                        // Decryption and decompression succeeded; the password is right
                        // and the payload itself is damaged (reported per-entry later).
                        return Ok(ctx);
                    }
                    continue;
                }
                Err(e @ (HyperError::Io(_) | HyperError::MissingVolume(_))) => {
                    last_non_password_error = Some(e);
                    break;
                }
                Err(_) => continue,
            }
        }
        if let Some(e) = last_non_password_error {
            return Err(e);
        }
        return Err(HyperError::WrongPassword);
    }

    // Password-only legacy installer without encrypted chunks: the parser does not expose
    // the stored password hash, so any supplied candidate is accepted.
    let mut ctx = InnoCryptoContext::plaintext(modern, use_sha1, unicode);
    ctx.legacy_password = passwords.first().cloned();
    Ok(ctx)
}

#[allow(dead_code)]
pub fn try_list_inno(
    path: &Path,
    archive_size: u64,
) -> HyperResult<Option<(ArchiveInfo, Vec<ArchiveEntry>)>> {
    try_list_inno_with_passwords(path, archive_size, &[])
}

pub fn try_list_inno_with_passwords(
    path: &Path,
    archive_size: u64,
    passwords: &[String],
) -> HyperResult<Option<(ArchiveInfo, Vec<ArchiveEntry>)>> {
    let Ok(inno) = Inno::open(path) else {
        return Ok(None);
    };
    let layout = build_inno_layout(&inno);
    if layout.files.is_empty() {
        return Ok(None);
    }
    let slices = load_validated_slices(&inno, path)?;
    let _ctx = resolve_inno_crypto(&inno, path, slices.as_ref(), passwords)?;
    let slice_count = slices
        .as_ref()
        .map(|s| s.report.valid_slice_count())
        .unwrap_or(1);

    let mut entries = Vec::with_capacity(layout.dirs.len() + layout.files.len());
    for d in &layout.dirs {
        entries.push(dir_entry(entries.len(), d));
    }
    let mut total_uncompressed = 0u64;
    for f in &layout.files {
        total_uncompressed = total_uncompressed.saturating_add(f.size);
        entries.push(ArchiveEntry {
            index: entries.len(),
            path: f.path.clone(),
            raw_name: f.path.as_bytes().to_vec(),
            is_dir: false,
            is_symlink: false,
            symlink_target: None,
            size: f.size,
            compressed_size: 0,
            modified: None,
            crc32: None,
            encrypted: f.encrypted,
            method: f.method.clone(),
            comment: Some(f.comment.clone()),
        });
    }

    let encryption_note = if layout.has_encrypted {
        " — encrypted payload"
    } else {
        ""
    };
    let slice_note = if slice_count > 1 {
        format!(", {slice_count} external .bin slices")
    } else {
        String::new()
    };
    let info = ArchiveInfo {
        path: path.to_path_buf(),
        format: ArchiveFormat::Inno,
        archive_size,
        entry_count: entries.len(),
        total_uncompressed,
        total_compressed: archive_size,
        has_encrypted_entries: layout.has_encrypted,
        comment: Some(format!(
            "Inno Setup Installer ({}, App: {}){}{} — {} files reconstructed",
            layout.version,
            layout.app_name,
            encryption_note,
            slice_note,
            layout.files.len()
        )),
        detected_encoding: if inno.version().is_unicode() {
            "UTF-16LE".to_string()
        } else {
            "ANSI".to_string()
        },
        is_split: slice_count > 1,
        volume_count: slice_count,
        has_recovery_record: crate::par2::has_par2_set(path),
    };
    Ok(Some((info, entries)))
}

// ------------------------------ Chunk data reading ------------------------------

fn chunk_key(location: &FileLocation) -> (u32, u32, u64, u64) {
    let chunk = location.chunk();
    (
        chunk.first_slice(),
        chunk.last_slice(),
        chunk.start_offset(),
        chunk.original_size(),
    )
}

fn read_raw_chunk(
    inno: &Inno<io::BufReader<File>>,
    installer_path: &Path,
    slices: Option<&ValidatedSlices>,
    location: &FileLocation,
    crypto_ctx: &InnoCryptoContext,
) -> HyperResult<Vec<u8>> {
    let chunk = location.chunk();
    let first_slice = chunk.first_slice();
    let last_slice = chunk.last_slice();
    let start_offset = chunk.start_offset();
    let compressed_size = chunk.original_size();
    let encrypted = chunk.is_encrypted();
    let legacy_encrypted = encrypted && !crypto_ctx.modern;
    let salt_len = if legacy_encrypted { 8u64 } else { 0u64 };
    let total_len = 4u64
        .checked_add(salt_len)
        .and_then(|n| n.checked_add(compressed_size))
        .ok_or_else(|| HyperError::CorruptedArchive("Inno chunk size overflow".into()))?;

    let raw = if has_external_data(inno) {
        let validated = slices.ok_or_else(|| {
            HyperError::MissingVolume(format!(
                "Inno Setup external slices are not available beside '{}'",
                installer_path.display()
            ))
        })?;
        validated.read_chunk(first_slice, last_slice, start_offset, total_len)?
    } else {
        if first_slice != 0 {
            return Err(HyperError::CorruptedArchive(format!(
                "Embedded Inno Setup chunk references external slice #{first_slice}"
            )));
        }
        let data_offset = inno.setup_loader().data_offset() as u64;
        let mut f = File::open(installer_path)?;
        f.seek(SeekFrom::Start(
            data_offset.checked_add(start_offset).ok_or_else(|| {
                HyperError::CorruptedArchive("Inno chunk file offset overflow".into())
            })?,
        ))?;
        let mut buf = vec![
            0u8;
            usize::try_from(total_len).map_err(|_| {
                HyperError::CorruptedArchive("Inno chunk too large for this platform".into())
            })?
        ];
        f.read_exact(&mut buf).map_err(|e| {
            HyperError::CorruptedArchive(format!("Inno chunk data is truncated: {e}"))
        })?;
        buf
    };

    if raw.len() < 4 || &raw[..4] != b"zlb\x1a" {
        return Err(HyperError::CorruptedArchive(format!(
            "Inno chunk has invalid magic {:02x?} (expected zlb 1a)",
            raw.get(..4).unwrap_or(&[])
        )));
    }
    let mut body = raw[4 + salt_len as usize..].to_vec();
    if encrypted {
        if crypto_ctx.modern {
            let key = crypto_ctx.key.as_ref().ok_or(HyperError::WrongPassword)?;
            let base_nonce = crypto_ctx
                .base_nonce
                .as_ref()
                .ok_or_else(|| HyperError::CorruptedArchive("Missing Inno base nonce".into()))?;
            let nonce = crypto::chunk_nonce(base_nonce, start_offset, first_slice);
            crypto::apply_xchacha20(key, &nonce, &mut body);
        } else {
            let password = crypto_ctx
                .legacy_password
                .as_deref()
                .ok_or(HyperError::WrongPassword)?;
            let salt: [u8; 8] = raw[4..12].try_into().map_err(|_| {
                HyperError::CorruptedArchive("Inno legacy chunk salt is truncated".into())
            })?;
            crypto::decrypt_legacy_chunk(
                password,
                &salt,
                crypto_ctx.use_sha1,
                crypto_ctx.unicode,
                &mut body,
            );
        }
    }
    Ok(body)
}

fn read_capped<R: Read>(reader: R, max_out: u64) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    reader.take(max_out).read_to_end(&mut out)?;
    Ok(out)
}

fn decompress_inno_chunk(
    compression: &str,
    compressed: &[u8],
    max_out: u64,
) -> HyperResult<Vec<u8>> {
    match compression {
        "Stored" => {
            let take = usize::try_from(max_out)
                .unwrap_or(usize::MAX)
                .min(compressed.len());
            Ok(compressed[..take].to_vec())
        }
        "Zlib" => {
            let dec = flate2::read::ZlibDecoder::new(compressed);
            read_capped(dec, max_out).map_err(|e| {
                HyperError::Codec(format!("Inno Zlib chunk decompression failed: {e}"))
            })
        }
        "BZip2" => {
            let dec = BzDecoder::new(compressed);
            read_capped(dec, max_out).map_err(|e| {
                HyperError::Codec(format!("Inno BZip2 chunk decompression failed: {e}"))
            })
        }
        "LZMA1" => {
            if compressed.len() < 5 {
                return Err(HyperError::Codec(
                    "Inno LZMA1 chunk header is truncated".into(),
                ));
            }
            let props = compressed[0];
            let dict_size = u32::from_le_bytes(compressed[1..5].try_into().unwrap());
            let dec = lzma_rust2::LzmaReader::new_with_props(
                &compressed[5..],
                u64::MAX,
                props,
                dict_size,
                None,
            )
            .map_err(|e| HyperError::Codec(format!("Inno LZMA1 stream header error: {e}")))?;
            read_capped(dec, max_out).map_err(|e| {
                HyperError::Codec(format!("Inno LZMA1 chunk decompression failed: {e}"))
            })
        }
        "LZMA2" => {
            let Some(&prop) = compressed.first() else {
                return Err(HyperError::Codec(
                    "Inno LZMA2 chunk property byte is missing".into(),
                ));
            };
            if prop > 40 {
                return Err(HyperError::Codec(format!(
                    "Inno LZMA2 chunk has invalid dictionary property {prop}"
                )));
            }
            let dict_size = if prop == 40 {
                u32::MAX
            } else {
                (2 | u32::from(prop & 1)) << (u32::from(prop) / 2 + 11)
            };
            let dec = lzma_rust2::Lzma2Reader::new(&compressed[1..], dict_size, None);
            read_capped(dec, max_out).map_err(|e| {
                HyperError::Codec(format!("Inno LZMA2 chunk decompression failed: {e}"))
            })
        }
        other => Err(HyperError::Codec(format!(
            "Unsupported Inno chunk compression method '{other}'"
        ))),
    }
}

fn needed_for_chunk(inno: &Inno<io::BufReader<File>>, key: (u32, u32, u64, u64)) -> u64 {
    inno.file_locations()
        .iter()
        .filter(|loc| chunk_key(loc) == key)
        .map(|loc| {
            // Same expression used by the public File accessor: offset + size.
            let f = loc.file();
            f.offset().saturating_add(f.size())
        })
        .max()
        .unwrap_or(0)
}

fn ensure_chunk_loaded(
    inno: &Inno<io::BufReader<File>>,
    installer_path: &Path,
    slices: Option<&ValidatedSlices>,
    crypto_ctx: &InnoCryptoContext,
    location: &FileLocation,
    cache: &mut InnoChunkCache,
) -> HyperResult<()> {
    let key = chunk_key(location);
    if cache.key == Some(key) {
        return Ok(());
    }
    let needed = needed_for_chunk(inno, key);
    let compressed_body = read_raw_chunk(inno, installer_path, slices, location, crypto_ctx)?;
    let compression = location.chunk().compression().as_str();
    let data = decompress_inno_chunk(compression, &compressed_body, needed)?;
    if data.len() as u64 != needed {
        return Err(HyperError::Codec(format!(
            "Inno chunk decompressed to {} bytes but file entries require {needed} bytes",
            data.len()
        )));
    }
    cache.key = Some(key);
    cache.data = data;
    Ok(())
}

fn extract_file_from_location(
    inno: &Inno<io::BufReader<File>>,
    installer_path: &Path,
    slices: Option<&ValidatedSlices>,
    crypto_ctx: &InnoCryptoContext,
    location: &FileLocation,
    max_out: u64,
    cache: &mut InnoChunkCache,
) -> HyperResult<Vec<u8>> {
    let file = location.file();
    let offset = usize::try_from(file.offset()).map_err(|_| {
        HyperError::CorruptedArchive("Inno file offset exceeds platform limits".into())
    })?;
    let size = usize::try_from(file.size()).map_err(|_| {
        HyperError::CorruptedArchive("Inno file size exceeds platform limits".into())
    })?;
    if size == 0 {
        let mut empty = Vec::new();
        file.validate_checksum(&empty).map_err(|e| {
            HyperError::CorruptedArchive(format!("Inno file checksum mismatch: {e}"))
        })?;
        let _ = max_out;
        return Ok(std::mem::take(&mut empty));
    }
    ensure_chunk_loaded(inno, installer_path, slices, crypto_ctx, location, cache)?;
    let end = offset
        .checked_add(size)
        .ok_or_else(|| HyperError::CorruptedArchive("Inno file range overflow".into()))?;
    let window = cache.data.get(offset..end).ok_or_else(|| {
        HyperError::Codec(format!(
            "Inno file range {offset}..{end} exceeds decompressed chunk size {}",
            cache.data.len()
        ))
    })?;
    let mut window_buf = window.to_vec();
    let decoded_cow = file
        .compression_filter()
        .decode(&mut window_buf)
        .map_err(|e| HyperError::Codec(format!("Inno compression filter decode failed: {e}")))?;
    let decoded = decoded_cow.into_owned();
    file.validate_checksum(&decoded)
        .map_err(|e| HyperError::CorruptedArchive(format!("Inno file checksum mismatch: {e}")))?;
    let mut out = decoded;
    if max_out < out.len() as u64 {
        out.truncate(usize::try_from(max_out).unwrap_or(usize::MAX));
    }
    Ok(out)
}

fn read_record_bytes_with_cache(
    inno: &Inno<io::BufReader<File>>,
    installer_path: &Path,
    slices: Option<&ValidatedSlices>,
    crypto_ctx: &InnoCryptoContext,
    rec_index: usize,
    max_out: u64,
    cache: &mut InnoChunkCache,
) -> HyperResult<Vec<u8>> {
    let Some(file) = inno.file_entries().get(rec_index) else {
        return Err(HyperError::CorruptedArchive(format!(
            "Inno file entry #{rec_index} out of range"
        )));
    };
    let Some(location) = inno.file_locations().get(file.location() as usize) else {
        return Err(HyperError::CorruptedArchive(format!(
            "Inno location #{rec_index} out of range"
        )));
    };
    extract_file_from_location(
        inno,
        installer_path,
        slices,
        crypto_ctx,
        location,
        max_out,
        cache,
    )
}

#[allow(dead_code)]
pub fn try_read_inno_entry_bytes(
    path: &Path,
    entry_path: &str,
    max_bytes: usize,
) -> HyperResult<Option<Vec<u8>>> {
    try_read_inno_entry_bytes_with_passwords(path, entry_path, &[], max_bytes)
}

pub fn try_read_inno_entry_bytes_with_passwords(
    path: &Path,
    entry_path: &str,
    passwords: &[String],
    max_bytes: usize,
) -> HyperResult<Option<Vec<u8>>> {
    let Ok(inno) = Inno::open(path) else {
        return Ok(None);
    };
    let layout = build_inno_layout(&inno);
    let target = entry_path.replace('\\', "/").trim_matches('/').to_string();
    let Some(rec) = layout.files.iter().find(|f| f.path == target) else {
        return Ok(None);
    };
    let slices = load_validated_slices(&inno, path)?;
    let crypto_ctx = resolve_inno_crypto(&inno, path, slices.as_ref(), passwords)?;
    let mut cache = InnoChunkCache::default();
    let mut data = read_record_bytes_with_cache(
        &inno,
        path,
        slices.as_ref(),
        &crypto_ctx,
        rec.index,
        max_bytes as u64,
        &mut cache,
    )?;
    data.truncate(max_bytes);
    Ok(Some(data))
}

#[allow(dead_code)]
pub fn try_extract_inno(
    path: &Path,
    dest_root: &Path,
    opts: &ExtractOptions,
    cancel: &CancelToken,
) -> HyperResult<Option<ExtractReport>> {
    let passwords: Vec<String> = opts.password.iter().cloned().collect();
    try_extract_inno_with_passwords(path, dest_root, opts, &passwords, cancel)
}

pub fn try_extract_inno_with_passwords(
    path: &Path,
    dest_root: &Path,
    opts: &ExtractOptions,
    passwords: &[String],
    cancel: &CancelToken,
) -> HyperResult<Option<ExtractReport>> {
    let Ok(inno) = Inno::open(path) else {
        return Ok(None);
    };
    let layout = build_inno_layout(&inno);
    if layout.files.is_empty() {
        return Ok(None);
    }
    let slices = load_validated_slices(&inno, path)?;
    let crypto_ctx = resolve_inno_crypto(&inno, path, slices.as_ref(), passwords)?;

    let start = Instant::now();
    std::fs::create_dir_all(dest_root)?;
    let selected: HashSet<String> = opts
        .selected_entries
        .iter()
        .map(|s| s.replace('\\', "/").trim_matches('/').to_string())
        .collect();
    let policy = OverwritePolicy::from_options(opts);
    let guard = ZipBombGuard::new(opts.security.clone());
    let mut report = ExtractReport {
        output_dir: dest_root.to_path_buf(),
        extracted_files: 0,
        extracted_dirs: 0,
        total_bytes: 0,
        skipped_corrupt: Vec::new(),
        warnings: Vec::new(),
        elapsed_ms: 0,
        smart_subfolder_created: false,
        skipped_existing: 0,
    };

    if let Some(validated) = slices.as_ref() {
        for w in &validated.report.warnings {
            report.warnings.push(format!("Inno slices: {w}"));
        }
    }

    for d in &layout.dirs {
        cancel.check()?;
        if !selected_path(d, &selected) {
            continue;
        }
        let out_dir = sanitize_archive_path(d, dest_root, &opts.security)?;
        std::fs::create_dir_all(out_dir)?;
        report.extracted_dirs += 1;
    }

    let mut cache = InnoChunkCache::default();
    for rec in &layout.files {
        cancel.check()?;
        if !selected_path(&rec.path, &selected) {
            continue;
        }
        guard.check_entry_header(&rec.path, 0, rec.size)?;
        let desired = sanitize_archive_path(&rec.path, dest_root, &opts.security)?;
        let Some(out_path) = policy.resolve(&desired) else {
            report.skipped_existing += 1;
            continue;
        };
        let res = (|| -> HyperResult<u64> {
            let data = read_record_bytes_with_cache(
                &inno,
                path,
                slices.as_ref(),
                &crypto_ctx,
                rec.index,
                rec.size,
                &mut cache,
            )?;
            if let Some(parent) = out_path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let mut out =
                hyperzip_win::fs_io::create_preallocated_file(&out_path, data.len() as u64)?;
            out.write_all(&data)?;
            out.flush()?;
            guard.record_written_bytes(
                &rec.path,
                data.len() as u64,
                data.len() as u64,
                rec.size,
            )?;
            Ok(data.len() as u64)
        })();
        match res {
            Ok(written) => {
                report.extracted_files += 1;
                report.total_bytes += written;
            }
            Err(e) => {
                let _ = std::fs::remove_file(&out_path);
                report
                    .warnings
                    .push(format!("Inno entry '{}' skipped: {e}", rec.path));
                report.skipped_corrupt.push(CorruptEntryReport {
                    entry_path: rec.path.clone(),
                    reason: e.to_string(),
                    offset: None,
                });
            }
        }
    }

    report.elapsed_ms = start.elapsed().as_millis() as u64;
    Ok(Some(report))
}
