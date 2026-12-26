//! Test/fuzz entry points for parsers that are otherwise crate-private.
//!
//! These thin wrappers only exist so external fuzzing targets can drive the
//! untrusted-input parsers directly without exposing their internal types as
//! public API.
//!
//! Every probe is gated on the matching Cargo feature so a minimal build (for
//! example the SFX stub) does not drag the heavy parsers back in.

#[cfg(any(feature = "format-images", feature = "format-installers"))]
use crate::error::HyperResult;
use std::path::Path;

#[cfg(feature = "format-images")]
use super::diskfs::{DiskReader, FsVolume, OwnedWindowDisk};
#[cfg(feature = "format-installers")]
use super::inno_crypto;
#[cfg(feature = "format-images")]
use super::{dmg_udif, lzfse, virtual_disk};

#[cfg(feature = "format-images")]
struct SliceDisk {
    data: Vec<u8>,
}

#[cfg(feature = "format-images")]
impl DiskReader for SliceDisk {
    fn size(&self) -> u64 {
        self.data.len() as u64
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> HyperResult<()> {
        if buf.is_empty() {
            return Ok(());
        }
        if offset >= self.data.len() as u64 {
            buf.fill(0);
            return Ok(());
        }
        let start = offset as usize;
        let avail = (self.data.len() - start).min(buf.len());
        buf[..avail].copy_from_slice(&self.data[start..start + avail]);
        if avail < buf.len() {
            buf[avail..].fill(0);
        }
        Ok(())
    }
}

#[cfg(feature = "format-images")]
fn exercise_volume(vol: &FsVolume) {
    for node in vol.nodes.iter().take(64) {
        let _ = vol.read_node_bytes(node, 64 * 1024);
    }
}

/// Decompress an untrusted LZFSE stream with a bounded output size.
#[cfg(feature = "format-images")]
pub fn probe_lzfse(data: &[u8], max_out: usize) {
    let _ = lzfse::decompress(data, max_out);
}

/// Parse an untrusted Apple DMG/UDIF image from disk.
#[cfg(feature = "format-images")]
pub fn probe_dmg(path: &Path) {
    let _ = dmg_udif::parse_dmg_sections(path);
    if let Ok(partitions) = dmg_udif::parse_dmg_partitions(path) {
        // Reading a BLKX partition exercises the raw/zlib/bzip2/LZFSE chunk
        // decompressor inside dmg_udif, not just the plist parser.
        for part in partitions.into_iter().take(4) {
            let mut probe = [0u8; 4096];
            let _ = part.disk.read_at(0, &mut probe);
            let _ = virtual_disk::detect_partitions(&*part.disk, 512);
            if let Some(vol) = FsVolume::scan(part.disk.clone()) {
                exercise_volume(&vol);
            }
        }
    }
}

#[cfg(feature = "format-images")]
fn exercise_virtual_disk(info: &virtual_disk::DiskImageInfo) {
    let mut probe = [0u8; 512];
    let _ = info.disk.read_at(0, &mut probe);
    let sectors = [info.logical_sector_size, 512, 4096];
    for sector in sectors {
        let parts = virtual_disk::detect_partitions(&*info.disk, sector);
        for part in parts.into_iter().take(4) {
            let window: std::sync::Arc<dyn DiskReader> =
                std::sync::Arc::new(OwnedWindowDisk::new(info.disk.clone(), part.base, part.len));
            if let Some(vol) = FsVolume::scan(window) {
                exercise_volume(&vol);
            }
        }
    }
}

/// Parse an untrusted VHD/VHDX image from disk and walk any detected partitions.
#[cfg(feature = "format-images")]
pub fn probe_virtual_disk(path: &Path) {
    if let Ok(info) = virtual_disk::open_vhd(path) {
        exercise_virtual_disk(&info);
    }
    if let Ok(info) = virtual_disk::open_vhdx(path) {
        exercise_virtual_disk(&info);
    }
}

/// Parse an in-memory disk image through MBR/GPT discovery and FAT/exFAT/NTFS.
#[cfg(feature = "format-images")]
pub fn probe_diskfs(data: &[u8]) {
    let disk: std::sync::Arc<dyn DiskReader> = std::sync::Arc::new(SliceDisk {
        data: data.to_vec(),
    });
    for sector in [512u64, 4096] {
        let parts = virtual_disk::detect_partitions(&*disk, sector);
        for part in parts.into_iter().take(4) {
            let window: std::sync::Arc<dyn DiskReader> =
                std::sync::Arc::new(OwnedWindowDisk::new(disk.clone(), part.base, part.len));
            if let Some(vol) = FsVolume::scan(window) {
                exercise_volume(&vol);
            }
        }
    }
    if let Some(vol) = FsVolume::scan(disk) {
        exercise_volume(&vol);
    }
}

/// Exercise the Inno Setup password/key-derivation primitives with attacker data.
///
/// PBKDF2 iteration counts are clamped so mutations cannot turn this into a
/// CPU-exhaustion oracle.
#[cfg(feature = "format-installers")]
pub fn probe_inno_crypto(data: &[u8]) {
    if data.len() < 17 {
        return;
    }
    let raw_pwd = &data[..data.len().min(48)];
    let password = String::from_utf8_lossy(raw_pwd);

    let mut salt16 = [0u8; 16];
    salt16.copy_from_slice(&data[..16]);
    let mut salt8 = [0u8; 8];
    salt8.copy_from_slice(&data[..8]);

    let mut key = [0u8; 32];
    for (i, b) in key.iter_mut().enumerate() {
        *b = data[i % data.len()];
    }
    let mut nonce = [0u8; 24];
    for (i, b) in nonce.iter_mut().enumerate() {
        *b = data[(i * 3) % data.len()];
    }

    let iterations =
        (u32::from_le_bytes([data[1], data[2], data[3], data[4]]) % 256).saturating_add(1);
    let _ = inno_crypto::password_bytes_utf16le(&password);
    let derived = inno_crypto::derive_modern_key(&password, &salt16, iterations);
    let _ = inno_crypto::password_test_verifier(&derived, &nonce);
    let start_offset = u64::from_le_bytes([
        data[5], data[6], data[7], data[8], data[9], data[10], data[11], data[12],
    ]);
    let first_slice = u32::from_le_bytes([data[13], data[14], data[15], data[16]]);
    let chunk = inno_crypto::chunk_nonce(&nonce, start_offset, first_slice);
    let _ = inno_crypto::base_nonce_bytes(start_offset, first_slice, [1, 2, 3]);

    let mut buf = data[..data.len().min(512)].to_vec();
    inno_crypto::apply_xchacha20(&derived, &chunk, &mut buf);

    let use_sha1 = data[0] & 1 == 0;
    let unicode = data[0] & 2 == 0;
    let _ = inno_crypto::legacy_arc4_chunk_key(&password, &salt8, use_sha1, unicode);
    inno_crypto::decrypt_legacy_chunk(&password, &salt8, use_sha1, unicode, &mut buf);
    let stored_len = data.len().min(32);
    let _ = inno_crypto::legacy_password_hash_matches(
        &password,
        &data[..stored_len],
        &salt8,
        use_sha1,
        unicode,
    );
}

/// Parse an untrusted UDF (Universal Disc Format) image and walk its file records.
#[cfg(feature = "format-images")]
pub fn probe_udf(path: &Path) {
    if let Ok((volume_id, records)) = super::udf::parse_udf_records(path) {
        let _ = volume_id;
        for rec in records.iter().take(64) {
            let _ = super::udf::read_udf_entry_bytes(path, &rec.path, 64 * 1024);
        }
    }
}

/// Parse an untrusted Windows Imaging Format (WIM) container.
#[cfg(feature = "format-images")]
pub fn probe_wim(path: &Path) {
    if let Ok((info, entries)) = super::wim::list_wim(path) {
        let _ = info;
        for entry in entries.iter().take(64) {
            let _ = super::wim::read_wim_entry_bytes(path, &entry.path, 64 * 1024);
        }
    }
}

/// Parse an untrusted Windows Installer package (MSI / MSP / MST).
#[cfg(feature = "format-installers")]
pub fn probe_msi(path: &Path) {
    let _ = super::installer::list_msi(path);
    if super::msi::is_msp_path(path) {
        let _ = super::msi::list_msp(path, 0);
    }
}

/// Parse an untrusted NSIS installer and walk its reconstructed file tree.
#[cfg(feature = "format-installers")]
pub fn probe_nsis(path: &Path) {
    let size = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    if let Ok(Some((info, entries))) = super::nsis_tree::try_list_nsis(path, size) {
        let _ = info;
        for entry in entries.iter().take(32) {
            let _ = super::nsis_tree::try_read_nsis_entry_bytes(path, &entry.path, 64 * 1024);
        }
    }
}

/// Parse an untrusted PAR2 recovery-set index and its volume packets.
pub fn probe_par2(path: &Path) {
    let _ = crate::par2::verify_par2(path);
}

/// Run the raw `PK\x03\x04` local-header scanner over an untrusted ZIP.
pub fn probe_zip_salvage(path: &Path) {
    let out_dir = match tempfile::tempdir() {
        Ok(d) => d,
        Err(_) => return,
    };
    let opts = crate::types::ExtractOptions::default();
    let cancel = crate::types::CancelToken::new();
    let _ = super::zip_engine::salvage_damaged_zip(path, out_dir.path(), &opts, &cancel);
}
