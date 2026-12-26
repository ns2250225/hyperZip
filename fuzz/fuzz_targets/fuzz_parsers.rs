#![no_main]

use hyperzip_core::encoding::EncodingChoice;
use hyperzip_core::formats::fuzz_api;
use hyperzip_core::security::{sanitize_archive_path, SecurityPolicy};
use hyperzip_core::HyperEngine;
use libfuzzer_sys::fuzz_target;
use std::path::Path;

/// Number of direct parser probes selected by the selector byte.
const PROBE_COUNT: usize = 11;

fuzz_target!(|data: &[u8]| {
    if data.is_empty() {
        return;
    }

    // 1. Fuzz Zip Slip path sanitizer
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = sanitize_archive_path(s, Path::new("C:/sandbox"), &SecurityPolicy::default());
    }

    // 2. Fuzz archive header parsers across formats based on selector byte
    let exts = [
        "zip", "7z", "tar", "tar.gz", "tar.zst", "tar.br", "tar.lz4", "cab", "ar", "cpio", "rpm",
        "iso", "wim", "esd", "swm", "msi", "exe", "dmg", "vhd", "vhdx", "lzh",
    ];
    let ext = exts[(data[0] as usize) % exts.len()];
    if let Ok(tmp) = tempfile::tempdir() {
        let path = tmp.path().join(format!("input.{ext}"));
        if std::fs::write(&path, &data[1..]).is_ok() {
            let _ = HyperEngine::list(&path, EncodingChoice::Auto, None, false);
        }

        // 3. Fuzz the newer untrusted-input parsers directly (deeper coverage than
        //    the format-dispatch path above). Selector byte picks one per iteration.
        let body = &data[1..];
        match (data[0] as usize) % PROBE_COUNT {
            0 => fuzz_api::probe_lzfse(body, 4 * 1024 * 1024),
            1 => {
                let p = tmp.path().join("direct.dmg");
                if std::fs::write(&p, body).is_ok() {
                    fuzz_api::probe_dmg(&p);
                }
            }
            2 => {
                let p = tmp.path().join("direct.vhd");
                if std::fs::write(&p, body).is_ok() {
                    fuzz_api::probe_virtual_disk(&p);
                }
            }
            3 => fuzz_api::probe_diskfs(body),
            4 => fuzz_api::probe_inno_crypto(body),
            // --- Second wave: high-complexity parsers that used to be uncovered ---
            5 => {
                // UDF (Universal Disc Format) image parser.
                let p = tmp.path().join("direct.udf");
                if std::fs::write(&p, body).is_ok() {
                    fuzz_api::probe_udf(&p);
                }
            }
            6 => {
                // Windows Imaging Format (WIM) container parser.
                let p = tmp.path().join("direct.wim");
                if std::fs::write(&p, body).is_ok() {
                    fuzz_api::probe_wim(&p);
                }
            }
            7 => {
                // Windows Installer database (MSI / MSP / MST) parser.
                let p = tmp.path().join("direct.msi");
                if std::fs::write(&p, body).is_ok() {
                    fuzz_api::probe_msi(&p);
                }
            }
            8 => {
                // NSIS installer script-bytecode parser.
                let p = tmp.path().join("direct.exe");
                if std::fs::write(&p, body).is_ok() {
                    fuzz_api::probe_nsis(&p);
                }
            }
            9 => {
                // PAR2 recovery-set packet parser.
                let p = tmp.path().join("direct.par2");
                if std::fs::write(&p, body).is_ok() {
                    fuzz_api::probe_par2(&p);
                }
            }
            _ => {
                // Raw ZIP local-header salvager (damaged-archive recovery path).
                let p = tmp.path().join("direct.zip");
                if std::fs::write(&p, body).is_ok() {
                    fuzz_api::probe_zip_salvage(&p);
                }
            }
        }
    }
});
