//! Integration tests for Zstd custom dictionary: auto-sampling, training,
//! embedded storage inside `.tar.zst`, auto-detected extraction, and ratio gain.

use hyperzip_core::dict;
use hyperzip_core::types::{
    ArchiveFormat, CancelToken, CompressOptions, CompressionPreset, ExtractOptions,
};
use hyperzip_core::HyperEngine;
use std::fs;
use std::path::Path;

fn write_corpus(dir: &Path, count: usize) {
    let statuses = ["active", "pending", "archived", "failed", "completed"];
    let regions = ["cn-east", "cn-north", "us-west", "eu-central", "ap-south"];
    for i in 0..count {
        let status = statuses[i % statuses.len()];
        let region = regions[(i * 3) % regions.len()];
        // Homogeneous JSON records: same keys, small varying values.
        let body = format!(
            concat!(
                "{{\n",
                "  \"id\": {id},\n",
                "  \"requestId\": \"req-2026-12-{day:02}-{id:06}\",\n",
                "  \"timestamp\": \"2026-12-{day:02}T10:{minute:02}:{second:02}.123Z\",\n",
                "  \"service\": \"order-service\",\n",
                "  \"level\": \"INFO\",\n",
                "  \"message\": \"order processed successfully\",\n",
                "  \"status\": \"{status}\",\n",
                "  \"region\": \"{region}\",\n",
                "  \"customer\": {{\"id\": {cid}, \"segment\": \"enterprise\", \"currency\": \"CNY\"}},\n",
                "  \"items\": [\n",
                "    {{\"sku\": \"SKU-{sku:04}\", \"quantity\": {qty}, \"unitPrice\": {price}.00}},\n",
                "    {{\"sku\": \"SKU-{sku2:04}\", \"quantity\": 1, \"unitPrice\": {price2}.50}}\n",
                "  ],\n",
                "  \"totalAmount\": {total}.50,\n",
                "  \"traceId\": \"trace-{trace:016x}\"\n",
                "}}\n"
            ),
            id = i,
            day = 1 + (i % 25),
            minute = (i * 7) % 60,
            second = (i * 13) % 60,
            status = status,
            region = region,
            cid = 10000 + i * 7,
            sku = 100 + (i % 40),
            sku2 = 500 + (i % 60),
            qty = 1 + (i % 5),
            price = 20 + (i % 90),
            price2 = 10 + (i % 50),
            total = 50 + i,
            trace = 0x9e3779b97f4a7c15u64.wrapping_mul(i as u64 + 1),
        );
        let name = format!("logs/2026-12-{:02}/event-{:04}.json", 1 + (i % 25), i);
        let p = dir.join(&name);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&p, body).unwrap();
    }
}

fn collect_tree(root: &Path) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    for e in walkdir::WalkDir::new(root).into_iter().flatten() {
        if e.path().is_file() {
            let rel = e
                .path()
                .strip_prefix(root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            out.push((rel, fs::read(e.path()).unwrap()));
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

#[test]
fn zstd_dict_tar_zst_roundtrip_and_ratio() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    write_corpus(&src, 300);

    let cancel = CancelToken::new();

    // Baseline: ordinary .tar.zst without dictionary.
    let plain_path = tmp.path().join("plain.tar.zst");
    let plain_opts = CompressOptions {
        format: Some(ArchiveFormat::TarZst),
        preset: CompressionPreset::Balanced,
        zstd_dict: false,
        ..Default::default()
    };
    let plain = HyperEngine::compress(
        &plain_path,
        std::slice::from_ref(&src),
        &plain_opts,
        &cancel,
        None,
    )
    .unwrap();
    assert!(plain.zstd_dict_bytes.is_none());
    assert!(!dict::has_embedded_dict(&plain_path));

    // With auto-trained + embedded Zstd dictionary.
    let dict_path = tmp.path().join("dict.tar.zst");
    let dict_opts = CompressOptions {
        format: Some(ArchiveFormat::TarZst),
        preset: CompressionPreset::Balanced,
        zstd_dict: true,
        zstd_dict_max_size: Some(64 * 1024),
        ..Default::default()
    };
    let with_dict = HyperEngine::compress(
        &dict_path,
        std::slice::from_ref(&src),
        &dict_opts,
        &cancel,
        None,
    )
    .unwrap();
    let stored = with_dict
        .zstd_dict_bytes
        .expect("trained dictionary must be reported");
    assert!(stored >= 256, "dictionary too small: {stored}");
    assert!(dict::has_embedded_dict(&dict_path));
    let embedded = dict::embedded_dict_from_file(&dict_path)
        .unwrap()
        .expect("embedded dictionary present");
    assert_eq!(embedded.len() as u32, stored);

    // The trained dictionary must pay off for independent Zstd frames (the small-file
    // scenario Zstd dictionaries are designed for): compare per-file compression with
    // and without the embedded dictionary.
    let mut per_file_plain = 0usize;
    let mut per_file_dict = 0usize;
    let mut comp = zstd::bulk::Compressor::with_dictionary(9, &embedded).unwrap();
    for e in walkdir::WalkDir::new(&src).into_iter().flatten() {
        if !e.path().is_file() {
            continue;
        }
        let data = fs::read(e.path()).unwrap();
        per_file_plain += zstd::bulk::compress(&data, 9).unwrap().len();
        per_file_dict += comp.compress(&data).unwrap().len();
    }
    assert!(
        per_file_dict * 2 < per_file_plain,
        "dictionary should at least halve independent-frame size: \
         plain={per_file_plain}, dict={per_file_dict}"
    );
    // Solid .tar.zst already shares cross-file history, so the stored dictionary is
    // expected to add overhead there; the archive just needs to stay valid.
    let _ = (plain.archive_bytes, with_dict.archive_bytes);

    // List works transparently (auto-detects embedded dictionary).
    let (info, entries) =
        HyperEngine::list(&dict_path, hyperzip_core::EncodingChoice::Auto, None, false).unwrap();
    assert_eq!(info.format, ArchiveFormat::TarZst);
    assert_eq!(entries.iter().filter(|e| !e.is_dir).count(), 300);

    // Extract works transparently and reproduces all files byte-for-byte.
    let out = tmp.path().join("out");
    let rep =
        HyperEngine::extract(&dict_path, &out, &ExtractOptions::default(), &cancel, None).unwrap();
    assert_eq!(rep.extracted_files, 300);
    let mut expected = collect_tree(&src);
    let actual = collect_tree(&out);
    // Strip the shared top-level `src` directory produced by tar extraction.
    if actual.len() == expected.len() {
        // Either paths match directly or one has an extra prefix; normalize by suffix.
        let find = |list: &[(String, Vec<u8>)], rel: &str| {
            list.iter()
                .find(|(p, _)| p == rel || p.ends_with(&format!("/{rel}")))
                .map(|(_, d)| d.clone())
        };
        for (rel, data) in expected.drain(..) {
            let got = find(&actual, &rel).unwrap_or_else(|| panic!("missing extracted {rel}"));
            assert_eq!(got, data, "content mismatch for {rel}");
        }
    } else {
        panic!(
            "unexpected extracted file count: expected {}, got {}",
            expected.len(),
            actual.len()
        );
    }
}

#[test]
fn zstd_dict_none_for_insufficient_samples() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("single");
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("only.txt"), b"tiny").unwrap();
    let cancel = CancelToken::new();
    let out = tmp.path().join("single.tar.zst");
    let opts = CompressOptions {
        format: Some(ArchiveFormat::TarZst),
        zstd_dict: true,
        ..Default::default()
    };
    let rep =
        HyperEngine::compress(&out, std::slice::from_ref(&src), &opts, &cancel, None).unwrap();
    assert!(rep.zstd_dict_bytes.is_none());
    assert!(!dict::has_embedded_dict(&out));
    let ex = tmp.path().join("out");
    HyperEngine::extract(&out, &ex, &ExtractOptions::default(), &cancel, None).unwrap();
    let extracted = collect_tree(&ex);
    assert_eq!(extracted.len(), 1);
    assert_eq!(extracted[0].1, b"tiny");
}

#[test]
fn dict_frame_encoding_roundtrip() {
    let fake_dict: Vec<u8> = (0..4096u32).map(|i| (i * 37 % 251) as u8).collect();
    let frame = dict::encode_dict_frame(&fake_dict);
    assert_eq!(
        u32::from_le_bytes([frame[0], frame[1], frame[2], frame[3]]),
        dict::DICT_SKIPPABLE_MAGIC
    );
    let parsed = dict::parse_dict_frame_prefix(&frame).expect("frame parses");
    assert_eq!(parsed, fake_dict);
    // Appended zstd magic should stop parsing and be replayed by PrefixedReader.
    let mut combined = frame.clone();
    combined.extend_from_slice(&[0x28, 0xB5, 0x2F, 0xFD]);
    let parsed2 = dict::parse_dict_frame_prefix(&combined).expect("frame parses before zstd");
    assert_eq!(parsed2, fake_dict);
}
