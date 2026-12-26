//! Regression tests for in-archive editing / cross-archive drag support:
//! adding or replacing entries straight from memory with explicit archive paths.

use hyperzip_core::types::{ArchiveFormat, CancelToken, CompressOptions};
use hyperzip_core::{HyperEngine, MemoryArchiveEntry};
use std::fs;
use tempfile::tempdir;

fn make_seed_archive(
    dir: &std::path::Path,
    file_name: &str,
    format: ArchiveFormat,
) -> std::path::PathBuf {
    let src = dir.join("seed_src");
    fs::create_dir_all(src.join("docs")).unwrap();
    fs::write(src.join("docs/base.txt"), b"base-v1").unwrap();
    fs::write(src.join("old.txt"), b"to-be-deleted").unwrap();
    let arc = dir.join(file_name);
    let opts = CompressOptions {
        format: Some(format),
        ..Default::default()
    };
    let cancel = CancelToken::new();
    HyperEngine::compress(&arc, &[src], &opts, &cancel, None).unwrap();
    arc
}

fn verify_memory_modify(arc: &std::path::Path) {
    let entries = vec![
        MemoryArchiveEntry {
            archive_path: "seed_src/docs/base.txt".to_string(),
            bytes: b"base-v2".to_vec(),
            is_dir: false,
        },
        MemoryArchiveEntry {
            archive_path: "seed_src/docs/dropped/copy.txt".to_string(),
            bytes: b"dropped bytes".to_vec(),
            is_dir: false,
        },
        MemoryArchiveEntry {
            archive_path: "seed_src/empty-dir".to_string(),
            bytes: Vec::new(),
            is_dir: true,
        },
    ];
    let cancel = CancelToken::new();
    HyperEngine::modify_entries_from_memory(
        arc,
        &entries,
        &["seed_src/old.txt".to_string()],
        &CompressOptions::default(),
        None,
        false,
        &cancel,
        None,
    )
    .unwrap();

    let (_, listed) = HyperEngine::list(arc, Default::default(), None, false).unwrap();
    let paths: Vec<&str> = listed.iter().map(|e| e.path.as_str()).collect();
    assert!(paths.contains(&"seed_src/docs/base.txt"), "{paths:?}");
    assert!(
        paths.contains(&"seed_src/docs/dropped/copy.txt"),
        "{paths:?}"
    );
    assert!(!paths.contains(&"seed_src/old.txt"), "{paths:?}");
    assert!(
        listed
            .iter()
            .any(|e| e.is_dir && e.path.trim_end_matches('/') == "seed_src/empty-dir"),
        "{paths:?}"
    );

    let base = listed
        .iter()
        .find(|e| e.path == "seed_src/docs/base.txt")
        .unwrap();
    let bytes =
        HyperEngine::read_entry_bytes(arc, base, Default::default(), None, false, 1024).unwrap();
    assert_eq!(bytes, b"base-v2");

    let dropped = listed
        .iter()
        .find(|e| e.path == "seed_src/docs/dropped/copy.txt")
        .unwrap();
    let bytes =
        HyperEngine::read_entry_bytes(arc, dropped, Default::default(), None, false, 1024).unwrap();
    assert_eq!(bytes, b"dropped bytes");
}

#[test]
fn modify_entries_from_memory_zip() {
    let dir = tempdir().unwrap();
    let arc = make_seed_archive(dir.path(), "memory.zip", ArchiveFormat::Zip);
    verify_memory_modify(&arc);
}

#[test]
fn modify_entries_from_memory_7z() {
    let dir = tempdir().unwrap();
    let arc = make_seed_archive(dir.path(), "memory.7z", ArchiveFormat::SevenZ);
    verify_memory_modify(&arc);
}

#[test]
fn replace_entry_bytes_unknown_path_is_created_as_fallback() {
    let dir = tempdir().unwrap();
    let arc = make_seed_archive(dir.path(), "replace.zip", ArchiveFormat::Zip);
    let cancel = CancelToken::new();
    HyperEngine::replace_entry_bytes(
        &arc,
        "seed_src/docs/new.txt",
        b"created via replace",
        &CompressOptions::default(),
        None,
        false,
        &cancel,
        None,
    )
    .unwrap();
    let (_, listed) = HyperEngine::list(&arc, Default::default(), None, false).unwrap();
    let entry = listed
        .iter()
        .find(|e| e.path == "seed_src/docs/new.txt")
        .unwrap();
    let bytes =
        HyperEngine::read_entry_bytes(&arc, entry, Default::default(), None, false, 1024).unwrap();
    assert_eq!(bytes, b"created via replace");
}
