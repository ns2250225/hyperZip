//! Read-only archive mounting: a format-agnostic, offset-addressable virtual tree.
//!
//! `hyperzip-win` owns the WinFsp FFI and drives the callbacks; this module supplies
//! the data side through [`hyperzip_win::winfsp_mount::ReadOnlyVolume`]. Where the
//! container allows it (Stored ZIP entries, UDF/ISO9660 extents, VHD partition images)
//! reads go straight to a byte offset in the archive file — no decompression, no
//! extraction — which is what makes executing / randomly seeking large in-package
//! assets practical. Compressed ZIP, 7z and legacy ISO9660 entries are decompressed
//! once and kept in a bounded in-memory cache.

pub mod backends;

use hyperzip_win::winfsp_mount::{MountHandle, NodeInfo, ReadOnlyVolume};
use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use crate::encoding::EncodingChoice;
use crate::error::{HyperError, HyperResult};
use crate::types::ArchiveFormat;

/// Bounded cache for entries that must be decompressed before random reads.
const CACHE_LIMIT: usize = 256 * 1024 * 1024;

/// Options for the optional read-only WinFsp mount.
#[derive(Debug, Clone)]
pub struct MountOptions {
    pub password: Option<String>,
    pub use_vault: bool,
    pub encoding: EncodingChoice,
    /// `Some('X')` mounts at `X:`; `None` lets WinFsp choose a free drive from `Z:` down.
    pub drive: Option<char>,
    /// Explorer volume label (truncated to 32 UTF-16 units).
    pub label: Option<String>,
}

impl Default for MountOptions {
    fn default() -> Self {
        Self {
            password: None,
            use_vault: true,
            encoding: EncodingChoice::Auto,
            drive: None,
            label: None,
        }
    }
}

/// How the bytes of one virtual file are obtained.
#[derive(Clone)]
pub(crate) enum DataSource {
    /// Directories / empty files.
    None,
    /// Contiguous byte range in the archive file itself.
    Raw { offset: u64, length: u64 },
    /// UDF extents (possibly non-contiguous, possibly inline in the descriptor).
    Extents(Vec<Extent>),
    /// Compressed / encrypted ZIP entry (decompress once, then cache).
    Zip { index: usize },
    /// 7z entry (decompress once, then cache).
    SevenZ,
    /// Legacy ISO9660 entry (cached full read).
    IsoEntry,
}

#[derive(Clone)]
pub(crate) enum Extent {
    Disk { offset: u64, length: u64 },
    Inline(Vec<u8>),
}

/// One entry produced by a format backend.
#[allow(dead_code)]
pub(crate) struct TreeEntry {
    pub path: String,
    pub is_dir: bool,
    pub size: u64,
    pub source: DataSource,
    pub modified: Option<String>,
}

pub(crate) struct LoadedVolume {
    pub label: String,
    pub format: ArchiveFormat,
    pub total_size: u64,
    pub entries: Vec<TreeEntry>,
    pub passwords: Vec<String>,
}

pub(crate) struct MountNode {
    pub info: NodeInfo,
    pub source: DataSource,
    pub children: Vec<usize>,
}

struct ContentCache {
    bytes: usize,
    entries: HashMap<String, Vec<u8>>,
    order: VecDeque<String>,
}

impl ContentCache {
    fn new() -> Self {
        Self {
            bytes: 0,
            entries: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    fn insert(&mut self, key: String, data: Vec<u8>) {
        if let Some(old) = self.entries.remove(&key) {
            self.bytes = self.bytes.saturating_sub(old.len());
            self.order.retain(|k| k != &key);
        }
        while self.bytes.saturating_add(data.len()) > CACHE_LIMIT {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            if let Some(old) = self.entries.remove(&oldest) {
                self.bytes = self.bytes.saturating_sub(old.len());
            }
        }
        self.bytes = self.bytes.saturating_add(data.len());
        self.order.push_back(key.clone());
        self.entries.insert(key, data);
    }
}

fn normalize(path: &str) -> String {
    path.replace('\\', "/").trim_matches('/').trim().to_string()
}

fn key_of(path: &str) -> String {
    normalize(path).to_lowercase()
}

/// FILETIME (100 ns ticks since 1601-01-01) from a `SystemTime`.
fn filetime(t: std::time::SystemTime) -> u64 {
    const UNIX_TO_FILETIME: u64 = 11_644_473_600 * 10_000_000;
    t.duration_since(std::time::UNIX_EPOCH)
        .map(|d| UNIX_TO_FILETIME + d.as_secs().saturating_mul(10_000_000))
        .unwrap_or(UNIX_TO_FILETIME)
}

fn archive_filetime(path: &Path) -> u64 {
    std::fs::metadata(path)
        .and_then(|m| m.modified())
        .map(filetime)
        .unwrap_or_else(|_| filetime(std::time::SystemTime::now()))
}

/// A case-insensitive directory tree built from a flat entry list.
pub(crate) struct TreeBuilder {
    pub nodes: Vec<MountNode>,
    pub by_path: HashMap<String, usize>,
    times: u64,
}

impl TreeBuilder {
    pub fn new(times: u64) -> Self {
        let root = MountNode {
            info: NodeInfo {
                name: String::new(),
                is_dir: true,
                size: 0,
                index: 0,
                creation_time: times,
                last_access_time: times,
                last_write_time: times,
            },
            source: DataSource::None,
            children: Vec::new(),
        };
        Self {
            nodes: vec![root],
            by_path: HashMap::from([(String::new(), 0usize)]),
            times,
        }
    }

    fn node_info(&self, name: &str, is_dir: bool, size: u64, index: usize) -> NodeInfo {
        NodeInfo {
            name: name.to_string(),
            is_dir,
            size,
            index: index as u64,
            creation_time: self.times,
            last_access_time: self.times,
            last_write_time: self.times,
        }
    }

    fn ensure_parents(&mut self, path: &str) -> usize {
        let parts: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
        let mut parent = 0usize;
        for i in 0..parts.len().saturating_sub(1) {
            let key = parts[..=i].join("/").to_lowercase();
            if let Some(&idx) = self.by_path.get(&key) {
                parent = idx;
                continue;
            }
            let idx = self.nodes.len();
            let info = self.node_info(parts[i], true, 0, idx);
            self.nodes.push(MountNode {
                info,
                source: DataSource::None,
                children: Vec::new(),
            });
            self.by_path.insert(key, idx);
            self.nodes[parent].children.push(idx);
            parent = idx;
        }
        parent
    }

    pub fn insert(&mut self, entry: TreeEntry) {
        let path = normalize(&entry.path);
        if path.is_empty() {
            return;
        }
        let parent = self.ensure_parents(&path);
        let key = path.to_lowercase();
        let name = path.rsplit('/').next().unwrap_or(&path).to_string();
        if let Some(&idx) = self.by_path.get(&key) {
            self.nodes[idx].info.is_dir = entry.is_dir;
            self.nodes[idx].info.size = entry.size;
            self.nodes[idx].source = entry.source;
            return;
        }
        let idx = self.nodes.len();
        let info = self.node_info(&name, entry.is_dir, entry.size, idx);
        self.nodes.push(MountNode {
            info,
            source: entry.source,
            children: Vec::new(),
        });
        self.by_path.insert(key, idx);
        self.nodes[parent].children.push(idx);
    }
}

/// A mounted, read-only view of an archive/image.
pub struct MountedArchive {
    path: PathBuf,
    format: ArchiveFormat,
    label: String,
    total_size: u64,
    nodes: Vec<MountNode>,
    by_path: HashMap<String, usize>,
    passwords: Vec<String>,
    cache: Mutex<ContentCache>,
}

impl MountedArchive {
    /// Inspect the container and build its virtual directory tree.
    pub fn open(path: &Path, opts: &MountOptions) -> HyperResult<Self> {
        if !path.exists() {
            return Err(HyperError::InvalidArgument(format!(
                "Archive not found: {}",
                path.display()
            )));
        }
        let format = ArchiveFormat::detect(path).ok_or_else(|| {
            HyperError::UnsupportedFormat(format!(
                "Mount requires .zip / .7z / .iso / .vhd / .vhdx: {}",
                path.display()
            ))
        })?;
        let loaded = backends::load(path, format, opts)?;
        let times = archive_filetime(path);
        let mut builder = TreeBuilder::new(times);
        for entry in loaded.entries {
            builder.insert(entry);
        }
        let total_size = builder
            .nodes
            .iter()
            .filter(|n| !n.info.is_dir)
            .map(|n| n.info.size)
            .sum::<u64>()
            .max(1024 * 1024);
        Ok(Self {
            path: path.to_path_buf(),
            format: loaded.format,
            label: loaded.label,
            total_size: total_size.max(loaded.total_size),
            nodes: builder.nodes,
            by_path: builder.by_path,
            passwords: loaded.passwords,
            cache: Mutex::new(ContentCache::new()),
        })
    }

    pub fn archive_path(&self) -> &Path {
        &self.path
    }

    pub fn format(&self) -> ArchiveFormat {
        self.format
    }

    fn idx(&self, path: &str) -> Option<usize> {
        self.by_path.get(&key_of(path)).copied()
    }

    fn read_raw(
        &self,
        base: u64,
        length: u64,
        offset: u64,
        buf: &mut [u8],
    ) -> std::io::Result<usize> {
        if offset >= length || buf.is_empty() {
            return Ok(0);
        }
        let want = buf.len().min((length - offset) as usize);
        let mut f = File::open(&self.path)?;
        f.seek(SeekFrom::Start(base.saturating_add(offset)))?;
        let mut done = 0;
        while done < want {
            let n = f.read(&mut buf[done..want])?;
            if n == 0 {
                break;
            }
            done += n;
        }
        Ok(done)
    }

    fn read_extents(
        &self,
        extents: &[Extent],
        offset: u64,
        buf: &mut [u8],
    ) -> std::io::Result<usize> {
        let mut cursor = 0u64;
        let mut done = 0usize;
        for extent in extents {
            let (start, len, inline): (u64, u64, Option<&[u8]>) = match extent {
                Extent::Disk { offset: o, length } => (*o, *length, None),
                Extent::Inline(data) => (0, data.len() as u64, Some(data)),
            };
            let end = cursor.saturating_add(len);
            if end <= offset {
                cursor = end;
                continue;
            }
            let skip = offset.saturating_sub(cursor);
            let available = len.saturating_sub(skip);
            if available == 0 || done >= buf.len() {
                cursor = end;
                continue;
            }
            let take = available.min((buf.len() - done) as u64) as usize;
            match inline {
                Some(data) => {
                    let from = skip as usize;
                    buf[done..done + take].copy_from_slice(&data[from..from + take]);
                    done += take;
                }
                None => {
                    let n = self.read_raw(start, len, skip, &mut buf[done..done + take])?;
                    done += n;
                    if n < take {
                        break;
                    }
                }
            }
            cursor = end;
            if done >= buf.len() {
                break;
            }
        }
        Ok(done)
    }

    fn read_cached<F>(
        &self,
        path: &str,
        offset: u64,
        buf: &mut [u8],
        loader: F,
    ) -> std::io::Result<usize>
    where
        F: FnOnce() -> std::io::Result<Vec<u8>>,
    {
        let key = key_of(path);
        let mut cache = self
            .cache
            .lock()
            .map_err(|_| std::io::Error::other("mount cache lock poisoned"))?;
        if !cache.entries.contains_key(&key) {
            let data = loader()?;
            cache.insert(key.clone(), data);
        }
        let data = &cache.entries[&key];
        if offset >= data.len() as u64 || buf.is_empty() {
            return Ok(0);
        }
        let from = offset as usize;
        let n = buf.len().min(data.len() - from);
        buf[..n].copy_from_slice(&data[from..from + n]);
        Ok(n)
    }
}

impl ReadOnlyVolume for MountedArchive {
    fn label(&self) -> &str {
        &self.label
    }

    fn total_size(&self) -> u64 {
        self.total_size
    }

    fn node(&self, path: &str) -> Option<NodeInfo> {
        self.idx(path).map(|i| self.nodes[i].info.clone())
    }

    fn children(&self, path: &str) -> Vec<NodeInfo> {
        let Some(i) = self.idx(path) else {
            return Vec::new();
        };
        if !self.nodes[i].info.is_dir {
            return Vec::new();
        }
        self.nodes[i]
            .children
            .iter()
            .map(|&c| self.nodes[c].info.clone())
            .collect()
    }

    fn read_at(&self, path: &str, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        let Some(i) = self.idx(path) else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "no such virtual file",
            ));
        };
        let node = &self.nodes[i];
        if node.info.is_dir {
            return Ok(0);
        }
        match &node.source {
            DataSource::None => Ok(0),
            DataSource::Raw {
                offset: base,
                length,
            } => self.read_raw(*base, *length, offset, buf),
            DataSource::Extents(extents) => self.read_extents(extents, offset, buf),
            DataSource::Zip { index } => {
                let index = *index;
                let archive = self.path.clone();
                let passwords = self.passwords.clone();
                self.read_cached(path, offset, buf, move || {
                    crate::formats::zip_engine::read_zip_entry_bytes(
                        &archive,
                        index,
                        &passwords,
                        usize::MAX,
                    )
                    .map_err(std::io::Error::other)
                })
            }
            DataSource::SevenZ => {
                let entry = path.to_string();
                let loader_entry = entry.clone();
                let archive = self.path.clone();
                let passwords = self.passwords.clone();
                self.read_cached(&entry, offset, buf, move || {
                    crate::formats::sevenz_engine::read_7z_entry_bytes(
                        &archive,
                        &loader_entry,
                        &passwords,
                        usize::MAX,
                    )
                    .map_err(std::io::Error::other)
                })
            }
            DataSource::IsoEntry => {
                let entry = path.to_string();
                let loader_entry = entry.clone();
                let archive = self.path.clone();
                self.read_cached(&entry, offset, buf, move || {
                    crate::formats::readonly_images::read_iso_entry_bytes(
                        &archive,
                        &loader_entry,
                        usize::MAX,
                    )
                    .map_err(std::io::Error::other)
                })
            }
        }
    }
}

/// True when the optional WinFsp runtime is usable on this machine.
pub fn is_mount_available() -> bool {
    hyperzip_win::winfsp_mount::is_winfsp_available()
}

/// File extensions the read-only mount backends can serve as a virtual drive.
///
/// Mirrors the `AppliesTo` extension filter used by the Explorer context-menu verb.
pub const MOUNTABLE_EXTENSIONS: &[&str] = &[".iso", ".zip", ".7z", ".vhd", ".vhdx"];

/// True when the path looks like something the read-only mount backends can serve.
///
/// Cheap pre-check used by the GUI before attempting a mount, so unsupported files
/// get a clear message instead of a WinFsp error.
pub fn is_mountable(path: &Path) -> bool {
    matches!(
        ArchiveFormat::detect(path),
        Some(
            ArchiveFormat::Zip
                | ArchiveFormat::SevenZ
                | ArchiveFormat::Iso
                | ArchiveFormat::Vhd
                | ArchiveFormat::Vhdx
        )
    )
}

/// Free drive letters, `Z:` first.
pub fn free_drives() -> Vec<char> {
    hyperzip_win::winfsp_mount::free_drive_letters()
}

/// Install-directory of WinFsp, if registered (for UI hints).
pub fn winfsp_install_dir() -> Option<PathBuf> {
    hyperzip_win::winfsp_mount::winfsp_install_dir()
}

/// Ask an existing mount (possibly in another process) to unmount.
pub fn request_unmount(event_name: &str) -> bool {
    hyperzip_win::winfsp_mount::request_unmount(event_name)
}

/// Mount an archive/image as a read-only drive.
///
/// The returned handle owns the WinFsp dispatcher; keep it alive for as long as the
/// drive should stay mounted and call [`MountHandle::stop`] (or drop it) to unmount.
pub fn mount_archive(path: &Path, opts: &MountOptions) -> HyperResult<MountHandle> {
    let volume = MountedArchive::open(path, opts)?;
    let label = opts.label.clone().unwrap_or_else(|| volume.label.clone());
    Ok(hyperzip_win::winfsp_mount::mount_readonly(
        Box::new(volume),
        opts.drive,
        Some(&label),
    )?)
}

// ---------------------------------------------------------------------------
// Cross-process mount registry (small JSON files under %LOCALAPPDATA%\HyperZip\mounts)
// so `hzip unmount X:` and the GUI can find / release mounts owned by other processes.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct MountRecord {
    pub drive: String,
    pub archive: String,
    pub event: String,
    pub label: String,
    pub pid: u32,
}

pub fn mount_state_dir() -> PathBuf {
    let base = dirs::data_local_dir()
        .or_else(|| std::env::var_os("LOCALAPPDATA").map(PathBuf::from))
        .unwrap_or_else(std::env::temp_dir);
    base.join("HyperZip").join("mounts")
}

fn record_path(drive: char) -> PathBuf {
    mount_state_dir().join(format!("{}.json", drive.to_ascii_uppercase()))
}

pub fn register_mount(handle: &MountHandle, archive: &Path) -> HyperResult<()> {
    let Some(drive) = handle.drive() else {
        return Ok(());
    };
    let dir = mount_state_dir();
    std::fs::create_dir_all(&dir)?;
    let rec = MountRecord {
        drive: drive.to_ascii_uppercase().to_string(),
        archive: archive.to_string_lossy().into_owned(),
        event: handle.event_name().to_string(),
        label: handle.label().to_string(),
        pid: std::process::id(),
    };
    let json = serde_json::to_string_pretty(&rec)?;
    std::fs::write(record_path(drive), json)?;
    Ok(())
}

pub fn unregister_mount(drive: char) {
    let _ = std::fs::remove_file(record_path(drive));
}

/// All mount records, sorted by drive letter. Stale records are kept (the caller can
/// verify them with [`request_unmount`] / `active_mounts` probes).
pub fn active_mounts() -> Vec<MountRecord> {
    let Ok(rd) = std::fs::read_dir(mount_state_dir()) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in rd.flatten() {
        let p = entry.path();
        if p.extension().and_then(|s| s.to_str()) != Some("json") {
            continue;
        }
        if let Ok(text) = std::fs::read_to_string(&p) {
            if let Ok(rec) = serde_json::from_str::<MountRecord>(&text) {
                out.push(rec);
            }
        }
    }
    out.sort_by(|a, b| a.drive.cmp(&b.drive));
    out
}

/// Resolve a user-supplied target (`X`, `X:` or a stop-event name) and unmount it.
pub fn unmount(target: &str) -> HyperResult<bool> {
    let cleaned = target.trim().trim_end_matches(':').trim_end_matches('\\');
    let rec = if cleaned.len() == 1 {
        let drive = cleaned.chars().next().unwrap().to_ascii_uppercase();
        active_mounts()
            .into_iter()
            .find(|r| r.drive.eq_ignore_ascii_case(&drive.to_string()))
    } else {
        active_mounts().into_iter().find(|r| r.event == target)
    };
    let Some(rec) = rec else {
        return Ok(false);
    };
    let ok = request_unmount(&rec.event);
    if ok {
        if let Some(d) = rec.drive.chars().next() {
            unregister_mount(d);
        }
    } else {
        // Event is gone (process died / dispatcher stopped) — drop the stale record
        // so the GUI list recovers instead of showing a ghost mount forever.
        if !rec.is_alive() {
            if let Some(d) = rec.drive.chars().next() {
                unregister_mount(d);
            }
        }
    }
    Ok(ok)
}

/// Unmount every registered read-only mount. Returns how many were released
/// (stale records are pruned and not counted).
pub fn unmount_all() -> usize {
    let mut released = 0usize;
    for rec in active_mounts() {
        if !rec.is_alive() {
            if let Some(d) = rec.drive.chars().next() {
                unregister_mount(d);
            }
            continue;
        }
        if request_unmount(&rec.event) {
            if let Some(d) = rec.drive.chars().next() {
                unregister_mount(d);
            }
            released += 1;
        }
    }
    released
}

impl MountRecord {
    /// True when the named stop-event still exists — i.e. the owning process's
    /// WinFsp dispatcher is still running. A dead event means the mount is gone
    /// (abnormal disconnect / process exit) and the record is stale.
    pub fn is_alive(&self) -> bool {
        if self.event.is_empty() {
            return false;
        }
        hyperzip_win::winfsp_mount::event_exists(&self.event)
    }
}

/// Drop registry records whose dispatcher is no longer alive. Returns the
/// number of stale records removed.
pub fn prune_stale_mounts() -> usize {
    let mut removed = 0usize;
    for rec in active_mounts() {
        if !rec.is_alive() {
            if let Some(d) = rec.drive.chars().next() {
                unregister_mount(d);
            }
            removed += 1;
        }
    }
    removed
}
