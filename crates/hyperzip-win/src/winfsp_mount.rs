//! Optional read-only WinFsp volume mounting.
//!
//! WinFsp is **not** linked at build time. `winfsp-x64.dll` is discovered from the
//! WinFsp installation registry key (or `PATH`) and loaded lazily on the first mount
//! request, so HyperZip keeps working unchanged when WinFsp is not installed.
//!
//! Only the read side of `FSP_FILE_SYSTEM_INTERFACE` is implemented; all mutating
//! operations are left NULL (WinFsp answers them with `STATUS_INVALID_DEVICE_REQUEST`)
//! and `VolumeParams.ReadOnlyVolume` is set. The file-system callbacks bridge to the
//! platform-independent [`ReadOnlyVolume`] trait, which `hyperzip-core` implements for
//! `.zip` / `.7z` / `.iso` / `.vhd` archives.

use std::fmt;

/// FILETIME (100 ns ticks since 1601-01-01) metadata for one virtual node.
#[derive(Clone, Debug, Default)]
pub struct NodeInfo {
    /// Final path component (UTF-8, WinFsp receives it as UTF-16).
    pub name: String,
    pub is_dir: bool,
    pub size: u64,
    /// Stable index number reported to the FSD.
    pub index: u64,
    pub creation_time: u64,
    pub last_access_time: u64,
    pub last_write_time: u64,
}

impl NodeInfo {
    /// Win32 file attributes used by `FSP_FSCTL_FILE_INFO::FileAttributes`.
    pub fn attributes(&self) -> u32 {
        if self.is_dir {
            0x0000_0010 // FILE_ATTRIBUTE_DIRECTORY
        } else {
            0x0000_0080 // FILE_ATTRIBUTE_NORMAL
        }
    }
}

/// A format-agnostic, case-insensitive, offset-addressable read-only tree.
///
/// Implementations are called from WinFsp dispatcher threads, hence `Send + Sync`.
/// `path` uses `/` separators, has no leading/trailing slash, and `""` is the root.
pub trait ReadOnlyVolume: Send + Sync + 'static {
    /// Volume label shown in Explorer (at most 32 UTF-16 units).
    fn label(&self) -> &str;
    /// Total logical size reported by `GetVolumeInformation` (bytes).
    fn total_size(&self) -> u64;
    /// Look up one node. Returns `None` for a missing path.
    fn node(&self, path: &str) -> Option<NodeInfo>;
    /// Direct children of a directory (never includes `.` / `..`).
    fn children(&self, path: &str) -> Vec<NodeInfo>;
    /// Random access read. Returns the number of bytes placed in `buf` (0 at EOF).
    fn read_at(&self, path: &str, offset: u64, buf: &mut [u8]) -> std::io::Result<usize>;
}

/// Error returned by a foreground mount wait that ended abnormally.
#[derive(Debug)]
pub struct MountWaitError(pub String);

impl fmt::Display for MountWaitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for MountWaitError {}

#[cfg(windows)]
mod imp;
#[cfg(windows)]
pub use imp::{
    event_exists, free_drive_letters, is_winfsp_available, mount_readonly, request_unmount,
    winfsp_install_dir, MountHandle,
};

#[cfg(not(windows))]
mod stub {
    use super::*;
    use crate::{WinError, WinResult};

    /// A no-op handle used when compiling for a non-Windows target.
    pub struct MountHandle;

    impl MountHandle {
        pub fn drive(&self) -> Option<char> {
            None
        }
        pub fn event_name(&self) -> &str {
            ""
        }
        pub fn label(&self) -> &str {
            ""
        }
        pub fn stop(&self) {}
        pub fn wait(&self) -> Result<(), MountWaitError> {
            Err(MountWaitError(
                "WinFsp mounting requires Windows".to_string(),
            ))
        }
    }

    pub fn is_winfsp_available() -> bool {
        false
    }

    pub fn winfsp_install_dir() -> Option<std::path::PathBuf> {
        None
    }

    pub fn free_drive_letters() -> Vec<char> {
        Vec::new()
    }

    pub fn request_unmount(_event_name: &str) -> bool {
        false
    }

    pub fn event_exists(_event_name: &str) -> bool {
        false
    }

    pub fn mount_readonly(
        _volume: Box<dyn ReadOnlyVolume>,
        _drive: Option<char>,
        _label: Option<&str>,
    ) -> WinResult<MountHandle> {
        Err(WinError::Unsupported)
    }
}
#[cfg(not(windows))]
pub use stub::{
    event_exists, free_drive_letters, is_winfsp_available, mount_readonly, request_unmount,
    winfsp_install_dir, MountHandle,
};
