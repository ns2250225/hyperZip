//! Win32 / WinFsp implementation of the optional read-only mount layer.
//!
//! `winfsp-x64.dll` is loaded with `LoadLibraryW` + `GetProcAddress`; no import
//! library, `bindgen`, or additional crate dependency is required. Struct layouts
//! below mirror `winfsp/inc/winfsp/fsctl.h` and `winfsp.h` (WinFsp 2.x, x64).

#![allow(clippy::too_many_arguments)]
// The ABI type aliases below mirror the WinFsp / Windows SDK names verbatim
// (`NTSTATUS`, `ULONG`, `PWSTR`, ...); renaming them would break the mapping
// between this file and `winfsp/inc/winfsp.h`.
#![allow(clippy::upper_case_acronyms)]

use super::{MountWaitError, NodeInfo, ReadOnlyVolume};
use crate::{WinError, WinResult};
use std::ffi::c_void;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU64, Ordering};
use std::sync::Arc;

use windows::core::{w, PCSTR, PCWSTR};
use windows::Win32::Foundation::{
    CloseHandle, FreeLibrary, LocalFree, BOOL, FARPROC, HANDLE, HLOCAL, HMODULE, WAIT_OBJECT_0,
};
use windows::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
use windows::Win32::Security::PSECURITY_DESCRIPTOR;
use windows::Win32::Storage::FileSystem::GetLogicalDrives;
use windows::Win32::System::Console::{
    SetConsoleCtrlHandler, CTRL_BREAK_EVENT, CTRL_CLOSE_EVENT, CTRL_C_EVENT,
};
use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows::Win32::System::Registry::{RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ};
use windows::Win32::System::Threading::{
    CreateEventW, OpenEventW, SetEvent, WaitForSingleObject, INFINITE,
    SYNCHRONIZATION_ACCESS_RIGHTS,
};

// ---------------------------------------------------------------------------
// NTSTATUS / FILETIME / constants
// ---------------------------------------------------------------------------

const STATUS_SUCCESS: i32 = 0;
const STATUS_OBJECT_NAME_NOT_FOUND: i32 = 0xC000_0034u32 as i32;
const STATUS_OBJECT_PATH_NOT_FOUND: i32 = 0xC000_003Au32 as i32;
const STATUS_BUFFER_OVERFLOW: i32 = 0x8000_0005u32 as i32;
const STATUS_INVALID_DEVICE_REQUEST: i32 = 0xC000_0010u32 as i32;
#[allow(dead_code)]
const STATUS_ACCESS_DENIED: i32 = 0xC000_0022u32 as i32;
const STATUS_END_OF_FILE: i32 = 0xC000_0011u32 as i32;
const STATUS_FILE_IS_A_DIRECTORY: i32 = 0xC000_00BAu32 as i32;
const STATUS_NOT_A_DIRECTORY: i32 = 0xC000_0103u32 as i32;
#[allow(dead_code)]
const STATUS_MEDIA_WRITE_PROTECTED: i32 = 0xC000_00A2u32 as i32;
const STATUS_IO_DEVICE_ERROR: i32 = 0xC000_0185u32 as i32;

#[allow(dead_code)]
const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
#[allow(dead_code)]
const FILE_ATTRIBUTE_NORMAL: u32 = 0x0000_0080;

/// `FILETIME` epoch offset: 1601-01-01 -> 1970-01-01 in 100 ns ticks.
const UNIX_TO_FILETIME: u64 = 11_644_473_600 * 10_000_000;

fn filetime_now() -> u64 {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    UNIX_TO_FILETIME + secs.saturating_mul(10_000_000)
}

fn align_up(v: u64, alignment: u64) -> u64 {
    (v + alignment - 1) & !(alignment - 1)
}

// ---------------------------------------------------------------------------
// WinFsp ABI (x64, WinFsp 2.x)
// ---------------------------------------------------------------------------

type NTSTATUS = i32;
type ULONG = u32;
type UINT32 = u32;
type UINT16 = u16;
type UINT64 = u64;
#[allow(non_camel_case_types)]
type SIZE_T = u64;
type BOOLEAN = u8;
type WCHAR = u16;
type PWSTR = *mut WCHAR;
type PVOID = *mut c_void;
type PULONG = *mut ULONG;
type PUINT32 = *mut UINT32;
#[allow(non_camel_case_types)]
type PSECURITY_DESCRIPTOR_FSP = *mut c_void;
#[allow(non_camel_case_types)]
type PSIZE_T = *mut SIZE_T;
type PNTSTATUS = *mut NTSTATUS;

/// Leading part of `FSP_FILE_SYSTEM`; the rest is opaque WinFsp-owned memory.
#[repr(C)]
struct FspFileSystem {
    version: UINT16,
    user_context: PVOID,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FspFsctlFileInfo {
    file_attributes: UINT32,
    reparse_tag: UINT32,
    allocation_size: UINT64,
    file_size: UINT64,
    creation_time: UINT64,
    last_access_time: UINT64,
    last_write_time: UINT64,
    change_time: UINT64,
    index_number: UINT64,
    hard_links: UINT32,
    ea_size: UINT32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct FspFsctlVolumeInfo {
    total_size: UINT64,
    free_size: UINT64,
    volume_label_length: UINT16,
    volume_label: [WCHAR; 32],
}

impl Default for FspFsctlVolumeInfo {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

/// `FSP_FSCTL_DIR_INFO` header: 104 bytes, name buffer starts at offset 104.
#[repr(C)]
#[derive(Clone, Copy)]
struct FspFsctlDirInfo {
    size: UINT16,
    _pad0: [u8; 6],
    file_info: FspFsctlFileInfo,
    next_offset: UINT64,
    _pad1: [u8; 16],
}

const DIR_INFO_HEADER: usize = 104;

/// `FSP_FSCTL_VOLUME_PARAMS`: 504 bytes, bitfields flattened into `flags1/flags2`.
#[repr(C)]
#[derive(Clone, Copy)]
struct FspFsctlVolumeParams {
    version: UINT16,
    sector_size: UINT16,
    sectors_per_allocation_unit: UINT16,
    max_component_length: UINT16,
    volume_creation_time: UINT64,
    volume_serial_number: UINT32,
    transact_timeout: UINT32,
    irp_timeout: UINT32,
    irp_capacity: UINT32,
    file_info_timeout: UINT32,
    flags1: UINT32,
    prefix: [WCHAR; 192],
    file_system_name: [WCHAR; 16],
    flags2: UINT32,
    volume_info_timeout: UINT32,
    dir_info_timeout: UINT32,
    security_timeout: UINT32,
    stream_info_timeout: UINT32,
    ea_timeout: UINT32,
    fsext_control_code: UINT32,
    reserved32: [UINT32; 1],
    reserved64: [UINT64; 2],
}

// flags1 bits
const VP_CASE_PRESERVED_NAMES: u32 = 1 << 1;
const VP_UNICODE_ON_DISK: u32 = 1 << 2;
const VP_READ_ONLY_VOLUME: u32 = 1 << 9;
const VP_ALWAYS_USE_DOUBLE_BUFFERING: u32 = 1 << 13;
// flags2 bits
const VP_UM_FILE_CONTEXT_IS_USER_CONTEXT2: u32 = 1 << 0;

type StubFn = unsafe extern "C" fn();
type GetVolumeInfoFn =
    unsafe extern "C" fn(*mut FspFileSystem, *mut FspFsctlVolumeInfo) -> NTSTATUS;
type GetSecurityByNameFn = unsafe extern "C" fn(
    *mut FspFileSystem,
    PWSTR,
    PUINT32,
    PSECURITY_DESCRIPTOR_FSP,
    PSIZE_T,
) -> NTSTATUS;
type OpenFn = unsafe extern "C" fn(
    *mut FspFileSystem,
    PWSTR,
    UINT32,
    UINT32,
    *mut PVOID,
    *mut FspFsctlFileInfo,
) -> NTSTATUS;
type CleanupFn = unsafe extern "C" fn(*mut FspFileSystem, PVOID, PWSTR, ULONG);
type CloseFn = unsafe extern "C" fn(*mut FspFileSystem, PVOID);
type ReadFn =
    unsafe extern "C" fn(*mut FspFileSystem, PVOID, PVOID, UINT64, ULONG, PULONG) -> NTSTATUS;
type FlushFn = unsafe extern "C" fn(*mut FspFileSystem, PVOID, *mut FspFsctlFileInfo) -> NTSTATUS;
type GetFileInfoFn =
    unsafe extern "C" fn(*mut FspFileSystem, PVOID, *mut FspFsctlFileInfo) -> NTSTATUS;
type ReadDirectoryFn =
    unsafe extern "C" fn(*mut FspFileSystem, PVOID, PWSTR, PWSTR, PVOID, ULONG, PULONG) -> NTSTATUS;
type DispatcherStoppedFn = unsafe extern "C" fn(*mut FspFileSystem, BOOLEAN);

/// Must stay in exactly the order of `_FSP_FILE_SYSTEM_INTERFACE` (64 pointers).
#[repr(C)]
struct FspFileSystemInterface {
    get_volume_info: Option<GetVolumeInfoFn>,
    set_volume_label_w: Option<StubFn>,
    get_security_by_name: Option<GetSecurityByNameFn>,
    create: Option<StubFn>,
    open: Option<OpenFn>,
    overwrite: Option<StubFn>,
    cleanup: Option<CleanupFn>,
    close: Option<CloseFn>,
    read: Option<ReadFn>,
    write: Option<StubFn>,
    flush: Option<FlushFn>,
    get_file_info: Option<GetFileInfoFn>,
    set_basic_info: Option<StubFn>,
    set_file_size: Option<StubFn>,
    can_delete: Option<StubFn>,
    rename: Option<StubFn>,
    get_security: Option<StubFn>,
    set_security: Option<StubFn>,
    read_directory: Option<ReadDirectoryFn>,
    resolve_reparse_points: Option<StubFn>,
    get_reparse_point: Option<StubFn>,
    set_reparse_point: Option<StubFn>,
    delete_reparse_point: Option<StubFn>,
    get_stream_info: Option<StubFn>,
    get_dir_info_by_name: Option<StubFn>,
    control: Option<StubFn>,
    set_delete: Option<StubFn>,
    create_ex: Option<StubFn>,
    overwrite_ex: Option<StubFn>,
    get_ea: Option<StubFn>,
    set_ea: Option<StubFn>,
    obsolete0: Option<StubFn>,
    dispatcher_stopped: Option<DispatcherStoppedFn>,
    reserved: [Option<StubFn>; 31],
}

impl FspFileSystemInterface {
    fn readonly() -> Self {
        let mut it: Self = unsafe { std::mem::zeroed() };
        it.get_volume_info = Some(imp_get_volume_info as GetVolumeInfoFn);
        it.get_security_by_name = Some(imp_get_security_by_name as GetSecurityByNameFn);
        it.open = Some(imp_open as OpenFn);
        it.cleanup = Some(imp_cleanup as CleanupFn);
        it.close = Some(imp_close as CloseFn);
        it.read = Some(imp_read as ReadFn);
        it.flush = Some(imp_flush as FlushFn);
        it.get_file_info = Some(imp_get_file_info as GetFileInfoFn);
        it.read_directory = Some(imp_read_directory as ReadDirectoryFn);
        it.dispatcher_stopped = Some(imp_dispatcher_stopped as DispatcherStoppedFn);
        it
    }
}

// ---------------------------------------------------------------------------
// Dynamically resolved DLL exports
// ---------------------------------------------------------------------------

type FnCreate = unsafe extern "C" fn(
    PWSTR,
    *const FspFsctlVolumeParams,
    *const FspFileSystemInterface,
    *mut *mut FspFileSystem,
) -> NTSTATUS;
type FnDelete = unsafe extern "C" fn(*mut FspFileSystem);
type FnSetMountPoint = unsafe extern "C" fn(*mut FspFileSystem, PWSTR) -> NTSTATUS;
type FnRemoveMountPoint = unsafe extern "C" fn(*mut FspFileSystem);
type FnStartDispatcher = unsafe extern "C" fn(*mut FspFileSystem, ULONG) -> NTSTATUS;
type FnStopDispatcher = unsafe extern "C" fn(*mut FspFileSystem);
type FnAcquireDirBuffer = unsafe extern "C" fn(*mut PVOID, BOOLEAN, ULONG, PNTSTATUS) -> BOOLEAN;
type FnFillDirBuffer = unsafe extern "C" fn(*mut PVOID, *mut FspFsctlDirInfo, PNTSTATUS) -> BOOLEAN;
type FnReadDirBuffer = unsafe extern "C" fn(*mut PVOID, PWSTR, PVOID, ULONG, PULONG);
type FnReleaseDirBuffer = unsafe extern "C" fn(*mut PVOID);
type FnDeleteDirBuffer = unsafe extern "C" fn(*mut PVOID);
type FnMountPoint = unsafe extern "C" fn(*mut FspFileSystem) -> PWSTR;

#[derive(Clone, Copy)]
struct WinFspApi {
    module: isize,
    create: FnCreate,
    delete: FnDelete,
    set_mount_point: FnSetMountPoint,
    remove_mount_point: FnRemoveMountPoint,
    start_dispatcher: FnStartDispatcher,
    stop_dispatcher: FnStopDispatcher,
    acquire_dir_buffer: FnAcquireDirBuffer,
    fill_dir_buffer: FnFillDirBuffer,
    release_dir_buffer: FnReleaseDirBuffer,
    read_dir_buffer: FnReadDirBuffer,
    delete_dir_buffer: FnDeleteDirBuffer,
    /// Optional convenience export; used to report an auto-selected drive letter.
    mount_point_f: Option<FnMountPoint>,
}

unsafe fn proc<T: Copy>(module: HMODULE, name: &'static [u8]) -> Option<T> {
    let p: FARPROC = GetProcAddress(module, PCSTR(name.as_ptr()));
    p.map(|f| std::mem::transmute_copy::<_, T>(&f))
}

unsafe fn resolve_api(module: HMODULE) -> Option<WinFspApi> {
    Some(WinFspApi {
        module: module.0 as isize,
        create: proc(module, b"FspFileSystemCreate\0")?,
        delete: proc(module, b"FspFileSystemDelete\0")?,
        set_mount_point: proc(module, b"FspFileSystemSetMountPoint\0")?,
        remove_mount_point: proc(module, b"FspFileSystemRemoveMountPoint\0")?,
        start_dispatcher: proc(module, b"FspFileSystemStartDispatcher\0")?,
        stop_dispatcher: proc(module, b"FspFileSystemStopDispatcher\0")?,
        acquire_dir_buffer: proc(module, b"FspFileSystemAcquireDirectoryBufferEx\0")?,
        fill_dir_buffer: proc(module, b"FspFileSystemFillDirectoryBuffer\0")?,
        release_dir_buffer: proc(module, b"FspFileSystemReleaseDirectoryBuffer\0")?,
        read_dir_buffer: proc(module, b"FspFileSystemReadDirectoryBuffer\0")?,
        delete_dir_buffer: proc(module, b"FspFileSystemDeleteDirectoryBuffer\0")?,
        mount_point_f: proc(module, b"FspFileSystemMountPointF\0"),
    })
}

/// Read `HKLM\SOFTWARE\WOW6432Node\WinFsp\InstallDir` (32-bit WinFsp installer key).
pub fn winfsp_install_dir() -> Option<PathBuf> {
    let mut size: u32 = 1024;
    let mut buf = vec![0u16; (size as usize / 2) + 2];
    for (key, flags) in [
        (w!("SOFTWARE\\WOW6432Node\\WinFsp"), RRF_RT_REG_SZ),
        (w!("SOFTWARE\\WinFsp"), RRF_RT_REG_SZ),
    ] {
        size = 1024;
        buf.fill(0);
        let status = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                key,
                w!("InstallDir"),
                flags,
                None,
                Some(buf.as_mut_ptr() as *mut c_void),
                Some(&mut size),
            )
        };
        if status.is_ok() && size > 2 {
            let units = (size as usize / 2).saturating_sub(1).min(buf.len());
            let s = String::from_utf16_lossy(&buf[..units]);
            let s = s.trim_matches('\0').trim();
            if !s.is_empty() {
                return Some(PathBuf::from(s));
            }
        }
    }
    None
}

fn dll_candidates() -> Vec<String> {
    let mut out = Vec::new();
    if let Some(dir) = winfsp_install_dir() {
        out.push(
            dir.join("bin")
                .join("winfsp-x64.dll")
                .to_string_lossy()
                .into_owned(),
        );
        out.push(dir.join("winfsp-x64.dll").to_string_lossy().into_owned());
    }
    for base in [r"C:\Program Files (x86)\WinFsp", r"C:\Program Files\WinFsp"] {
        out.push(format!("{base}\\bin\\winfsp-x64.dll"));
    }
    out.push("winfsp-x64.dll".to_string());
    out
}

fn load_api() -> WinResult<WinFspApi> {
    for candidate in dll_candidates() {
        let wide: Vec<u16> = candidate.encode_utf16().chain(std::iter::once(0)).collect();
        let module = unsafe { LoadLibraryW(PCWSTR(wide.as_ptr())) };
        if let Ok(m) = module {
            if let Some(api) = unsafe { resolve_api(m) } {
                return Ok(api);
            }
            unsafe {
                let _ = FreeLibrary(m);
            }
        }
    }
    Err(WinError::Api(
        "WinFsp is not installed or winfsp-x64.dll is incomplete (install WinFsp 2.x to use read-only mounts)".into(),
    ))
}

/// True when a usable WinFsp DLL can be loaded. Never panics, never caches failures.
pub fn is_winfsp_available() -> bool {
    load_api()
        .map(|api| unsafe {
            let _ = FreeLibrary(HMODULE(api.module as *mut c_void));
        })
        .is_ok()
}

/// Free drive letters, from `Z:` downwards (bitmask from `GetLogicalDrives`).
pub fn free_drive_letters() -> Vec<char> {
    let mask = unsafe { GetLogicalDrives() };
    (b'A'..=b'Z')
        .rev()
        .filter(|c| mask & (1u32 << (c - b'A')) == 0)
        .map(char::from)
        .collect()
}

// ---------------------------------------------------------------------------
// Mount context / handle
// ---------------------------------------------------------------------------

struct MountContext {
    volume: Box<dyn ReadOnlyVolume>,
    label: Vec<u16>,
    security_descriptor: Vec<u8>,
    api: WinFspApi,
    /// Named stop-event handle; the dispatcher-stopped callback signals it so the
    /// owning watcher runs `MountCore::stop_once` after an abnormal disconnect.
    event: isize,
}

struct FileContext {
    path: String,
    info: NodeInfo,
    dir_buffer: PVOID,
}

struct MountCore {
    api: WinFspApi,
    fs: usize,
    ctx: usize,
    /// `FSP_FILE_SYSTEM_INTERFACE` table; WinFsp stores the pointer, so this must
    /// outlive the dispatcher and be freed only after `FspFileSystemDelete`.
    iface: usize,
    event: isize,
    stopped: AtomicBool,
}

impl MountCore {
    fn stop_once(&self) {
        if self.stopped.swap(true, Ordering::AcqRel) {
            return;
        }
        unsafe {
            let fs = self.fs as *mut FspFileSystem;
            if !fs.is_null() {
                (self.api.stop_dispatcher)(fs);
                (self.api.delete)(fs);
            }
            if self.ctx != 0 {
                drop(Box::from_raw(self.ctx as *mut MountContext));
            }
            if self.iface != 0 {
                drop(Box::from_raw(self.iface as *mut FspFileSystemInterface));
            }
            if self.event != 0 {
                let _ = SetEvent(HANDLE(self.event as *mut c_void));
            }
            let _ = FreeLibrary(HMODULE(self.api.module as *mut c_void));
        }
    }
}

static CONSOLE_EVENT: AtomicIsize = AtomicIsize::new(0);
static MOUNT_SEQ: AtomicU64 = AtomicU64::new(0);

unsafe extern "system" fn console_ctrl_handler(ctrl: u32) -> BOOL {
    if matches!(ctrl, CTRL_C_EVENT | CTRL_BREAK_EVENT | CTRL_CLOSE_EVENT) {
        let h = CONSOLE_EVENT.load(Ordering::Relaxed);
        if h != 0 {
            let _ = SetEvent(HANDLE(h as *mut c_void));
            return BOOL(1);
        }
    }
    BOOL(0)
}

/// Handle for one mounted volume. Dropping it unmounts the drive.
pub struct MountHandle {
    core: Arc<MountCore>,
    drive: Option<char>,
    event_name: String,
    label: String,
}

unsafe impl Send for MountHandle {}

impl MountHandle {
    pub fn drive(&self) -> Option<char> {
        self.drive
    }

    /// Name of the named event used for cross-process unmount requests.
    pub fn event_name(&self) -> &str {
        &self.event_name
    }

    pub fn label(&self) -> &str {
        &self.label
    }

    /// Unmount now (idempotent).
    pub fn stop(&self) {
        self.core.stop_once();
    }

    /// Block until stopped (Ctrl+C / Ctrl+Break / console close / `request_unmount`).
    pub fn wait(&self) -> Result<(), MountWaitError> {
        CONSOLE_EVENT.store(self.core.event, Ordering::SeqCst);
        let handler: windows::Win32::System::Console::PHANDLER_ROUTINE = Some(console_ctrl_handler);
        unsafe {
            let _ = SetConsoleCtrlHandler(handler, true);
            let r = WaitForSingleObject(HANDLE(self.core.event as *mut c_void), INFINITE);
            CONSOLE_EVENT.store(0, Ordering::SeqCst);
            if r == WAIT_OBJECT_0 {
                Ok(())
            } else {
                Err(MountWaitError(format!(
                    "WaitForSingleObject failed while waiting for unmount ({:?})",
                    r
                )))
            }
        }
    }
}

impl Drop for MountHandle {
    fn drop(&mut self) {
        self.core.stop_once();
        if self.core.event != 0 {
            unsafe {
                let _ = CloseHandle(HANDLE(self.core.event as *mut c_void));
            }
        }
    }
}

/// Ask a mounted volume (possibly in another process) to unmount by signalling
/// its named stop event. Returns false when no such mount is alive.
pub fn request_unmount(event_name: &str) -> bool {
    if event_name.is_empty() {
        return false;
    }
    let wide: Vec<u16> = event_name
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    unsafe {
        let h = OpenEventW(
            SYNCHRONIZATION_ACCESS_RIGHTS(0x0010_0002), // SYNCHRONIZE | EVENT_MODIFY_STATE
            false,
            PCWSTR(wide.as_ptr()),
        );
        match h {
            Ok(handle) => {
                let ok = SetEvent(handle).is_ok();
                let _ = CloseHandle(handle);
                ok
            }
            Err(_) => false,
        }
    }
}

/// True when the named stop-event currently exists (dispatcher still alive).
/// Used to detect abnormal disconnects / dead mount owners.
pub fn event_exists(event_name: &str) -> bool {
    if event_name.is_empty() {
        return false;
    }
    let wide: Vec<u16> = event_name
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    unsafe {
        match OpenEventW(
            SYNCHRONIZATION_ACCESS_RIGHTS(0x0010_0002),
            false,
            PCWSTR(wide.as_ptr()),
        ) {
            Ok(handle) => {
                let _ = CloseHandle(handle);
                true
            }
            Err(_) => false,
        }
    }
}

fn spawn_stop_watcher(core: Arc<MountCore>, event_name: String) {
    std::thread::spawn(move || {
        let wide: Vec<u16> = event_name
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        unsafe {
            let h = OpenEventW(
                SYNCHRONIZATION_ACCESS_RIGHTS(0x0010_0002),
                false,
                PCWSTR(wide.as_ptr()),
            );
            match h {
                Ok(handle) => {
                    let _ = WaitForSingleObject(handle, INFINITE);
                    let _ = CloseHandle(handle);
                }
                Err(_) => return,
            }
        }
        core.stop_once();
    });
}

/// World-readable self-relative security descriptor used for every node.
fn world_readable_sd() -> Vec<u8> {
    let mut sd = PSECURITY_DESCRIPTOR(std::ptr::null_mut());
    let mut len: u32 = 0;
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            w!("O:SYG:BAD:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GR;;;WD)"),
            1, // SDDL_REVISION_1
            &mut sd,
            Some(&mut len),
        )
    };
    if ok.is_err() || sd.0.is_null() || len == 0 {
        return Vec::new();
    }
    let bytes = unsafe { std::slice::from_raw_parts(sd.0 as *const u8, len as usize) }.to_vec();
    unsafe {
        let _ = LocalFree(HLOCAL(sd.0));
    }
    bytes
}

/// Mount a read-only volume as a drive letter.
///
/// `drive = None` lets WinFsp pick the next free drive counting down from `Z:`.
/// The returned handle owns the dispatcher; dropping it unmounts immediately.
pub fn mount_readonly(
    volume: Box<dyn ReadOnlyVolume>,
    drive: Option<char>,
    label: Option<&str>,
) -> WinResult<MountHandle> {
    if !is_winfsp_available() {
        return Err(WinError::Api(
            "WinFsp runtime not found; install WinFsp to enable read-only mounts".into(),
        ));
    }
    let api = load_api()?;

    let label_text = label.unwrap_or("HyperZip").to_string();
    let label_utf16: Vec<u16> = label_text
        .encode_utf16()
        .take(32)
        .chain(std::iter::once(0))
        .collect();
    let sd = world_readable_sd();
    let now = filetime_now();

    let mut vp: FspFsctlVolumeParams = unsafe { std::mem::zeroed() };
    vp.sector_size = 4096;
    vp.sectors_per_allocation_unit = 1;
    vp.max_component_length = 255;
    vp.volume_creation_time = now;
    vp.volume_serial_number = 0x485A_5A50; // "HZP"
    vp.transact_timeout = 1000;
    vp.irp_timeout = 1000;
    vp.irp_capacity = 1024;
    vp.file_info_timeout = 1000;
    vp.flags1 = VP_CASE_PRESERVED_NAMES
        | VP_UNICODE_ON_DISK
        | VP_READ_ONLY_VOLUME
        | VP_ALWAYS_USE_DOUBLE_BUFFERING;
    vp.flags2 = VP_UM_FILE_CONTEXT_IS_USER_CONTEXT2;
    let fs_name: Vec<u16> = "HyperZip".encode_utf16().collect();
    for (i, ch) in fs_name.iter().take(15).enumerate() {
        vp.file_system_name[i] = *ch;
    }
    vp.volume_info_timeout = 1000;
    vp.dir_info_timeout = 1000;
    vp.security_timeout = 1000;

    let interface = Box::into_raw(Box::new(FspFileSystemInterface::readonly())) as usize;
    let mut fs: *mut FspFileSystem = std::ptr::null_mut();
    let device: Vec<u16> = "WinFsp.Disk"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let status = unsafe {
        (api.create)(
            device.as_ptr() as *mut WCHAR,
            &vp,
            interface as *const FspFileSystemInterface,
            &mut fs,
        )
    };
    if status != STATUS_SUCCESS || fs.is_null() {
        unsafe {
            drop(Box::from_raw(interface as *mut FspFileSystemInterface));
            let _ = FreeLibrary(HMODULE(api.module as *mut c_void));
        }
        return Err(WinError::Api(format!(
            "FspFileSystemCreate failed (0x{status:08X})"
        )));
    }

    let seq = MOUNT_SEQ.fetch_add(1, Ordering::Relaxed);
    let event_name = format!(
        "Local\\HyperZipMount_{}_{}_{}",
        drive.unwrap_or('Z'),
        std::process::id(),
        seq
    );
    let event_wide: Vec<u16> = event_name
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let event = unsafe { CreateEventW(None, true, false, PCWSTR(event_wide.as_ptr())) };
    let event = match event {
        Ok(h) => h.0 as isize,
        Err(_) => {
            unsafe { (api.delete)(fs) };
            unsafe {
                drop(Box::from_raw(interface as *mut FspFileSystemInterface));
                let _ = FreeLibrary(HMODULE(api.module as *mut c_void));
            }
            return Err(WinError::Api("CreateEventW failed".into()));
        }
    };

    let ctx = Box::new(MountContext {
        volume,
        label: label_utf16,
        security_descriptor: sd,
        api,
        event,
    });
    let ctx_ptr = Box::into_raw(ctx) as usize;
    unsafe {
        (*fs).user_context = ctx_ptr as PVOID;
    }

    let mount_point: Vec<u16> = match drive {
        Some(d) => format!("{}:", d.to_ascii_uppercase())
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect(),
        None => vec![0],
    };
    let mp_ptr = if drive.is_some() {
        mount_point.as_ptr() as *mut WCHAR
    } else {
        std::ptr::null_mut()
    };
    let mut status = unsafe { (api.set_mount_point)(fs, mp_ptr) };
    if status != STATUS_SUCCESS {
        unsafe {
            (api.delete)(fs);
            drop(Box::from_raw(ctx_ptr as *mut MountContext));
            let _ = CloseHandle(HANDLE(event as *mut c_void));
            drop(Box::from_raw(interface as *mut FspFileSystemInterface));
            let _ = FreeLibrary(HMODULE(api.module as *mut c_void));
        }
        return Err(WinError::Api(format!(
            "FspFileSystemSetMountPoint failed (0x{status:08X}); is the drive already in use?",
        )));
    }

    status = unsafe { (api.start_dispatcher)(fs, 0) };
    if status != STATUS_SUCCESS {
        unsafe {
            (api.remove_mount_point)(fs);
            (api.delete)(fs);
            drop(Box::from_raw(ctx_ptr as *mut MountContext));
            let _ = CloseHandle(HANDLE(event as *mut c_void));
            drop(Box::from_raw(interface as *mut FspFileSystemInterface));
            let _ = FreeLibrary(HMODULE(api.module as *mut c_void));
        }
        return Err(WinError::Api(format!(
            "FspFileSystemStartDispatcher failed (0x{status:08X})"
        )));
    }

    let core = Arc::new(MountCore {
        api,
        fs: fs as usize,
        ctx: ctx_ptr,
        iface: interface,
        event,
        stopped: AtomicBool::new(false),
    });
    spawn_stop_watcher(core.clone(), event_name.clone());

    let actual_drive = drive.or_else(|| unsafe { mount_point_drive(fs, api) });
    Ok(MountHandle {
        core,
        drive: actual_drive,
        event_name,
        label: label_text,
    })
}

/// Resolve the drive WinFsp picked when no explicit mount point was requested.
unsafe fn mount_point_drive(fs: *mut FspFileSystem, api: WinFspApi) -> Option<char> {
    let accessor = api.mount_point_f?;
    let p = accessor(fs);
    if p.is_null() {
        return None;
    }
    let text = pwstr_to_string(p);
    text.chars().find(|c| c.is_ascii_alphabetic())
}

// ---------------------------------------------------------------------------
// FSP_FILE_SYSTEM_INTERFACE callbacks
// ---------------------------------------------------------------------------

unsafe fn ctx_of(fs: *mut FspFileSystem) -> &'static MountContext {
    &*((*fs).user_context as *const MountContext)
}

unsafe fn pwstr_to_string(p: PWSTR) -> String {
    if p.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while *p.add(len) != 0 {
        len += 1;
        if len > 32_768 {
            break;
        }
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(p as *const u16, len))
}

/// WinFsp paths look like `\` (root) or `\dir\file.txt`.
fn normalize(raw: &str) -> String {
    raw.replace('\\', "/").trim_matches('/').trim().to_string()
}

unsafe fn file_info_of(info: &NodeInfo) -> FspFsctlFileInfo {
    FspFsctlFileInfo {
        file_attributes: info.attributes(),
        reparse_tag: 0,
        allocation_size: align_up(info.size, 4096),
        file_size: info.size,
        creation_time: info.creation_time,
        last_access_time: info.last_access_time,
        last_write_time: info.last_write_time,
        change_time: info.last_write_time,
        index_number: info.index,
        hard_links: 1,
        ea_size: 0,
    }
}

unsafe extern "C" fn imp_get_volume_info(
    fs: *mut FspFileSystem,
    volume_info: *mut FspFsctlVolumeInfo,
) -> NTSTATUS {
    if volume_info.is_null() {
        return STATUS_INVALID_DEVICE_REQUEST;
    }
    let ctx = ctx_of(fs);
    let mut vi = FspFsctlVolumeInfo {
        total_size: ctx.volume.total_size(),
        free_size: 0, // read-only volume
        ..Default::default()
    };
    let units = ctx.label.len().saturating_sub(1).min(32);
    vi.volume_label[..units].copy_from_slice(&ctx.label[..units]);
    vi.volume_label_length = (units * 2) as u16;
    *volume_info = vi;
    STATUS_SUCCESS
}

unsafe extern "C" fn imp_get_security_by_name(
    fs: *mut FspFileSystem,
    file_name: PWSTR,
    p_file_attributes: PUINT32,
    security_descriptor: PSECURITY_DESCRIPTOR_FSP,
    p_security_descriptor_size: PSIZE_T,
) -> NTSTATUS {
    let ctx = ctx_of(fs);
    let path = normalize(&pwstr_to_string(file_name));
    let Some(node) = ctx.volume.node(&path) else {
        return if path.contains('/') {
            STATUS_OBJECT_PATH_NOT_FOUND
        } else {
            STATUS_OBJECT_NAME_NOT_FOUND
        };
    };
    if !p_file_attributes.is_null() {
        *p_file_attributes = node.attributes();
    }
    if !p_security_descriptor_size.is_null() {
        let needed = ctx.security_descriptor.len() as SIZE_T;
        if needed == 0 {
            *p_security_descriptor_size = 0;
            return STATUS_SUCCESS;
        }
        if security_descriptor.is_null() || *p_security_descriptor_size < needed {
            *p_security_descriptor_size = needed;
            return STATUS_BUFFER_OVERFLOW;
        }
        std::ptr::copy_nonoverlapping(
            ctx.security_descriptor.as_ptr(),
            security_descriptor as *mut u8,
            needed as usize,
        );
        *p_security_descriptor_size = needed;
    }
    STATUS_SUCCESS
}

unsafe extern "C" fn imp_open(
    fs: *mut FspFileSystem,
    file_name: PWSTR,
    _create_options: UINT32,
    _granted_access: UINT32,
    p_file_context: *mut PVOID,
    file_info: *mut FspFsctlFileInfo,
) -> NTSTATUS {
    if p_file_context.is_null() {
        return STATUS_INVALID_DEVICE_REQUEST;
    }
    let ctx = ctx_of(fs);
    let path = normalize(&pwstr_to_string(file_name));
    let Some(node) = ctx.volume.node(&path) else {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    };
    if !file_info.is_null() {
        *file_info = file_info_of(&node);
    }
    let fc = Box::new(FileContext {
        path,
        info: node,
        dir_buffer: std::ptr::null_mut(),
    });
    *p_file_context = Box::into_raw(fc) as PVOID;
    STATUS_SUCCESS
}

unsafe extern "C" fn imp_cleanup(
    _fs: *mut FspFileSystem,
    _file_context: PVOID,
    _file_name: PWSTR,
    _flags: ULONG,
) {
    // Read-only volume: never any pending writes / deletes to flush.
}

unsafe extern "C" fn imp_close(fs: *mut FspFileSystem, file_context: PVOID) {
    if file_context.is_null() {
        return;
    }
    let api = ctx_of(fs).api;
    let mut fc = Box::from_raw(file_context as *mut FileContext);
    if !fc.dir_buffer.is_null() {
        (api.delete_dir_buffer)(&mut fc.dir_buffer);
    }
}

unsafe extern "C" fn imp_read(
    fs: *mut FspFileSystem,
    file_context: PVOID,
    buffer: PVOID,
    offset: UINT64,
    length: ULONG,
    p_bytes_transferred: PULONG,
) -> NTSTATUS {
    if !p_bytes_transferred.is_null() {
        *p_bytes_transferred = 0;
    }
    if file_context.is_null() || buffer.is_null() || p_bytes_transferred.is_null() {
        return STATUS_INVALID_DEVICE_REQUEST;
    }
    let ctx = ctx_of(fs);
    let fc = &*(file_context as *const FileContext);
    if fc.info.is_dir {
        return STATUS_FILE_IS_A_DIRECTORY;
    }
    if offset >= fc.info.size {
        return STATUS_END_OF_FILE;
    }
    let want = (length as u64).min(fc.info.size - offset) as usize;
    if want == 0 {
        return STATUS_SUCCESS;
    }
    let dst = std::slice::from_raw_parts_mut(buffer as *mut u8, want);
    match ctx.volume.read_at(&fc.path, offset, dst) {
        Ok(n) => {
            *p_bytes_transferred = n as ULONG;
            if n < want {
                // Short reads are padded with zeros so the FSD sees a consistent file.
                dst[n..].fill(0);
                *p_bytes_transferred = want as ULONG;
            }
            STATUS_SUCCESS
        }
        Err(_) => STATUS_IO_DEVICE_ERROR,
    }
}

unsafe extern "C" fn imp_flush(
    _fs: *mut FspFileSystem,
    file_context: PVOID,
    file_info: *mut FspFsctlFileInfo,
) -> NTSTATUS {
    if file_context.is_null() {
        return STATUS_INVALID_DEVICE_REQUEST;
    }
    let fc = &*(file_context as *const FileContext);
    if !file_info.is_null() {
        *file_info = file_info_of(&fc.info);
    }
    STATUS_SUCCESS
}

unsafe extern "C" fn imp_get_file_info(
    _fs: *mut FspFileSystem,
    file_context: PVOID,
    file_info: *mut FspFsctlFileInfo,
) -> NTSTATUS {
    if file_context.is_null() || file_info.is_null() {
        return STATUS_INVALID_DEVICE_REQUEST;
    }
    let fc = &*(file_context as *const FileContext);
    *file_info = file_info_of(&fc.info);
    STATUS_SUCCESS
}

/// Build one `FSP_FSCTL_DIR_INFO` entry in an 8-byte-aligned `Vec<u64>`.
fn make_dir_info(name: &str, info: &NodeInfo) -> Vec<u64> {
    let name_utf16: Vec<u16> = name.encode_utf16().collect();
    let total = align_up((DIR_INFO_HEADER + name_utf16.len() * 2) as u64, 8) as usize;
    let mut storage = vec![0u64; total / 8];
    let ptr = storage.as_mut_ptr() as *mut FspFsctlDirInfo;
    unsafe {
        (*ptr).size = total as u16;
        (*ptr).file_info = file_info_of(info);
        let name_dst = (ptr as *mut u8).add(DIR_INFO_HEADER);
        let bytes: &[u8] =
            std::slice::from_raw_parts(name_utf16.as_ptr() as *const u8, name_utf16.len() * 2);
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), name_dst, bytes.len());
    }
    storage
}

unsafe extern "C" fn imp_read_directory(
    fs: *mut FspFileSystem,
    file_context: PVOID,
    _pattern: PWSTR,
    marker: PWSTR,
    buffer: PVOID,
    length: ULONG,
    p_bytes_transferred: PULONG,
) -> NTSTATUS {
    if !p_bytes_transferred.is_null() {
        *p_bytes_transferred = 0;
    }
    if file_context.is_null() || buffer.is_null() || p_bytes_transferred.is_null() {
        return STATUS_INVALID_DEVICE_REQUEST;
    }
    let ctx = ctx_of(fs);
    let api = ctx.api;
    let fc = &mut *(file_context as *mut FileContext);
    if !fc.info.is_dir {
        return STATUS_NOT_A_DIRECTORY;
    }
    let marker_str = pwstr_to_string(marker);
    let reset = marker_str.is_empty();

    let mut result: NTSTATUS = STATUS_SUCCESS;
    let acquired = (api.acquire_dir_buffer)(&mut fc.dir_buffer, reset as BOOLEAN, 0, &mut result);
    if acquired == 0 && result != STATUS_SUCCESS {
        return result;
    }

    if acquired != 0 {
        let fill_status = (|| -> NTSTATUS {
            if !fc.path.is_empty() {
                // WinFsp expects "." and ".." for non-root directories.
                let dot = fc.info.clone();
                let mut dot_named = dot.clone();
                dot_named.name = ".".to_string();
                let parent_path = fc.path.rsplit_once('/').map(|(p, _)| p).unwrap_or("");
                let parent = ctx.volume.node(parent_path).unwrap_or_else(|| NodeInfo {
                    name: "..".to_string(),
                    is_dir: true,
                    size: 0,
                    index: 0,
                    creation_time: dot.creation_time,
                    last_access_time: dot.last_access_time,
                    last_write_time: dot.last_write_time,
                });
                let mut dotdot = parent;
                dotdot.name = "..".to_string();

                let mut entry = make_dir_info(".", &dot_named);
                if (api.fill_dir_buffer)(
                    &mut fc.dir_buffer,
                    entry.as_mut_ptr() as *mut FspFsctlDirInfo,
                    &mut result,
                ) == 0
                {
                    return result_or_io(result);
                }
                let mut entry = make_dir_info("..", &dotdot);
                if (api.fill_dir_buffer)(
                    &mut fc.dir_buffer,
                    entry.as_mut_ptr() as *mut FspFsctlDirInfo,
                    &mut result,
                ) == 0
                {
                    return result_or_io(result);
                }
            }
            for child in ctx.volume.children(&fc.path) {
                let mut entry = make_dir_info(&child.name, &child);
                if (api.fill_dir_buffer)(
                    &mut fc.dir_buffer,
                    entry.as_mut_ptr() as *mut FspFsctlDirInfo,
                    &mut result,
                ) == 0
                {
                    return result_or_io(result);
                }
            }
            STATUS_SUCCESS
        })();
        (api.release_dir_buffer)(&mut fc.dir_buffer);
        if fill_status != STATUS_SUCCESS {
            return fill_status;
        }
    }

    (api.read_dir_buffer)(
        &mut fc.dir_buffer,
        marker,
        buffer,
        length,
        p_bytes_transferred,
    );
    STATUS_SUCCESS
}

fn result_or_io(result: NTSTATUS) -> NTSTATUS {
    if result != STATUS_SUCCESS {
        result
    } else {
        STATUS_IO_DEVICE_ERROR
    }
}

unsafe extern "C" fn imp_dispatcher_stopped(fs: *mut FspFileSystem, _normally: BOOLEAN) {
    // The dispatcher stopped (unmount, crash, or FSD teardown). Signal the named
    // stop-event so `spawn_stop_watcher` runs `MountCore::stop_once` and the GUI
    // can detect the disconnect via `event_exists` / `MountRecord::is_alive`.
    if fs.is_null() {
        return;
    }
    let ctx = ctx_of(fs);
    if ctx.event != 0 {
        let _ = SetEvent(HANDLE(ctx.event as *mut c_void));
    }
}
