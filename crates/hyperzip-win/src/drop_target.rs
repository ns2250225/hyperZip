//! Native OLE drop target integration (`IDropTarget` + `RegisterDragDrop`).
//!
//! The default egui/winit drop handler only surfaces `CF_HDROP` file paths. For
//! HyperZip's cross-window / cross-tab archive-entry drag we also need to receive
//! virtual files (`FileGroupDescriptorW` + `FileContents` streams) that another
//! HyperZip window (or any OLE virtual-file source) offers. This module installs a
//! custom drop target that accepts both:
//!
//! - `CF_HDROP` (Explorer file/folder drops) → [`DropPayload::Paths`]
//! - `FileGroupDescriptorW` / `FileContents` (HyperZip entry drags) → [`DropPayload::Files`]
//!
//! The sink callback receives client-area pixel coordinates (for tab hit-testing)
//! and the decoded drop payload. Callbacks fire on the UI/OLE thread during the
//! drag-and-drop modal loop, so the sink should be non-blocking (e.g. channel send).

use std::path::PathBuf;
use std::sync::Arc;

#[derive(Debug, Clone)]
pub struct DropEvent {
    /// Cursor position in client-area physical pixels at drop time.
    pub client_x: i32,
    pub client_y: i32,
    pub payload: DropPayload,
}

#[derive(Debug, Clone)]
pub enum DropPayload {
    /// Real filesystem paths (`CF_HDROP`).
    Paths(Vec<PathBuf>),
    /// Virtual files read from an OLE `FileContents` stream (e.g. archive entries
    /// dragged from another HyperZip window/tab).
    Files(Vec<DroppedStreamFile>),
}

#[derive(Debug, Clone)]
pub struct DroppedStreamFile {
    /// Relative file name (may contain `/` or `\` separators for nested entries).
    pub name: String,
    pub bytes: Vec<u8>,
    pub is_dir: bool,
}

pub type DropSink = Arc<dyn Fn(DropEvent) + Send + Sync>;

/// Install (or replace) the OLE drop target on `hwnd`.
///
/// This revokes winit/tao's built-in drop target first so all drops flow through the
/// provided `sink`. Returns an error on non-Windows platforms or if registration fails
/// (callers can keep falling back to winit's `dropped_files` events).
pub fn install_drop_target(hwnd: isize, sink: DropSink) -> crate::WinResult<()> {
    #[cfg(windows)]
    {
        imp::install(hwnd, sink)
    }
    #[cfg(not(windows))]
    {
        let _ = (hwnd, sink);
        Err(crate::WinError::Unsupported)
    }
}

#[cfg(windows)]
mod imp {
    use super::{DropEvent, DropPayload, DropSink, DroppedStreamFile};
    use crate::{WinError, WinResult};
    use std::ffi::c_void;
    use std::sync::OnceLock;
    use windows::core::{implement, w};
    use windows::Win32::Foundation::{HWND, POINT, POINTL};
    use windows::Win32::Graphics::Gdi::ScreenToClient;
    use windows::Win32::Storage::FileSystem::FILE_ATTRIBUTE_DIRECTORY;
    use windows::Win32::System::Com::{
        IDataObject, DVASPECT_CONTENT, FORMATETC, TYMED_HGLOBAL, TYMED_ISTREAM,
    };
    use windows::Win32::System::DataExchange::RegisterClipboardFormatW;
    use windows::Win32::System::Memory::{GlobalLock, GlobalSize, GlobalUnlock};
    use windows::Win32::System::Ole::{
        IDropTarget, IDropTarget_Impl, OleInitialize, RegisterDragDrop, ReleaseStgMedium,
        RevokeDragDrop, CF_HDROP, DROPEFFECT, DROPEFFECT_COPY, DROPEFFECT_NONE,
    };
    use windows::Win32::System::SystemServices::MODIFIERKEYS_FLAGS;
    use windows::Win32::UI::Shell::{DragQueryFileW, FILEDESCRIPTORW, FILEGROUPDESCRIPTORW, HDROP};

    fn cf_file_descriptor() -> u16 {
        static CF: OnceLock<u16> = OnceLock::new();
        *CF.get_or_init(|| unsafe { RegisterClipboardFormatW(w!("FileGroupDescriptorW")) as u16 })
    }

    fn cf_file_contents() -> u16 {
        static CF: OnceLock<u16> = OnceLock::new();
        *CF.get_or_init(|| unsafe { RegisterClipboardFormatW(w!("FileContents")) as u16 })
    }

    fn format_etc(cf: u16, tymed: u32) -> FORMATETC {
        FORMATETC {
            cfFormat: cf,
            ptd: std::ptr::null_mut(),
            dwAspect: DVASPECT_CONTENT.0,
            lindex: -1,
            tymed,
        }
    }

    fn supports_format(data: &IDataObject, cf: u16, tymed: u32) -> bool {
        let fmt = format_etc(cf, tymed);
        unsafe { data.QueryGetData(&fmt).0 >= 0 }
    }

    fn has_supported(data: Option<&IDataObject>) -> bool {
        let Some(data) = data else {
            return false;
        };
        supports_format(data, CF_HDROP.0, TYMED_HGLOBAL.0 as u32)
            || supports_format(data, cf_file_descriptor(), TYMED_HGLOBAL.0 as u32)
            || supports_format(data, cf_file_contents(), TYMED_ISTREAM.0 as u32)
    }

    /// Decode `CF_HDROP` into filesystem paths.
    fn read_hdrop_paths(data: &IDataObject) -> Option<Vec<std::path::PathBuf>> {
        let fmt = format_etc(CF_HDROP.0, TYMED_HGLOBAL.0 as u32);
        let mut medium = unsafe { data.GetData(&fmt) }.ok()?;
        let paths = unsafe {
            let hdrop = HDROP(medium.u.hGlobal.0);
            let count = DragQueryFileW(hdrop, 0xFFFF_FFFF, None) as usize;
            let mut out = Vec::with_capacity(count);
            for i in 0..count {
                let len = DragQueryFileW(hdrop, i as u32, None) as usize;
                if len == 0 {
                    continue;
                }
                let mut buf = vec![0u16; len + 1];
                let copied = DragQueryFileW(hdrop, i as u32, Some(&mut buf)) as usize;
                out.push(std::path::PathBuf::from(String::from_utf16_lossy(
                    &buf[..copied],
                )));
            }
            ReleaseStgMedium(&mut medium);
            out
        };
        if paths.is_empty() {
            None
        } else {
            Some(paths)
        }
    }

    /// Maximum size of a single virtual file accepted from a `FileContents`
    /// stream. `IDropTarget::Drop` runs on the OLE UI thread, so reading an
    /// unbounded stream into memory could freeze the app or exhaust RAM.
    const MAX_STREAM_FILE_BYTES: usize = 256 * 1024 * 1024;

    /// Read one `FileContents` stream (`lindex`) fully into memory.
    fn read_contents_stream(data: &IDataObject, lindex: i32) -> Option<Vec<u8>> {
        let mut fmt = format_etc(cf_file_contents(), TYMED_ISTREAM.0 as u32);
        fmt.lindex = lindex;
        let mut medium = unsafe { data.GetData(&fmt) }.ok()?;
        let bytes = unsafe {
            let mut out = Vec::new();
            let mut within_limit = true;
            // Borrow the stream from the STGMEDIUM instead of taking ownership:
            // `ReleaseStgMedium` below releases it exactly once. Taking
            // `medium.u.pstm` out manually would double-Release it.
            if let Some(stream) = (*medium.u.pstm).as_ref() {
                let mut buf = vec![0u8; 64 * 1024];
                loop {
                    let mut read = 0u32;
                    let hr = stream.Read(
                        buf.as_mut_ptr() as *mut c_void,
                        buf.len() as u32,
                        Some(&mut read),
                    );
                    if hr.0 < 0 || read == 0 {
                        break;
                    }
                    let chunk = &buf[..(read as usize).min(buf.len())];
                    if out.len().saturating_add(chunk.len()) > MAX_STREAM_FILE_BYTES {
                        within_limit = false;
                        break;
                    }
                    out.extend_from_slice(chunk);
                }
            }
            ReleaseStgMedium(&mut medium);
            within_limit.then_some(out)
        };
        bytes
    }

    /// Decode `FileGroupDescriptorW` + `FileContents` into in-memory files.
    fn read_stream_files(data: &IDataObject) -> Option<Vec<DroppedStreamFile>> {
        let fmt = format_etc(cf_file_descriptor(), TYMED_HGLOBAL.0 as u32);
        let mut medium = unsafe { data.GetData(&fmt) }.ok()?;
        let descs: Vec<(String, bool)> = unsafe {
            let ptr = GlobalLock(medium.u.hGlobal) as *const FILEGROUPDESCRIPTORW;
            if ptr.is_null() {
                ReleaseStgMedium(&mut medium);
                return None;
            }
            let count = (*ptr).cItems as usize;
            let needed = count
                .checked_mul(std::mem::size_of::<FILEDESCRIPTORW>())
                .and_then(|n| n.checked_add(std::mem::offset_of!(FILEGROUPDESCRIPTORW, fgd)));
            if needed.is_none_or(|n| n > GlobalSize(medium.u.hGlobal)) {
                let _ = GlobalUnlock(medium.u.hGlobal);
                ReleaseStgMedium(&mut medium);
                return None;
            }
            let items_ptr =
                (ptr as *const u8).add(std::mem::size_of::<u32>()) as *const FILEDESCRIPTORW;
            let mut out = Vec::with_capacity(count);
            for i in 0..count {
                let fd = std::ptr::read(items_ptr.add(i));
                // FILEDESCRIPTORW is `#[repr(packed(1))]`: read fields via raw pointers.
                let attrs = std::ptr::addr_of!(fd.dwFileAttributes).read_unaligned();
                let c_file_name = std::ptr::addr_of!(fd.cFileName).read_unaligned();
                let name_len = c_file_name
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(c_file_name.len());
                let name = String::from_utf16_lossy(&c_file_name[..name_len]);
                let is_dir = (attrs & FILE_ATTRIBUTE_DIRECTORY.0) != 0;
                out.push((name, is_dir));
            }
            let _ = GlobalUnlock(medium.u.hGlobal);
            ReleaseStgMedium(&mut medium);
            out
        };
        if descs.is_empty() {
            return None;
        }
        let mut files = Vec::with_capacity(descs.len());
        for (idx, (name, is_dir)) in descs.into_iter().enumerate() {
            let bytes = if is_dir {
                Vec::new()
            } else {
                read_contents_stream(data, idx as i32).unwrap_or_default()
            };
            files.push(DroppedStreamFile {
                name,
                bytes,
                is_dir,
            });
        }
        Some(files)
    }

    #[implement(IDropTarget)]
    struct HyperZipDropTarget {
        hwnd: HWND,
        sink: DropSink,
    }

    #[allow(non_snake_case)]
    impl IDropTarget_Impl for HyperZipDropTarget_Impl {
        fn DragEnter(
            &self,
            pDataObj: Option<&IDataObject>,
            _grfKeyState: MODIFIERKEYS_FLAGS,
            _pt: &POINTL,
            pdwEffect: *mut DROPEFFECT,
        ) -> windows::core::Result<()> {
            let effect = if has_supported(pDataObj) {
                DROPEFFECT_COPY
            } else {
                DROPEFFECT_NONE
            };
            unsafe {
                if !pdwEffect.is_null() {
                    *pdwEffect = effect;
                }
            }
            Ok(())
        }

        fn DragOver(
            &self,
            _grfKeyState: MODIFIERKEYS_FLAGS,
            _pt: &POINTL,
            pdwEffect: *mut DROPEFFECT,
        ) -> windows::core::Result<()> {
            unsafe {
                if !pdwEffect.is_null() && (*pdwEffect).0 != DROPEFFECT_NONE.0 {
                    *pdwEffect = DROPEFFECT_COPY;
                }
            }
            Ok(())
        }

        fn DragLeave(&self) -> windows::core::Result<()> {
            Ok(())
        }

        fn Drop(
            &self,
            pDataObj: Option<&IDataObject>,
            _grfKeyState: MODIFIERKEYS_FLAGS,
            pt: &POINTL,
            pdwEffect: *mut DROPEFFECT,
        ) -> windows::core::Result<()> {
            let Some(data) = pDataObj else {
                return Ok(());
            };
            let mut client = POINT { x: pt.x, y: pt.y };
            unsafe {
                let _ = ScreenToClient(self.hwnd, &mut client);
                if !pdwEffect.is_null() {
                    *pdwEffect = DROPEFFECT_COPY;
                }
            }
            let payload = if let Some(paths) = read_hdrop_paths(data) {
                Some(DropPayload::Paths(paths))
            } else {
                read_stream_files(data).map(DropPayload::Files)
            };
            if let Some(payload) = payload {
                (self.sink)(DropEvent {
                    client_x: client.x,
                    client_y: client.y,
                    payload,
                });
            }
            Ok(())
        }
    }

    pub(super) fn install(hwnd: isize, sink: DropSink) -> WinResult<()> {
        unsafe {
            // Ignore RPC_E_CHANGED_MODE: OLE may already be initialized in STA mode by winit.
            let _ = OleInitialize(None);
            let hwnd = HWND(hwnd as *mut c_void);
            // Replace winit/tao's default file-drop handler. It only accepts CF_HDROP; our
            // handler accepts both OS paths and virtual file streams.
            let _ = RevokeDragDrop(hwnd);
            let target: IDropTarget = HyperZipDropTarget { hwnd, sink }.into();
            RegisterDragDrop(hwnd, &target).map_err(|e| WinError::Api(e.to_string()))?;
        }
        Ok(())
    }
}
