//! Single-instance IPC forwarding for the main HyperZip window.
//!
//! When a user opens additional archives from Windows Explorer (double-click,
//! "Open with", etc.), the new process connects to the running main window's
//! named pipe, forwards the path list, and exits silently so every archive
//! opens as a new tab inside the same window.
//!
//! Dragging a tab out of the tab bar spawns the child with `--new-window`,
//! which bypasses single-instance forwarding and does not claim the pipe.

use crossbeam_channel::{unbounded, Receiver};
use std::path::PathBuf;

#[cfg(windows)]
mod imp {
    use super::*;
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::time::Duration;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_NO_DATA, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, HANDLE,
        INVALID_HANDLE_VALUE,
    };
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, ReadFile, WriteFile, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_GENERIC_READ,
        FILE_GENERIC_WRITE, FILE_SHARE_NONE, OPEN_EXISTING, PIPE_ACCESS_DUPLEX,
    };
    use windows::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, WaitNamedPipeW,
        PIPE_READMODE_BYTE, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
    };
    use windows::Win32::UI::WindowsAndMessaging::{AllowSetForegroundWindow, ASFW_ANY};

    fn pipe_name() -> Vec<u16> {
        let user = std::env::var("USERNAME").unwrap_or_else(|_| "default".to_string());
        let safe_user: String = user
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let name = format!(r"\\.\pipe\HyperZip_MainWindow_{safe_user}");
        OsStr::new(&name)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    /// Try to forward `paths` to an already-running primary HyperZip window.
    ///
    /// Returns `true` if a running instance accepted the message (caller should exit).
    pub(super) fn try_forward(paths: &[PathBuf]) -> bool {
        let name = pipe_name();
        let mut handle = INVALID_HANDLE_VALUE;
        for _ in 0..8 {
            match unsafe {
                CreateFileW(
                    PCWSTR(name.as_ptr()),
                    FILE_GENERIC_READ.0 | FILE_GENERIC_WRITE.0,
                    FILE_SHARE_NONE,
                    None,
                    OPEN_EXISTING,
                    Default::default(),
                    None,
                )
            } {
                Ok(h) if h != INVALID_HANDLE_VALUE => {
                    handle = h;
                    break;
                }
                Err(_) if unsafe { GetLastError() } == ERROR_PIPE_BUSY => {
                    let _ = unsafe { WaitNamedPipeW(PCWSTR(name.as_ptr()), 500) };
                }
                _ => return false,
            }
        }
        if handle == INVALID_HANDLE_VALUE {
            return false;
        }

        let payload = if paths.is_empty() {
            "__ACTIVATE__\n".to_string()
        } else {
            let mut s = String::new();
            for p in paths {
                s.push_str(&p.to_string_lossy());
                s.push('\n');
            }
            s
        };
        let bytes = payload.as_bytes();
        // This process was launched by the user (Explorer / Open-with), so it currently
        // holds foreground rights. Delegate them to the primary window so its restore
        // request is not blocked by the Windows foreground lock.
        unsafe {
            let _ = AllowSetForegroundWindow(ASFW_ANY);
        }
        let mut written = 0u32;
        let ok = unsafe { WriteFile(handle, Some(bytes), Some(&mut written), None).is_ok() };
        unsafe {
            let _ = CloseHandle(handle);
        }
        ok
    }

    /// Start a background listener thread that owns the single-instance named pipe
    /// and sends forwarded path batches into the returned receiver.
    ///
    /// `wake` is used to nudge the egui/winit event loop after every message, so a
    /// minimized (idle) main window still runs `update()` and processes the batch.
    pub(super) fn start_server(wake: &egui::Context) -> Option<Receiver<Vec<PathBuf>>> {
        let name = pipe_name();
        // Claim the single-instance slot atomically: FILE_FLAG_FIRST_PIPE_INSTANCE
        // makes this fail if any other server instance already exists. The handle
        // is kept for the lifetime of the process and reused across connections
        // (ConnectNamedPipe -> read -> DisconnectNamedPipe), so there is no gap
        // during which clients would fail to connect.
        let pipe = unsafe {
            CreateNamedPipeW(
                PCWSTR(name.as_ptr()),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                PIPE_UNLIMITED_INSTANCES,
                65536,
                65536,
                0,
                None,
            )
        };
        if pipe == INVALID_HANDLE_VALUE {
            return None;
        }

        let (tx, rx) = unbounded();
        let wake = wake.clone();
        let pipe_handle_raw = pipe.0 as isize;
        std::thread::Builder::new()
            .name("hyperzip-ipc".to_string())
            .spawn(move || {
                let pipe = HANDLE(pipe_handle_raw as *mut _);
                loop {
                    let connected = unsafe { ConnectNamedPipe(pipe, None) };
                    if connected.is_err() {
                        let err = unsafe { GetLastError() };
                        if err == ERROR_NO_DATA {
                            // The previous client vanished right before this call;
                            // wait for the next one on the same handle.
                            continue;
                        }
                        if err != ERROR_PIPE_CONNECTED {
                            // Unexpected failure (e.g. invalid handle). Do not spin.
                            std::thread::sleep(Duration::from_millis(50));
                            break;
                        }
                    }
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    loop {
                        let mut read = 0u32;
                        let res =
                            unsafe { ReadFile(pipe, Some(&mut chunk), Some(&mut read), None) };
                        if res.is_err() || read == 0 {
                            break;
                        }
                        buf.extend_from_slice(&chunk[..read as usize]);
                        if buf.len() > 256 * 1024 {
                            break;
                        }
                    }
                    if let Ok(text) = String::from_utf8(buf) {
                        let paths: Vec<PathBuf> = text
                            .lines()
                            .map(str::trim)
                            .filter(|line| !line.is_empty() && *line != "__ACTIVATE__")
                            .map(PathBuf::from)
                            .collect();
                        let _ = tx.send(paths);
                        // Wake the UI thread even when the window is minimized and the
                        // winit event loop is otherwise parked waiting for OS events.
                        wake.request_repaint();
                    }
                    // Reset the same instance so the next ConnectNamedPipe can accept
                    // a new client without closing/recreating the handle.
                    unsafe {
                        let _ = DisconnectNamedPipe(pipe);
                    }
                }
                unsafe {
                    let _ = CloseHandle(pipe);
                }
            })
            .ok()?;

        Some(rx)
    }
}

#[cfg(not(windows))]
mod imp {
    use super::*;
    pub(super) fn try_forward(_paths: &[PathBuf]) -> bool {
        false
    }
    pub(super) fn start_server(_wake: &egui::Context) -> Option<Receiver<Vec<PathBuf>>> {
        None
    }
}

/// Forward `paths` to an existing main window instance if one is running.
pub fn try_forward_to_existing_instance(paths: &[PathBuf]) -> bool {
    imp::try_forward(paths)
}

/// Start listening for forwarded paths from future HyperZip launches.
pub fn start_ipc_server(wake: &egui::Context) -> Option<Receiver<Vec<PathBuf>>> {
    imp::start_server(wake)
}
