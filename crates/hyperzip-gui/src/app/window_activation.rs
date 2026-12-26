//! Restoring and foregrounding the main window when an external open request arrives.
//!
//! egui's `ViewportCommand::Minimized(false)` + `Focus` are not sufficient on their
//! own: winit's `focus_window()` is a no-op while the window is still reported as
//! minimized, and Windows blocks `SetForegroundWindow` from background processes.
//! Doing the `ShowWindow(SW_RESTORE)` + foreground handshake directly with the Win32
//! window handle makes the window reliably pop up in front.

/// Restore `hwnd` if it is minimized and bring it to the foreground.
#[cfg(windows)]
pub(crate) fn activate_window(hwnd: isize) {
    use windows::Win32::Foundation::HWND;
    use windows::Win32::System::Threading::{AttachThreadInput, GetCurrentThreadId};
    use windows::Win32::UI::WindowsAndMessaging::{
        BringWindowToTop, FlashWindowEx, GetForegroundWindow, GetWindowThreadProcessId, IsIconic,
        SetForegroundWindow, ShowWindow, FLASHWINFO, FLASHW_ALL, SW_RESTORE, SW_SHOW,
    };

    let hwnd = HWND(hwnd as *mut core::ffi::c_void);
    if hwnd.0.is_null() {
        return;
    }

    unsafe {
        if IsIconic(hwnd).as_bool() {
            let _ = ShowWindow(hwnd, SW_RESTORE);
        } else {
            let _ = ShowWindow(hwnd, SW_SHOW);
        }

        // Attach our input queue to the current foreground thread so the OS accepts
        // the foreground request even though we are a background process.
        let fg = GetForegroundWindow();
        let cur_thread = GetCurrentThreadId();
        let fg_thread = if fg.0.is_null() {
            0
        } else {
            GetWindowThreadProcessId(fg, None)
        };
        let attached = fg_thread != 0
            && fg_thread != cur_thread
            && AttachThreadInput(cur_thread, fg_thread, true).as_bool();

        let _ = BringWindowToTop(hwnd);
        let _ = SetForegroundWindow(hwnd);

        if attached {
            let _ = AttachThreadInput(cur_thread, fg_thread, false);
        }

        // Last-resort fallback: at least flash the taskbar button if the OS still
        // refused to hand over the foreground.
        if GetForegroundWindow() != hwnd {
            let info = FLASHWINFO {
                cbSize: core::mem::size_of::<FLASHWINFO>() as u32,
                hwnd,
                dwFlags: FLASHW_ALL,
                uCount: 3,
                dwTimeout: 0,
            };
            let _ = FlashWindowEx(&info);
        }
    }
}

#[cfg(not(windows))]
pub(crate) fn activate_window(_hwnd: isize) {}
