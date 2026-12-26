//! Open a local file with the user's default application (Windows ShellExecuteW).

use std::path::Path;

/// Open `path` with the system default handler (`open` verb).
pub fn shell_open(path: &Path) -> crate::WinResult<()> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows::core::{w, PCWSTR};
        use windows::Win32::UI::Shell::ShellExecuteW;
        use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

        let wide: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let hinst = unsafe {
            ShellExecuteW(
                None,
                w!("open"),
                PCWSTR(wide.as_ptr()),
                PCWSTR::null(),
                PCWSTR::null(),
                SW_SHOWNORMAL,
            )
        };
        // Per ShellExecuteW docs: a value greater than 32 indicates success.
        if hinst.0 as isize > 32 {
            Ok(())
        } else {
            Err(crate::WinError::Api(format!(
                "ShellExecuteW failed with code {}",
                hinst.0 as isize
            )))
        }
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        Err(crate::WinError::Unsupported)
    }
}
