//! `hzip mount` / `hzip unmount` / `hzip mounts`: optional read-only WinFsp drives.

use anyhow::{bail, Result};
use hyperzip_core::mount::{self, MountOptions};
use std::path::PathBuf;

use crate::util::parse_encoding;

#[allow(clippy::too_many_arguments)]
pub(crate) fn mount(
    archive: PathBuf,
    drive: Option<char>,
    label: Option<String>,
    password: Option<String>,
    no_vault: bool,
    encoding: String,
    json_mode: bool,
) -> Result<()> {
    if !mount::is_mount_available() {
        bail!("WinFsp is not installed (or winfsp-x64.dll is missing). Install WinFsp 2.x to use read-only mounts.");
    }
    let opts = MountOptions {
        password,
        use_vault: !no_vault,
        encoding: parse_encoding(&encoding)?,
        drive,
        label,
    };
    let handle = mount::mount_archive(&archive, &opts)?;
    mount::register_mount(&handle, &archive)?;
    let drive_text = handle
        .drive()
        .map(|c| format!("{c}:"))
        .unwrap_or_else(|| "?".to_string());

    if json_mode {
        println!(
            "{}",
            serde_json::json!({
                "event": "mounted",
                "drive": drive_text,
                "archive": archive.to_string_lossy(),
                "label": handle.label(),
                "readonly": true,
                "stop_event": handle.event_name(),
            })
        );
    } else {
        println!(
            "Mounted {} as {} (read-only)",
            archive.display(),
            drive_text
        );
        println!(
            "Press Ctrl+C / Enter to unmount, or run `hzip unmount {}` from another shell.",
            drive_text
        );
    }

    // Enter also releases the mount, which is handy when running from a terminal
    // that swallows Ctrl+C, and avoids blocking on a console-only control handler.
    let event_name = handle.event_name().to_string();
    std::thread::spawn(move || {
        let mut line = String::new();
        let _ = std::io::stdin().read_line(&mut line);
        mount::request_unmount(&event_name);
    });

    handle.wait()?;
    let mounted_drive = handle.drive();
    handle.stop();
    if let Some(d) = mounted_drive {
        mount::unregister_mount(d);
    }
    if !json_mode {
        println!("Unmounted {drive_text}");
    }
    Ok(())
}

pub(crate) fn unmount(target: String, json_mode: bool) -> Result<()> {
    let ok = mount::unmount(&target)?;
    if json_mode {
        println!(
            "{}",
            serde_json::json!({ "event": "unmount", "target": target, "ok": ok })
        );
    } else if ok {
        println!("Unmount request sent for {target}");
    } else {
        bail!("No active HyperZip mount matched '{target}'. Run `hzip mounts` to list them.");
    }
    Ok(())
}

pub(crate) fn list(json_mode: bool) -> Result<()> {
    let records = mount::active_mounts();
    if json_mode {
        println!("{}", serde_json::to_string_pretty(&records)?);
        return Ok(());
    }
    if records.is_empty() {
        println!("No active read-only mounts.");
        return Ok(());
    }
    println!("{:<5} {:<12} ARCHIVE", "DRIVE", "PID");
    for r in records {
        println!("{:<5} {:<12} {}", format!("{}:", r.drive), r.pid, r.archive);
    }
    Ok(())
}
