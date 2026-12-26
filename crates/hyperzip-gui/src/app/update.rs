//! Background auto-update orchestration (check → download → verify → in-place replace).

use super::*;
use crate::ui::i18n::{tr, Msg};
use hyperzip_core::config::Language;
use hyperzip_core::error::HyperError;

fn format_update_error(err: HyperError) -> String {
    match err {
        HyperError::InvalidArgument(msg) => msg,
        HyperError::Io(e) => e.to_string(),
        other => other.to_string(),
    }
}

impl HyperZipApp {
    /// Kick off the automatic startup update check once per process.
    pub(crate) fn maybe_startup_update(&mut self, ctx: &Context) {
        if self.update_startup_checked {
            return;
        }
        self.update_startup_checked = true;
        if !self.config.auto_update_check {
            return;
        }
        if self.update_phase.is_busy() {
            return;
        }
        self.spawn_update_check(ctx, true);
    }

    /// Spawn the manifest check. `auto` = triggered by startup auto-check (may chain
    /// into download/install when `auto_update_install` is enabled).
    pub(crate) fn spawn_update_check(&mut self, ctx: &Context, auto: bool) {
        if self.update_phase.is_busy() {
            return;
        }
        let auto_install = auto && self.config.auto_update_install;
        self.update_auto_install_pending = auto_install;
        self.update_phase = UpdatePhase::Checking;
        let url = hyperzip_core::updater::manifest_url_for_config(&self.config);
        let channel = self.config.update_channel.clone();
        let tx = self.tx.clone();
        std::thread::Builder::new()
            .name("hyperzip-update-check".to_string())
            .spawn(move || {
                let res = hyperzip_core::updater::check_for_update(
                    &url,
                    &channel,
                    env!("CARGO_PKG_VERSION"),
                    None,
                )
                .map_err(format_update_error);
                let _ = tx.send(WorkerMsg::UpdateCheckDone(res));
            })
            .ok();
        ctx.request_repaint();
    }

    /// Spawn download + size/hash/signature verification for the chosen asset.
    pub(crate) fn spawn_update_download(&mut self, ctx: &Context, info: UpdateCheckResult) {
        let Some(asset) = info.asset.clone() else {
            let msg = info
                .reason
                .clone()
                .unwrap_or_else(|| "清单中没有可用的更新包".to_string());
            self.update_phase = UpdatePhase::Failed { message: msg };
            return;
        };
        let version = info.latest_version.clone();
        self.update_phase = UpdatePhase::Downloading {
            version: version.clone(),
            asset_name: asset.name.clone(),
            downloaded: 0,
            total: asset.size,
        };
        let dest_dir = hyperzip_core::config::data_dir().join("updates");
        let tx = self.tx.clone();
        std::thread::Builder::new()
            .name("hyperzip-update-download".to_string())
            .spawn(move || {
                let res = hyperzip_core::updater::download_and_verify(
                    &asset,
                    &dest_dir,
                    &mut |downloaded, total| {
                        let _ = tx.send(WorkerMsg::UpdateProgress { downloaded, total });
                    },
                    None,
                )
                .map(|file| (info, file))
                .map_err(format_update_error);
                let _ = tx.send(WorkerMsg::UpdateDownloaded(res));
            })
            .ok();
        ctx.request_repaint();
    }

    /// Spawn the in-place replacement of the verified download.
    pub(crate) fn spawn_update_apply(
        &mut self,
        ctx: &Context,
        info: UpdateCheckResult,
        file: VerifiedDownload,
    ) {
        self.update_phase = UpdatePhase::Applying {
            version: info.latest_version.clone(),
        };
        let tx = self.tx.clone();
        let exe = std::env::current_exe().ok();
        std::thread::Builder::new()
            .name("hyperzip-update-apply".to_string())
            .spawn(move || {
                let res = match exe {
                    Some(exe_path) => hyperzip_core::updater::apply_update(&file, &exe_path)
                        .map_err(format_update_error),
                    None => Err("无法定位当前程序路径".to_string()),
                };
                let _ = tx.send(WorkerMsg::UpdateApplied(res));
            })
            .ok();
        ctx.request_repaint();
    }

    /// Relaunch the newly replaced executable after the current process exits.
    pub(crate) fn restart_for_update(&mut self, ctx: &Context) {
        #[cfg(windows)]
        if let Ok(exe) = std::env::current_exe() {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            let exe_s = exe.to_string_lossy().replace('"', "");
            // Wait briefly for this process to release the single-instance pipe, then start
            // the freshly replaced executable in a brand-new window.
            let cmdline = format!(
                "ping -n 2 127.0.0.1 >nul & start \"\" \"{}\" --new-window",
                exe_s
            );
            let _ = std::process::Command::new("cmd.exe")
                .arg("/C")
                .arg(&cmdline)
                .creation_flags(CREATE_NO_WINDOW)
                .spawn();
        }
        let _ = &ctx;
        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        std::process::exit(0);
    }

    /// Human-readable status lines used by the Settings → About update card.
    pub(crate) fn update_status_line(&self, lang: Language) -> (String, bool) {
        match &self.update_phase {
            UpdatePhase::Idle => (tr(lang, Msg::UpdateIdle).to_string(), false),
            UpdatePhase::Checking => (tr(lang, Msg::UpdateChecking).to_string(), false),
            UpdatePhase::UpToDate { latest } => (
                tr(lang, Msg::UpdateUpToDate).replace("{version}", latest),
                false,
            ),
            UpdatePhase::Available(info) => {
                if let Some(reason) = &info.reason {
                    (reason.clone(), true)
                } else {
                    (
                        tr(lang, Msg::UpdateAvailable).replace("{version}", &info.latest_version),
                        false,
                    )
                }
            }
            UpdatePhase::Downloading { version, .. } => (
                tr(lang, Msg::UpdateDownloading).replace("{version}", version),
                false,
            ),
            UpdatePhase::Verifying { version } => (
                tr(lang, Msg::UpdateVerifying).replace("{version}", version),
                false,
            ),
            UpdatePhase::Applying { version } => (
                tr(lang, Msg::UpdateApplying).replace("{version}", version),
                false,
            ),
            UpdatePhase::Installed {
                version, message, ..
            } => {
                if message.is_empty() {
                    (
                        tr(lang, Msg::UpdateAutoInstalled).replace("{version}", version),
                        false,
                    )
                } else {
                    (message.clone(), false)
                }
            }
            UpdatePhase::Failed { message } => (
                tr(lang, Msg::UpdateFailed).replace("{error}", message),
                true,
            ),
        }
    }
}
