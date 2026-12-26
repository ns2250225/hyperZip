//! Optional read-only WinFsp mount dialog (advanced menu → read-only mount).

use super::*;
use std::path::PathBuf;

impl HyperZipApp {
    pub(super) fn render_mount_dialog(&mut self, ctx: &Context) {
        let Some(mut st) = self.mount_modal.take() else {
            return;
        };
        let lang = self.config.language;
        let pal = theme::palette(&self.config, self.is_dark(), self.translucent_active);
        let archive = self.current_path.clone();
        let archive_text = archive
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();

        let mut close_clicked = false;
        let mut do_mount = false;
        let mut do_refresh = false;
        let mut do_unmount_all = false;
        let mut unmount_drive: Option<String> = None;

        let modal_w = theme::modal_width(ctx, 560.0);
        theme::modal_shell(ctx, "hz_dialog_mount", &pal, modal_w, |ui| {
            ui.set_min_width((modal_w - 48.0).max(300.0));
            if theme::modal_header(ui, &pal, tr(lang, Msg::MountTitle), tr(lang, Msg::BtnClose)) {
                close_clicked = true;
            }
            ui.add_space(6.0);
            ui.label(
                RichText::new(tr(lang, Msg::MountHint))
                    .size(12.0)
                    .color(pal.text_muted),
            );
            ui.add_space(10.0);

            ui.label(
                RichText::new(tr(lang, Msg::MountArchiveLabel))
                    .size(12.5)
                    .color(pal.text_muted),
            );
            ui.label(RichText::new(&archive_text).size(12.5).strong());
            ui.add_space(10.0);

            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 12.0;
                ui.label(RichText::new(tr(lang, Msg::MountDriveLabel)).size(12.5));
                egui::ComboBox::from_id_salt("hz_mount_drive")
                    .selected_text(
                        st.drives
                            .get(st.drive_idx)
                            .map(|c| format!("{c}:"))
                            .unwrap_or_else(|| "Auto".to_string()),
                    )
                    .width(90.0)
                    .show_ui(ui, |ui| {
                        for (i, d) in st.drives.iter().enumerate() {
                            ui.selectable_value(&mut st.drive_idx, i, format!("{d}:"));
                        }
                    });
                ui.label(
                    RichText::new(tr(lang, Msg::MountReadOnlyBadge))
                        .size(11.5)
                        .color(pal.text_muted),
                );
            });

            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 12.0;
                ui.label(RichText::new(tr(lang, Msg::MountLabelLabel)).size(12.5));
                ui.add(theme::text_input(&mut st.label).desired_width(180.0));
            });

            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 12.0;
                ui.label(RichText::new(tr(lang, Msg::MountPasswordLabel)).size(12.5));
                ui.add(
                    egui::TextEdit::singleline(&mut st.password)
                        .password(!st.show_password)
                        .desired_width(180.0),
                );
                ui.checkbox(&mut st.show_password, "");
            });
            ui.checkbox(&mut st.use_vault, tr(lang, Msg::MountVaultCheck));

            if !st.status.is_empty() {
                ui.add_space(10.0);
                let color = if st.is_error {
                    pal.danger
                } else {
                    pal.text_muted
                };
                ui.label(RichText::new(&st.status).size(12.5).color(color));
            }

            ui.add_space(12.0);
            ui.separator();
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(tr(lang, Msg::MountActiveTitle))
                        .size(12.5)
                        .strong(),
                );
                if theme::btn(ui, &pal, theme::Btn::new(tr(lang, Msg::MountBtnRefresh))).clicked() {
                    do_refresh = true;
                }
                if theme::btn(ui, &pal, theme::Btn::new(tr(lang, Msg::MountBtnUnmountAll)))
                    .clicked()
                {
                    do_unmount_all = true;
                }
            });
            if st.active.is_empty() {
                ui.label(
                    RichText::new(tr(lang, Msg::MountEmpty))
                        .size(12.0)
                        .color(pal.text_muted),
                );
            } else {
                for rec in &st.active {
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 10.0;
                        if theme::btn(ui, &pal, theme::Btn::new(tr(lang, Msg::MountBtnUnmount)))
                            .clicked()
                        {
                            unmount_drive = Some(rec.drive.clone());
                        }
                        let alive = rec.is_alive();
                        let badge = if alive {
                            tr(lang, Msg::MountAlive)
                        } else {
                            tr(lang, Msg::MountStale)
                        };
                        let badge_color = if alive { pal.ok } else { pal.warn };
                        ui.label(RichText::new(badge).size(11.0).color(badge_color));
                        ui.label(
                            RichText::new(format!("{}:  {}", rec.drive, rec.archive))
                                .size(12.0)
                                .color(pal.text_muted),
                        );
                    });
                }
            }

            ui.add_space(12.0);
            ui.allocate_ui_with_layout(
                egui::vec2(ui.available_width(), 32.0),
                egui::Layout::right_to_left(egui::Align::Center),
                |ui| {
                    ui.spacing_mut().item_spacing.x = 12.0;
                    if theme::btn(
                        ui,
                        &pal,
                        theme::Btn::new(tr(lang, Msg::MountBtnMount)).primary(),
                    )
                    .clicked()
                    {
                        do_mount = true;
                    }
                },
            );
        });

        if do_refresh {
            self.refresh_mount_state(&mut st);
        }
        if do_unmount_all {
            let _n = hyperzip_core::mount::unmount_all();
            // Release every handle this window still owns (unmount is idempotent).
            for h in self.mount_handles.drain(..) {
                h.stop();
            }
            st.status = tr(lang, Msg::MountAllUnmounted).to_string();
            st.is_error = false;
            self.status_message = st.status.clone();
            self.status_is_error = false;
            self.refresh_mount_state(&mut st);
        }
        if let Some(drive) = unmount_drive {
            self.unmount_mount(&mut st, &drive, lang);
        }
        if do_mount {
            self.run_mount(&mut st, archive, lang);
        }
        if !close_clicked {
            self.mount_modal = Some(st);
        }
    }

    /// Drop stale registry records + owned handles, then reload the active list.
    fn refresh_mount_state(&mut self, st: &mut MountDialogState) {
        hyperzip_core::mount::prune_stale_mounts();
        self.mount_handles.retain(|h| {
            h.drive()
                .map(|d| {
                    hyperzip_core::mount::active_mounts()
                        .iter()
                        .any(|r| r.drive.eq_ignore_ascii_case(&d.to_string()) && r.is_alive())
                })
                .unwrap_or(false)
        });
        st.drives = hyperzip_core::mount::free_drives();
        st.drive_idx = 0;
        st.active = hyperzip_core::mount::active_mounts();
    }

    fn run_mount(&mut self, st: &mut MountDialogState, archive: Option<PathBuf>, lang: Language) {
        let Some(path) = archive else {
            st.status = tr(lang, Msg::MountNoArchive).to_string();
            st.is_error = true;
            return;
        };
        let opts = hyperzip_core::mount::MountOptions {
            password: if st.password.trim().is_empty() {
                None
            } else {
                Some(st.password.clone())
            },
            use_vault: st.use_vault,
            encoding: hyperzip_core::encoding::EncodingChoice::Auto,
            drive: st.selected_drive(),
            label: if st.label.trim().is_empty() {
                None
            } else {
                Some(st.label.trim().to_string())
            },
        };
        match hyperzip_core::mount::mount_archive(&path, &opts) {
            Ok(handle) => {
                let drive = handle
                    .drive()
                    .map(|c| format!("{c}:"))
                    .unwrap_or_else(|| "?".to_string());
                let _ = hyperzip_core::mount::register_mount(&handle, &path);
                self.mount_handles.push(handle);
                st.status = tr(lang, Msg::MountOk).replace("{drive}", &drive);
                st.is_error = false;
                self.status_message = st.status.clone();
                self.status_is_error = false;
            }
            Err(e) => {
                st.status = tr(lang, Msg::MountFail).replace("{error}", &e.to_string());
                st.is_error = true;
            }
        }
        self.refresh_mount_state(st);
    }

    fn unmount_mount(&mut self, st: &mut MountDialogState, drive: &str, lang: Language) {
        let ok = hyperzip_core::mount::unmount(drive).unwrap_or(false);
        if ok {
            // Also release any handle owned by this window (idempotent).
            let ch = drive.chars().next();
            self.mount_handles.retain(|h| h.drive() != ch);
            st.status = tr(lang, Msg::MountUnmounted).replace("{drive}", &format!("{}:", drive));
            st.is_error = false;
            self.status_message = st.status.clone();
            self.status_is_error = false;
        } else {
            st.status = tr(lang, Msg::MountFail).replace("{error}", "no active mount matched");
            st.is_error = true;
        }
        self.refresh_mount_state(st);
    }
}
