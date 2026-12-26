use super::*;

impl HyperZipApp {
    pub(super) fn render_settings_update(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &Context,
        lang: Language,
        pal: &theme::Palette,
    ) {
        theme::settings_section_header(ui, pal, tr(lang, Msg::LabelUpdateSection));
        theme::settings_card(ui, pal, |ui| {
            let kind = hyperzip_core::updater::InstallKind::detect();
            let kind_label = match kind {
                hyperzip_core::updater::InstallKind::Portable => {
                    tr(lang, Msg::UpdateInstallKindPortable)
                }
                hyperzip_core::updater::InstallKind::Installed => {
                    tr(lang, Msg::UpdateInstallKindInstalled)
                }
            };
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(format!("HyperZip v{}", env!("CARGO_PKG_VERSION")))
                        .size(13.5)
                        .strong()
                        .color(pal.text),
                );
                ui.label(RichText::new(kind_label).size(12.0).color(pal.text_muted));
            });
            ui.add_space(4.0);

            theme::settings_row(
                ui,
                pal,
                theme::Icon::Globe,
                tr(lang, Msg::UpdateAutoCheck),
                Some(tr(lang, Msg::UpdateAutoCheckHint)),
                |ui| {
                    if ui
                        .checkbox(&mut self.config.auto_update_check, "")
                        .changed()
                    {
                        let _ = self.config.save();
                    }
                },
            );
            theme::settings_row(
                ui,
                pal,
                theme::Icon::Globe,
                tr(lang, Msg::UpdateAutoInstall),
                Some(tr(lang, Msg::UpdateAutoInstallHint)),
                |ui| {
                    if ui
                        .checkbox(&mut self.config.auto_update_install, "")
                        .changed()
                    {
                        if self.config.auto_update_install {
                            self.config.auto_update_check = true;
                        }
                        let _ = self.config.save();
                    }
                },
            );

            theme::settings_divider(ui, pal);
            let busy = self.update_phase.is_busy();
            ui.horizontal_wrapped(|ui| {
                if theme::btn(
                    ui,
                    pal,
                    theme::Btn::new(tr(lang, Msg::UpdateCheckNow)).enabled(!busy),
                )
                .clicked()
                {
                    self.spawn_update_check(ctx, false);
                }
                if let UpdatePhase::Available(info) = self.update_phase.clone() {
                    let has_asset = info.asset.is_some();
                    if theme::btn(
                        ui,
                        pal,
                        theme::Btn::new(tr(lang, Msg::UpdateDownloadInstall))
                            .primary()
                            .enabled(!busy && has_asset),
                    )
                    .clicked()
                    {
                        self.spawn_update_download(ctx, info);
                    }
                }
                let show_restart = matches!(
                    &self.update_phase,
                    UpdatePhase::Installed {
                        restart_ready: true,
                        ..
                    }
                );
                if show_restart
                    && theme::btn(
                        ui,
                        pal,
                        theme::Btn::new(tr(lang, Msg::UpdateRestartNow)).primary(),
                    )
                    .clicked()
                {
                    self.restart_for_update(ctx);
                }
            });

            ui.add_space(4.0);
            let (status_line, is_err) = self.update_status_line(lang);
            ui.label(RichText::new(status_line).size(12.5).color(if is_err {
                pal.danger
            } else {
                pal.text_muted
            }));

            match &self.update_phase {
                UpdatePhase::Available(info) => {
                    if !info.notes.trim().is_empty() {
                        ui.add_space(4.0);
                        ui.label(
                            RichText::new(tr(lang, Msg::UpdateReleaseNotes))
                                .size(12.0)
                                .strong()
                                .color(pal.text_muted),
                        );
                        egui::ScrollArea::vertical()
                            .id_salt("settings_update_notes")
                            .max_height(150.0)
                            .show(ui, |ui| {
                                ui.label(
                                    RichText::new(info.notes.trim()).size(12.0).color(pal.text),
                                );
                            });
                    }
                    if let Some(asset) = &info.asset {
                        ui.label(
                            RichText::new(format!(
                                "{}: {} ({})",
                                tr(lang, Msg::UpdateAssetLabel),
                                asset.name,
                                fmt_bytes(asset.size)
                            ))
                            .size(11.5)
                            .color(pal.text_muted),
                        );
                    }
                }
                UpdatePhase::Downloading {
                    asset_name,
                    downloaded,
                    total,
                    ..
                } => {
                    let fraction = if *total > 0 {
                        (*downloaded as f32 / *total as f32).clamp(0.0, 1.0)
                    } else {
                        0.0
                    };
                    ui.add_space(4.0);
                    ui.add(
                        egui::ProgressBar::new(fraction)
                            .desired_width(ui.available_width().min(380.0))
                            .text(format!(
                                "{} / {}",
                                fmt_bytes(*downloaded),
                                fmt_bytes(*total)
                            )),
                    );
                    ui.label(
                        RichText::new(asset_name.clone())
                            .size(11.5)
                            .color(pal.text_muted),
                    );
                }
                UpdatePhase::Installed {
                    version,
                    restart_ready,
                    ..
                } if *restart_ready => {
                    ui.label(
                        RichText::new(
                            tr(lang, Msg::UpdateRestartMessage).replace("{version}", version),
                        )
                        .size(11.5)
                        .color(pal.text_muted),
                    );
                }
                _ => {}
            }
        });
    }
}
