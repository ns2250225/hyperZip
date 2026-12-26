use super::*;

impl HyperZipApp {
    pub(super) fn render_status_bar(
        &mut self,
        ctx: &Context,
        pal: &theme::Palette,
        lang: Language,
    ) {
        // ======================== STATUS BAR ========================
        let status_resp = egui::TopBottomPanel::bottom("statusbar")
            .frame(
                egui::Frame::side_top_panel(&ctx.style())
                    .fill(pal.surface)
                    .stroke(egui::Stroke::NONE)
                    .inner_margin(egui::Margin::symmetric(16, 6)),
            )
            .show(ctx, |ui| {
                ui.set_min_height(36.0);
                ui.horizontal(|ui| {
                    ui.set_min_height(36.0);
                    let core_pills = [
                        (CoreMode::EOnly, tr(lang, Msg::CoreModeEOnly)),
                        (CoreMode::POnly, tr(lang, Msg::CoreModePOnly)),
                        (CoreMode::All, tr(lang, Msg::CoreModeAll)),
                    ];
                    let spacing = ui.spacing().item_spacing.x;
                    let pills_w = core_pills
                        .iter()
                        .map(|(_, label)| theme::pill_size(ui, label).x)
                        .sum::<f32>()
                        + spacing * (core_pills.len().saturating_sub(1) as f32);
                    let group_gap = spacing.max(10.0);
                    let left_w = (ui.available_width() - pills_w - group_gap).max(0.0);
                    ui.allocate_ui_with_layout(
                        egui::vec2(left_w, 28.0),
                        egui::Layout::left_to_right(egui::Align::Center),
                        |ui| {
                            ui.set_max_width(left_w);
                            if self.busy {
                                let paused = self.cancel_token.is_paused();
                                let pause_opts = theme::Btn::new(if paused {
                                    tr(lang, Msg::BtnResume)
                                } else {
                                    tr(lang, Msg::BtnPause)
                                })
                                .small();
                                let pause_w = theme::btn_width(ui, &pause_opts);
                                let cancel_opts =
                                    theme::Btn::new(tr(lang, Msg::BtnCancelSmallInline)).small();
                                let cancel_w = theme::btn_width(ui, &cancel_opts);
                                let controls_w = pause_w + cancel_w + spacing;
                                let info_w = (left_w - controls_w - spacing).max(0.0);

                                ui.allocate_ui_with_layout(
                                    egui::vec2(info_w, 28.0),
                                    egui::Layout::left_to_right(egui::Align::Center),
                                    |ui| {
                                        ui.set_max_width(info_w);
                                        ui.set_clip_rect(ui.max_rect().intersect(ui.clip_rect()));
                                        if !paused {
                                            ui.spinner();
                                        } else {
                                            ui.label(RichText::new("⏸").size(12.0).color(pal.warn));
                                        }
                                        if let Some(ref p) = self.progress {
                                            let fraction = (p.percent / 100.0).clamp(0.0, 1.0);
                                            let vol_hint = if p.total_volumes > 1
                                                && p.current_volume > 0
                                            {
                                                tr(lang, Msg::VolumeNofM)
                                                    .replace("{cur}", &p.current_volume.to_string())
                                                    .replace(
                                                        "{total}",
                                                        &p.total_volumes.to_string(),
                                                    )
                                            } else {
                                                String::new()
                                            };
                                            let metrics = format!(
                                                "{:.1}% · {:.1} MB/s{}",
                                                p.percent,
                                                p.speed_bytes_per_sec / (1024.0 * 1024.0),
                                                vol_hint
                                            );
                                            let min_metrics_w =
                                                if vol_hint.is_empty() { 116.0 } else { 164.0 };
                                            let max_metrics_w =
                                                if vol_hint.is_empty() { 136.0 } else { 190.0 };
                                            let measured_metrics_w = ui
                                                .painter()
                                                .layout_no_wrap(
                                                    metrics.clone(),
                                                    egui::FontId::monospace(10.0),
                                                    pal.text_muted,
                                                )
                                                .size()
                                                .x
                                                + 4.0;
                                            let metrics_w = measured_metrics_w
                                                .clamp(min_metrics_w, max_metrics_w)
                                                .min(
                                                    (ui.available_width() - 64.0 - spacing)
                                                        .max(0.0),
                                                );
                                            let track_w = if info_w < 460.0 {
                                                (info_w * 0.22).clamp(56.0, 140.0)
                                            } else {
                                                160.0
                                            };
                                            let (track_rect, _) = ui.allocate_exact_size(
                                                egui::vec2(track_w, 7.0),
                                                egui::Sense::hover(),
                                            );
                                            let track_radius = egui::CornerRadius::same(4);
                                            ui.painter().rect_filled(
                                                track_rect,
                                                track_radius,
                                                pal.border,
                                            );
                                            if fraction > 0.0 {
                                                let fill_rect = egui::Rect::from_min_size(
                                                    track_rect.min,
                                                    egui::vec2(
                                                        track_rect.width() * fraction,
                                                        track_rect.height(),
                                                    ),
                                                );
                                                ui.painter().rect_filled(
                                                    fill_rect,
                                                    track_radius,
                                                    if paused { pal.warn } else { pal.accent },
                                                );
                                            }
                                            // Keep width stable as digits jitter while allowing
                                            // narrow windows to reclaim room for the label.
                                            let (slot, _) = ui.allocate_exact_size(
                                                egui::vec2(metrics_w, 18.0),
                                                egui::Sense::hover(),
                                            );
                                            let galley = ui.painter().layout_no_wrap(
                                                metrics,
                                                egui::FontId::monospace(10.0),
                                                pal.text_muted,
                                            );
                                            let pos = egui::pos2(
                                                slot.left(),
                                                slot.center().y - galley.size().y * 0.5,
                                            );
                                            ui.painter().with_clip_rect(slot).galley(
                                                pos,
                                                galley,
                                                pal.text_muted,
                                            );
                                        }
                                        let label_w = ui.available_width().max(0.0);
                                        if label_w > 12.0 {
                                            ui.add_sized(
                                                egui::vec2(label_w, 20.0),
                                                egui::Label::new(
                                                    RichText::new(&self.busy_label).color(pal.text),
                                                )
                                                .truncate(),
                                            )
                                            .on_hover_text(&self.busy_label);
                                        }
                                    },
                                );
                                if theme::btn(ui, pal, pause_opts).clicked() {
                                    let now_paused = self.cancel_token.toggle_pause();
                                    self.taskbar.set_state(if now_paused {
                                        TaskbarState::Paused
                                    } else {
                                        TaskbarState::Normal
                                    });
                                }
                                if theme::btn(ui, pal, cancel_opts).clicked() {
                                    self.cancel_token.cancel();
                                }
                            } else {
                                ui.set_clip_rect(ui.max_rect().intersect(ui.clip_rect()));
                                let color = if self.status_is_error {
                                    pal.danger
                                } else {
                                    pal.text_muted
                                };
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(&self.status_message).color(color),
                                    )
                                    .truncate(),
                                );
                            }
                        },
                    );

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        for (mode, label) in core_pills {
                            let active = self.config.default_core_mode == mode;
                            if theme::pill(ui, pal, label, active)
                                .on_hover_text(tr(lang, Msg::CpuSchedTip))
                                .clicked()
                            {
                                self.config.default_core_mode = mode;
                                let _ = self.config.save();
                                if self.busy || self.qh_running {
                                    self.cancel_token.set_core_mode(mode, &self.topo);
                                }
                                if self.health_scanning {
                                    self.health_cancel.set_core_mode(mode, &self.topo);
                                }
                            }
                        }
                    });
                });
            });
        // Standard `.hz-status { border-top }`: a single hairline pinned to
        // the very top edge of the status bar.
        let srect = status_resp.response.rect;
        ctx.layer_painter(egui::LayerId::background()).line_segment(
            [
                egui::pos2(srect.left(), srect.top() + 0.5),
                egui::pos2(srect.right(), srect.top() + 0.5),
            ],
            egui::Stroke::new(1.0_f32, pal.border),
        );
    }
}
