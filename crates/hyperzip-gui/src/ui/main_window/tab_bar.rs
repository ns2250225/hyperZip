use super::*;

impl HyperZipApp {
    pub(super) fn render_tab_bar(&mut self, ctx: &Context, pal: &theme::Palette, lang: Language) {
        if self.tabs.is_empty() {
            self.tab_bar_rect = None;
            self.tab_drop_rects.clear();
            self.dragging_tab_id = None;
            self.dragging_tab_origin = None;
            return;
        }

        let detach_hint = match lang {
            Language::ZhCn => "松开以在新窗口打开",
            Language::EnUs => "Release to open in new window",
            Language::JaJp => "離すと新しいウィンドウで開きます",
        };
        let new_tab_tip = match lang {
            Language::ZhCn => "打开压缩包到新标签页",
            Language::EnUs => "Open archive in new tab",
            Language::JaJp => "新しいタブでアーカイブを開く",
        };
        let close_tab_tip = match lang {
            Language::ZhCn => "关闭标签页 (中键)",
            Language::EnUs => "Close tab (middle-click)",
            Language::JaJp => "タブを閉じる (中クリック)",
        };

        let mut switch_to: Option<usize> = None;
        let mut close_idx: Option<usize> = None;
        let mut detach_idx: Option<usize> = None;
        let mut reorder: Option<(usize, usize)> = None;
        let mut open_new_files = false;
        let mut tab_ctx_action: Option<(usize, TabCtxAction)> = None;
        let mut tab_rects: Vec<(usize, egui::Rect)> = Vec::with_capacity(self.tabs.len());
        let mut drop_rects: Vec<(u64, egui::Rect)> = Vec::with_capacity(self.tabs.len());

        let panel_resp = egui::TopBottomPanel::top("archive_tab_bar")
            .frame(
                egui::Frame::side_top_panel(&ctx.style())
                    .fill(pal.bg)
                    .stroke(egui::Stroke::NONE)
                    .inner_margin(egui::Margin {
                        left: 12,
                        right: 12,
                        top: 4,
                        bottom: 2,
                    }),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 4.0;
                    let scroll_w = (ui.available_width() - 32.0).max(80.0);
                    ui.allocate_ui_with_layout(
                        egui::vec2(scroll_w, 30.0),
                        egui::Layout::left_to_right(egui::Align::Center),
                        |ui| {
                            egui::ScrollArea::horizontal()
                                .id_salt("hz_archive_tabs_scroll")
                                .scroll_bar_visibility(
                                    egui::scroll_area::ScrollBarVisibility::AlwaysHidden,
                                )
                                .show(ui, |ui| {
                                    ui.horizontal(|ui| {
                                        ui.spacing_mut().item_spacing.x = 4.0;
                                        let active_idx = self.active_tab;
                                        let drag_id = self.dragging_tab_id;
                                        for (idx, tab) in self.tabs.iter().enumerate() {
                                            let is_active = active_idx == Some(idx);
                                            let is_dragging = drag_id == Some(tab.id);
                                            let title = truncate_tab_title(&tab.title(), 26);
                                            let font = egui::FontId::new(
                                                12.5,
                                                egui::FontFamily::Proportional,
                                            );
                                            let galley = ui.painter().layout_no_wrap(
                                                title.clone(),
                                                font.clone(),
                                                pal.text,
                                            );
                                            let leading_w = if tab.loading { 16.0 } else { 0.0 };
                                            let close_w = 18.0;
                                            let pad_x = 10.0;
                                            let tab_w = (pad_x
                                                + leading_w
                                                + galley.size().x
                                                + 6.0
                                                + close_w
                                                + 6.0)
                                                .clamp(92.0, 230.0);
                                            let (rect, resp) = ui.allocate_exact_size(
                                                egui::vec2(tab_w, 28.0),
                                                egui::Sense::click_and_drag(),
                                            );
                                            tab_rects.push((idx, rect));
                                            drop_rects.push((tab.id, rect));

                                            let close_rect = egui::Rect::from_center_size(
                                                egui::pos2(rect.right() - 13.0, rect.center().y),
                                                egui::vec2(16.0, 16.0),
                                            );
                                            let hovered_ptr = ctx.input(|i| i.pointer.hover_pos());
                                            let close_hovered = hovered_ptr
                                                .map(|p| close_rect.contains(p))
                                                .unwrap_or(false);

                                            let bg = if is_dragging {
                                                theme::with_alpha(pal.accent, 0.20)
                                            } else if is_active {
                                                pal.surface
                                            } else if resp.hovered() {
                                                theme::with_alpha(pal.surface, 0.72)
                                            } else {
                                                pal.faint
                                            };
                                            let border_color = if is_active || is_dragging {
                                                theme::with_alpha(pal.accent, 0.55)
                                            } else {
                                                pal.border
                                            };

                                            ui.painter().rect_filled(
                                                rect,
                                                egui::CornerRadius::same(pal.radius_sm),
                                                bg,
                                            );
                                            ui.painter().rect_stroke(
                                                rect,
                                                egui::CornerRadius::same(pal.radius_sm),
                                                egui::Stroke::new(1.0_f32, border_color),
                                                egui::StrokeKind::Inside,
                                            );
                                            if is_active {
                                                let bar = egui::Rect::from_min_max(
                                                    egui::pos2(
                                                        rect.left() + 8.0,
                                                        rect.bottom() - 2.0,
                                                    ),
                                                    egui::pos2(rect.right() - 8.0, rect.bottom()),
                                                );
                                                ui.painter().rect_filled(
                                                    bar,
                                                    egui::CornerRadius::same(1),
                                                    pal.accent,
                                                );
                                            }

                                            let mut text_x = rect.left() + pad_x;
                                            if tab.loading {
                                                let t = ui.ctx().input(|i| i.time) as f32;
                                                let center =
                                                    egui::pos2(text_x + 5.0, rect.center().y);
                                                ui.painter().circle_stroke(
                                                    center,
                                                    4.5,
                                                    egui::Stroke::new(1.4_f32, pal.accent),
                                                );
                                                let dot = center
                                                    + egui::vec2(
                                                        (t * 6.0).cos() * 4.5,
                                                        (t * 6.0).sin() * 4.5,
                                                    );
                                                ui.painter().circle_filled(dot, 1.5, pal.surface);
                                                text_x += leading_w;
                                                ctx.request_repaint_after(
                                                    std::time::Duration::from_millis(60),
                                                );
                                            }

                                            let text_max_w =
                                                (close_rect.left() - text_x - 4.0).max(20.0);
                                            let clipped = ui.painter().with_clip_rect(
                                                egui::Rect::from_min_max(
                                                    egui::pos2(text_x, rect.top()),
                                                    egui::pos2(text_x + text_max_w, rect.bottom()),
                                                ),
                                            );
                                            clipped.text(
                                                egui::pos2(text_x, rect.center().y),
                                                egui::Align2::LEFT_CENTER,
                                                &title,
                                                font,
                                                if is_active { pal.text } else { pal.text_muted },
                                            );

                                            if close_hovered {
                                                ui.painter().rect_filled(
                                                    close_rect,
                                                    egui::CornerRadius::same(4),
                                                    theme::with_alpha(pal.danger, 0.16),
                                                );
                                            }
                                            ui.painter().text(
                                                close_rect.center(),
                                                egui::Align2::CENTER_CENTER,
                                                "×",
                                                egui::FontId::proportional(13.5),
                                                if close_hovered {
                                                    pal.danger
                                                } else {
                                                    pal.text_subtle
                                                },
                                            );

                                            // Tooltips
                                            let full_tip = tab.path.display().to_string();
                                            if close_hovered {
                                                let _ = resp.clone().on_hover_text(close_tab_tip);
                                            } else {
                                                let _ = resp.clone().on_hover_text(full_tip);
                                            }

                                            // Context menu: move tab to a new window / close tab / close others.
                                            resp.context_menu(|ui| {
                                                ui.set_min_width(190.0);
                                                if ui
                                                    .button(tr(lang, Msg::TabCtxOpenInNewWindow))
                                                    .clicked()
                                                {
                                                    tab_ctx_action =
                                                        Some((idx, TabCtxAction::NewWindow));
                                                    ui.close_menu();
                                                }
                                                if ui.button(tr(lang, Msg::TabCtxClose)).clicked() {
                                                    tab_ctx_action =
                                                        Some((idx, TabCtxAction::Close));
                                                    ui.close_menu();
                                                }
                                                if ui
                                                    .add_enabled(
                                                        self.tabs.len() > 1,
                                                        egui::Button::new(tr(
                                                            lang,
                                                            Msg::TabCtxCloseOthers,
                                                        )),
                                                    )
                                                    .clicked()
                                                {
                                                    tab_ctx_action =
                                                        Some((idx, TabCtxAction::CloseOthers));
                                                    ui.close_menu();
                                                }
                                            });

                                            // Interactions
                                            if resp.middle_clicked() {
                                                close_idx = Some(idx);
                                            } else if resp.clicked() {
                                                let click_pos =
                                                    resp.interact_pointer_pos().or(hovered_ptr);
                                                if click_pos
                                                    .map(|p| close_rect.contains(p))
                                                    .unwrap_or(false)
                                                {
                                                    close_idx = Some(idx);
                                                } else {
                                                    switch_to = Some(idx);
                                                }
                                            }
                                            if resp.drag_started() && !close_hovered {
                                                self.dragging_tab_id = Some(tab.id);
                                                self.dragging_tab_origin =
                                                    resp.interact_pointer_pos();
                                            }
                                        }
                                    });
                                });
                        },
                    );

                    // "+" button to open new archive(s) in tabs
                    let (plus_rect, plus_resp) =
                        ui.allocate_exact_size(egui::vec2(26.0, 26.0), egui::Sense::click());
                    if plus_resp.hovered() {
                        ui.painter().rect_filled(
                            plus_rect,
                            egui::CornerRadius::same(pal.radius_sm),
                            theme::with_alpha(pal.surface, 0.9),
                        );
                        ui.painter().rect_stroke(
                            plus_rect,
                            egui::CornerRadius::same(pal.radius_sm),
                            egui::Stroke::new(1.0_f32, pal.border),
                            egui::StrokeKind::Inside,
                        );
                    }
                    ui.painter().text(
                        plus_rect.center(),
                        egui::Align2::CENTER_CENTER,
                        "+",
                        egui::FontId::proportional(16.0),
                        if plus_resp.hovered() {
                            pal.text
                        } else {
                            pal.text_muted
                        },
                    );
                    if plus_resp.on_hover_text(new_tab_tip).clicked() {
                        open_new_files = true;
                    }
                });
            });

        let bar_rect = panel_resp.response.rect;
        self.tab_bar_rect = Some(bar_rect);
        self.tab_drop_rects = drop_rects;

        // Handle active drag: reorder inside tab bar, detach to new window outside tab bar.
        if let Some(drag_id) = self.dragging_tab_id {
            let drag_idx = self.tabs.iter().position(|t| t.id == drag_id);
            let ptr = ctx.input(|i| i.pointer.latest_pos());
            let still_down = ctx.input(|i| i.pointer.primary_down());

            let is_outside = if let Some(pos) = ptr {
                let expanded = bar_rect.expand2(egui::vec2(28.0, 24.0));
                !expanded.contains(pos)
            } else {
                false
            };

            if is_outside {
                if let (Some(pos), Some(idx)) = (ptr, drag_idx) {
                    let title = truncate_tab_title(&self.tabs[idx].title(), 22);
                    let ghost_text = format!("{title}  —  {detach_hint}");
                    egui::Area::new(egui::Id::new("hz_tab_detach_ghost"))
                        .order(egui::Order::Tooltip)
                        .fixed_pos(pos + egui::vec2(14.0, 14.0))
                        .interactable(false)
                        .show(ctx, |ui| {
                            egui::Frame::NONE
                                .fill(theme::with_alpha(pal.surface, 0.96))
                                .stroke(egui::Stroke::new(1.2_f32, pal.accent))
                                .corner_radius(egui::CornerRadius::same(pal.radius_sm))
                                .inner_margin(egui::Margin::symmetric(10, 6))
                                .show(ui, |ui| {
                                    ui.label(RichText::new(ghost_text).size(12.0).color(pal.text));
                                });
                        });
                }
            } else if let (Some(pos), Some(from_idx)) = (ptr, drag_idx) {
                for (target_idx, rect) in &tab_rects {
                    if *target_idx != from_idx && rect.contains(pos) {
                        reorder = Some((from_idx, *target_idx));
                        break;
                    }
                }
            }

            if !still_down {
                if is_outside {
                    detach_idx = drag_idx;
                }
                self.dragging_tab_id = None;
                self.dragging_tab_origin = None;
            }
        }

        // Apply mutations after layout pass.
        if let Some((from, to)) = reorder {
            self.move_tab(from, to);
        }
        if let Some((idx, action)) = tab_ctx_action {
            match action {
                TabCtxAction::NewWindow => self.detach_tab_to_new_window(idx),
                TabCtxAction::Close => self.close_tab(idx),
                TabCtxAction::CloseOthers => self.close_other_tabs(idx),
            }
        } else if let Some(idx) = detach_idx {
            self.detach_tab_to_new_window(idx);
        } else if let Some(idx) = close_idx {
            self.close_tab(idx);
        } else if let Some(idx) = switch_to {
            self.switch_to_tab(idx);
        }
        if open_new_files {
            if let Some(files) = rfd::FileDialog::new()
                .add_filter(
                    tr(lang, Msg::CategoryArchivesImages),
                    hyperzip_core::types::ArchiveFormat::open_dialog_extensions(),
                )
                .pick_files()
            {
                for p in files {
                    self.open_archive(p);
                }
            }
        }
    }
}

fn truncate_tab_title(s: &str, max_chars: usize) -> String {
    let mut chars = s.chars();
    let head: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{head}…")
    } else {
        head
    }
}

enum TabCtxAction {
    NewWindow,
    Close,
    CloseOthers,
}
