//! Built-in in-archive text/config editor modal.
//!
//! Renders the editor buffer (`HyperZipApp::editor`), the read-only / loading states,
//! the external-editor watcher status, and the Save / Open external / Close actions.
//! Actual write-back and watcher logic lives in `app::worker::edit`.

use super::*;

#[derive(Clone, Copy, PartialEq, Eq)]
enum EditorAction {
    Save,
    OpenExternal,
    StopExternal,
    Close,
}

impl HyperZipApp {
    pub(crate) fn render_editor_modal(&mut self, ctx: &Context) {
        if self.editor.is_none() {
            return;
        }
        let lang = self.config.language;
        let pal = theme::palette(&self.config, self.is_dark(), self.translucent_active);
        let modal_w = theme::modal_width(ctx, 860.0);
        let inner_w = (modal_w - 48.0).max(280.0);
        let screen_h = ctx.screen_rect().height();
        let body_max_h = (screen_h * 0.52).clamp(160.0, 560.0);
        let ctrl_s = ctx.input_mut(|i| i.consume_key(egui::Modifiers::COMMAND, egui::Key::S));

        let mut editor = self.editor.take();
        let mut action: Option<EditorAction> = None;

        theme::modal_shell(ctx, "hz_editor_modal", &pal, modal_w, |ui| {
            let Some(ed) = editor.as_mut() else {
                return;
            };
            ui.set_min_width(inner_w);
            if theme::modal_header(
                ui,
                &pal,
                tr(lang, Msg::EditorTitle),
                tr(lang, Msg::BtnClose),
            ) {
                action = Some(EditorAction::Close);
            }
            ui.add_space(4.0);
            ui.add(
                egui::Label::new(
                    RichText::new(&ed.entry_path)
                        .size(12.0)
                        .monospace()
                        .color(pal.text_muted),
                )
                .truncate(),
            );
            ui.add_space(10.0);

            if ed.loading {
                let (rect, _) =
                    ui.allocate_exact_size(egui::vec2(inner_w, 160.0), egui::Sense::hover());
                let mut child = ui.new_child(
                    egui::UiBuilder::new()
                        .max_rect(rect)
                        .layout(egui::Layout::top_down(egui::Align::Center)),
                );
                child.add_space(52.0);
                child.spinner();
                child.add_space(8.0);
                child.label(
                    RichText::new(tr(lang, Msg::EditorLoading))
                        .size(13.0)
                        .color(pal.text),
                );
            } else {
                let external_active = ed.external.is_some();
                let read_only = ed.read_only || ed.truncated;
                let can_type = !read_only && !ed.save_in_flight && !external_active;
                if read_only {
                    ui.label(
                        RichText::new(tr(lang, Msg::EditorReadOnlyTruncated))
                            .size(12.0)
                            .color(pal.warn),
                    );
                    ui.add_space(6.0);
                }
                let frame = egui::Frame::NONE
                    .fill(theme::with_alpha(pal.bg, 0.66))
                    .stroke(egui::Stroke::new(1.0_f32, pal.border))
                    .corner_radius(egui::CornerRadius::same(pal.radius))
                    .inner_margin(egui::Margin::same(8));
                frame.show(ui, |ui| {
                    ui.set_width((inner_w - 16.0).max(120.0));
                    egui::ScrollArea::vertical()
                        .id_salt("hz_editor_scroll")
                        .max_height(body_max_h)
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            ui.add_enabled_ui(can_type, |ui| {
                                ui.add(
                                    egui::TextEdit::multiline(&mut ed.text)
                                        .code_editor()
                                        .desired_width(f32::INFINITY)
                                        .desired_rows(20),
                                );
                            });
                        });
                });
                ui.add_space(8.0);
                if ed.save_in_flight {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label(
                            RichText::new(tr(lang, Msg::EditorSaving))
                                .size(12.0)
                                .color(pal.text_muted),
                        );
                    });
                }
                if let Some(err) = ed.error.as_ref() {
                    ui.label(RichText::new(err).size(12.0).color(pal.danger));
                }
                if let Some(ext) = ed.external.as_ref() {
                    let status_color = if ext.status_is_error {
                        pal.danger
                    } else {
                        pal.text_muted
                    };
                    ui.label(RichText::new(&ext.status).size(12.0).color(status_color));
                    ui.label(
                        RichText::new(
                            tr(lang, Msg::EditorExternalTempNote)
                                .replace("{path}", &ext.temp_path.display().to_string()),
                        )
                        .size(11.0)
                        .color(pal.text_subtle),
                    );
                }
            }

            ui.add_space(10.0);
            let can_save = ed.is_dirty() && !ed.save_in_flight && ed.external.is_none();
            let can_external = !ed.loading
                && !ed.truncated
                && !ed.read_only
                && ed.external.is_none()
                && !ed.save_in_flight;
            let has_external = ed.external.is_some();
            theme::modal_actions(ui, |ui| {
                let save_resp = ui
                    .add_enabled_ui(can_save, |ui| {
                        theme::btn(
                            ui,
                            &pal,
                            theme::Btn::new(tr(lang, Msg::BtnSaveEntry)).primary(),
                        )
                    })
                    .inner;
                if save_resp.clicked() {
                    action = Some(EditorAction::Save);
                }
                if has_external {
                    if theme::btn(
                        ui,
                        &pal,
                        theme::Btn::new(tr(lang, Msg::BtnStopExternalEditor)),
                    )
                    .clicked()
                    {
                        action = Some(EditorAction::StopExternal);
                    }
                } else {
                    let ext_resp = ui
                        .add_enabled_ui(can_external, |ui| {
                            theme::btn(
                                ui,
                                &pal,
                                theme::Btn::new(tr(lang, Msg::BtnOpenExternalEditor)),
                            )
                        })
                        .inner;
                    if ext_resp.clicked() {
                        action = Some(EditorAction::OpenExternal);
                    }
                }
                if theme::btn(ui, &pal, theme::Btn::new(tr(lang, Msg::BtnCancel))).clicked() {
                    action = Some(EditorAction::Close);
                }
            });
        });

        if action.is_none() && ctrl_s {
            if let Some(ed) = editor.as_ref() {
                if ed.is_dirty() && !ed.save_in_flight && ed.external.is_none() {
                    action = Some(EditorAction::Save);
                }
            }
        }

        self.editor = editor;
        match action {
            Some(EditorAction::Save) => self.save_builtin_editor(),
            Some(EditorAction::OpenExternal) => self.start_external_editor_from_editor(ctx),
            Some(EditorAction::StopExternal) => self.close_editor_now(),
            Some(EditorAction::Close) => self.request_close_editor(),
            None => {}
        }
    }
}
