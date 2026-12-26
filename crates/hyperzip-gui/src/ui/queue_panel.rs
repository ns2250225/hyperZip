//! Background task queue standalone window UI.
//!
//! Used both for:
//! - The standalone queue window opened from the main window toolbar
//!   (via `ctx.show_viewport_immediate`).
//! - Windows Explorer right-click quick actions (reusing the exact same queue
//!   UI instead of maintaining a separate progress window).

use crate::app::*;
use crate::ui::i18n::{tr, Msg};
use crate::ui::theme;
use hyperzip_core::config::Language;

impl HyperZipApp {
    /// Open the background task queue in its own standalone OS window.
    /// Only shown when `queue_panel_open` is true.
    pub(crate) fn render_queue_panel(&mut self, ctx: &Context) {
        if !self.queue_panel_open {
            return;
        }

        let lang = self.config.language;
        let viewport_id = egui::ViewportId::from_hash_of("hz_queue_viewport");
        let builder = egui::ViewportBuilder::default()
            .with_title(tr(lang, Msg::QueueTitle))
            .with_inner_size([840.0, 520.0])
            .with_min_inner_size([540.0, 300.0])
            .with_app_id("hyperzip-queue");

        let mut close_app_after_queue = false;
        ctx.show_viewport_immediate(viewport_id, builder, |vctx, _class| {
            if vctx.input(|i| i.viewport().close_requested()) {
                if self.has_active_queue_tasks() {
                    vctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
                    self.queue_close_confirm_open = true;
                } else {
                    self.queue_panel_open = false;
                    self.queue_auto_shutdown_confirm_open = false;
                    self.queue_close_confirm_open = false;
                    if self.main_hidden_for_queue {
                        close_app_after_queue = true;
                    }
                    return;
                }
            }
            let close_app = self.render_queue_contents(vctx, false);
            if close_app {
                close_app_after_queue = true;
            }
        });
        if close_app_after_queue {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
    }

    /// Render the unified queue UI inside the current viewport.
    ///
    /// When `quick_mode` is true (Explorer right-click quick task), the root
    /// window itself serves as the queue window and also shows the optional
    /// new-folder confirmation, password unlock prompt, auto-close countdown,
    /// and "Open main window" button.
    pub(crate) fn render_queue_contents(&mut self, ctx: &Context, quick_mode: bool) -> bool {
        const AUTO_CLOSE_SECS: f32 = 2.5;
        let mut close_app = false;

        let lang = self.config.language;
        let pal = theme::palette(
            &self.config,
            self.is_dark(),
            !quick_mode && self.translucent_active,
        );

        let queue_busy = self
            .queue
            .iter()
            .any(|t| t.state == QueueTaskState::Running);
        if queue_busy {
            ctx.request_repaint_after(std::time::Duration::from_millis(80));
        }

        let mut cancel_shutdown = false;
        let mut clear_finished = false;
        let mut should_close = false;
        let mut should_expand_main = false;
        let mut should_retry_pwd = false;
        let mut confirm_folder_action: Option<bool> = None;
        let mut pending_remove: Option<u64> = None;
        let mut pending_cancel: Option<u64> = None;
        let mut pending_toggle_pause: Option<u64> = None;
        let mut pending_hash_workflow: Option<(PathBuf, HashAlgorithm)> = None;
        let mut pending_open_hash_dialog = false;
        let mut pending_save_checksum: Option<(u64, PathBuf, HashAlgorithm, String)> = None;

        // Check quick-mode auto-close countdown when all tasks finished cleanly.
        let all_done_clean =
            !self.queue.is_empty() && self.queue.iter().all(|t| t.state == QueueTaskState::Done);
        if quick_mode && all_done_clean && !self.queue_auto_shutdown_confirm_open {
            if let Some(ref qt) = self.quick_task {
                if qt.auto_close && !qt.password_needed && qt.confirm_new_folder.is_none() {
                    if let Some(done_at) = qt.completed_at {
                        if done_at.elapsed().as_secs_f32() >= AUTO_CLOSE_SECS {
                            should_close = true;
                        } else {
                            ctx.request_repaint_after(std::time::Duration::from_millis(100));
                        }
                    }
                }
            }
        }

        egui::CentralPanel::default()
            .frame(
                egui::Frame::central_panel(&ctx.style())
                    .fill(pal.surface)
                    .inner_margin(egui::Margin::symmetric(16, 14)),
            )
            .show(ctx, |ui| {
                // ---- Header ----
                let header_title = if quick_mode {
                    self.quick_task
                        .as_ref()
                        .map(|qt| qt.title.clone())
                        .unwrap_or_else(|| tr(lang, Msg::QueueTitle).to_string())
                } else {
                    tr(lang, Msg::QueueTitle).to_string()
                };
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(header_title)
                            .strong()
                            .size(16.0)
                            .color(pal.text),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if quick_mode {
                            ui.label(
                                RichText::new(format!("SIMD: {}", self.simd.best_path))
                                    .small()
                                    .weak(),
                            );
                        }
                    });
                });
                ui.separator();

                // ---- Queue settings row ----
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = 16.0;
                    ui.label(
                        RichText::new(tr(lang, Msg::LabelConcurrency))
                            .size(12.0)
                            .color(pal.text_muted),
                    );
                    let mut conc = (self.config.queue_max_concurrent as i32).clamp(1, 16);
                    if ui
                        .add_sized(
                            [76.0, 24.0],
                            egui::DragValue::new(&mut conc).range(1..=16).speed(0),
                        )
                        .changed()
                    {
                        self.config.queue_max_concurrent = conc.max(1) as usize;
                        let _ = self.config.save();
                        self.pump_queue();
                    }

                    ui.label(
                        RichText::new(tr(lang, Msg::LabelSpeedLimit))
                            .size(12.0)
                            .color(pal.text_muted),
                    );
                    let prev_speed = self.config.queue_speed_limit_mb;
                    let speed_opts = [
                        (0u32, tr(lang, Msg::SpeedLimitNone)),
                        (1u32, "1 MB/s"),
                        (5u32, "5 MB/s"),
                        (10u32, "10 MB/s"),
                        (20u32, "20 MB/s"),
                        (50u32, "50 MB/s"),
                        (100u32, "100 MB/s"),
                        (200u32, "200 MB/s"),
                    ];
                    if let Some(limit) = theme::check_dropdown(
                        ui,
                        &pal,
                        "queue_speed_limit",
                        130.0,
                        self.config.queue_speed_limit_mb,
                        &speed_opts,
                    ) {
                        if limit != prev_speed {
                            self.config.queue_speed_limit_mb = limit;
                            let _ = self.config.save();
                        }
                    }

                    ui.label(
                        RichText::new(tr(lang, Msg::LabelCoreLimit))
                            .size(12.0)
                            .color(pal.text_muted),
                    );
                    let prev_core = self.config.queue_core_mode;
                    let core_opts = [
                        (CoreMode::All, tr(lang, Msg::CoreLimitAll)),
                        (CoreMode::POnly, tr(lang, Msg::CoreLimitPOnly)),
                        (CoreMode::EOnly, tr(lang, Msg::CoreLimitEOnly)),
                    ];
                    if let Some(mode) = theme::check_dropdown(
                        ui,
                        &pal,
                        "queue_core_mode",
                        110.0,
                        self.config.queue_core_mode,
                        &core_opts,
                    ) {
                        if mode != prev_core {
                            self.config.queue_core_mode = mode;
                            let _ = self.config.save();
                            for task in &self.queue {
                                if task.state == QueueTaskState::Running {
                                    task.cancel_token.set_core_mode(mode, &self.topo);
                                }
                            }
                        }
                    }

                    if ui
                        .checkbox(
                            &mut self.config.queue_notify_on_done,
                            tr(lang, Msg::CheckboxNotifyDone),
                        )
                        .changed()
                    {
                        let _ = self.config.save();
                    }

                    // Auto-shutdown requires explicit confirmation when turning ON.
                    let mut auto_shutdown = self.config.queue_auto_shutdown_on_done;
                    if ui
                        .checkbox(&mut auto_shutdown, tr(lang, Msg::CheckboxAutoShutdown))
                        .changed()
                    {
                        if auto_shutdown {
                            self.queue_auto_shutdown_confirm_open = true;
                        } else {
                            self.config.queue_auto_shutdown_on_done = false;
                            let _ = self.config.save();
                            if self.queue_shutdown_pending {
                                cancel_shutdown = true;
                            }
                        }
                    }
                });

                // ---- Shutdown banner ----
                if self.queue_shutdown_pending {
                    ui.add_space(8.0);
                    egui::Frame::NONE
                        .fill(theme::with_alpha(pal.warn, 0.10))
                        .stroke(egui::Stroke::new(1.0_f32, pal.warn))
                        .inner_margin(egui::Margin::symmetric(10, 8))
                        .corner_radius(egui::CornerRadius::same(pal.radius))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new(tr(lang, Msg::AutoShutdownWarn))
                                        .size(12.0)
                                        .color(pal.warn),
                                );
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if theme::btn(
                                            ui,
                                            &pal,
                                            theme::Btn::new(tr(lang, Msg::BtnCancelShutdown))
                                                .small(),
                                        )
                                        .clicked()
                                        {
                                            cancel_shutdown = true;
                                        }
                                    },
                                );
                            });
                        });
                }

                // ---- Quick-mode: optional new-folder confirmation ----
                if quick_mode {
                    if let Some(ref qt) = self.quick_task {
                        if let Some(ref confirm) = qt.confirm_new_folder {
                            ui.add_space(10.0);
                            egui::Frame::NONE
                                .fill(pal.bg)
                                .stroke(egui::Stroke::new(1.0_f32, pal.border_strong))
                                .corner_radius(egui::CornerRadius::same(pal.radius))
                                .inner_margin(egui::Margin::symmetric(12, 10))
                                .show(ui, |ui| {
                                    ui.label(
                                        tr(lang, Msg::QuickDestPath)
                                            .replace("{path}", &qt.dest_path.display().to_string()),
                                    );
                                    ui.add_space(4.0);
                                    if confirm.scanning {
                                        ctx.request_repaint_after(
                                            std::time::Duration::from_millis(80),
                                        );
                                        ui.horizontal(|ui| {
                                            ui.spinner();
                                            ui.label(tr(lang, Msg::QuickCounting));
                                        });
                                    } else if let Some(ref s) = confirm.summary {
                                        if s.top_level_count > 1 || confirm.is_desktop {
                                            let desktop_note = if confirm.is_desktop {
                                                tr(lang, Msg::DesktopNoteInline)
                                            } else {
                                                ""
                                            };
                                            ui.colored_label(
                                                pal.warn,
                                                tr(lang, Msg::QuickConfirmSummary)
                                                    .replace(
                                                        "{total}",
                                                        &s.top_level_count.to_string(),
                                                    )
                                                    .replace("{files}", &s.total_files.to_string())
                                                    .replace("{dirs}", &s.total_dirs.to_string())
                                                    .replace("{note}", desktop_note),
                                            );
                                        } else {
                                            ui.label(
                                                tr(lang, Msg::QuickOverview)
                                                    .replace(
                                                        "{total}",
                                                        &s.top_level_count.to_string(),
                                                    )
                                                    .replace("{files}", &s.total_files.to_string())
                                                    .replace("{dirs}", &s.total_dirs.to_string()),
                                            );
                                        }
                                    } else {
                                        let desktop_note = if confirm.is_desktop {
                                            tr(lang, Msg::DesktopNoteSuffix)
                                        } else {
                                            ""
                                        };
                                        ui.colored_label(
                                            pal.warn,
                                            tr(lang, Msg::QuickUnreadable)
                                                .replace("{note}", desktop_note),
                                        );
                                    }

                                    ui.add_space(6.0);
                                    ui.label(
                                        RichText::new(
                                            tr(lang, Msg::QuickAskCreateFolder)
                                                .replace("{name}", &confirm.suggested_folder),
                                        )
                                        .strong(),
                                    );
                                    ui.add_space(8.0);

                                    let recommend_new_folder = confirm.is_desktop
                                        || confirm
                                            .summary
                                            .as_ref()
                                            .map(|s| s.top_level_count > 1)
                                            .unwrap_or(true);
                                    ui.horizontal(|ui| {
                                        let new_folder_label = if recommend_new_folder {
                                            tr(lang, Msg::QuickCreateFolderRecommended)
                                        } else {
                                            tr(lang, Msg::QuickCreateFolder)
                                        };
                                        if theme::btn(
                                            ui,
                                            &pal,
                                            theme::Btn::new(new_folder_label).primary(),
                                        )
                                        .clicked()
                                        {
                                            confirm_folder_action = Some(true);
                                        }
                                        if theme::btn(
                                            ui,
                                            &pal,
                                            theme::Btn::new(tr(lang, Msg::QuickExtractHere)),
                                        )
                                        .clicked()
                                        {
                                            confirm_folder_action = Some(false);
                                        }
                                        if theme::btn(
                                            ui,
                                            &pal,
                                            theme::Btn::new(tr(lang, Msg::QuickExtractCancel)),
                                        )
                                        .clicked()
                                        {
                                            should_close = true;
                                        }
                                    });
                                });
                        } else if qt.password_needed {
                            ui.add_space(10.0);
                            egui::Frame::NONE
                                .fill(theme::with_alpha(pal.warn, 0.08))
                                .stroke(egui::Stroke::new(1.0_f32, pal.warn))
                                .corner_radius(egui::CornerRadius::same(pal.radius))
                                .inner_margin(egui::Margin::symmetric(12, 10))
                                .show(ui, |ui| {
                                    if !self.password_clip_checked {
                                        self.password_clip_checked = true;
                                        self.password_clip_hint.clear();
                                        if self.session_password.is_empty() {
                                            if let Some(clip) = clipboard_read_password() {
                                                if looks_like_password(&clip) {
                                                    self.password_clip_hint =
                                                        tr(lang, Msg::PwdClipboardRecognized)
                                                            .replace(
                                                                "{preview}",
                                                                &preview_clip(&clip),
                                                            );
                                                    self.session_password = clip;
                                                } else {
                                                    self.password_clip_hint =
                                                        tr(lang, Msg::PwdClipboardHint).to_string();
                                                }
                                            }
                                        }
                                    }
                                    ui.colored_label(pal.warn, tr(lang, Msg::QuickEncryptedPrompt));
                                    ui.add_space(4.0);
                                    ui.horizontal(|ui| {
                                        let resp = ui.add(
                                            theme::text_input(&mut self.session_password)
                                                .password(!self.show_session_password)
                                                .hint_text(tr(lang, Msg::QuickPwdHint))
                                                .desired_width(230.0),
                                        );
                                        ui.toggle_value(
                                            &mut self.show_session_password,
                                            tr(lang, Msg::BtnShow),
                                        )
                                        .on_hover_text(
                                            if self.show_session_password {
                                                tr(lang, Msg::BtnHidePassword)
                                            } else {
                                                tr(lang, Msg::BtnShowPassword)
                                            },
                                        );
                                        let enter = resp.lost_focus()
                                            && ui.input(|i| i.key_pressed(Key::Enter));
                                        if theme::btn(
                                            ui,
                                            &pal,
                                            theme::Btn::new(tr(lang, Msg::QuickUnlockContinue))
                                                .primary(),
                                        )
                                        .clicked()
                                            || enter
                                        {
                                            should_retry_pwd = true;
                                        }
                                    });
                                    ui.horizontal(|ui| {
                                        if theme::btn(
                                            ui,
                                            &pal,
                                            theme::Btn::new(tr(
                                                lang,
                                                Msg::BtnPasteClipboardPassword,
                                            )),
                                        )
                                        .clicked()
                                        {
                                            if let Some(clip) = clipboard_read_password() {
                                                self.session_password = clip.clone();
                                                self.password_clip_hint =
                                                    tr(lang, Msg::PwdClipboardPasted)
                                                        .replace("{preview}", &preview_clip(&clip));
                                            } else {
                                                self.password_clip_hint =
                                                    tr(lang, Msg::PwdClipboardEmpty).to_string();
                                            }
                                        }
                                        if !self.password_clip_hint.is_empty() {
                                            ui.label(
                                                RichText::new(&self.password_clip_hint)
                                                    .small()
                                                    .weak(),
                                            );
                                        }
                                        ui.checkbox(
                                            &mut self.remember_session_password,
                                            tr(lang, Msg::QuickRememberPwd),
                                        )
                                        .on_hover_text(tr(lang, Msg::PwdSaveToVaultTip));
                                    });
                                });
                        }
                    }
                }

                ui.add_space(10.0);

                // ---- Task list ----
                let list_max_h = (ui.available_height() - 56.0).max(140.0);
                egui::ScrollArea::vertical()
                    .max_height(list_max_h)
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        if self.queue.is_empty() {
                            ui.add_space(24.0);
                            ui.vertical_centered(|ui| {
                                ui.label(
                                    RichText::new(tr(lang, Msg::QueueEmpty))
                                        .size(12.0)
                                        .color(pal.text_subtle),
                                );
                            });
                            ui.add_space(24.0);
                            return;
                        }

                        #[allow(clippy::needless_range_loop)]
                        for task_idx in 0..self.queue.len() {
                            let (label, state_str, state_color) = {
                                let task = &self.queue[task_idx];
                                let label = task.op.label(lang);
                                match task.state {
                                    QueueTaskState::Running => {
                                        if task.cancel_token.is_paused() {
                                            (
                                                label,
                                                tr(lang, Msg::QueueStatusPaused).to_string(),
                                                pal.warn,
                                            )
                                        } else {
                                            (
                                                label,
                                                tr(lang, Msg::QueueStatusRunning).to_string(),
                                                pal.accent,
                                            )
                                        }
                                    }
                                    QueueTaskState::Queued => (
                                        label,
                                        tr(lang, Msg::QueueStatusWaiting).to_string(),
                                        pal.text_muted,
                                    ),
                                    QueueTaskState::Done => {
                                        (label, tr(lang, Msg::QueueStatusDone).to_string(), pal.ok)
                                    }
                                    QueueTaskState::Failed => (
                                        label,
                                        tr(lang, Msg::QueueStatusFailed).to_string(),
                                        pal.danger,
                                    ),
                                    QueueTaskState::Cancelled => (
                                        label,
                                        tr(lang, Msg::QueueStatusCancelled).to_string(),
                                        pal.warn,
                                    ),
                                }
                            };

                            egui::Frame::NONE
                                .stroke(egui::Stroke::new(1.0_f32, pal.border))
                                .corner_radius(egui::CornerRadius::same(pal.radius))
                                .inner_margin(egui::Margin::symmetric(10, 8))
                                .show(ui, |ui| {
                                    ui.horizontal(|ui| {
                                        ui.spacing_mut().item_spacing.x = 8.0;
                                        let reserve = 260.0;
                                        let label_max = (ui.available_width() - reserve).max(120.0);
                                        let mut job = egui::text::LayoutJob::default();
                                        job.append(
                                            &label,
                                            0.0,
                                            egui::TextFormat {
                                                font_id: egui::FontId::proportional(12.5),
                                                color: pal.text,
                                                ..Default::default()
                                            },
                                        );
                                        job.wrap = egui::text::TextWrapping {
                                            max_rows: 1,
                                            max_width: label_max,
                                            break_anywhere: true,
                                            overflow_character: Some('…'),
                                        };
                                        ui.label(job);
                                        ui.with_layout(
                                            egui::Layout::right_to_left(egui::Align::Center),
                                            |ui| {
                                                let (
                                                    task_id,
                                                    is_running,
                                                    is_paused,
                                                    is_cancellable,
                                                    is_finished,
                                                    result_path,
                                                    is_compress,
                                                ) = {
                                                    let task = &self.queue[task_idx];
                                                    (
                                                        task.id,
                                                        task.state == QueueTaskState::Running,
                                                        task.cancel_token.is_paused(),
                                                        task.state == QueueTaskState::Running
                                                            || task.state == QueueTaskState::Queued,
                                                        task.is_finished(),
                                                        task.result_path.clone(),
                                                        matches!(task.op, QueueOp::Compress { .. }),
                                                    )
                                                };
                                                if is_finished
                                                    && theme::btn(
                                                        ui,
                                                        &pal,
                                                        theme::Btn::new(tr(
                                                            lang,
                                                            Msg::BtnRemoveSmallQueue,
                                                        ))
                                                        .small(),
                                                    )
                                                    .clicked()
                                                {
                                                    pending_remove = Some(task_id);
                                                }
                                                if is_finished
                                                    && result_path.is_some()
                                                    && theme::btn(
                                                        ui,
                                                        &pal,
                                                        theme::Btn::new(tr(
                                                            lang,
                                                            Msg::BtnOpenLocation,
                                                        ))
                                                        .small(),
                                                    )
                                                    .clicked()
                                                {
                                                    if let Some(ref path) = result_path {
                                                        open_in_explorer(path, is_compress);
                                                    }
                                                }
                                                if is_cancellable
                                                    && theme::btn(
                                                        ui,
                                                        &pal,
                                                        theme::Btn::new(tr(
                                                            lang,
                                                            Msg::QueueCancelTask,
                                                        ))
                                                        .small(),
                                                    )
                                                    .clicked()
                                                {
                                                    pending_cancel = Some(task_id);
                                                }
                                                if is_running
                                                    && theme::btn(
                                                        ui,
                                                        &pal,
                                                        theme::Btn::new(if is_paused {
                                                            tr(lang, Msg::BtnResume)
                                                        } else {
                                                            tr(lang, Msg::BtnPause)
                                                        })
                                                        .small(),
                                                    )
                                                    .clicked()
                                                {
                                                    pending_toggle_pause = Some(task_id);
                                                }
                                                theme::state_chip(
                                                    ui,
                                                    &pal,
                                                    &state_str,
                                                    state_color,
                                                );
                                            },
                                        );
                                    });

                                    let task = &self.queue[task_idx];
                                    if task.state == QueueTaskState::Running {
                                        let percent = task
                                            .progress
                                            .as_ref()
                                            .map(|p| p.percent)
                                            .unwrap_or(0.0)
                                            .clamp(0.0, 100.0);
                                        ui.add_space(4.0);
                                        ui.add(
                                            egui::ProgressBar::new(percent / 100.0)
                                                .desired_height(6.0)
                                                .fill(if task.cancel_token.is_paused() {
                                                    pal.warn
                                                } else {
                                                    pal.accent
                                                })
                                                .corner_radius(egui::CornerRadius::same(
                                                    pal.radius_xs,
                                                )),
                                        );
                                        let mut parts = vec![format!("{percent:.1}%")];
                                        if let Some(ref p) = task.progress {
                                            if p.total_bytes > 0 {
                                                parts.push(format!(
                                                    "{} / {}",
                                                    fmt_bytes(p.processed_bytes),
                                                    fmt_bytes(p.total_bytes)
                                                ));
                                            } else if p.processed_bytes > 0 {
                                                parts.push(fmt_bytes(p.processed_bytes));
                                            }
                                            if p.speed_bytes_per_sec > 1.0 {
                                                parts.push(format!(
                                                    "{}/s",
                                                    fmt_bytes(p.speed_bytes_per_sec as u64)
                                                ));
                                            }
                                            if !p.current_item.is_empty() {
                                                parts.push(p.current_item.clone());
                                            }
                                        }
                                        if let Some(started) = task.started_at {
                                            let secs = started.elapsed().as_secs();
                                            parts.push(format!(
                                                "{:02}:{:02}",
                                                secs / 60,
                                                secs % 60
                                            ));
                                        }
                                        ui.label(
                                            RichText::new(parts.join(" • ")).size(11.0).weak(),
                                        );
                                    } else if let Some(ref msg) = task.result_message {
                                        let quick_hash_info = match (&task.state, &task.op) {
                                            (
                                                QueueTaskState::Done,
                                                QueueOp::QuickHash { path, algo },
                                            ) => {
                                                let prefix = format!("{}: ", algo.as_str());
                                                let digest = msg
                                                    .strip_prefix(&prefix)
                                                    .unwrap_or(msg.as_str())
                                                    .trim()
                                                    .to_string();
                                                Some((path.clone(), *algo, digest))
                                            }
                                            _ => None,
                                        };
                                        let is_hash_batch_done = task.state == QueueTaskState::Done
                                            && matches!(task.op, QueueOp::HashFiles { .. });
                                        let task_id = task.id;
                                        if let Some((hp, halgo, hdigest)) = quick_hash_info {
                                            ui.add_space(4.0);
                                            ui.add(
                                                egui::Label::new(
                                                    RichText::new(msg)
                                                        .size(11.0)
                                                        .monospace()
                                                        .color(pal.text_muted),
                                                )
                                                .selectable(true),
                                            );
                                            ui.add_space(4.0);
                                            ui.horizontal_wrapped(|ui| {
                                                ui.spacing_mut().item_spacing.x = 6.0;
                                                let copied_id = egui::Id::new((
                                                    "hz_queue_hash_copied",
                                                    task_id,
                                                ));
                                                let saved_id =
                                                    egui::Id::new(("hz_queue_hash_saved", task_id));
                                                let copy_label = tr(lang, Msg::BtnCopy);
                                                if theme::btn(
                                                    ui,
                                                    &pal,
                                                    theme::Btn::new(copy_label).small(),
                                                )
                                                .clicked()
                                                {
                                                    ctx.copy_text(hdigest.clone());
                                                    ctx.data_mut(|d| {
                                                        d.insert_temp(
                                                            copied_id,
                                                            std::time::Instant::now(),
                                                        );
                                                    });
                                                }
                                                let save_lbl = match lang {
                                                    Language::ZhCn => {
                                                        format!("保存 .{}", halgo.as_str())
                                                    }
                                                    Language::JaJp => {
                                                        format!(".{} 保存", halgo.as_str())
                                                    }
                                                    Language::EnUs => {
                                                        format!("Save .{}", halgo.as_str())
                                                    }
                                                };
                                                if theme::btn(
                                                    ui,
                                                    &pal,
                                                    theme::Btn::new(&save_lbl).small(),
                                                )
                                                .clicked()
                                                {
                                                    pending_save_checksum = Some((
                                                        task_id,
                                                        hp.clone(),
                                                        halgo,
                                                        hdigest.clone(),
                                                    ));
                                                }
                                                let wf_lbl = match lang {
                                                    Language::ZhCn => "继续工作流 (哈希/签名)",
                                                    Language::JaJp => {
                                                        "ワークフロー続行 (Hash/署名)"
                                                    }
                                                    Language::EnUs => "Open in Hash / Sign",
                                                };
                                                if theme::btn(
                                                    ui,
                                                    &pal,
                                                    theme::Btn::new(wf_lbl).small(),
                                                )
                                                .clicked()
                                                {
                                                    pending_hash_workflow =
                                                        Some((hp.clone(), halgo));
                                                }
                                                let copied_recent = ctx
                                                    .data(|d| {
                                                        d.get_temp::<std::time::Instant>(copied_id)
                                                    })
                                                    .is_some_and(|t| {
                                                        t.elapsed().as_secs_f32() < 2.0
                                                    });
                                                let saved_msg = ctx.data(|d| {
                                                    d.get_temp::<(std::time::Instant, String)>(
                                                        saved_id,
                                                    )
                                                });
                                                if copied_recent {
                                                    ui.label(
                                                        RichText::new(match lang {
                                                            Language::ZhCn => "已复制",
                                                            Language::JaJp => "コピー済み",
                                                            Language::EnUs => "Copied",
                                                        })
                                                        .size(11.0)
                                                        .color(pal.ok),
                                                    );
                                                } else if let Some((t, ref info)) = saved_msg {
                                                    if t.elapsed().as_secs_f32() < 4.0 {
                                                        ui.label(
                                                            RichText::new(info)
                                                                .size(11.0)
                                                                .color(pal.ok),
                                                        );
                                                    }
                                                }
                                            });
                                        } else {
                                            ui.label(RichText::new(msg).size(11.0).weak());
                                            if is_hash_batch_done {
                                                ui.add_space(4.0);
                                                let wf_lbl = match lang {
                                                    Language::ZhCn => "查看结果 / 接入工作流",
                                                    Language::JaJp => "結果を表示 / ワークフロー",
                                                    Language::EnUs => {
                                                        "View / Continue in Hash Tool"
                                                    }
                                                };
                                                if theme::btn(
                                                    ui,
                                                    &pal,
                                                    theme::Btn::new(wf_lbl).small(),
                                                )
                                                .clicked()
                                                {
                                                    pending_open_hash_dialog = true;
                                                }
                                            }
                                        }
                                    }
                                });
                            ui.add_space(8.0);
                        }
                    });

                // ---- Footer ----
                theme::settings_divider(ui, &pal);
                theme::modal_actions(ui, |ui| {
                    if quick_mode {
                        if all_done_clean {
                            let auto_close_rem = self
                                .quick_task
                                .as_ref()
                                .filter(|qt| qt.auto_close)
                                .and_then(|qt| qt.completed_at)
                                .map(|t| (AUTO_CLOSE_SECS - t.elapsed().as_secs_f32()).max(0.0));
                            if let Some(rem) = auto_close_rem {
                                let keep_label = tr(lang, Msg::QuickKeepWindow)
                                    .replace("{sec}", &format!("{rem:.1}"));
                                if theme::btn(ui, &pal, theme::Btn::new(&keep_label)).clicked() {
                                    if let Some(ref mut qt) = self.quick_task {
                                        qt.auto_close = false;
                                    }
                                }
                            }
                        }
                        if theme::btn(ui, &pal, theme::Btn::new(tr(lang, Msg::QuickOpenMain)))
                            .clicked()
                        {
                            should_expand_main = true;
                        }
                    }
                    if theme::btn(ui, &pal, theme::Btn::new(tr(lang, Msg::BtnClearCompleted)))
                        .clicked()
                    {
                        clear_finished = true;
                    }
                });
            });

        // ---- Auto-shutdown confirmation modal (rendered inside this viewport) ----
        if self.queue_auto_shutdown_confirm_open {
            let screen = ctx.screen_rect();
            let scrim_alpha = if self.is_dark() { 0.45 } else { 0.28 };
            let mut confirmed = false;
            let mut dismissed = false;
            egui::Area::new(egui::Id::new("hz_queue_shutdown_scrim"))
                .order(egui::Order::Background)
                .fixed_pos(screen.min)
                .show(ctx, |ui| {
                    let (rect, resp) = ui.allocate_exact_size(screen.size(), egui::Sense::click());
                    ui.painter().rect_filled(
                        rect,
                        0.0,
                        theme::with_alpha(Color32::BLACK, scrim_alpha),
                    );
                    if resp.clicked() {
                        dismissed = true;
                    }
                });

            let modal_w = theme::modal_width(ctx, 480.0);
            theme::modal_shell(
                ctx,
                "hz_dialog_auto_shutdown_confirm",
                &pal,
                modal_w,
                |ui| {
                    ui.set_min_width((modal_w - 48.0).max(260.0));
                    if theme::modal_header(
                        ui,
                        &pal,
                        tr(lang, Msg::AutoShutdownConfirmTitle),
                        tr(lang, Msg::BtnClose),
                    ) {
                        dismissed = true;
                    }
                    ui.add_space(10.0);
                    ui.label(
                        RichText::new(tr(lang, Msg::AutoShutdownConfirmBody))
                            .size(13.0)
                            .color(pal.text),
                    );
                    ui.add_space(12.0);
                    theme::modal_actions(ui, |ui| {
                        if theme::btn(
                            ui,
                            &pal,
                            theme::Btn::new(tr(lang, Msg::BtnConfirm)).primary(),
                        )
                        .clicked()
                        {
                            confirmed = true;
                        }
                        if theme::btn(ui, &pal, theme::Btn::new(tr(lang, Msg::BtnCancel))).clicked()
                        {
                            dismissed = true;
                        }
                    });
                },
            );
            if confirmed {
                self.config.queue_auto_shutdown_on_done = true;
                let _ = self.config.save();
                self.queue_auto_shutdown_confirm_open = false;
            } else if dismissed {
                self.queue_auto_shutdown_confirm_open = false;
            }
        }

        // ---- Close confirmation modal when active tasks remain ----
        if self.queue_close_confirm_open {
            let screen = ctx.screen_rect();
            let scrim_alpha = if self.is_dark() { 0.45 } else { 0.28 };
            let mut stop_and_close = false;
            let mut dismissed = false;
            egui::Area::new(egui::Id::new("hz_queue_close_scrim"))
                .order(egui::Order::Background)
                .fixed_pos(screen.min)
                .show(ctx, |ui| {
                    let (rect, resp) = ui.allocate_exact_size(screen.size(), egui::Sense::click());
                    ui.painter().rect_filled(
                        rect,
                        0.0,
                        theme::with_alpha(Color32::BLACK, scrim_alpha),
                    );
                    if resp.clicked() {
                        dismissed = true;
                    }
                });

            let modal_w = theme::modal_width(ctx, 460.0);
            theme::modal_shell(ctx, "hz_dialog_queue_close_confirm", &pal, modal_w, |ui| {
                ui.set_min_width((modal_w - 48.0).max(260.0));
                if theme::modal_header(
                    ui,
                    &pal,
                    tr(lang, Msg::QueueCloseConfirmTitle),
                    tr(lang, Msg::BtnClose),
                ) {
                    dismissed = true;
                }
                ui.add_space(10.0);
                ui.label(
                    RichText::new(tr(lang, Msg::QueueCloseConfirmBody))
                        .size(13.0)
                        .color(pal.text),
                );
                ui.add_space(12.0);
                theme::modal_actions(ui, |ui| {
                    if theme::btn(
                        ui,
                        &pal,
                        theme::Btn::new(tr(lang, Msg::QueueCloseStopAndExit)),
                    )
                    .clicked()
                    {
                        stop_and_close = true;
                    }
                    if theme::btn(
                        ui,
                        &pal,
                        theme::Btn::new(tr(lang, Msg::QueueCloseKeepRunning)).primary(),
                    )
                    .clicked()
                    {
                        dismissed = true;
                    }
                });
            });
            if stop_and_close {
                self.cancel_all_queue_tasks();
                self.queue_close_confirm_open = false;
                self.queue_panel_open = false;
                self.queue_auto_shutdown_confirm_open = false;
                if self.main_hidden_for_queue {
                    close_app = true;
                }
            } else if dismissed {
                self.queue_close_confirm_open = false;
            }
        }

        // ---- Deferred actions ----
        if cancel_shutdown {
            self.cancel_pending_shutdown();
        }
        if let Some(id) = pending_toggle_pause {
            if let Some(task) = self.queue.iter().find(|t| t.id == id) {
                task.cancel_token.toggle_pause();
            }
        }
        if let Some(id) = pending_cancel {
            self.cancel_task(id);
        }
        if let Some(id) = pending_remove {
            self.remove_task(id);
        }
        if let Some((task_id, path, algo, digest)) = pending_save_checksum {
            let saved_id = egui::Id::new(("hz_queue_hash_saved", task_id));
            match write_single_checksum_file(&path, algo, &digest) {
                Ok(out) => {
                    let info = format!(
                        "{}: {}",
                        match lang {
                            Language::ZhCn => "已保存",
                            Language::JaJp => "保存済み",
                            Language::EnUs => "Saved",
                        },
                        out.file_name()
                            .map(|n| n.to_string_lossy().into_owned())
                            .unwrap_or_else(|| out.display().to_string())
                    );
                    self.status_message = format!("{} -> {}", info, out.display());
                    self.status_is_error = false;
                    ctx.data_mut(|d| {
                        d.insert_temp(saved_id, (std::time::Instant::now(), info));
                    });
                }
                Err(e) => {
                    self.status_message = e;
                    self.status_is_error = true;
                }
            }
        }
        if let Some((path, algo)) = pending_hash_workflow {
            self.open_hash_workflow(path, algo);
            ctx.send_viewport_cmd_to(egui::ViewportId::ROOT, egui::ViewportCommand::Focus);
        }
        if pending_open_hash_dialog {
            self.dialog = ActiveDialog::Hash;
            ctx.send_viewport_cmd_to(egui::ViewportId::ROOT, egui::ViewportCommand::Focus);
        }
        if clear_finished {
            self.clear_finished();
        }

        if let Some(use_new_folder) = confirm_folder_action {
            let pending = self.quick_task.as_mut().and_then(|qt| {
                let confirm = qt.confirm_new_folder.take()?;
                if use_new_folder {
                    qt.dest_path = qt.dest_path.join(&confirm.suggested_folder);
                }
                Some((qt.source_paths.clone(), qt.dest_path.clone(), qt.kind))
            });
            if let Some((srcs, base_dest, kind)) = pending {
                let opts =
                    self.extract_options_for(false, Vec::new(), self.conflict_policy(), false);
                for src in srcs {
                    let dst = if kind == QuickTaskKind::ExtractToDest || use_new_folder {
                        base_dest.clone()
                    } else {
                        src.parent()
                            .filter(|p| !p.as_os_str().is_empty())
                            .unwrap_or_else(|| Path::new("."))
                            .to_path_buf()
                    };
                    self.enqueue(QueueOp::Extract {
                        archive_path: src,
                        dest: dst,
                        opts: opts.clone(),
                        delete_after_extract: self.config.delete_archive_after_extract,
                    });
                }
            }
        }

        if should_retry_pwd {
            self.password_clip_checked = false;
            self.password_clip_hint.clear();
            let pwd = if self.session_password.is_empty() {
                None
            } else {
                Some(self.session_password.clone())
            };
            let retry_ops: Vec<QueueOp> = self
                .queue
                .iter()
                .filter(|t| t.state == QueueTaskState::Failed)
                .map(|t| {
                    let mut op = t.op.clone();
                    if let QueueOp::Extract { ref mut opts, .. } = op {
                        opts.password = pwd.clone();
                    }
                    op
                })
                .collect();
            self.queue.retain(|t| t.state != QueueTaskState::Failed);
            if let Some(ref mut qt) = self.quick_task {
                qt.password_needed = false;
                qt.completed_at = None;
                qt.auto_close = true;
            }
            for op in retry_ops {
                self.enqueue(op);
            }
        }

        if should_expand_main {
            let open_candidate = self.quick_task.as_ref().and_then(|qt| match qt.kind {
                QuickTaskKind::SmartExtract
                | QuickTaskKind::ExtractHere
                | QuickTaskKind::ExtractToDest
                | QuickTaskKind::ExtractEach => qt.source_paths.first().cloned(),
                QuickTaskKind::QuickAddZip | QuickTaskKind::QuickAdd7z => qt.result_path.clone(),
            });
            self.quick_task = None;
            ctx.send_viewport_cmd(egui::ViewportCommand::Title(
                tr(self.config.language, Msg::LaunchTitleGeneric).to_string(),
            ));
            ctx.send_viewport_cmd(egui::ViewportCommand::MinInnerSize(egui::vec2(
                800.0, 520.0,
            )));
            ctx.send_viewport_cmd(egui::ViewportCommand::InnerSize(egui::vec2(1180.0, 740.0)));
            if let Some(p) = open_candidate {
                if p.is_file() && hyperzip_core::ArchiveFormat::detect(&p).is_some() {
                    self.open_archive(p);
                }
            }
        }

        if should_close {
            if quick_mode {
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            } else if self.has_active_queue_tasks() {
                self.queue_close_confirm_open = true;
            } else {
                self.queue_panel_open = false;
                self.queue_auto_shutdown_confirm_open = false;
                self.queue_close_confirm_open = false;
                if self.main_hidden_for_queue {
                    close_app = true;
                }
            }
        }
        close_app
    }

    /// Summary string shown on the toolbar button so the user always knows
    /// whether the queue has work pending.
    pub(crate) fn queue_toolbar_label(&self) -> String {
        use crate::ui::i18n::tr;
        let lang = self.config.language;
        let running = self
            .queue
            .iter()
            .filter(|t| t.state == QueueTaskState::Running)
            .count();
        let queued = self
            .queue
            .iter()
            .filter(|t| t.state == QueueTaskState::Queued)
            .count();
        if running == 0 && queued == 0 {
            tr(lang, Msg::QueueTitle).to_string()
        } else {
            format!(
                "{} ({} {} / {} {})",
                tr(lang, Msg::QueueTitle),
                running,
                tr(lang, Msg::QueueStatusRunning),
                queued,
                tr(lang, Msg::QueueStatusWaiting),
            )
        }
    }
}
