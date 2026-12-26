//! Application construction and eframe event-loop lifecycle.

use super::*;

impl HyperZipApp {
    pub fn new(
        cc: &eframe::CreationContext<'_>,
        launch_action: LaunchAction,
        launch_instant: Instant,
        listen_single_instance: bool,
    ) -> Self {
        let config = HyperConfig::load();
        // Remove stale `.old`/`.new` executables left by a previous in-place update.
        hyperzip_core::updater::cleanup_stale_executables();
        let comp_rules_text = config
            .compress_rules
            .iter()
            .map(|r| r.to_string())
            .collect::<Vec<_>>()
            .join("\n");
        crate::ui::fonts::configure_system_fonts(&cc.egui_ctx);
        let simd = detect_simd();
        let topo = detect_cpu_topology();
        let (tx, rx) = unbounded();
        let (queue_tx, queue_rx) = unbounded();
        let (drop_tx, drop_rx) = unbounded();
        let (thumb_tx, thumb_rx) = unbounded::<ThumbRequest>();
        let thumb_generation = Arc::new(std::sync::atomic::AtomicU64::new(0));
        spawn_thumbnail_workers(thumb_rx, tx.clone(), thumb_generation.clone());
        let thumb_cache = ThumbnailCache::new(thumb_generation);

        let require_hello = config.require_windows_hello_for_vault;
        let vault_entries = if require_hello {
            Vec::new()
        } else {
            PasswordVault::open_default()
                .map(|v| v.list())
                .unwrap_or_default()
        };

        let mut app = Self {
            encoding: config.default_encoding,
            comp_preset: config.default_preset,
            comp_smart_store: config.smart_store_enabled,
            comp_zip_mt_parallel: true,
            comp_solid_cluster: config.solid_type_cluster,
            comp_zstd_dict: false,
            comp_zstd_dict_kb: 110,
            comp_tar_hardlink: false,
            config,
            simd,
            topo,
            taskbar: TaskbarProgress::new(0),
            tabs: Vec::new(),
            active_tab: None,
            next_tab_id: 1,
            dragging_tab_id: None,
            dragging_tab_origin: None,
            tab_bar_rect: None,
            ipc_rx: if listen_single_instance {
                single_instance::start_ipc_server(&cc.egui_ctx)
            } else {
                None
            },
            main_hwnd: None,
            current_path: None,
            archive_info: None,
            entries: Arc::new(Vec::new()),
            entry_name_lower: Arc::new(Vec::new()),
            filtered_indices: Vec::new(),
            filter_seq: 0,
            filter_pending: false,
            filter_progress: false,
            filter_debounce_deadline: None,
            search_focus_requested: false,
            content_search_hint_at: None,
            pending_scale_confirm: None,
            selected_indices: HashSet::new(),
            last_selected_row: None,
            drag_out_guard: false,
            drag_select: DragSelectState::default(),
            view_mode: ViewMode::List,
            main_workspace_rect: None,
            thumb_cache,
            thumb_tx,
            search_query: String::new(),
            filter_type: EntryTypeFilter::All,
            filter_case_sensitive: false,
            filter_match_path: true,
            use_regex: false,
            show_filter_help: false,
            sort_col: SortColumn::Name,
            sort_asc: true,
            nested_parents: Vec::new(),
            nested_current: None,
            nested_pending: None,
            nested_seq: 0,
            current_dir: String::new(),
            dir_restore: None,
            search_scope: SearchScope::Folder,
            sf_size: String::new(),
            sf_date: String::new(),
            show_search_opts: false,
            menu_advanced_open: false,
            risk_report: None,
            archive_composition: None,
            archive_encryption: hyperzip_core::ArchiveEncryption::None,
            risk_panel_open: false,
            adv_search_open: false,
            adv: AdvSearchState::default(),
            repack_modal_open: false,
            repack_format_7z: false,
            batch_convert_modal: None,
            mount_modal: None,
            mount_handles: Vec::new(),
            repack_dict_mb: 32,
            session_password: String::new(),
            show_session_password: false,
            remember_session_password: true,
            password_clip_checked: false,
            password_clip_hint: String::new(),
            content_search_active: false,
            content_query: String::new(),
            content_search_hits: Vec::new(),
            content_search_done: false,
            content_search_scanned: 0,
            content_search_total: 0,
            show_preview: false,
            preview_content: None,
            preview_entry_idx: None,
            preview_mode: None,
            preview_loading: false,
            preview_loading_started: None,
            preview_seq: 0,
            editor: None,
            edit_seq: 0,
            next_edit_session: 0,
            select_after_reload: None,
            external_docs: Vec::new(),
            write_back_queue: VecDeque::new(),
            write_back_active: false,
            tab_drop_rects: Vec::new(),
            drop_tx,
            drop_rx,
            drop_target_installed: false,
            drop_target_failed: false,
            drop_copy_in_flight: false,
            tx,
            rx,
            busy: false,
            busy_label: String::new(),
            progress: None,
            cancel_token: CancelToken::new(),
            status_message: crate::ui::i18n::tr(
                hyperzip_core::config::Language::ZhCn,
                crate::ui::i18n::Msg::StatusReady,
            )
            .to_string(),
            status_is_error: false,
            dialog: ActiveDialog::None,
            settings_tab: SettingsTab::General,
            settings_scroll_reset: true,
            settings_custom_open: false,
            settings_hex_input: String::new(),
            assoc_search: String::new(),
            shell_overrides_snapshot: Vec::new(),
            shell_new_group_for: None,
            comp_inputs: Vec::new(),
            comp_output: String::new(),
            comp_format_idx: 0,
            comp_codec: CodecChoice::Auto,
            comp_level: 9,
            comp_dict_mb: 32,
            comp_password: String::new(),
            comp_show_password: false,
            comp_encrypt_headers: false,
            comp_comment: String::new(),
            comp_exclude: String::new(),
            comp_rules: comp_rules_text,
            comp_split_mb: 0,
            comp_recovery_pct: 0,
            comp_privacy_mode: false,
            comp_delete_sources: false,
            comp_save_to_vault: false,
            comp_sfx_default_dir: String::new(),
            comp_sfx_run_cmd: String::new(),
            comp_sfx_title: String::new(),
            comp_sfx_pwd_hint: String::new(),
            comp_composition: None,
            comp_composition_key: String::new(),
            comp_analysis: None,
            comp_analysis_rx: None,
            hash_target: String::new(),
            hash_results: Vec::new(),
            hash_history: load_hash_history(),
            manifest_report: None,
            hash_export_algo: HashAlgorithm::Sha256,
            qh_algo: HashAlgorithm::Blake3,
            qh_running: false,
            qh_result: None,
            qh_error: None,
            sign_algo: hyperzip_core::SignAlgorithm::Ed25519,
            sign_mode_verify: false,
            sm2_secret_key: String::new(),
            sm2_public_key: String::new(),
            sm2_dist_id: hyperzip_core::sm2_sign::DEFAULT_DIST_ID.to_string(),
            sm2_sig_path: String::new(),
            sm2_status: None,
            rec_target: String::new(),
            rec_redundancy: 10,
            rec_status: String::new(),
            gpu_adapters: {
                #[cfg(windows)]
                {
                    hyperzip_core::par2::gf16_gpu::list_adapters()
                        .into_iter()
                        .map(|a| (a.id, a.name))
                        .collect()
                }
                #[cfg(not(windows))]
                {
                    Vec::new()
                }
            },
            health_report: None,
            health_scanning: false,
            health_stopped: false,
            health_progress: None,
            health_error: None,
            health_seq: 0,
            health_cancel: CancelToken::new(),
            diff_base: String::new(),
            diff_target: String::new(),
            diff_base_password: String::new(),
            diff_target_password: String::new(),
            diff_include_identical: false,
            diff_report: None,
            diff_status: String::new(),
            vault_entries,
            vault_new_label: String::new(),
            vault_new_password: String::new(),
            vault_show_password: false,
            vault_unlocked: !require_hello,
            vault_hello_available: None,
            vault_hello_status: String::new(),
            vault_status: String::new(),
            vault_edit_id: None,
            vault_edit_label: String::new(),
            vault_edit_password: String::new(),
            vault_edit_show: false,
            pending_risk_entry: None,
            pending_readonly_drop: None,
            startup_ms: launch_instant.elapsed().as_secs_f64() * 1000.0,
            quick_task: None,
            pending_missing_volume: None,
            pending_conflict: None,
            conflict_remember: false,
            confirm_modal: None,
            feedback_modal: None,
            prompt_modal: None,
            pending_extract_retry: None,
            queue: Vec::new(),
            next_queue_id: 1,
            queue_tx,
            queue_rx,
            queue_shutdown_fired: false,
            queue_shutdown_pending: false,
            queue_panel_open: false,
            queue_auto_shutdown_confirm_open: false,
            queue_close_confirm_open: false,
            main_hidden_for_queue: false,
            update_phase: UpdatePhase::Idle,
            update_startup_checked: false,
            update_auto_install_pending: false,
            applied_material: None,
            translucent_active: false,
        };

        app.apply_theme(&cc.egui_ctx);
        app.dispatch_launch_action(launch_action);

        app
    }
}

impl eframe::App for HyperZipApp {
    fn clear_color(&self, _visuals: &egui::Visuals) -> [f32; 4] {
        if self.translucent_active {
            // Native Mica / Acrylic shows through: panels paint their own tinted layers.
            [0.0, 0.0, 0.0, 0.0]
        } else {
            crate::ui::theme::palette(&self.config, self.is_dark(), false)
                .bg
                .to_normalized_gamma_f32()
        }
    }

    fn update(&mut self, ctx: &Context, frame: &mut eframe::Frame) {
        // Cache the native main-window handle once so IPC activation can restore and
        // foreground the window with Win32 directly.
        if self.main_hwnd.is_none() {
            #[cfg(windows)]
            {
                use raw_window_handle::{HasWindowHandle, RawWindowHandle};
                if let Ok(handle) = frame.window_handle() {
                    if let RawWindowHandle::Win32(win32) = handle.as_raw() {
                        self.main_hwnd = Some(win32.hwnd.get());
                    }
                }
            }
        }
        self.sync_window_material(ctx, frame);
        self.ensure_native_drop_target(ctx);
        self.poll_drop_events(ctx);
        self.poll_ipc_requests(ctx);
        self.poll_worker_messages(ctx);
        self.poll_queue_messages();

        // Debounced search input: dispatch the background filter/sort once typing settles.
        if let Some(deadline) = self.filter_debounce_deadline {
            let now = Instant::now();
            if now >= deadline {
                self.filter_debounce_deadline = None;
                self.rebuild_filter_and_sort();
            } else {
                ctx.request_repaint_after(deadline - now);
            }
        }
        if let Some(at) = self.content_search_hint_at {
            let elapsed = at.elapsed();
            if elapsed >= std::time::Duration::from_millis(2500) {
                self.content_search_hint_at = None;
            } else {
                ctx.request_repaint_after(std::time::Duration::from_millis(2500) - elapsed);
            }
        }

        // Keep the UI repainting while any queue task is running so progress bars stay live.
        let queue_busy = self
            .queue
            .iter()
            .any(|t| t.state == QueueTaskState::Running);
        if queue_busy {
            ctx.request_repaint_after(std::time::Duration::from_millis(80));
        }

        // Sync UI scaling (persisted in hyperzip.json) + Ctrl +/-/0 shortcuts
        let mut scale = self.config.ui_scale.clamp(0.75, 1.75);
        let mut scale_changed = false;
        ctx.input(|i| {
            if i.modifiers.ctrl {
                if i.key_pressed(Key::Plus) || i.key_pressed(Key::Equals) {
                    scale = (scale + 0.1).min(1.75);
                    scale_changed = true;
                } else if i.key_pressed(Key::Minus) {
                    scale = (scale - 0.1).max(0.75);
                    scale_changed = true;
                } else if i.key_pressed(Key::Num0) {
                    scale = 1.0;
                    scale_changed = true;
                }
            }
        });
        if scale_changed {
            self.config.ui_scale = (scale * 20.0).round() / 20.0;
            // 快捷键缩放即时生效，视为已确认，取消待确认的倒计时恢复。
            self.pending_scale_confirm = None;
            let _ = self.config.save();
        }
        if (ctx.zoom_factor() - self.config.ui_scale.clamp(0.75, 1.75)).abs() > 0.005 {
            ctx.set_zoom_factor(self.config.ui_scale.clamp(0.75, 1.75));
        }

        // Compact progress window for Windows Explorer right-click quick actions
        if self.quick_task.is_some() {
            self.render_quick_task_ui(ctx);
            return;
        }

        // Startup automatic update check (when enabled in Settings → About).
        self.maybe_startup_update(ctx);

        // When closing the main window while background queue tasks are active,
        // hand off to the standalone queue window instead of killing them.
        if ctx.input(|i| i.viewport().close_requested()) && self.has_active_queue_tasks() {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            self.queue_panel_open = true;
            self.main_hidden_for_queue = true;
            ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(true));
        }

        self.handle_dropped_files(ctx);

        if self.drag_out_guard && !ctx.input(|i| i.pointer.any_down()) {
            self.drag_out_guard = false;
        }

        if self.busy
            || self.health_scanning
            || self.filter_pending
            || self.preview_loading
            || self.update_phase.is_busy()
        {
            ctx.request_repaint_after(std::time::Duration::from_millis(50));
        }

        // Keyboard shortcuts are handled in `ui::main_window::shortcuts`.
        // Spacebar instant preview shortcut (PRD Section 4.4.2)
        self.render_main_ui(ctx);
    }
}

impl HyperZipApp {
    fn poll_ipc_requests(&mut self, ctx: &Context) {
        let mut batches = Vec::new();
        if let Some(ref rx) = self.ipc_rx {
            while let Ok(paths) = rx.try_recv() {
                batches.push(paths);
            }
        }
        if batches.is_empty() {
            return;
        }
        self.raise_main_window(ctx);
        for paths in batches {
            if paths.is_empty() {
                continue;
            }
            let mut loose = Vec::new();
            for p in paths {
                if p.is_file() && hyperzip_core::ArchiveFormat::detect(&p).is_some() {
                    self.open_archive(p);
                } else {
                    loose.push(p);
                }
            }
            if !loose.is_empty() {
                self.comp_output = compute_unique_archive_path_for_many(&loose, "zip")
                    .to_string_lossy()
                    .into_owned();
                self.comp_inputs = loose;
                self.dialog = ActiveDialog::Compress;
            }
        }
        ctx.request_repaint();
    }

    /// Restore the minimized main window and bring it to the foreground.
    fn raise_main_window(&mut self, ctx: &Context) {
        // A file opened from Explorer should return to the main window even if the
        // user had previously closed it into the standalone queue window.
        self.main_hidden_for_queue = false;

        if let Some(hwnd) = self.main_hwnd {
            activate_window(hwnd);
        }

        // Keep egui/winit's viewport state in sync with the restored window so later
        // viewport updates do not re-apply the minimized flag.
        ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
        ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
        ctx.request_repaint();
    }
}

impl Drop for HyperZipApp {
    fn drop(&mut self) {
        // Cancel every watcher and remove its private temp directory on exit.
        if let Some(ed) = self.editor.take() {
            if let Some(ext) = ed.external {
                ext.cancel.cancel();
                let _ = std::fs::remove_dir_all(&ext.temp_dir);
            }
        }
        for sess in self.external_docs.drain(..) {
            sess.cancel.cancel();
            let _ = std::fs::remove_dir_all(&sess.temp_dir);
        }
        // Remove cached temp archives created by nested archive navigation.
        if let Some(p) = self.nested_pending.take() {
            remove_nested_temp_file(&p.current.temp_path);
        }
        cleanup_nested_levels(&self.nested_parents, self.nested_current.as_ref());
        for tab in &self.tabs {
            cleanup_nested_levels(&tab.nested_parents, tab.nested_current.as_ref());
        }
        // Unmount every read-only WinFsp drive owned by this window.
        for handle in self.mount_handles.drain(..) {
            let drive = handle.drive();
            handle.stop();
            if let Some(d) = drive {
                hyperzip_core::mount::unregister_mount(d);
            }
        }
    }
}
