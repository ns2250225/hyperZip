use super::*;

impl HyperZipApp {
    pub(crate) fn poll_worker_messages(&mut self, ctx: &Context) {
        while let Ok(msg) = self.rx.try_recv() {
            match msg {
                WorkerMsg::PreviewLoaded {
                    seq,
                    entry_idx,
                    path,
                    size,
                    result,
                } => {
                    if seq != self.preview_seq {
                        continue;
                    }
                    self.preview_loading = false;
                    self.preview_loading_started = None;
                    self.preview_content = Some(match result {
                        Ok(bytes) => build_preview(ctx, &path, &bytes, size),
                        Err(e) => PreviewContent::Error(e),
                    });
                    self.preview_entry_idx = Some(entry_idx);
                    self.show_preview = true;
                    ctx.request_repaint();
                }
                WorkerMsg::ThumbLoaded {
                    gen,
                    tab_id,
                    entry_idx,
                    result,
                } => {
                    self.thumb_cache
                        .apply_result(ctx, (tab_id, entry_idx), gen, result);
                    ctx.request_repaint();
                }
                WorkerMsg::Progress(ev) => {
                    self.taskbar
                        .set_progress(ev.processed_bytes, ev.total_bytes.max(1));
                    self.progress = Some(ev);
                }
                WorkerMsg::ArchiveLoaded {
                    tab_id,
                    info,
                    entries,
                    name_lower,
                    risk_report,
                } => {
                    let is_active = self.active_tab_id() == Some(tab_id);
                    if !is_active {
                        let composition =
                            hyperzip_core::ArchiveComposition::from_entries(entries.as_slice());
                        let enc = hyperzip_core::detect_archive_encryption(
                            info.format,
                            info.has_encrypted_entries,
                            entries.as_slice(),
                        );
                        if let Some(tab) = self.tabs.iter_mut().find(|t| t.id == tab_id) {
                            tab.loading = false;
                            tab.archive_info = Some(info);
                            tab.current_dir = tab
                                .dir_restore
                                .take()
                                .map(|dir| resolve_restore_dir(&dir, &entries))
                                .unwrap_or_default();
                            tab.entries = entries;
                            tab.entry_name_lower = name_lower;
                            tab.filtered_indices.clear();
                            tab.selected_indices.clear();
                            tab.last_selected_row = None;
                            let open_panel = risk_report.critical_count > 0;
                            tab.risk_report = Some(risk_report);
                            tab.archive_composition = Some(composition);
                            tab.archive_encryption = enc;
                            tab.risk_panel_open = open_panel;
                        }
                        continue;
                    }
                    if let Some(idx) = self.active_tab {
                        if let Some(tab) = self.tabs.get_mut(idx) {
                            tab.loading = false;
                        }
                    }
                    self.busy = false;
                    self.progress = None;
                    self.taskbar.set_state(TaskbarState::NoProgress);
                    // If the user successfully unlocked an encrypted archive with a typed
                    // password and opted to remember it, persist it to the DPAPI vault so
                    // future opens are silent.
                    if info.has_encrypted_entries
                        && self.remember_session_password
                        && !self.session_password.is_empty()
                    {
                        if let Ok(mut v) = PasswordVault::open_default() {
                            let label = info
                                .path
                                .file_name()
                                .and_then(|n| n.to_str())
                                .unwrap_or("archive")
                                .to_string();
                            let _ = v.add(label, &self.session_password);
                            self.vault_entries = v.list();
                        }
                        self.remember_session_password = false;
                        self.status_message = crate::ui::i18n::tr(
                            self.config.language,
                            crate::ui::i18n::Msg::PwdRemembered,
                        )
                        .to_string();
                    } else {
                        self.status_message = crate::ui::i18n::tr(
                            self.config.language,
                            crate::ui::i18n::Msg::ArchiveOpened,
                        )
                        .replace("{format}", info.format.display_name())
                        .replace("{count}", &entries.len().to_string())
                        .replace("{enc}", &info.detected_encoding.to_string());
                    }
                    self.status_is_error = false;
                    self.archive_info = Some(info);
                    self.entries = entries;
                    self.archive_encryption = {
                        let inf = self.archive_info.as_ref();
                        hyperzip_core::detect_archive_encryption(
                            inf.map(|i| i.format)
                                .unwrap_or(hyperzip_core::ArchiveFormat::Zip),
                            inf.map(|i| i.has_encrypted_entries).unwrap_or(false),
                            self.entries.as_slice(),
                        )
                    };
                    self.archive_composition = Some(
                        hyperzip_core::ArchiveComposition::from_entries(self.entries.as_slice()),
                    );
                    self.entry_name_lower = name_lower;
                    self.thumb_cache.clear();
                    self.filtered_indices.clear();
                    self.selected_indices.clear();
                    self.last_selected_row = None;
                    self.drag_select.active = false;
                    self.close_preview();
                    let entries = self.entries.clone();
                    self.current_dir = self
                        .dir_restore
                        .take()
                        .map(|dir| resolve_restore_dir(&dir, &entries))
                        .unwrap_or_default();
                    let open_panel = risk_report.critical_count > 0;
                    self.risk_report = Some(risk_report);
                    self.risk_panel_open = open_panel;
                    self.rebuild_filter_and_sort();
                    // Select the entry that was just edited/written back (in-archive editor save).
                    if let Some(sel_path) = self.select_after_reload.take() {
                        let norm = sel_path.replace('\\', "/");
                        let norm = norm.trim_matches('/');
                        if let Some(idx) = self
                            .entries
                            .iter()
                            .position(|e| e.path.replace('\\', "/").trim_matches('/') == norm)
                        {
                            self.selected_indices.clear();
                            self.selected_indices.insert(idx);
                            self.last_selected_row = Some(idx);
                        }
                    }
                    if self.config.auto_health_check {
                        self.start_health_scan();
                    }
                }
                WorkerMsg::ArchiveLoadError { tab_id, error } => {
                    if let Some(tab) = self.tabs.iter_mut().find(|t| t.id == tab_id) {
                        tab.loading = false;
                    }
                    if self.active_tab_id() == Some(tab_id) {
                        self.busy = false;
                        self.progress = None;
                        self.taskbar.set_state(TaskbarState::NoProgress);
                    }
                    self.status_message = error.clone();
                    self.status_is_error = true;
                    // Re-use existing password / missing-volume error handling for the active tab.
                    if self.active_tab_id() == Some(tab_id) {
                        let _ = self.tx.send(WorkerMsg::Error(error));
                    }
                }
                WorkerMsg::NestedLoaded {
                    tab_id,
                    seq,
                    temp_path,
                    info,
                    entries,
                    name_lower,
                    risk_report,
                } => {
                    let matched = self
                        .nested_pending
                        .as_ref()
                        .is_some_and(|p| p.seq == seq && p.tab_id == tab_id);
                    if !matched || self.active_tab_id() != Some(tab_id) {
                        // Stale result (tab switched / navigated away): drop cached temp.
                        remove_nested_temp_file(&temp_path);
                        if matched {
                            self.nested_pending = None;
                        }
                        continue;
                    }
                    let Some(pending) = self.nested_pending.take() else {
                        remove_nested_temp_file(&temp_path);
                        continue;
                    };
                    let fmt_name = info.format.display_name();
                    let detected_enc = info.detected_encoding.clone();
                    self.nested_parents.push(pending.parent);
                    self.nested_current = Some(pending.current);
                    self.health_cancel.cancel();
                    self.health_seq = self.health_seq.wrapping_add(1);
                    self.health_scanning = false;
                    self.health_stopped = false;
                    self.health_progress = None;
                    self.health_report = None;
                    self.health_error = None;
                    self.busy = false;
                    self.progress = None;
                    self.taskbar.set_state(TaskbarState::NoProgress);
                    self.archive_info = Some(info);
                    self.archive_composition = Some(
                        hyperzip_core::ArchiveComposition::from_entries(entries.as_slice()),
                    );
                    self.entries = entries;
                    self.entry_name_lower = name_lower;
                    self.thumb_cache.clear();
                    self.filtered_indices.clear();
                    self.selected_indices.clear();
                    self.last_selected_row = None;
                    self.drag_select.active = false;
                    self.close_preview();
                    self.current_dir.clear();
                    let count = self.entries.len();
                    let open_panel = risk_report.critical_count > 0;
                    self.risk_report = Some(risk_report);
                    self.risk_panel_open = open_panel;
                    self.status_message = crate::ui::i18n::tr(
                        self.config.language,
                        crate::ui::i18n::Msg::ArchiveOpened,
                    )
                    .replace("{format}", fmt_name)
                    .replace("{count}", &count.to_string())
                    .replace("{enc}", &detected_enc);
                    self.status_is_error = false;
                    self.rebuild_filter_and_sort();
                    ctx.request_repaint();
                }
                WorkerMsg::NestedLoadFailed { tab_id, seq, error } => {
                    let matched = self.nested_pending.as_ref().is_some_and(|p| p.seq == seq);
                    if matched {
                        if let Some(p) = self.nested_pending.take() {
                            remove_nested_temp_file(&p.current.temp_path);
                        }
                    }
                    if matched && self.active_tab_id() == Some(tab_id) {
                        self.busy = false;
                        self.progress = None;
                        self.taskbar.set_state(TaskbarState::Error);
                        let title = crate::ui::i18n::tr(
                            self.config.language,
                            crate::ui::i18n::Msg::NestedOpenFailedTitle,
                        )
                        .to_string();
                        self.status_message = title.clone();
                        self.status_is_error = true;
                        self.feedback_modal = Some(FeedbackState {
                            title,
                            message: error,
                            is_error: true,
                        });
                    }
                    ctx.request_repaint();
                }
                WorkerMsg::FilterSortDone { seq, indices } => {
                    if seq == self.filter_seq {
                        self.filtered_indices = indices;
                        self.filter_pending = false;
                        self.filter_progress = false;
                    }
                }
                WorkerMsg::EntriesRedecoded {
                    entries,
                    name_lower,
                    risk_report,
                    detected,
                } => {
                    self.entries = entries;
                    self.archive_composition = Some(
                        hyperzip_core::ArchiveComposition::from_entries(self.entries.as_slice()),
                    );
                    self.entry_name_lower = name_lower;
                    self.thumb_cache.clear();
                    self.selected_indices.clear();
                    self.last_selected_row = None;
                    self.drag_select.active = false;
                    self.close_preview();
                    if let Some(ref mut info) = self.archive_info {
                        info.detected_encoding = detected.clone();
                    }
                    self.risk_report = Some(risk_report);
                    self.status_message = crate::ui::i18n::tr(
                        self.config.language,
                        crate::ui::i18n::Msg::SwitchedEncoding,
                    )
                    .replace("{enc}", &detected.to_string())
                    .replace("{count}", &self.entries.len().to_string());
                    self.status_is_error = false;
                    self.rebuild_filter_and_sort();
                }
                WorkerMsg::OperationDone {
                    message,
                    result_path,
                    reveal_file,
                } => {
                    self.busy = false;
                    self.progress = None;
                    self.taskbar.set_state(TaskbarState::NoProgress);
                    let mut status_msg = message;
                    if self.remember_session_password && !self.session_password.is_empty() {
                        if let Ok(mut v) = PasswordVault::open_default() {
                            let label = self
                                .current_path
                                .as_ref()
                                .or_else(|| {
                                    self.quick_task
                                        .as_ref()
                                        .and_then(|qt| qt.source_paths.first())
                                })
                                .and_then(|p| p.file_name())
                                .and_then(|n| n.to_str())
                                .unwrap_or("archive")
                                .to_string();
                            let _ = v.add(label, &self.session_password);
                            self.vault_entries = v.list();
                            status_msg.push_str(crate::ui::i18n::tr(
                                self.config.language,
                                crate::ui::i18n::Msg::PwdRememberedSuffix,
                            ));
                        }
                        self.remember_session_password = false;
                    }
                    self.status_message = status_msg;
                    self.status_is_error = false;
                    let mut next_batch: Option<(PathBuf, PathBuf, bool)> = None;
                    if let Some(ref mut qt) = self.quick_task {
                        let is_extract_batch = matches!(
                            qt.kind,
                            QuickTaskKind::SmartExtract
                                | QuickTaskKind::ExtractHere
                                | QuickTaskKind::ExtractToDest
                        ) && qt.source_paths.len() > 1;
                        if is_extract_batch {
                            qt.source_paths.remove(0);
                            let next = qt.source_paths[0].clone();
                            let smart = qt.kind == QuickTaskKind::SmartExtract;
                            let next_dest = if qt.kind == QuickTaskKind::ExtractToDest {
                                qt.dest_path.clone()
                            } else {
                                next.parent()
                                    .filter(|p| !p.as_os_str().is_empty())
                                    .unwrap_or_else(|| Path::new("."))
                                    .to_path_buf()
                            };
                            qt.dest_path = next_dest.clone();
                            qt.result_path = None;
                            qt.password_needed = false;
                            qt.completed_at = None;
                            next_batch = Some((next, next_dest, smart));
                        } else {
                            qt.result_path = result_path;
                            qt.reveal_file = reveal_file;
                            qt.completed_at = Some(Instant::now());
                            qt.password_needed = false;
                        }
                    }
                    if let Some((next, next_dest, smart)) = next_batch {
                        self.current_path = Some(next.clone());
                        self.run_extract_for(next, next_dest, smart, Vec::new());
                        continue;
                    }
                }
                WorkerMsg::BatchExtractFinished {
                    ok,
                    failed,
                    total_files,
                    cancelled,
                    error_details,
                    result_dir,
                } => {
                    self.busy = false;
                    self.progress = None;
                    self.taskbar.set_state(TaskbarState::NoProgress);
                    let lang = self.config.language;
                    use crate::ui::i18n::{tr, Msg};
                    let summary = tr(lang, Msg::BatchExtractEachDone)
                        .replace("{ok}", &ok.to_string())
                        .replace("{fail}", &failed.to_string())
                        .replace("{files}", &total_files.to_string());
                    let full = if error_details.is_empty() {
                        summary.clone()
                    } else {
                        format!("{summary}\n{error_details}")
                    };
                    if let Some(ref mut qt) = self.quick_task {
                        self.status_message = full;
                        self.status_is_error = failed > 0 || cancelled;
                        qt.completed_at = Some(Instant::now());
                        qt.result_path = result_dir;
                        qt.reveal_file = false;
                        qt.auto_close = failed == 0 && !cancelled;
                    } else {
                        self.status_message = summary;
                        self.status_is_error = ok == 0 && (failed > 0 || cancelled);
                        if failed > 0 && !error_details.is_empty() {
                            self.feedback_modal = Some(FeedbackState {
                                title: tr(lang, Msg::BatchConvertFailuresTitle).to_string(),
                                message: full,
                                is_error: ok == 0,
                            });
                        }
                    }
                }
                WorkerMsg::BatchConvertFinished {
                    ok,
                    failed,
                    cancelled,
                    error_details,
                    result_dir,
                } => {
                    self.busy = false;
                    self.progress = None;
                    self.taskbar.set_state(TaskbarState::NoProgress);
                    self.batch_convert_modal = None;
                    let lang = self.config.language;
                    use crate::ui::i18n::{tr, Msg};
                    let summary = tr(lang, Msg::BatchConvertDoneSummary)
                        .replace("{ok}", &ok.to_string())
                        .replace("{fail}", &failed.to_string());
                    self.status_message = if cancelled {
                        crate::ui::i18n::tr(lang, Msg::CancelResult).to_string()
                    } else {
                        summary.clone()
                    };
                    self.status_is_error = ok == 0 && (failed > 0 || cancelled);
                    if failed > 0 || (!error_details.is_empty() && !cancelled) {
                        let body = if error_details.is_empty() {
                            summary
                        } else {
                            format!("{summary}\n\n{error_details}")
                        };
                        self.feedback_modal = Some(FeedbackState {
                            title: tr(lang, Msg::BatchConvertFailuresTitle).to_string(),
                            message: body,
                            is_error: ok == 0,
                        });
                    }
                    if failed == 0 && !cancelled {
                        if let Some(dir) = result_dir {
                            open_in_explorer(&dir, false);
                        }
                    }
                }
                WorkerMsg::RepairDone(rep) => {
                    self.rec_status =
                        crate::ui::i18n::tr(self.config.language, crate::ui::i18n::Msg::RepairDone)
                            .replace("{ms}", &rep.elapsed_ms.to_string())
                            .replace("{count}", &rep.recovered_entries.to_string())
                            .replace("{detail}", &fmt_bytes(rep.total_recovered_bytes))
                            .replace("{par2}", &rep.used_recovery_record.to_string());
                    self.status_message = self.rec_status.clone();
                    self.status_is_error = false;
                    if self.current_path.as_deref() == Some(rep.source_archive.as_path()) {
                        self.start_health_scan();
                    }
                }
                WorkerMsg::ModifyDone { archive, message } => {
                    self.status_message = message;
                    self.status_is_error = false;
                    self.selected_indices.clear();
                    self.last_selected_row = None;
                    let return_dir = self.current_dir.clone();
                    self.open_archive_restoring(archive, Some(return_dir));
                }
                WorkerMsg::ModifyFailed { archive, error } => {
                    self.status_message = crate::ui::i18n::tr(
                        self.config.language,
                        crate::ui::i18n::Msg::DeleteFailed,
                    )
                    .replace("{err}", &error);
                    self.status_is_error = true;
                    // Keep the archive open so the user can see what happened.
                    self.current_path = Some(archive);
                }
                WorkerMsg::HashDone(h) => {
                    self.record_hash_history(
                        h.path.clone(),
                        HashAlgorithm::Blake3,
                        h.blake3.clone(),
                    );
                    self.record_hash_history(
                        h.path.clone(),
                        HashAlgorithm::Sha256,
                        h.sha256.clone(),
                    );
                    self.record_hash_history(h.path.clone(), HashAlgorithm::Sm3, h.sm3.clone());
                    self.record_hash_history(h.path.clone(), HashAlgorithm::Crc32, h.crc32.clone());
                    self.hash_results.push(h);
                }
                WorkerMsg::HashBatchDone => {
                    let n = self.hash_results.len();
                    self.status_message = if n == 1 {
                        crate::ui::i18n::tr(self.config.language, crate::ui::i18n::Msg::HashDone)
                            .to_string()
                    } else {
                        crate::ui::i18n::tr(
                            self.config.language,
                            crate::ui::i18n::Msg::HashDoneCount,
                        )
                        .replace("{count}", &n.to_string())
                    };
                    self.status_is_error = false;
                }
                WorkerMsg::HashManifestExported { path, count } => {
                    self.busy = false;
                    self.taskbar.set_state(TaskbarState::NoProgress);
                    self.status_message = crate::ui::i18n::tr(
                        self.config.language,
                        crate::ui::i18n::Msg::HashManifestExported,
                    )
                    .replace("{path}", &path.display().to_string())
                    .replace("{count}", &count.to_string());
                    self.status_is_error = false;
                }
                WorkerMsg::ExtractRootSummary(summary) => {
                    if let Some(ref mut qt) = self.quick_task {
                        if let Some(ref mut confirm) = qt.confirm_new_folder {
                            confirm.scanning = false;
                            confirm.summary = summary;
                        }
                    }
                }
                WorkerMsg::ManifestDone(rep) => {
                    self.busy = false;
                    self.taskbar.set_state(TaskbarState::NoProgress);
                    self.status_message = crate::ui::i18n::tr(
                        self.config.language,
                        crate::ui::i18n::Msg::ManifestDone,
                    )
                    .replace("{passed}", &rep.passed.to_string())
                    .replace("{failed}", &rep.failed.to_string());
                    self.status_is_error = rep.failed > 0;
                    self.manifest_report = Some(rep);
                }
                WorkerMsg::Par2CreateDone(rep) => {
                    self.busy = false;
                    self.progress = None;
                    self.taskbar.set_state(TaskbarState::NoProgress);
                    self.rec_status = crate::ui::i18n::tr(
                        self.config.language,
                        crate::ui::i18n::Msg::Par2Created,
                    )
                    .replace("{path}", &rep.index_path.display().to_string())
                    .replace("{src}", &rep.total_slices.to_string())
                    .replace("{recovery}", &rep.recovery_slices.to_string());
                    self.status_message = self.rec_status.clone();
                    self.status_is_error = false;
                    if self.par2_matches_current(&rep.index_path) {
                        self.start_health_scan();
                    }
                }
                WorkerMsg::Par2VerifyDone(rep) => {
                    self.rec_status = crate::ui::i18n::tr(
                        self.config.language,
                        crate::ui::i18n::Msg::Par2VerifyResult,
                    )
                    .replace("{complete}", &rep.complete.to_string())
                    .replace("{repairable}", &rep.repairable.to_string())
                    .replace("{done}", &rep.intact_slices.to_string())
                    .replace("{total}", &rep.total_slices.to_string());
                    self.status_message = self.rec_status.clone();
                    self.status_is_error = !rep.complete;
                }
                WorkerMsg::Par2RepairDone(rep) => {
                    self.busy = false;
                    self.progress = None;
                    self.taskbar.set_state(TaskbarState::NoProgress);
                    self.rec_status = if rep.already_complete {
                        crate::ui::i18n::tr(
                            self.config.language,
                            crate::ui::i18n::Msg::Par2AllIntact,
                        )
                        .to_string()
                    } else {
                        crate::ui::i18n::tr(
                            self.config.language,
                            crate::ui::i18n::Msg::Par2RepairDone,
                        )
                        .replace("{files}", &rep.repaired_files.to_string())
                        .replace("{shards}", &rep.reconstructed_slices.to_string())
                        .replace("{done}", &rep.verified_files.to_string())
                        .replace("{total}", &rep.total_files.to_string())
                    };
                    self.status_message = self.rec_status.clone();
                    self.status_is_error = false;
                    if self.par2_matches_current(&rep.par2_path) {
                        self.start_health_scan();
                    }
                }
                WorkerMsg::HealthDone { seq, report } => {
                    if seq == self.health_seq {
                        self.health_scanning = false;
                        self.health_progress = None;
                        self.health_error = None;
                        if report.from_cache {
                            self.status_message = crate::ui::i18n::tr(
                                self.config.language,
                                crate::ui::i18n::Msg::HealthCacheHit,
                            )
                            .to_string();
                            self.status_is_error = false;
                        }
                        self.health_report = Some(report);
                    }
                }
                WorkerMsg::HealthProgress {
                    seq,
                    processed,
                    total,
                } => {
                    if seq == self.health_seq && self.health_scanning {
                        self.health_progress = Some((processed, total));
                    }
                }
                WorkerMsg::QuickHashDone(digest) => {
                    self.qh_running = false;
                    self.qh_error = None;
                    self.qh_result = Some(digest);
                }
                WorkerMsg::QuickHashFailed(error) => {
                    self.qh_running = false;
                    self.qh_result = None;
                    self.qh_error = Some(error);
                }
                WorkerMsg::HealthFailed { seq, error } => {
                    if seq == self.health_seq {
                        self.health_scanning = false;
                        self.health_progress = None;
                        self.health_report = None;
                        self.health_error = Some(error);
                    }
                }
                WorkerMsg::DiffDone(rep) => {
                    self.diff_status =
                        crate::ui::i18n::tr(self.config.language, crate::ui::i18n::Msg::DiffDone)
                            .replace("{added}", &rep.added_count.to_string())
                            .replace(
                                "{modified}",
                                &(rep.modified_count + rep.size_changed_count).to_string(),
                            )
                            .replace("{removed}", &rep.removed_count.to_string())
                            .replace("{unchanged}", &rep.identical_count.to_string());
                    self.status_message = self.diff_status.clone();
                    self.status_is_error = false;
                    self.diff_report = Some(rep);
                }
                WorkerMsg::DiffFailed(err) => {
                    self.diff_status =
                        crate::ui::i18n::tr(self.config.language, crate::ui::i18n::Msg::DiffFailed)
                            .replace("{err}", &err);
                    self.status_message = self.diff_status.clone();
                    self.status_is_error = true;
                }
                WorkerMsg::PatchDone(rep) => {
                    self.diff_status =
                        crate::ui::i18n::tr(self.config.language, crate::ui::i18n::Msg::PatchDone)
                            .replace("{path}", &rep.output_path.display().to_string())
                            .replace("{detail}", &fmt_bytes(rep.archive_bytes))
                            .replace("{count}", &rep.input_files.to_string())
                            .replace("{ms}", &rep.elapsed_ms.to_string());
                    self.status_message = self.diff_status.clone();
                    self.status_is_error = false;
                }
                WorkerMsg::ClipboardCopyDone(count) => {
                    self.busy = false;
                    self.progress = None;
                    self.taskbar.set_state(TaskbarState::NoProgress);
                    self.status_message = crate::ui::i18n::tr(
                        self.config.language,
                        crate::ui::i18n::Msg::CopiedToClipboard,
                    )
                    .replace("{count}", &count.to_string());
                    self.status_is_error = false;
                }
                WorkerMsg::ClipboardCopyFailed(err) => {
                    self.busy = false;
                    self.progress = None;
                    self.taskbar.set_state(TaskbarState::NoProgress);
                    self.status_message = crate::ui::i18n::tr(
                        self.config.language,
                        crate::ui::i18n::Msg::ClipboardCopyFailed,
                    )
                    .replace("{err}", &err);
                    self.status_is_error = true;
                }
                WorkerMsg::EditLoaded {
                    seq,
                    entry_idx,
                    archive,
                    path,
                    result,
                    truncated,
                    prefer_external,
                } => {
                    self.handle_edit_loaded(
                        ctx,
                        seq,
                        entry_idx,
                        archive,
                        path,
                        result,
                        truncated,
                        prefer_external,
                    );
                    ctx.request_repaint();
                }
                WorkerMsg::EntrySaveDone {
                    origin,
                    archive,
                    entry_path,
                    session_id,
                    bytes_written,
                } => {
                    self.handle_entry_save_done(
                        origin,
                        archive,
                        entry_path,
                        session_id,
                        bytes_written,
                    );
                    ctx.request_repaint();
                }
                WorkerMsg::EntrySaveFailed {
                    origin,
                    archive,
                    entry_path,
                    session_id,
                    error,
                } => {
                    self.handle_entry_save_failed(origin, archive, entry_path, session_id, error);
                    ctx.request_repaint();
                }
                WorkerMsg::ExternalEditChanged { session_id, bytes } => {
                    self.handle_external_edit_changed(session_id, bytes);
                    ctx.request_repaint();
                }
                WorkerMsg::ExternalDocOpened {
                    session_id,
                    initial_hash,
                    result,
                } => {
                    self.handle_external_doc_opened(session_id, initial_hash, result);
                    ctx.request_repaint();
                }
                WorkerMsg::CrossCopyDone {
                    archive,
                    message,
                    restore_dir,
                } => {
                    self.handle_cross_copy_done(ctx, archive, message, restore_dir);
                    ctx.request_repaint();
                }
                WorkerMsg::CrossCopyFailed {
                    archive,
                    error,
                    restore_dir,
                } => {
                    self.handle_cross_copy_failed(ctx, archive, error, restore_dir);
                    ctx.request_repaint();
                }
                WorkerMsg::UpdateCheckDone(res) => {
                    let lang = self.config.language;
                    match res {
                        Ok(info) => {
                            if info.available {
                                let ver = info.latest_version.clone();
                                self.update_phase = UpdatePhase::Available(info.clone());
                                self.status_message = crate::ui::i18n::tr(
                                    lang,
                                    crate::ui::i18n::Msg::UpdateStartupAvailable,
                                )
                                .replace("{version}", &ver);
                                self.status_is_error = false;
                                if self.update_auto_install_pending {
                                    self.update_auto_install_pending = false;
                                    if info.asset.is_some() {
                                        self.spawn_update_download(ctx, info);
                                    }
                                }
                            } else {
                                self.update_auto_install_pending = false;
                                self.update_phase = UpdatePhase::UpToDate {
                                    latest: info.latest_version,
                                };
                            }
                        }
                        Err(e) => {
                            self.update_auto_install_pending = false;
                            self.update_phase = UpdatePhase::Failed { message: e };
                        }
                    }
                    ctx.request_repaint();
                }
                WorkerMsg::UpdateProgress { downloaded, total } => {
                    if let UpdatePhase::Downloading {
                        downloaded: d,
                        total: t,
                        ..
                    } = &mut self.update_phase
                    {
                        *d = downloaded;
                        *t = total;
                    }
                    ctx.request_repaint();
                }
                WorkerMsg::UpdateDownloaded(res) => {
                    let lang = self.config.language;
                    match res {
                        Ok((info, file)) => {
                            self.update_phase = UpdatePhase::Verifying {
                                version: info.latest_version.clone(),
                            };
                            self.status_message =
                                crate::ui::i18n::tr(lang, crate::ui::i18n::Msg::UpdateVerifying)
                                    .replace("{version}", &info.latest_version);
                            self.status_is_error = false;
                            self.spawn_update_apply(ctx, info, file);
                        }
                        Err(e) => {
                            self.update_phase = UpdatePhase::Failed { message: e };
                        }
                    }
                    ctx.request_repaint();
                }
                WorkerMsg::UpdateApplied(res) => {
                    let lang = self.config.language;
                    let version = match &self.update_phase {
                        UpdatePhase::Applying { version } => version.clone(),
                        _ => String::new(),
                    };
                    match res {
                        Ok(outcome) => {
                            let restart_ready = outcome.replaced_exe.is_some();
                            self.update_phase = UpdatePhase::Installed {
                                version: version.clone(),
                                message: outcome.message.clone(),
                                restart_ready,
                            };
                            if restart_ready {
                                self.status_message = crate::ui::i18n::tr(
                                    lang,
                                    crate::ui::i18n::Msg::UpdateAutoInstalled,
                                )
                                .replace("{version}", &version);
                                self.status_is_error = false;
                            } else {
                                self.status_message = outcome.message.clone();
                                self.status_is_error = false;
                            }
                            self.feedback_modal = Some(FeedbackState {
                                title: crate::ui::i18n::tr(
                                    lang,
                                    crate::ui::i18n::Msg::UpdateInstalledTitle,
                                )
                                .to_string(),
                                message: if restart_ready {
                                    crate::ui::i18n::tr(
                                        lang,
                                        crate::ui::i18n::Msg::UpdateRestartMessage,
                                    )
                                    .replace("{version}", &version)
                                } else {
                                    outcome.message
                                },
                                is_error: false,
                            });
                        }
                        Err(e) => {
                            self.update_phase = UpdatePhase::Failed { message: e };
                        }
                    }
                    ctx.request_repaint();
                }
                WorkerMsg::Error(err) => {
                    self.busy = false;
                    self.progress = None;
                    // 与标准版一致：高压缩比 / 解压炸弹等安全拦截时，提供一次性放行重试。
                    let lower_err = err.to_ascii_lowercase();
                    let security_blocked = lower_err.contains("security")
                        || lower_err.contains("bomb")
                        || lower_err.contains("ratio");
                    if security_blocked {
                        if let Some(req) = self.pending_extract_retry.take() {
                            self.taskbar.set_state(TaskbarState::Error);
                            self.confirm_modal = Some(ConfirmState {
                                title: crate::ui::i18n::tr(
                                    self.config.language,
                                    crate::ui::i18n::Msg::SecurityAlertTitle,
                                )
                                .to_string(),
                                message: crate::ui::i18n::tr(
                                    self.config.language,
                                    crate::ui::i18n::Msg::SecurityAlertMessage,
                                )
                                .replace("{err}", &err),
                                action: ConfirmAction::SecurityBypass(Box::new(req)),
                            });
                            self.status_message = crate::ui::i18n::tr(
                                self.config.language,
                                crate::ui::i18n::Msg::OperationError,
                            )
                            .replace("{err}", &err);
                            self.status_is_error = true;
                            continue;
                        }
                    }
                    if self.entries.is_empty() {
                        self.filter_pending = false;
                        self.filter_debounce_deadline = None;
                    }
                    self.taskbar.set_state(TaskbarState::Error);
                    let is_pwd_err = err.to_ascii_lowercase().contains("password");
                    // Detect missing split-volume errors so we can offer the user a chance to
                    // relocate the missing part instead of failing outright.
                    let missing_vol = err
                        .to_ascii_lowercase()
                        .contains("missing split volume")
                        .then(|| {
                            let start = err.find('\'')? + 1;
                            let end = err[start..].find('\'')? + start;
                            let raw = &err[start..end];
                            let name = Path::new(raw)
                                .file_name()
                                .map(|n| n.to_string_lossy().into_owned())
                                .unwrap_or_else(|| raw.to_string());
                            let archive = self.current_path.clone()?;
                            Some((archive, name))
                        })
                        .flatten();
                    if let Some((archive, name)) = missing_vol {
                        self.pending_missing_volume = Some((archive, name));
                        self.dialog = ActiveDialog::MissingVolumeRelocate;
                    } else if let Some(ref mut qt) = self.quick_task {
                        qt.auto_close = false;
                        qt.completed_at = None;
                        if is_pwd_err {
                            qt.password_needed = true;
                            self.password_clip_checked = false;
                            self.password_clip_hint.clear();
                        }
                    } else if is_pwd_err {
                        self.password_clip_checked = false;
                        self.password_clip_hint.clear();
                        // 与标准版一致：解锁弹窗默认勾选「成功后存入密码本」
                        self.remember_session_password = true;
                        self.dialog = ActiveDialog::PasswordPrompt;
                    }
                    self.status_message = crate::ui::i18n::tr(
                        self.config.language,
                        crate::ui::i18n::Msg::OperationError,
                    )
                    .replace("{err}", &err);
                    self.status_is_error = true;
                }
                WorkerMsg::ContentSearchProgress { scanned, total } => {
                    self.content_search_scanned = scanned;
                    self.content_search_total = total;
                    // Main loop already requests repaints while `busy` is true.
                }
                WorkerMsg::ContentSearchHit(hit) => {
                    self.content_search_hits.push(hit);
                }
                WorkerMsg::ContentSearchDone => {
                    self.busy = false;
                    self.progress = None;
                    self.taskbar.set_state(TaskbarState::NoProgress);
                    self.content_search_active = false;
                    self.content_search_done = true;
                    self.status_message = crate::ui::i18n::tr(
                        self.config.language,
                        crate::ui::i18n::Msg::ContentSearchDone,
                    )
                    .replace("{hit}", &self.content_search_hits.len().to_string())
                    .replace("{scanned}", &self.content_search_scanned.to_string());
                    self.status_is_error = false;
                }
            }
        }
        // Kick off the next queued in-archive write-back once the app is idle
        // (e.g. after the archive reload triggered by the previous write finished).
        self.pump_write_back_queue();
    }

    pub(crate) fn handle_dropped_files(&mut self, ctx: &Context) {
        use crate::ui::i18n::{tr, Msg};
        let dropped: Vec<PathBuf> = ctx.input(|i| {
            i.raw
                .dropped_files
                .iter()
                .filter_map(|f| f.path.clone())
                .collect()
        });
        if dropped.is_empty() {
            return;
        }
        let lang = self.config.language;
        // Dropping while the Compress dialog is open appends to its source list.
        if self.dialog == ActiveDialog::Compress {
            let added = self.append_compress_inputs(dropped);
            self.status_message =
                tr(lang, Msg::ClipboardPastedCount).replace("{count}", &added.to_string());
            self.status_is_error = false;
            return;
        }
        if self.dialog != ActiveDialog::None {
            return;
        }
        // Dropping onto the archive workspace body packs the files into the open archive
        // (into the folder currently being browsed) when that archive is writable.
        let dropped_in_workspace = {
            let ptr = ctx.input(|i| i.pointer.latest_pos().or(i.pointer.hover_pos()));
            match (ptr, self.main_workspace_rect) {
                (Some(p), Some(rect)) => rect.contains(p),
                _ => false,
            }
        };
        if dropped_in_workspace && self.current_path.is_some() {
            if self.in_nested_archive() {
                self.status_message = tr(lang, Msg::DropTargetReadOnly).to_string();
                self.status_is_error = true;
                return;
            }
            if let Some(info) = self.archive_info.as_ref() {
                if info.format.is_readonly_container() {
                    self.pending_readonly_drop = Some(dropped);
                    return;
                }
                if format_supports_entry_edit(info.format) {
                    if self.busy {
                        self.status_message = tr(lang, Msg::DropTargetBusy).to_string();
                        self.status_is_error = true;
                        return;
                    }
                    let count = dropped.len();
                    let target_dir = self.current_dir.clone();
                    if let Some(arc) = self.current_path.clone() {
                        if self.modify_archive_in_dir_async(
                            arc,
                            target_dir,
                            dropped,
                            Vec::new(),
                            None,
                        ) {
                            self.status_message = tr(lang, Msg::DropAddingToArchive)
                                .replace("{count}", &count.to_string());
                            self.status_is_error = false;
                        }
                    }
                    return;
                }
            }
        }
        // Case 1: all dropped items are archive files -> open each as a tab in this window
        if dropped
            .iter()
            .all(|p| p.is_file() && hyperzip_core::ArchiveFormat::detect(p).is_some())
        {
            for path in dropped {
                self.open_archive(path);
            }
            return;
        }
        // Case 2: user dropped files onto an already-opened read-only container (e.g. .rar).
        // Instead of silently opening a fresh Compress dialog, show a friendly banner explaining
        // the format is read-only and offer to repack the original with the dropped files merged in.
        let opened_is_readonly = self
            .archive_info
            .as_ref()
            .map(|i| i.format.is_readonly_container())
            .unwrap_or(false);
        if opened_is_readonly {
            self.pending_readonly_drop = Some(dropped);
            return;
        }
        // Case 3: normal behavior -> open Compress dialog with dropped files as inputs
        self.comp_output = compute_unique_archive_path_for_many(&dropped, "zip")
            .to_string_lossy()
            .into_owned();
        self.comp_inputs = dropped;
        self.dialog = ActiveDialog::Compress;
    }

    /// Native picker flow for the missing-volume relocation dialog. Lets the user choose the
    /// missing part, copies it next to the first volume under the expected name, then retries
    /// the originally attempted archive operation.
    pub(crate) fn relocate_missing_volume(&mut self, archive: &Path, missing_name: &str) {
        // Never trust the volume name parsed out of an error string: reject anything
        // that could escape the archive directory (parity with Standard `relocate_missing_volume`).
        let name = missing_name.trim();
        if name.is_empty()
            || name == "."
            || name == ".."
            || name.contains('/')
            || name.contains('\\')
            || name.contains('\0')
            || Path::new(name).file_name().and_then(|s| s.to_str()) != Some(name)
        {
            self.pending_missing_volume = None;
            self.status_message = crate::ui::i18n::tr(
                self.config.language,
                crate::ui::i18n::Msg::MissingVolumeInvalidName,
            )
            .to_string();
            self.status_is_error = true;
            return;
        }
        let picked = rfd::FileDialog::new()
            .set_title(
                crate::ui::i18n::tr(
                    self.config.language,
                    crate::ui::i18n::Msg::PickMissingVolumeTitle,
                )
                .replace("{name}", missing_name),
            )
            .pick_file();
        let Some(src) = picked else {
            self.pending_missing_volume = None;
            return;
        };
        let Some(dir) = archive.parent() else {
            self.pending_missing_volume = None;
            return;
        };
        let dst = dir.join(name);
        match std::fs::copy(&src, &dst) {
            Ok(_) => {
                self.pending_missing_volume = None;
                self.status_message = crate::ui::i18n::tr(
                    self.config.language,
                    crate::ui::i18n::Msg::MissingVolumePlaced,
                )
                .replace("{name}", &dst.display().to_string());
                self.status_is_error = false;
                self.open_archive(archive.to_path_buf());
            }
            Err(e) => {
                self.pending_missing_volume = None;
                self.status_message = crate::ui::i18n::tr(
                    self.config.language,
                    crate::ui::i18n::Msg::MissingVolumeCopyFailed,
                )
                .replace("{err}", &e.to_string());
                self.status_is_error = true;
            }
        }
    }
}
