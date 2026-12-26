use super::*;

impl HyperZipApp {
    pub(crate) fn spawn_extract_root_summary(&self, archive_path: PathBuf) {
        let tx = self.tx.clone();
        let enc = self.encoding;
        let pwd = if self.session_password.is_empty() {
            None
        } else {
            Some(self.session_password.clone())
        };
        let use_vault = self.vault_auto_try();
        std::thread::spawn(move || {
            let summary = HyperEngine::list(&archive_path, enc, pwd.as_deref(), use_vault)
                .ok()
                .map(|(_, entries)| hyperzip_core::formats::summarize_archive_root(&entries));
            let _ = tx.send(WorkerMsg::ExtractRootSummary(summary));
        });
    }

    pub(crate) fn run_extract(&mut self, dest: PathBuf, smart: bool, only_selected: bool) {
        let Some(archive_path) = self.active_archive_path() else {
            return;
        };

        let selected_entries = if only_selected && !self.selected_indices.is_empty() {
            self.selected_indices
                .iter()
                .filter_map(|&idx| self.entries.get(idx).map(|e| e.path.clone()))
                .collect()
        } else {
            Vec::new()
        };

        self.run_extract_for(archive_path, dest, smart, selected_entries);
    }

    pub(crate) fn run_extract_for(
        &mut self,
        archive_path: PathBuf,
        dest: PathBuf,
        smart: bool,
        selected_entries: Vec<String>,
    ) {
        // 收件人侧高危二次确认：含可执行文件/脚本/伪装扩展名的包需明确同意才解压。
        if !self.confirm_high_risk_extract() {
            return;
        }
        if matches!(
            self.config.extract_conflict_policy,
            hyperzip_core::config::ExtractConflictPolicy::Ask
        ) {
            if let Some((count, conflicts)) =
                self.scan_extract_conflicts(&archive_path, &dest, smart, &selected_entries)
            {
                if count > 0 {
                    self.conflict_remember = false;
                    self.pending_conflict = Some(PendingExtractConflict {
                        archive_path,
                        dest,
                        smart,
                        selected_entries,
                        count,
                        conflicts,
                        to_queue: false,
                        extract_opts: None,
                    });
                    self.dialog = ActiveDialog::ExtractConflict;
                    return;
                }
            }
        }
        let overwrite_policy = self.conflict_policy();
        self.spawn_extract_with(
            archive_path,
            dest,
            smart,
            selected_entries,
            overwrite_policy,
        );
    }

    /// Pre-scan the destination for existing files that extraction would overwrite.
    /// Returns `None` when the archive cannot be listed (e.g. password not yet entered).
    pub(crate) fn scan_extract_conflicts(
        &self,
        archive_path: &Path,
        dest: &Path,
        smart: bool,
        selected_entries: &[String],
    ) -> Option<(usize, Vec<String>)> {
        let pwd = if self.session_password.is_empty() {
            None
        } else {
            Some(self.session_password.as_str())
        };
        let (_, entries) =
            HyperEngine::list(archive_path, self.encoding, pwd, self.vault_auto_try()).ok()?;
        let effective_dest = if smart {
            hyperzip_core::formats::resolve_smart_extract_dir(archive_path, dest, &entries).0
        } else {
            dest.to_path_buf()
        };
        let selected: Option<HashSet<String>> = if selected_entries.is_empty() {
            None
        } else {
            Some(selected_entries.iter().cloned().collect())
        };
        let mut count = 0usize;
        let mut conflicts = Vec::new();
        for e in &entries {
            if e.is_dir {
                continue;
            }
            if let Some(set) = selected.as_ref() {
                if !set.contains(&e.path) {
                    continue;
                }
            }
            let Ok(out_path) = hyperzip_core::security::sanitize_archive_path(
                &e.path,
                &effective_dest,
                &self.config.security,
            ) else {
                continue;
            };
            if out_path.exists() {
                count += 1;
                if conflicts.len() < 200 {
                    conflicts.push(e.path.clone());
                }
            }
        }
        Some((count, conflicts))
    }

    pub(crate) fn spawn_extract_with(
        &mut self,
        archive_path: PathBuf,
        dest: PathBuf,
        smart: bool,
        selected_entries: Vec<String>,
        overwrite_policy: OverwritePolicy,
    ) {
        self.spawn_extract_with_bypass(
            archive_path,
            dest,
            smart,
            selected_entries,
            overwrite_policy,
            false,
        );
    }

    /// Run an extraction on a worker thread. When `bypass_security` is set the
    /// compression-ratio / total-size / entry-count limits are lifted so a
    /// deliberately huge archive can still be extracted after user confirmation.
    /// Build [`ExtractOptions`] from the current session state. Shared by the immediate
    /// and queued extraction paths so both capture the same request-level snapshot.
    pub(crate) fn extract_options_for(
        &self,
        smart: bool,
        selected_entries: Vec<String>,
        overwrite_policy: OverwritePolicy,
        bypass_security: bool,
    ) -> ExtractOptions {
        let mut opts = ExtractOptions {
            smart_extract: smart,
            overwrite: true,
            overwrite_policy,
            password: if self.session_password.is_empty() {
                None
            } else {
                Some(self.session_password.clone())
            },
            use_password_vault: self.vault_auto_try(),
            encoding: self.encoding,
            fault_policy: FaultPolicy::default(),
            security: self.config.security.clone(),
            selected_entries,
            threads: None,
            core_mode: self.config.default_core_mode,
            msi_features: None,
            msi_patch: None,
            msi_transforms: Vec::new(),
            msi_base: None,
        };
        if bypass_security {
            opts.security.max_compression_ratio = f64::INFINITY;
            opts.security.max_total_extracted_bytes = u64::MAX;
            opts.security.max_entry_count = usize::MAX;
        }
        opts
    }

    pub(crate) fn spawn_extract_with_bypass(
        &mut self,
        archive_path: PathBuf,
        dest: PathBuf,
        smart: bool,
        selected_entries: Vec<String>,
        overwrite_policy: OverwritePolicy,
        bypass_security: bool,
    ) {
        let opts =
            self.extract_options_for(smart, selected_entries, overwrite_policy, bypass_security);
        // Remember the request so a security-shield block can offer a bypass retry.
        self.pending_extract_retry = if bypass_security {
            None
        } else {
            Some(PendingExtractRetry {
                archive_path: archive_path.clone(),
                dest: dest.clone(),
                smart,
                selected_entries: opts.selected_entries.clone(),
                overwrite_policy,
            })
        };

        self.busy = true;
        self.status_is_error = false;
        use crate::ui::i18n::{tr, Msg};
        let lang = self.config.language;
        self.busy_label =
            tr(lang, Msg::BusyExtracting).replace("{dest}", &dest.display().to_string());
        self.cancel_token = CancelToken::new();
        self.taskbar.set_state(TaskbarState::Normal);

        let tx = self.tx.clone();
        let cancel = self.cancel_token.clone();
        let delete_source =
            self.config.delete_archive_after_extract && opts.selected_entries.is_empty();
        let tx_prog = tx.clone();
        let cb: ProgressCallback = Arc::new(move |ev: ProgressEvent| {
            let _ = tx_prog.send(WorkerMsg::Progress(ev));
        });

        std::thread::spawn(move || {
            match HyperEngine::extract(&archive_path, &dest, &opts, &cancel, Some(&cb)) {
                Ok(rep) => {
                    let out_dir = rep.output_dir.clone();
                    let deleted_note = if delete_source && rep.skipped_corrupt.is_empty() {
                        match hyperzip_core::split::delete_archive_and_volumes(&archive_path) {
                            Ok(_) => tr(lang, Msg::ExtractOriginalDeleted),
                            Err(_) => tr(lang, Msg::ExtractOriginalDeleteFailed),
                        }
                    } else {
                        ""
                    };
                    let smart_note = if rep.smart_subfolder_created {
                        tr(lang, Msg::ExtractSmartDir)
                    } else {
                        ""
                    };
                    let msg = tr(lang, Msg::ExtractDone)
                        .replace("{files}", &rep.extracted_files.to_string())
                        .replace("{dirs}", &rep.extracted_dirs.to_string())
                        .replace("{src}", &fmt_bytes(rep.total_bytes))
                        .replace("{dest}", &out_dir.display().to_string())
                        .replace("{ms}", &rep.elapsed_ms.to_string())
                        .replace("{extra1}", smart_note)
                        .replace("{extra2}", deleted_note);
                    let _ = tx.send(WorkerMsg::OperationDone {
                        message: msg,
                        result_path: Some(out_dir),
                        reveal_file: false,
                    });
                }
                Err(e) => {
                    let _ = tx.send(WorkerMsg::Error(e.to_string()));
                }
            }
        });
    }

    /// Add files/folders to and/or delete entries from the open archive on a worker
    /// thread (async `modify_archive`). `new_comment`
    /// follows the engine semantics: `None` = keep, `Some(None)` = clear, `Some(Some(_))` = replace.
    pub(crate) fn modify_archive_async(
        &mut self,
        archive: PathBuf,
        add_inputs: Vec<PathBuf>,
        delete_paths: Vec<String>,
        new_comment: Option<Option<String>>,
    ) -> bool {
        self.modify_archive_in_dir_async(
            archive,
            String::new(),
            add_inputs,
            delete_paths,
            new_comment,
        )
    }

    /// Like [`Self::modify_archive_async`], but packs added files/folders under
    /// `target_dir` inside the archive (empty = archive root).
    pub(crate) fn modify_archive_in_dir_async(
        &mut self,
        archive: PathBuf,
        target_dir: String,
        add_inputs: Vec<PathBuf>,
        delete_paths: Vec<String>,
        new_comment: Option<Option<String>>,
    ) -> bool {
        use crate::ui::i18n::{tr, Msg};
        let lang = self.config.language;
        let name = archive
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| archive.display().to_string());
        let pwd = if self.session_password.is_empty() {
            None
        } else {
            Some(self.session_password.clone())
        };
        let auto_try = self.vault_auto_try();
        let core_mode = self.config.default_core_mode;
        if self.enqueue(QueueOp::ModifyArchive {
            archive,
            target_dir,
            add_inputs,
            delete_paths,
            new_comment,
            password: pwd,
            use_vault: auto_try,
            core_mode,
        }) {
            self.status_message = tr(lang, Msg::QueuePar2Enqueued).replace("{name}", &name);
            self.status_is_error = false;
            true
        } else {
            false
        }
    }

    /// Rename/move multiple entries inside the open archive in one pass on a worker thread.
    /// `move_spec` is `Some((entry_paths, target_dir))` for move-to-folder, or `None` to apply
    /// explicit `(old, new)` `mappings`.
    pub(crate) fn rename_move_entries_async(
        &mut self,
        mappings: Vec<(String, String)>,
        move_spec: Option<(Vec<String>, String)>,
    ) {
        let Some(archive) = self.current_path.clone() else {
            return;
        };
        if self.busy {
            return;
        }
        if self.in_nested_archive() {
            self.status_message = crate::ui::i18n::tr(
                self.config.language,
                crate::ui::i18n::Msg::DropTargetReadOnly,
            )
            .to_string();
            self.status_is_error = true;
            return;
        }
        use crate::ui::i18n::{tr, Msg};
        let lang = self.config.language;
        self.busy = true;
        self.progress = None;
        self.status_is_error = false;
        self.busy_label =
            tr(lang, Msg::BusyRenameMove).replace("{name}", &archive.display().to_string());
        self.cancel_token = CancelToken::new();
        self.taskbar.set_state(TaskbarState::Indeterminate);
        let tx_prog = self.tx.clone();
        let cb: ProgressCallback = Arc::new(move |ev: ProgressEvent| {
            let _ = tx_prog.send(WorkerMsg::Progress(ev));
        });
        let tx = self.tx.clone();
        let cancel = self.cancel_token.clone();
        let pwd = if self.session_password.is_empty() {
            None
        } else {
            Some(self.session_password.clone())
        };
        let auto_try = self.vault_auto_try();
        let core_mode = self.config.default_core_mode;

        std::thread::spawn(move || {
            let opts = CompressOptions {
                core_mode,
                password: pwd.clone(),
                ..Default::default()
            };
            let result = if let Some((paths, target_dir)) = move_spec {
                HyperEngine::move_entries(
                    &archive,
                    &paths,
                    &target_dir,
                    &opts,
                    pwd.as_deref(),
                    auto_try,
                    &cancel,
                    Some(&cb),
                )
            } else {
                HyperEngine::rename_entries(
                    &archive,
                    &mappings,
                    &opts,
                    pwd.as_deref(),
                    auto_try,
                    &cancel,
                    Some(&cb),
                )
            };
            match result {
                Ok(()) => {
                    let msg = tr(lang, Msg::RenameMoveDone).to_string();
                    let _ = tx.send(WorkerMsg::ModifyDone {
                        archive,
                        message: msg,
                    });
                }
                Err(e) => {
                    let _ = tx.send(WorkerMsg::Error(e.to_string()));
                }
            }
        });
    }
}
