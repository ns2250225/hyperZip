use super::*;

impl HyperZipApp {
    /// Recipient-side high-risk confirmation for the currently open archive/SFX:
    /// packages containing executables, scripts, shortcuts, double extensions or
    /// RTLO names require an explicit Yes before extraction. Clean packages
    /// (documents/images/media only) extract without any extra prompt.
    pub(crate) fn confirm_high_risk_extract(&self) -> bool {
        let Some(comp) = self.archive_composition.as_ref() else {
            return true;
        };
        if !comp.has_high_risk() || self.config.security.silent_risk_confirm {
            return true;
        }
        let lang = self.config.language;
        let body = tr(lang, Msg::SfxRiskConfirmBody)
            .replace("{detail}", &comp.summary_for_lang(lang.code()));
        matches!(
            rfd::MessageDialog::new()
                .set_title(tr(lang, Msg::SfxRiskConfirmTitle))
                .set_description(&body)
                .set_buttons(rfd::MessageButtons::YesNo)
                .show(),
            rfd::MessageDialogResult::Yes
        )
    }

    pub(super) fn extract_interactive(&mut self, smart_extract: bool) {
        let Some(dir) = rfd::FileDialog::new().pick_folder() else {
            return;
        };
        let only_selected = !self.selected_indices.is_empty();
        let mut target_dir = dir.clone();
        let mut proceed = true;
        if !smart_extract && !only_selected {
            if let Some(arc) = self.active_archive_path() {
                let summary = hyperzip_core::formats::summarize_archive_root(&self.entries);
                let on_desktop = is_desktop_dir(&dir);
                let lang = self.config.language;
                if summary.top_level_count > 1 || on_desktop {
                    let stem = hyperzip_core::formats::smart_archive_stem(&arc);
                    let desktop_note = if on_desktop {
                        tr(lang, Msg::DesktopNoteInline)
                    } else {
                        ""
                    };
                    let desc = tr(lang, Msg::SmartExtractPrompt)
                        .replace("{total}", &summary.top_level_count.to_string())
                        .replace("{files}", &summary.total_files.to_string())
                        .replace("{dirs}", &summary.total_dirs.to_string())
                        .replace("{note}", desktop_note)
                        .replace("{folder}", &stem);
                    match rfd::MessageDialog::new()
                        .set_title(tr(lang, Msg::SmartExtractTitle))
                        .set_description(&desc)
                        .set_buttons(rfd::MessageButtons::YesNoCancel)
                        .show()
                    {
                        rfd::MessageDialogResult::Yes => {
                            target_dir = dir.join(stem);
                        }
                        rfd::MessageDialogResult::No => {}
                        _ => {
                            proceed = false;
                        }
                    }
                }
            }
        }
        if proceed {
            self.run_extract(target_dir, smart_extract, only_selected);
        }
    }

    /// Selected entry paths with every descendant of selected folders expanded.
    pub(super) fn selected_entries_expanded(&self) -> Vec<String> {
        let selected_prefixes: Vec<String> = self
            .selected_indices
            .iter()
            .filter_map(|&idx| self.entries.get(idx))
            .filter(|e| e.is_dir)
            .map(|e| format!("{}/", e.path.trim_end_matches('/')))
            .collect();
        self.entries
            .iter()
            .enumerate()
            .filter(|(idx, e)| {
                self.selected_indices.contains(idx)
                    || selected_prefixes.iter().any(|p| e.path.starts_with(p))
            })
            .map(|(_, e)| e.path.clone())
            .collect()
    }

    pub(super) fn extract_selected_interactive(&mut self) {
        if self.busy {
            return;
        }
        let Some(archive_path) = self.active_archive_path() else {
            return;
        };
        let selected = self.selected_entries_expanded();
        if selected.is_empty() {
            self.status_message = tr(self.config.language, Msg::NoExtractableEntries).to_string();
            self.status_is_error = true;
            return;
        }
        let Some(dest) = rfd::FileDialog::new().pick_folder() else {
            return;
        };
        let smart = self.config.smart_extract_enabled;
        self.run_extract_for(archive_path, dest, smart, selected);
    }

    /// Add dropped/pasted filesystem paths into the current archive under the
    /// folder currently being browsed (pack-in / 压入).
    pub(super) fn add_paths_to_current_archive(&mut self, paths: Vec<PathBuf>) {
        let target_dir = self.current_dir.clone();
        self.add_paths_to_current_archive_in_dir(paths, target_dir);
    }

    pub(super) fn add_paths_to_current_archive_in_dir(
        &mut self,
        paths: Vec<PathBuf>,
        target_dir: String,
    ) {
        if paths.is_empty() {
            return;
        }
        if self.in_nested_archive() {
            self.status_message = tr(self.config.language, Msg::DropTargetReadOnly).to_string();
            self.status_is_error = true;
            return;
        }
        let Some(arc) = self.current_path.clone() else {
            return;
        };
        self.modify_archive_in_dir_async(arc, target_dir, paths, Vec::new(), None);
    }

    pub(super) fn add_files_interactive(&mut self) {
        if let Some(files) = rfd::FileDialog::new().pick_files() {
            self.add_paths_to_current_archive(files);
        }
    }

    pub(super) fn add_folder_interactive(&mut self) {
        if let Some(dir) = rfd::FileDialog::new().pick_folder() {
            self.add_paths_to_current_archive(vec![dir]);
        }
    }

    /// Native multi-select archive picker used by the toolbar and Ctrl+O.
    pub(super) fn pick_and_open_archives(&mut self) {
        let lang = self.config.language;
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

    pub(super) fn open_rename_selected_prompt(&mut self) {
        if self.busy || self.selected_indices.len() != 1 {
            return;
        }
        let Some(old_path) = self
            .selected_indices
            .iter()
            .next()
            .and_then(|&i| self.entries.get(i))
            .map(|e| e.path.clone())
        else {
            return;
        };
        let lang = self.config.language;
        self.prompt_modal = Some(PromptState {
            title: tr(lang, Msg::RenameEntryTitle).to_string(),
            label: tr(lang, Msg::RenameEntryLabel).to_string(),
            value: old_path.clone(),
            action: PromptAction::RenameEntry(old_path),
        });
    }

    pub(super) fn open_move_selected_prompt(&mut self) {
        if self.busy || self.selected_indices.is_empty() {
            return;
        }
        let mut paths: Vec<String> = self
            .selected_indices
            .iter()
            .filter_map(|&i| self.entries.get(i))
            .map(|e| e.path.trim_end_matches('/').to_string())
            .collect();
        paths.sort();
        paths.dedup();
        // Drop child paths already covered by a selected ancestor directory.
        let mut roots: Vec<String> = Vec::with_capacity(paths.len());
        for p in paths {
            let covered = roots
                .iter()
                .any(|r| p.starts_with(r.as_str()) && p.as_bytes().get(r.len()) == Some(&b'/'));
            if !covered {
                roots.push(p);
            }
        }
        if roots.is_empty() {
            return;
        }
        let lang = self.config.language;
        self.prompt_modal = Some(PromptState {
            title: tr(lang, Msg::MoveEntriesTitle).to_string(),
            label: tr(lang, Msg::MoveEntriesLabel).to_string(),
            value: String::new(),
            action: PromptAction::MoveEntries(roots),
        });
    }

    pub(super) fn delete_selected_entries(&mut self) {
        if self.busy {
            return;
        }
        if self.in_nested_archive() {
            self.status_message = tr(self.config.language, Msg::DropTargetReadOnly).to_string();
            self.status_is_error = true;
            return;
        }
        if self.current_path.is_none() {
            return;
        }
        let to_del = self.selected_entries_expanded();
        if to_del.is_empty() {
            return;
        }
        // 与标准版一致：删除前先弹确认框（数量 + 明确提示不可撤销）。
        let lang = self.config.language;
        self.confirm_modal = Some(ConfirmState {
            title: tr(lang, Msg::DeleteEntriesConfirmTitle).to_string(),
            message: tr(lang, Msg::DeleteEntriesConfirmBody)
                .replace("{count}", &to_del.len().to_string()),
            action: ConfirmAction::DeleteEntries(to_del),
        });
    }

    pub(super) fn queue_extract_interactive(&mut self) {
        if !self.confirm_high_risk_extract() {
            return;
        }
        let active_archive = self.active_archive_path();
        let archive = if let Some(p) = active_archive.clone() {
            p
        } else {
            let Some(p) = rfd::FileDialog::new()
                .add_filter(
                    tr(self.config.language, Msg::CategoryArchivesImages),
                    hyperzip_core::types::ArchiveFormat::open_dialog_extensions(),
                )
                .pick_file()
            else {
                return;
            };
            p
        };
        let Some(dest) = rfd::FileDialog::new().pick_folder() else {
            return;
        };
        let selected_entries: Vec<String> = if active_archive.as_ref() == Some(&archive) {
            self.selected_indices
                .iter()
                .filter_map(|&idx| self.entries.get(idx).map(|e| e.path.clone()))
                .collect()
        } else {
            Vec::new()
        };
        let smart = self.config.smart_extract_enabled;
        // Nested levels live in a cached temp file owned by this navigation session;
        // run the extraction right away instead of handing that temp path to the queue.
        if self.in_nested_archive() {
            self.run_extract_for(archive, dest, smart, selected_entries);
            return;
        }
        let mut opts =
            self.extract_options_for(smart, selected_entries, self.conflict_policy(), false);
        // Ask-before-overwrite must be resolved *before* the task enters the queue.
        if matches!(
            self.config.extract_conflict_policy,
            hyperzip_core::config::ExtractConflictPolicy::Ask
        ) {
            if let Some((count, conflicts)) =
                self.scan_extract_conflicts(&archive, &dest, smart, &opts.selected_entries)
            {
                if count > 0 {
                    self.conflict_remember = false;
                    self.pending_conflict = Some(PendingExtractConflict {
                        archive_path: archive,
                        dest,
                        smart,
                        selected_entries: opts.selected_entries.clone(),
                        count,
                        conflicts,
                        to_queue: true,
                        extract_opts: Some(opts),
                    });
                    self.dialog = ActiveDialog::ExtractConflict;
                    return;
                }
                opts.overwrite_policy = OverwritePolicy::Overwrite;
            }
        }
        let name = archive
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| archive.display().to_string());
        self.enqueue(QueueOp::Extract {
            archive_path: archive,
            dest,
            opts,
            delete_after_extract: self.config.delete_archive_after_extract,
        });
        self.queue_panel_open = true;
        self.status_message =
            tr(self.config.language, Msg::EnqueueExtractDone).replace("{name}", &name);
        self.status_is_error = false;
    }
}
