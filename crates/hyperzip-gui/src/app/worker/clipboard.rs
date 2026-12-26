use super::*;

impl HyperZipApp {
    pub(crate) fn copy_selected_to_clipboard(&mut self) {
        let Some(archive) = self.active_archive_path() else {
            return;
        };
        if self.selected_indices.is_empty() {
            return;
        }
        let selected_prefixes: Vec<String> = self
            .selected_indices
            .iter()
            .filter_map(|&idx| self.entries.get(idx))
            .filter(|e| e.is_dir)
            .map(|e| {
                let p = e.path.trim_end_matches('/');
                format!("{p}/")
            })
            .collect();
        let selected_paths: Vec<String> = self
            .entries
            .iter()
            .enumerate()
            .filter(|(idx, e)| {
                !e.is_dir
                    && (self.selected_indices.contains(idx)
                        || selected_prefixes.iter().any(|p| e.path.starts_with(p)))
            })
            .map(|(_, e)| e.path.clone())
            .collect();
        if selected_paths.is_empty() {
            self.status_message =
                crate::ui::i18n::tr(self.config.language, crate::ui::i18n::Msg::CopyNoFiles)
                    .to_string();
            self.status_is_error = true;
            return;
        }

        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dest = std::env::temp_dir()
            .join("HyperZip")
            .join("clipboard")
            .join(format!("{}-{}", std::process::id(), stamp));
        if let Err(e) = std::fs::create_dir_all(&dest) {
            self.status_message = crate::ui::i18n::tr(
                self.config.language,
                crate::ui::i18n::Msg::ClipboardTempDirFailed,
            )
            .replace("{err}", &e.to_string());
            self.status_is_error = true;
            return;
        }

        let opts = ExtractOptions {
            smart_extract: false,
            overwrite: true,
            overwrite_policy: OverwritePolicy::Overwrite,
            password: if self.session_password.is_empty() {
                None
            } else {
                Some(self.session_password.clone())
            },
            use_password_vault: self.vault_auto_try(),
            encoding: self.encoding,
            fault_policy: FaultPolicy::SkipCorrupt,
            security: self.config.security.clone(),
            selected_entries: selected_paths,
            threads: None,
            core_mode: self.config.default_core_mode,
            msi_features: None,
            msi_patch: None,
            msi_transforms: Vec::new(),
            msi_base: None,
        };

        self.busy = true;
        self.busy_label = crate::ui::i18n::tr(
            self.config.language,
            crate::ui::i18n::Msg::BusyClipboardPrepare,
        )
        .to_string();
        self.cancel_token = CancelToken::new();
        self.taskbar.set_state(TaskbarState::Indeterminate);
        let tx = self.tx.clone();
        let cancel = self.cancel_token.clone();
        let lang = self.config.language;
        std::thread::spawn(move || {
            if let Err(e) = HyperEngine::extract(&archive, &dest, &opts, &cancel, None) {
                let _ = tx.send(WorkerMsg::ClipboardCopyFailed(e.to_string()));
                return;
            }
            // Keep the extracted directory hierarchy intact: put the top-level children
            // of the fresh temp directory on the clipboard so both Explorer and another
            // HyperZip window receive folders/files with their structure preserved.
            let mut top_items: Vec<PathBuf> = Vec::new();
            if let Ok(rd) = std::fs::read_dir(&dest) {
                for entry in rd.flatten() {
                    top_items.push(entry.path());
                }
            }
            top_items.sort();
            if top_items.is_empty() {
                let _ = tx.send(WorkerMsg::ClipboardCopyFailed(
                    crate::ui::i18n::tr(lang, crate::ui::i18n::Msg::ClipboardNoOutput).to_string(),
                ));
                return;
            }
            let mut file_count = 0usize;
            let mut stack: Vec<PathBuf> = Vec::new();
            for item in &top_items {
                if item.is_dir() {
                    stack.push(item.clone());
                } else {
                    file_count += 1;
                }
            }
            while let Some(dir) = stack.pop() {
                let Ok(rd) = std::fs::read_dir(&dir) else {
                    continue;
                };
                for entry in rd.flatten() {
                    let p = entry.path();
                    if p.is_dir() {
                        stack.push(p);
                    } else {
                        file_count += 1;
                    }
                }
            }
            if file_count == 0 {
                file_count = top_items.len();
            }
            match hyperzip_win::clipboard::set_clipboard_files(&top_items) {
                Ok(()) => {
                    let _ = tx.send(WorkerMsg::ClipboardCopyDone(file_count));
                }
                Err(e) => {
                    let _ = tx.send(WorkerMsg::ClipboardCopyFailed(
                        crate::ui::i18n::tr(lang, crate::ui::i18n::Msg::ClipboardWriteFailed)
                            .replace("{err}", &e.to_string()),
                    ));
                }
            }
        });
    }

    /// Append filesystem paths to the Compress dialog input list (deduplicated) and
    /// initialize a sensible output path when none is set yet.
    pub(crate) fn append_compress_inputs(&mut self, paths: Vec<PathBuf>) -> usize {
        let mut added = 0usize;
        for p in paths {
            if p.as_os_str().is_empty() || !p.exists() {
                continue;
            }
            if !self.comp_inputs.contains(&p) {
                self.comp_inputs.push(p);
                added += 1;
            }
        }
        if self.comp_output.trim().is_empty() {
            if let Some(first) = self.comp_inputs.first() {
                self.comp_output = compute_unique_archive_path(first, "zip")
                    .to_string_lossy()
                    .into_owned();
            }
        }
        added
    }

    fn read_clipboard_text_paths() -> Vec<PathBuf> {
        let Ok(mut board) = arboard::Clipboard::new() else {
            return Vec::new();
        };
        let Ok(text) = board.get_text() else {
            return Vec::new();
        };
        text.lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(|line| PathBuf::from(line.trim_matches('"')))
            .filter(|p| p.exists())
            .collect()
    }

    /// Pack clipboard paths into the currently open writable archive (under the
    /// currently browsed archive folder). Returns `true` when the request was consumed.
    fn paste_paths_into_current_archive(&mut self, paths: &[PathBuf]) -> bool {
        let lang = self.config.language;
        if self.busy {
            self.status_message =
                crate::ui::i18n::tr(lang, crate::ui::i18n::Msg::DropTargetBusy).to_string();
            self.status_is_error = true;
            return true;
        }
        if self.in_nested_archive() {
            self.status_message =
                crate::ui::i18n::tr(lang, crate::ui::i18n::Msg::DropTargetReadOnly).to_string();
            self.status_is_error = true;
            return true;
        }
        let Some(info) = self.archive_info.as_ref() else {
            self.status_message =
                crate::ui::i18n::tr(lang, crate::ui::i18n::Msg::DropTargetBusy).to_string();
            self.status_is_error = true;
            return true;
        };
        if info.format.is_readonly_container() {
            self.pending_readonly_drop = Some(paths.to_vec());
            return true;
        }
        if !format_supports_entry_edit(info.format) {
            self.status_message =
                crate::ui::i18n::tr(lang, crate::ui::i18n::Msg::DropTargetReadOnly).to_string();
            self.status_is_error = true;
            return true;
        }
        let Some(archive) = self.current_path.clone() else {
            return false;
        };
        let target_dir = self.current_dir.clone();
        let count = paths.len();
        if self.modify_archive_in_dir_async(archive, target_dir, paths.to_vec(), Vec::new(), None) {
            self.status_message =
                crate::ui::i18n::tr(lang, crate::ui::i18n::Msg::ClipboardAddingToArchive)
                    .replace("{count}", &count.to_string());
            self.status_is_error = false;
        }
        true
    }

    pub(crate) fn paste_clipboard_files(&mut self) {
        let mut paths = match hyperzip_win::clipboard::read_clipboard_files() {
            Ok(paths) => paths,
            Err(e) => {
                self.status_message = crate::ui::i18n::tr(
                    self.config.language,
                    crate::ui::i18n::Msg::ClipboardReadFailed,
                )
                .replace("{err}", &e.to_string());
                self.status_is_error = true;
                return;
            }
        };
        if paths.is_empty() {
            paths = Self::read_clipboard_text_paths();
        }
        paths.retain(|p| p.exists());
        if paths.is_empty() {
            self.status_message =
                crate::ui::i18n::tr(self.config.language, crate::ui::i18n::Msg::ClipboardNoPaste)
                    .to_string();
            self.status_is_error = false;
            return;
        }

        // Archive open and no dialog: paste = copy/pack files into the archive.
        if self.dialog == ActiveDialog::None
            && self.current_path.is_some()
            && self.paste_paths_into_current_archive(&paths)
        {
            return;
        }

        let added = self.append_compress_inputs(paths);
        self.dialog = ActiveDialog::Compress;
        self.status_message = crate::ui::i18n::tr(
            self.config.language,
            crate::ui::i18n::Msg::ClipboardPastedCount,
        )
        .replace("{count}", &added.to_string());
        self.status_is_error = false;
    }
}
