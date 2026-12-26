use super::*;

impl HyperZipApp {
    /// Compute one digest of the currently open archive for the minimal
    /// quick-hash dialog (algorithm picked in the dialog).
    pub(crate) fn run_quick_hash(&mut self) {
        let Some(path) = self.current_path.clone() else {
            return;
        };
        self.qh_running = true;
        self.qh_result = None;
        self.qh_error = None;
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| path.display().to_string());
        let algo = self.qh_algo;
        if self.enqueue(QueueOp::QuickHash { path, algo }) {
            self.status_message = crate::ui::i18n::tr(
                self.config.language,
                crate::ui::i18n::Msg::QueuePar2Enqueued,
            )
            .replace("{name}", &name);
            self.status_is_error = false;
        }
    }

    pub(crate) fn run_hash_files(&mut self, targets: Vec<PathBuf>) {
        if targets.is_empty() {
            return;
        }
        self.hash_results.clear();
        let name = if targets.len() == 1 {
            targets[0]
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| targets[0].display().to_string())
        } else {
            crate::ui::i18n::tr(self.config.language, crate::ui::i18n::Msg::QueueHashFiles)
                .replace("{count}", &targets.len().to_string())
        };
        if self.enqueue(QueueOp::HashFiles { targets }) {
            self.status_message = crate::ui::i18n::tr(
                self.config.language,
                crate::ui::i18n::Msg::QueuePar2Enqueued,
            )
            .replace("{name}", &name);
            self.status_is_error = false;
        }
    }

    /// Start a streaming in-archive content search. Walks the currently loaded entries, reads each
    /// candidate text entry in a bounded chunk (no full extraction), and streams matches back.
    pub(crate) fn run_content_search(&mut self, query: String) {
        let Some(archive_path) = self.active_archive_path() else {
            self.status_message = crate::ui::i18n::tr(
                self.config.language,
                crate::ui::i18n::Msg::NeedArchiveForSearch,
            )
            .to_string();
            self.status_is_error = true;
            return;
        };
        if query.trim().is_empty() {
            // Empty keyword: focus the search box and show an inline hint instead of a red error.
            self.search_focus_requested = true;
            self.content_search_hint_at = Some(Instant::now());
            self.status_is_error = false;
            return;
        }

        // Snapshot the candidate entries (index + path) to scan off the UI thread.
        let candidates: Vec<(usize, ArchiveEntry)> = self
            .entries
            .iter()
            .enumerate()
            .filter(|(_, e)| hyperzip_core::content_search::is_text_candidate(e))
            .map(|(i, e)| (i, e.clone()))
            .collect();

        self.content_search_active = true;
        self.content_search_hits.clear();
        self.content_search_done = false;
        self.content_search_scanned = 0;
        self.content_search_total = candidates.len();
        self.content_query = query.clone();
        self.busy = true;
        self.busy_label = crate::ui::i18n::tr(
            self.config.language,
            crate::ui::i18n::Msg::BusyContentSearch,
        )
        .replace("{query}", &query);
        self.cancel_token = CancelToken::new();
        self.taskbar.set_state(TaskbarState::Normal);

        let tx = self.tx.clone();
        let cancel = self.cancel_token.clone();
        let enc = self.encoding;
        let pwd = if self.session_password.is_empty() {
            None
        } else {
            Some(self.session_password.clone())
        };
        let use_vault = self.vault_auto_try();
        let case_sensitive = self.filter_case_sensitive;

        std::thread::spawn(move || {
            let total_candidates = candidates.len();
            for (scanned_idx, (idx, entry)) in candidates.into_iter().enumerate() {
                if cancel.is_cancelled() {
                    break;
                }
                let scanned = scanned_idx + 1;

                let bytes = match HyperEngine::read_entry_bytes(
                    &archive_path,
                    &entry,
                    enc,
                    pwd.as_deref(),
                    use_vault,
                    hyperzip_core::content_search::CONTENT_SEARCH_MAX_BYTES,
                ) {
                    Ok(b) => b,
                    Err(_) => {
                        // Skip unreadable/encrypted entries quietly.
                        let _ = tx.send(WorkerMsg::ContentSearchProgress {
                            scanned,
                            total: total_candidates,
                        });
                        continue;
                    }
                };

                if let Some((line, snippet)) =
                    hyperzip_core::content_search::search_text_bytes(&bytes, &query, case_sensitive)
                {
                    let hit = ContentHit {
                        entry_index: idx,
                        path: entry.path.clone(),
                        snippet,
                        line,
                    };
                    let _ = tx.send(WorkerMsg::ContentSearchHit(hit));
                }

                let _ = tx.send(WorkerMsg::ContentSearchProgress {
                    scanned,
                    total: total_candidates,
                });
            }
            let _ = tx.send(WorkerMsg::ContentSearchDone);
        });
    }

    /// Abort an in-progress content search.
    pub(crate) fn cancel_content_search(&mut self) {
        self.cancel_token.cancel();
    }
}
