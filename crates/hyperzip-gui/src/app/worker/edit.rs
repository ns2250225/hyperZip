//! In-archive text/config editing: built-in modal editor and external editor watcher
//! with automatic write-back into the open archive (ZIP / 7z / TAR family).

use super::*;
use crate::ui::i18n::{tr, Msg};

/// Maximum file size opened in the built-in editor (mirrors the preview cap).
pub(crate) const MAX_EDIT_BYTES: usize = MAX_PREVIEW_BYTES;

/// Formats that can be modified in place by the editor / cross-archive copy.
pub(crate) fn format_supports_entry_edit(fmt: hyperzip_core::ArchiveFormat) -> bool {
    matches!(
        fmt,
        hyperzip_core::ArchiveFormat::Zip | hyperzip_core::ArchiveFormat::SevenZ
    ) || hyperzip_core::formats::tar_stream::is_tar_family(fmt)
}

/// Entries that are previewed / edited through a third-party application instead
/// of the built-in previewer or text editor: Office documents and CSV/TSV tables.
pub(crate) fn is_external_app_entry(path: &str) -> bool {
    let base = path.rsplit(['/', '\\']).next().unwrap_or(path);
    let ext = base
        .rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase())
        .unwrap_or_default();
    matches!(
        ext.as_str(),
        "docx"
            | "xlsx"
            | "pptx"
            | "doc"
            | "xls"
            | "ppt"
            | "docm"
            | "xlsm"
            | "pptm"
            | "odt"
            | "ods"
            | "odp"
            | "rtf"
            | "csv"
            | "tsv"
    )
}

impl HyperZipApp {
    /// Password to use for `archive` when it is not the active tab.
    pub(crate) fn password_for_archive(&self, archive: &Path) -> Option<String> {
        if self.current_path.as_deref() == Some(archive) && !self.session_password.is_empty() {
            return Some(self.session_password.clone());
        }
        self.tabs
            .iter()
            .find(|t| norm_tab_path(&t.path) == norm_tab_path(archive))
            .and_then(|t| {
                if t.session_password.is_empty() {
                    None
                } else {
                    Some(t.session_password.clone())
                }
            })
    }

    /// Begin loading an entry into the editor modal (double-click / context menu / preview).
    pub(crate) fn open_editor_for_entry(
        &mut self,
        ctx: &Context,
        entry_idx: usize,
        prefer_external: bool,
    ) {
        if self.busy {
            return;
        }
        if self.in_nested_archive() {
            self.status_message = tr(self.config.language, Msg::EditorReadOnlyArchive).to_string();
            self.status_is_error = true;
            return;
        }
        let Some(archive) = self.current_path.clone() else {
            return;
        };
        let Some(entry) = self.entries.get(entry_idx).cloned() else {
            return;
        };
        if entry.is_dir {
            return;
        }
        // Office documents / CSV tables are never parsed or edited in-process:
        // hand them to the associated third-party application on a temp copy.
        if is_external_app_entry(&entry.path) {
            self.open_entry_in_external_app(ctx, entry_idx);
            return;
        }
        let writable = !self.in_nested_archive()
            && self
                .archive_info
                .as_ref()
                .is_some_and(|info| format_supports_entry_edit(info.format));
        if !writable {
            self.status_message = tr(self.config.language, Msg::EditorReadOnlyArchive).to_string();
            self.status_is_error = true;
            return;
        }
        let seq = self.edit_seq.wrapping_add(1);
        self.edit_seq = seq;
        let pwd = self.password_for_archive(&archive);
        let encoding = self.encoding;
        let use_vault = self.vault_auto_try();
        let path = entry.path.clone();
        let archive_thread = archive.clone();
        let tx = self.tx.clone();
        let ctx_thread = ctx.clone();

        self.editor = Some(EditorState {
            archive: archive.clone(),
            entry_path: entry.path.clone(),
            text: String::new(),
            original_text: String::new(),
            read_only: false,
            truncated: false,
            loading: true,
            save_in_flight: false,
            error: None,
            external: None,
            prefer_external,
        });

        std::thread::spawn(move || {
            let result = HyperEngine::read_entry_bytes(
                &archive_thread,
                &entry,
                encoding,
                pwd.as_deref(),
                use_vault,
                MAX_EDIT_BYTES + 1,
            )
            .map_err(|e| e.to_string());
            let truncated = matches!(&result, Ok(b) if b.len() > MAX_EDIT_BYTES);
            let result = result.map(|mut b| {
                if b.len() > MAX_EDIT_BYTES {
                    b.truncate(MAX_EDIT_BYTES);
                }
                b
            });
            let _ = tx.send(WorkerMsg::EditLoaded {
                seq,
                entry_idx,
                archive: archive_thread,
                path,
                result,
                truncated,
                prefer_external,
            });
            ctx_thread.request_repaint();
        });
    }

    /// Handle the background read for the editor modal.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn handle_edit_loaded(
        &mut self,
        ctx: &Context,
        seq: u64,
        entry_idx: usize,
        archive: PathBuf,
        path: String,
        result: Result<Vec<u8>, String>,
        truncated: bool,
        prefer_external: bool,
    ) {
        if seq != self.edit_seq {
            return;
        }
        let Some(ed) = self.editor.as_mut() else {
            return;
        };
        if ed.archive != archive || ed.entry_path != path {
            return;
        }
        let lang = self.config.language;
        let bytes = match result {
            Ok(b) => b,
            Err(err) => {
                self.editor = None;
                self.status_message = err;
                self.status_is_error = true;
                return;
            }
        };
        let is_text = crate::ui::preview::is_likely_utf8_text(&bytes)
            || crate::ui::preview::looks_like_editable_text(&path);
        if !is_text {
            // Binary entry: fall back to the built-in preview modal (same as double-click).
            self.editor = None;
            let size = self.entries.get(entry_idx).map(|e| e.size).unwrap_or(0);
            self.preview_loading = false;
            self.preview_loading_started = None;
            self.preview_content = Some(build_preview(ctx, &path, &bytes, size));
            self.preview_entry_idx = Some(entry_idx);
            self.show_preview = true;
            self.status_message = tr(lang, Msg::EditorNotTextFile).to_string();
            self.status_is_error = false;
            return;
        }
        let text = crate::ui::preview::decode_best_effort_text(&bytes);
        if let Some(ed) = self.editor.as_mut() {
            ed.text = text.clone();
            ed.original_text = text;
            ed.truncated = truncated;
            ed.read_only = truncated;
            ed.loading = false;
            ed.error = None;
            ed.prefer_external = prefer_external;
        }
        if prefer_external && !truncated {
            self.start_external_editor_from_editor(ctx);
        }
    }

    /// Queue a byte replacement for one archive entry. Jobs run strictly one at a
    /// time via [`Self::pump_write_back_queue`], and only while no other archive
    /// operation is busy, so a background auto-save can never rewrite an archive
    /// while another modify/reload is touching it.
    pub(crate) fn enqueue_write_back(
        &mut self,
        archive: PathBuf,
        entry_path: String,
        bytes: Vec<u8>,
        origin: EditSaveOrigin,
        session_id: Option<u64>,
    ) {
        self.write_back_queue.push_back(WriteBackJob {
            archive,
            entry_path,
            bytes,
            origin,
            session_id,
        });
        self.pump_write_back_queue();
    }

    /// Start the next queued write-back if the app is idle.
    pub(crate) fn pump_write_back_queue(&mut self) {
        if self.write_back_active || self.busy {
            return;
        }
        let Some(job) = self.write_back_queue.pop_front() else {
            return;
        };
        let archive = job.archive.clone();
        let pwd = self.password_for_archive(&archive);
        let use_vault = self.vault_auto_try();
        let core_mode = self.config.default_core_mode;
        let format = hyperzip_core::ArchiveFormat::detect(&archive);
        let opts = CompressOptions {
            format,
            password: pwd.clone(),
            core_mode,
            ..Default::default()
        };
        self.write_back_active = true;
        let tx = self.tx.clone();
        std::thread::spawn(move || {
            let cancel = CancelToken::new();
            let bytes_written = job.bytes.len();
            let result = HyperEngine::replace_entry_bytes(
                &job.archive,
                &job.entry_path,
                &job.bytes,
                &opts,
                pwd.as_deref(),
                use_vault,
                &cancel,
                None,
            );
            match result {
                Ok(()) => {
                    let _ = tx.send(WorkerMsg::EntrySaveDone {
                        origin: job.origin,
                        archive: job.archive,
                        entry_path: job.entry_path,
                        session_id: job.session_id,
                        bytes_written,
                    });
                }
                Err(e) => {
                    let _ = tx.send(WorkerMsg::EntrySaveFailed {
                        origin: job.origin,
                        archive: job.archive,
                        entry_path: job.entry_path,
                        session_id: job.session_id,
                        error: e.to_string(),
                    });
                }
            }
        });
    }

    /// Save the built-in editor buffer and write it back into the archive.
    pub(crate) fn save_builtin_editor(&mut self) {
        let Some(ed) = self.editor.as_mut() else {
            return;
        };
        if ed.loading
            || ed.read_only
            || ed.save_in_flight
            || ed.external.is_some()
            || !ed.is_dirty()
        {
            return;
        }
        ed.save_in_flight = true;
        ed.error = None;
        let archive = ed.archive.clone();
        let entry_path = ed.entry_path.clone();
        let bytes = ed.text.as_bytes().to_vec();
        self.enqueue_write_back(archive, entry_path, bytes, EditSaveOrigin::Builtin, None);
    }

    /// Launch the external editor on a temp copy of the current editor buffer and
    /// start watching it; each detected save is written back automatically.
    pub(crate) fn start_external_editor_from_editor(&mut self, ctx: &Context) {
        let lang = self.config.language;
        let (loading, has_external, save_in_flight, truncated, _archive, entry_path, content) =
            match self.editor.as_ref() {
                Some(ed) => (
                    ed.loading,
                    ed.external.is_some(),
                    ed.save_in_flight,
                    ed.truncated,
                    ed.archive.clone(),
                    ed.entry_path.clone(),
                    ed.text.as_bytes().to_vec(),
                ),
                None => return,
            };
        if loading || has_external || save_in_flight {
            return;
        }
        if truncated {
            if let Some(ed) = self.editor.as_mut() {
                ed.error = Some(tr(lang, Msg::EditorReadOnlyTruncated).to_string());
            }
            return;
        }

        let session_id = self.next_edit_session.wrapping_add(1).max(1);
        self.next_edit_session = session_id;
        let base_name = entry_path
            .rsplit(['/', '\\'])
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or("entry.txt");
        let safe_name: String = base_name
            .chars()
            .map(|c| {
                if matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*')
                    || c.is_control()
                {
                    '_'
                } else {
                    c
                }
            })
            .collect();
        let stem = std::env::temp_dir()
            .join("HyperZip")
            .join("edit")
            .join(format!("{}-{}", std::process::id(), session_id));
        let tmp_path = stem.join(if safe_name.is_empty() {
            "entry.txt".to_string()
        } else {
            safe_name
        });
        if let Err(e) =
            std::fs::create_dir_all(&stem).and_then(|_| std::fs::write(&tmp_path, &content))
        {
            if let Some(ed) = self.editor.as_mut() {
                ed.error = Some(tr(lang, Msg::EditorLaunchFailed).replace("{err}", &e.to_string()));
            }
            return;
        }

        let launch_result = {
            let cmd = self.config.external_editor_command.trim();
            if cmd.is_empty() {
                hyperzip_win::shell_open::shell_open(&tmp_path).map_err(|e| e.to_string())
            } else {
                launch_editor_command(cmd, &tmp_path).map_err(|e| e.to_string())
            }
        };
        if let Err(err) = launch_result {
            let _ = std::fs::remove_dir_all(&stem);
            if let Some(ed) = self.editor.as_mut() {
                ed.error = Some(tr(lang, Msg::EditorLaunchFailed).replace("{err}", &err));
            }
            return;
        }

        let cancel = CancelToken::new();
        let tx = self.tx.clone();
        let watch_path = tmp_path.clone();
        let watch_cancel = cancel.clone();
        let watch_ctx = ctx.clone();
        let mut last = content;
        std::thread::spawn(move || loop {
            for _ in 0..4 {
                if watch_cancel.is_cancelled() {
                    return;
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            if watch_cancel.is_cancelled() {
                return;
            }
            if let Ok(bytes) = std::fs::read(&watch_path) {
                if bytes != last {
                    last = bytes.clone();
                    let _ = tx.send(WorkerMsg::ExternalEditChanged { session_id, bytes });
                    watch_ctx.request_repaint();
                }
            }
        });

        let hint =
            tr(lang, Msg::EditorExternalHint).replace("{path}", &tmp_path.display().to_string());
        if let Some(ed) = self.editor.as_mut() {
            // The external editor now owns the modified buffer; closing no longer prompts.
            ed.original_text = ed.text.clone();
            ed.error = None;
            ed.external = Some(ExternalEditorSession {
                session_id,
                temp_path: tmp_path,
                temp_dir: stem,
                cancel,
                status: hint,
                status_is_error: false,
                write_in_flight: false,
                pending_bytes: None,
            });
        }
    }

    /// Watcher (text editor or Office/CSV third-party app) observed a save → queue write-back.
    pub(crate) fn handle_external_edit_changed(&mut self, session_id: u64, bytes: Vec<u8>) {
        // 1) External editor session attached to the built-in editor modal.
        let editor_target = self.editor.as_ref().and_then(|ed| {
            ed.external
                .as_ref()
                .filter(|ext| ext.session_id == session_id)
                .map(|_| (ed.archive.clone(), ed.entry_path.clone()))
        });
        if let Some((archive, entry_path)) = editor_target {
            let Some(ext) = self.editor.as_mut().and_then(|ed| ed.external.as_mut()) else {
                return;
            };
            if ext.write_in_flight {
                ext.pending_bytes = Some(bytes);
                return;
            }
            ext.write_in_flight = true;
            self.enqueue_write_back(
                archive,
                entry_path,
                bytes,
                EditSaveOrigin::External,
                Some(session_id),
            );
            return;
        }
        // 2) Third-party app session for an Office / CSV entry.
        let Some(pos) = self
            .external_docs
            .iter()
            .position(|s| s.session_id == session_id)
        else {
            return;
        };
        if !self.external_docs[pos].writable {
            return;
        }
        if self.external_docs[pos].write_in_flight {
            self.external_docs[pos].pending_bytes = Some(bytes);
            return;
        }
        let archive = self.external_docs[pos].archive.clone();
        let entry_path = self.external_docs[pos].entry_path.clone();
        self.external_docs[pos].write_in_flight = true;
        self.external_docs[pos].flushing = Some(bytes.clone());
        self.enqueue_write_back(
            archive,
            entry_path,
            bytes,
            EditSaveOrigin::External,
            Some(session_id),
        );
    }

    pub(crate) fn handle_entry_save_done(
        &mut self,
        origin: EditSaveOrigin,
        archive: PathBuf,
        entry_path: String,
        session_id: Option<u64>,
        _bytes_written: usize,
    ) {
        let lang = self.config.language;
        self.write_back_active = false;
        match origin {
            EditSaveOrigin::Builtin => {
                if let Some(ed) = self.editor.as_mut() {
                    ed.save_in_flight = false;
                    ed.original_text = ed.text.clone();
                }
                // Built-in save completes the edit session: close and reload to show the new entry.
                self.close_editor_now();
                self.status_message = tr(lang, Msg::EditorSaved).replace("{path}", &entry_path);
                self.status_is_error = false;
                self.select_after_reload = Some(entry_path);
                let return_dir = self.current_dir.clone();
                self.open_archive_restoring(archive, Some(return_dir));
            }
            EditSaveOrigin::External => {
                let time = chrono::Local::now().format("%H:%M:%S").to_string();
                let mut next_pending: Option<(u64, Vec<u8>)> = None;
                // 1) Editor modal's external session.
                let mut matched_editor = false;
                if let Some(ed) = self.editor.as_mut() {
                    if let Some(ext) = ed.external.as_mut() {
                        if session_id.is_none() || ext.session_id == session_id.unwrap_or(0) {
                            matched_editor = true;
                            ext.write_in_flight = false;
                            ext.status =
                                tr(lang, Msg::EditorExternalSaved).replace("{time}", &time);
                            ext.status_is_error = false;
                            if let Some(bytes) = ext.pending_bytes.take() {
                                next_pending = Some((ext.session_id, bytes));
                            }
                        }
                    }
                }
                // 2) Third-party app session (Office / CSV) — or a detached final
                //    write-back whose session was already stopped.
                if !matched_editor {
                    if let Some(sid) = session_id {
                        if let Some(sess) =
                            self.external_docs.iter_mut().find(|s| s.session_id == sid)
                        {
                            sess.write_in_flight = false;
                            if let Some(b) = sess.flushing.take() {
                                sess.last_forwarded = Some(b);
                            }
                            if let Some(bytes) = sess.pending_bytes.take() {
                                next_pending = Some((sid, bytes));
                            }
                        }
                    }
                }
                let is_current = self.current_path.as_deref() == Some(archive.as_path());
                self.status_message = tr(lang, Msg::EditorSaved).replace("{path}", &entry_path);
                self.status_is_error = false;
                // Refresh the archive listing first: this marks the app busy synchronously,
                // so any follow-up write-back queued below waits until the reload finishes
                // (never touching the archive while it is being read).
                if is_current && !self.busy {
                    self.select_after_reload = Some(entry_path);
                    let return_dir = self.current_dir.clone();
                    self.open_archive_restoring(archive, Some(return_dir));
                }
                if let Some((sid, bytes)) = next_pending {
                    self.handle_external_edit_changed(sid, bytes);
                }
            }
        }
    }

    pub(crate) fn handle_entry_save_failed(
        &mut self,
        origin: EditSaveOrigin,
        _archive: PathBuf,
        _entry_path: String,
        session_id: Option<u64>,
        error: String,
    ) {
        let lang = self.config.language;
        self.write_back_active = false;
        match origin {
            EditSaveOrigin::Builtin => {
                if let Some(ed) = self.editor.as_mut() {
                    ed.save_in_flight = false;
                    ed.error = Some(tr(lang, Msg::EditorSaveFailed).replace("{err}", &error));
                }
            }
            EditSaveOrigin::External => {
                let mut next_pending = None;
                let mut matched_editor = false;
                if let Some(ed) = self.editor.as_mut() {
                    if let Some(ext) = ed.external.as_mut() {
                        if session_id.is_none() || ext.session_id == session_id.unwrap_or(0) {
                            matched_editor = true;
                            ext.write_in_flight = false;
                            if let Some(bytes) = ext.pending_bytes.take() {
                                next_pending = Some((ext.session_id, bytes));
                            }
                            ext.status = tr(lang, Msg::EditorSaveFailed).replace("{err}", &error);
                            ext.status_is_error = true;
                        }
                    }
                }
                if !matched_editor {
                    if let Some(sid) = session_id {
                        if let Some(sess) =
                            self.external_docs.iter_mut().find(|s| s.session_id == sid)
                        {
                            sess.write_in_flight = false;
                            sess.flushing = None;
                            if let Some(bytes) = sess.pending_bytes.take() {
                                next_pending = Some((sid, bytes));
                            }
                        }
                    }
                }
                self.status_message = tr(lang, Msg::EditorSaveFailed).replace("{err}", &error);
                self.status_is_error = true;
                if let Some((sid, bytes)) = next_pending {
                    self.handle_external_edit_changed(sid, bytes);
                }
            }
        }
    }

    /// Request closing the editor modal (prompts when there are unsaved built-in changes).
    pub(crate) fn request_close_editor(&mut self) {
        let dirty = self.editor.as_ref().is_some_and(|ed| ed.is_dirty());
        if !dirty {
            self.close_editor_now();
            return;
        }
        let lang = self.config.language;
        self.confirm_modal = Some(ConfirmState {
            title: tr(lang, Msg::EditorDirtyTitle).to_string(),
            message: tr(lang, Msg::EditorDirtyBody).to_string(),
            action: ConfirmAction::DiscardEditorChanges,
        });
    }

    /// Close the editor modal immediately, cancelling any external watcher and cleaning temp files.
    pub(crate) fn close_editor_now(&mut self) {
        if let Some(mut ed) = self.editor.take() {
            if let Some(ext) = ed.external.take() {
                ext.cancel.cancel();
                let _ = std::fs::remove_dir_all(&ext.temp_dir);
            }
            let _ = &mut ed;
        }
    }
}

/// Split an external editor command line into argv, honoring double quotes.
fn split_command_line(cmd: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    for c in cmd.chars() {
        match c {
            '"' => quoted = !quoted,
            c if c.is_whitespace() && !quoted => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            c => cur.push(c),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// Launch a user-configured external editor command; `{file}` is substituted when present,
/// otherwise the temp file path is appended as the final argument.
pub(crate) fn launch_editor_command(cmd: &str, file: &Path) -> std::io::Result<()> {
    let parts = split_command_line(cmd);
    let Some(program) = parts.first() else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "empty editor command",
        ));
    };
    let file_str = file.to_string_lossy();
    let mut replaced = false;
    let args: Vec<String> = parts[1..]
        .iter()
        .map(|a| {
            if a.contains("{file}") {
                replaced = true;
                a.replace("{file}", &file_str)
            } else {
                a.clone()
            }
        })
        .collect();
    let mut command = std::process::Command::new(program);
    command.args(&args);
    if !replaced {
        command.arg(file);
    }
    command.spawn().map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::split_command_line;

    #[test]
    fn command_line_split_handles_quotes() {
        assert_eq!(
            split_command_line(r#""C:\Program Files\Code\code.exe" --wait {file}"#),
            vec![
                r"C:\Program Files\Code\code.exe".to_string(),
                "--wait".to_string(),
                "{file}".to_string()
            ]
        );
        assert_eq!(
            split_command_line("notepad.exe"),
            vec!["notepad.exe".to_string()]
        );
    }
}
