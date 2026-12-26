//! Third-party application round-trip for Office documents and CSV tables.
//!
//! Office (`.docx` / `.xlsx` / `.pptx`, plus legacy Office / ODF formats) and
//! CSV/TSV entries are never parsed in-process. Instead the entry is streamed to
//! a private temporary copy (no manual extraction needed), opened with the
//! system-associated application (or the configured external command), and the
//! temp copy is watched. Whenever the application saves the file, the new bytes
//! are recompressed back into the archive automatically.

use super::*;
use crate::ui::i18n::{tr, Msg};
use std::time::Duration;

/// Maximum entry size handed to a third-party application.
pub(crate) const MAX_EXTERNAL_APP_BYTES: u64 = 256 * 1024 * 1024;

impl HyperZipApp {
    /// Preview / edit one Office or CSV entry through its associated third-party
    /// application. The entry is extracted to a private temp copy, the app is
    /// launched on it, and every save is written back into the archive.
    pub(crate) fn open_entry_in_external_app(&mut self, ctx: &Context, entry_idx: usize) {
        let lang = self.config.language;
        if self.busy {
            return;
        }
        if self.in_nested_archive() {
            self.status_message = tr(lang, Msg::EditorReadOnlyArchive).to_string();
            self.status_is_error = true;
            return;
        }
        let Some(archive) = self.current_path.clone() else {
            return;
        };
        let Some(entry) = self.entries.get(entry_idx).cloned() else {
            return;
        };
        if entry.is_dir || !is_external_app_entry(&entry.path) {
            return;
        }

        // Already opened for this entry: just bring the existing temp copy back
        // to the front in the associated application instead of extracting twice.
        if let Some((launched, temp_path)) = self
            .external_docs
            .iter()
            .find(|s| s.archive == archive && s.entry_path == entry.path)
            .map(|s| (s.launched, s.temp_path.clone()))
        {
            if launched {
                let cmd = self.config.external_editor_command.trim().to_string();
                if let Err(e) = launch_external_app(&cmd, &temp_path) {
                    self.status_message =
                        tr(lang, Msg::ExternalDocOpenFailed).replace("{err}", &e.to_string());
                    self.status_is_error = true;
                }
            } else {
                self.status_message =
                    tr(lang, Msg::ExternalDocPreparing).replace("{name}", short_name(&entry.path));
                self.status_is_error = false;
            }
            return;
        }

        if entry.size > MAX_EXTERNAL_APP_BYTES {
            self.status_message = tr(lang, Msg::ExternalDocTooLarge).replace("{limit}", "256 MiB");
            self.status_is_error = true;
            return;
        }

        let writable = !self.in_nested_archive()
            && self
                .archive_info
                .as_ref()
                .is_some_and(|info| format_supports_entry_edit(info.format));
        let session_id = self.next_edit_session.wrapping_add(1).max(1);
        self.next_edit_session = session_id;
        let stem = std::env::temp_dir()
            .join("HyperZip")
            .join("external")
            .join(format!("{}-{}", std::process::id(), session_id));
        let safe_name = safe_temp_file_name(&entry.path);
        let tmp_path = stem.join(&safe_name);
        let cancel = CancelToken::new();
        let tx = self.tx.clone();
        let ctx_thread = ctx.clone();
        let pwd = self.password_for_archive(&archive);
        let encoding = self.encoding;
        let use_vault = self.vault_auto_try();
        let cmd = self.config.external_editor_command.trim().to_string();

        self.external_docs.push(ExternalDocSession {
            session_id,
            archive: archive.clone(),
            entry_path: entry.path.clone(),
            temp_path: tmp_path.clone(),
            temp_dir: stem.clone(),
            cancel: cancel.clone(),
            launched: false,
            writable,
            write_in_flight: false,
            pending_bytes: None,
            flushing: None,
            last_forwarded: None,
            initial_hash: 0,
        });
        self.status_message =
            tr(lang, Msg::ExternalDocPreparing).replace("{name}", short_name(&entry.path));
        self.status_is_error = false;

        let entry_thread = entry.clone();
        std::thread::spawn(move || {
            // Extract the entry and create the private temp copy.
            let prepared = (|| -> Result<Vec<u8>, String> {
                let bytes = HyperEngine::read_entry_bytes(
                    &archive,
                    &entry_thread,
                    encoding,
                    pwd.as_deref(),
                    use_vault,
                    MAX_EXTERNAL_APP_BYTES as usize,
                )
                .map_err(|e| e.to_string())?;
                std::fs::create_dir_all(&stem).map_err(|e| e.to_string())?;
                std::fs::write(&tmp_path, &bytes).map_err(|e| e.to_string())?;
                launch_external_app(&cmd, &tmp_path).map_err(|e| e.to_string())?;
                Ok(bytes)
            })();
            let initial = match prepared {
                Ok(bytes) => bytes,
                Err(err) => {
                    let _ = std::fs::remove_dir_all(&stem);
                    let _ = tx.send(WorkerMsg::ExternalDocOpened {
                        session_id,
                        initial_hash: 0,
                        result: Err(err),
                    });
                    ctx_thread.request_repaint();
                    return;
                }
            };
            let initial_hash = fnv1a64(&initial);
            let _ = tx.send(WorkerMsg::ExternalDocOpened {
                session_id,
                initial_hash,
                result: Ok(()),
            });
            ctx_thread.request_repaint();

            // Read-only archive formats: view-only temp copy, no watcher needed.
            if !writable {
                return;
            }

            // Watch the temp copy for saves. Requirements:
            //  - Office apps usually write a temp file and atomically rename it over
            //    the target, so transient read failures / missing files are ignored;
            //  - the same bytes must be observed twice in a row before syncing, which
            //    debounces partial / in-progress writes.
            let mut last_synced = initial;
            let mut candidate: Option<Vec<u8>> = None;
            loop {
                for _ in 0..4 {
                    if cancel.is_cancelled() {
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(90));
                }
                if cancel.is_cancelled() {
                    return;
                }
                match std::fs::read(&tmp_path) {
                    Ok(data) => {
                        if data == last_synced {
                            candidate = None;
                            continue;
                        }
                        if candidate.as_deref() == Some(data.as_slice()) {
                            last_synced = data.clone();
                            candidate = None;
                            if tx
                                .send(WorkerMsg::ExternalEditChanged {
                                    session_id,
                                    bytes: data,
                                })
                                .is_err()
                            {
                                return;
                            }
                            ctx_thread.request_repaint();
                        } else {
                            candidate = Some(data);
                        }
                    }
                    Err(_) => candidate = None,
                }
            }
        });
    }

    /// The third-party app launch finished (or failed).
    pub(crate) fn handle_external_doc_opened(
        &mut self,
        session_id: u64,
        initial_hash: u64,
        result: Result<(), String>,
    ) {
        let lang = self.config.language;
        let Some(pos) = self
            .external_docs
            .iter()
            .position(|s| s.session_id == session_id)
        else {
            return;
        };
        match result {
            Ok(()) => {
                self.external_docs[pos].launched = true;
                self.external_docs[pos].initial_hash = initial_hash;
                let writable = self.external_docs[pos].writable;
                let path = self.external_docs[pos].entry_path.clone();
                let msg = if writable {
                    Msg::ExternalDocOpened
                } else {
                    Msg::ExternalDocOpenedReadOnly
                };
                self.status_message = tr(lang, msg).replace("{path}", &path);
                self.status_is_error = false;
            }
            Err(err) => {
                let sess = self.external_docs.remove(pos);
                let _ = std::fs::remove_dir_all(&sess.temp_dir);
                self.status_message = tr(lang, Msg::ExternalDocOpenFailed).replace("{err}", &err);
                self.status_is_error = true;
            }
        }
    }

    /// Stop watching one external-app session, flush any last unsynced save, and
    /// remove its temp directory.
    pub(crate) fn stop_external_doc_session(&mut self, session_id: u64) {
        let Some(pos) = self
            .external_docs
            .iter()
            .position(|s| s.session_id == session_id)
        else {
            return;
        };
        let sess = self.external_docs.remove(pos);
        sess.cancel.cancel();
        if sess.launched && sess.writable {
            if let Ok(data) = std::fs::read(&sess.temp_path) {
                let untouched = sess.last_forwarded.is_none()
                    && sess.flushing.is_none()
                    && sess.pending_bytes.is_none()
                    && fnv1a64(&data) == sess.initial_hash;
                let synced = untouched
                    || sess.last_forwarded.as_deref() == Some(data.as_slice())
                    || sess.flushing.as_deref() == Some(data.as_slice())
                    || sess.pending_bytes.as_deref() == Some(data.as_slice());
                if !synced {
                    // Runs after any in-flight write (the queue is strictly serialized);
                    // the session is already gone, so completion just reloads the archive.
                    self.enqueue_write_back(
                        sess.archive.clone(),
                        sess.entry_path.clone(),
                        data,
                        EditSaveOrigin::External,
                        Some(session_id),
                    );
                }
            }
        }
        let _ = std::fs::remove_dir_all(&sess.temp_dir);
    }

    /// Stop every external-app session bound to `archive` (e.g. when its tab closes).
    pub(crate) fn stop_external_docs_for_archive(&mut self, archive: &Path) {
        let ids: Vec<u64> = self
            .external_docs
            .iter()
            .filter(|s| s.archive == archive)
            .map(|s| s.session_id)
            .collect();
        for id in ids {
            self.stop_external_doc_session(id);
        }
    }

    /// Active external-app session for one archive entry, if any.
    pub(crate) fn active_external_doc_session(
        &self,
        archive: &Path,
        entry_path: &str,
    ) -> Option<&ExternalDocSession> {
        self.external_docs
            .iter()
            .find(|s| s.archive == archive && s.entry_path == entry_path)
    }
}

/// Fast non-cryptographic fingerprint (FNV-1a 64-bit) for change detection.
fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for &b in bytes {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// Launch the associated application (empty command) or a user-configured command.
fn launch_external_app(cmd: &str, path: &Path) -> std::io::Result<()> {
    let cmd = cmd.trim();
    if cmd.is_empty() {
        hyperzip_win::shell_open::shell_open(path).map_err(|e| std::io::Error::other(e.to_string()))
    } else {
        super::edit::launch_editor_command(cmd, path)
    }
}

/// Sanitize an archive entry name into a safe file name, keeping its extension so
/// Windows picks the right associated application.
fn safe_temp_file_name(entry_path: &str) -> String {
    let base = entry_path
        .rsplit(['/', '\\'])
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or("entry.bin");
    let cleaned: String = base
        .chars()
        .map(|c| {
            if matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*') || c.is_control() {
                '_'
            } else {
                c
            }
        })
        .collect();
    let cleaned = cleaned.trim().trim_end_matches('.').trim();
    if cleaned.is_empty() {
        return "entry.bin".to_string();
    }
    if cleaned.chars().count() > 180 {
        let truncated: String = cleaned.chars().take(180).collect();
        return truncated.trim_end_matches('.').to_string();
    }
    cleaned.to_string()
}

#[cfg(test)]
mod tests {
    use super::safe_temp_file_name;

    #[test]
    fn temp_file_name_keeps_extension_and_strips_path() {
        assert_eq!(safe_temp_file_name("docs/report Q3.xlsx"), "report Q3.xlsx");
        assert_eq!(safe_temp_file_name("a/b/c:bad?.csv"), "c_bad_.csv");
        assert_eq!(safe_temp_file_name(""), "entry.bin");
    }
}
