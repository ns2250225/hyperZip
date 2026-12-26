//! Cross-window / cross-tab archive-entry drag & drop and native OLE drop routing.
//!
//! HyperZip's table/grid drag-out offers virtual files (OLE `FileContents` streams).
//! When such a drag is dropped on another HyperZip window (or on another tab of the
//! same window), the custom `IDropTarget` in `hyperzip-win::drop_target` delivers a
//! [`DropEvent`] here; we then write the dropped entries into the target archive
//! with `HyperEngine::modify_entries_from_memory`.
//!
//! Filesystem drops (`CF_HDROP`, e.g. from Explorer) are added to the archive under
//! the drop target tab (or routed through the open/compress flow when no tab exists).

use super::*;
use crate::ui::i18n::{tr, Msg};
use hyperzip_core::MemoryArchiveEntry;
use hyperzip_win::drop_target::{DropEvent, DropPayload, DroppedStreamFile};

impl HyperZipApp {
    /// Install the custom OLE drop target once the native window handle is known.
    pub(crate) fn ensure_native_drop_target(&mut self, ctx: &Context) {
        if self.drop_target_installed || self.drop_target_failed {
            return;
        }
        let Some(hwnd) = self.main_hwnd else {
            return;
        };
        let tx = self.drop_tx.clone();
        let ctx_repaint = ctx.clone();
        let sink: hyperzip_win::drop_target::DropSink = Arc::new(move |ev: DropEvent| {
            let _ = tx.send(ev);
            ctx_repaint.request_repaint();
        });
        match hyperzip_win::drop_target::install_drop_target(hwnd, sink) {
            Ok(()) => self.drop_target_installed = true,
            Err(_) => self.drop_target_failed = true,
        }
    }

    /// Drain drop events delivered by the OLE drop target on the UI thread.
    pub(crate) fn poll_drop_events(&mut self, ctx: &Context) {
        let mut events = Vec::new();
        while let Ok(ev) = self.drop_rx.try_recv() {
            events.push(ev);
        }
        if events.is_empty() {
            return;
        }
        for ev in events {
            self.process_drop_event(ctx, ev);
        }
        ctx.request_repaint();
    }

    fn process_drop_event(&mut self, ctx: &Context, ev: DropEvent) {
        let lang = self.config.language;
        // While a dialog is open, only the Compress dialog accepts dropped files
        // (append them to its source list); other dialogs ignore window drops.
        if self.dialog != ActiveDialog::None {
            if self.dialog == ActiveDialog::Compress {
                if let DropPayload::Paths(paths) = &ev.payload {
                    let added = self.append_compress_inputs(paths.clone());
                    self.status_message =
                        tr(lang, Msg::ClipboardPastedCount).replace("{count}", &added.to_string());
                    self.status_is_error = false;
                }
            }
            return;
        }
        // OLE gives client-area physical pixels; egui rects are in points.
        let ppp = ctx.pixels_per_point().max(0.01);
        let pos = egui::pos2(ev.client_x as f32 / ppp, ev.client_y as f32 / ppp);
        let mut target_idx: Option<usize> = None;
        for (tab_id, rect) in &self.tab_drop_rects {
            if rect.contains(pos) {
                if let Some(i) = self.tabs.iter().position(|t| t.id == *tab_id) {
                    target_idx = Some(i);
                    break;
                }
            }
        }
        if target_idx.is_none() {
            target_idx = self.active_tab;
        }
        match ev.payload {
            DropPayload::Paths(paths) => {
                if paths.is_empty() {
                    return;
                }
                let Some(idx) = target_idx else {
                    self.route_dropped_paths_without_target(paths);
                    return;
                };
                let is_active = self.active_tab == Some(idx);
                let Some((format, archive, restore_dir, _encoding, loading)) =
                    self.drop_target_meta(idx)
                else {
                    self.status_message = tr(lang, Msg::DropTargetBusy).to_string();
                    self.status_is_error = true;
                    return;
                };
                // Read-only container (e.g. .rar): reuse the repack / separate-compress dialog.
                if format.is_readonly_container() {
                    self.pending_readonly_drop = Some(paths);
                    return;
                }
                let busy = (is_active && self.busy) || self.drop_copy_in_flight || loading;
                if busy {
                    self.status_message = tr(lang, Msg::DropTargetBusy).to_string();
                    self.status_is_error = true;
                    return;
                }
                if is_active && self.in_nested_archive() {
                    self.status_message = tr(lang, Msg::DropTargetReadOnly).to_string();
                    self.status_is_error = true;
                    return;
                }
                if !format_supports_entry_edit(format) {
                    self.status_message = tr(lang, Msg::DropTargetReadOnly).to_string();
                    self.status_is_error = true;
                    return;
                }
                let target_dir = restore_dir.clone();
                let pwd = self.password_for_archive(&archive);
                let use_vault = self.vault_auto_try();
                let core_mode = self.config.default_core_mode;
                self.spawn_add_paths_to_archive(
                    archive,
                    target_dir,
                    paths,
                    restore_dir,
                    is_active,
                    pwd,
                    use_vault,
                    core_mode,
                );
            }
            DropPayload::Files(files) => {
                if files.is_empty() {
                    return;
                }
                let Some(idx) = target_idx else {
                    self.status_message = tr(lang, Msg::DropNoTargetArchive).to_string();
                    self.status_is_error = true;
                    return;
                };
                let is_active = self.active_tab == Some(idx);
                let Some((format, archive, restore_dir, encoding, loading)) =
                    self.drop_target_meta(idx)
                else {
                    self.status_message = tr(lang, Msg::DropTargetBusy).to_string();
                    self.status_is_error = true;
                    return;
                };
                let busy = (is_active && self.busy) || self.drop_copy_in_flight || loading;
                if busy {
                    self.status_message = tr(lang, Msg::DropTargetBusy).to_string();
                    self.status_is_error = true;
                    return;
                }
                if is_active && self.in_nested_archive() {
                    self.status_message = tr(lang, Msg::DropTargetReadOnly).to_string();
                    self.status_is_error = true;
                    return;
                }
                if !format_supports_entry_edit(format) {
                    self.status_message = tr(lang, Msg::DropTargetReadOnly).to_string();
                    self.status_is_error = true;
                    return;
                }
                let pwd = self.password_for_archive(&archive);
                let use_vault = self.vault_auto_try();
                let core_mode = self.config.default_core_mode;
                self.spawn_cross_copy(
                    archive,
                    files,
                    restore_dir,
                    is_active,
                    pwd,
                    encoding,
                    use_vault,
                    core_mode,
                );
            }
        }
    }

    /// Resolve drop target metadata for tab `idx`, using the live top-level fields
    /// for the active tab (its `ArchiveTab` snapshot may be stale until a switch).
    fn drop_target_meta(
        &self,
        idx: usize,
    ) -> Option<(
        hyperzip_core::ArchiveFormat,
        PathBuf,
        String,
        EncodingChoice,
        bool,
    )> {
        if self.active_tab == Some(idx) {
            let info = self.archive_info.as_ref()?;
            let path = self.current_path.clone()?;
            Some((
                info.format,
                path,
                self.current_dir.clone(),
                self.encoding,
                self.busy,
            ))
        } else {
            let tab = self.tabs.get(idx)?;
            let info = tab.archive_info.as_ref()?;
            Some((
                info.format,
                tab.path.clone(),
                tab.current_dir.clone(),
                tab.encoding,
                tab.loading,
            ))
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn spawn_add_paths_to_archive(
        &mut self,
        archive: PathBuf,
        target_dir: String,
        paths: Vec<PathBuf>,
        restore_dir: String,
        is_active: bool,
        pwd: Option<String>,
        use_vault: bool,
        core_mode: CoreMode,
    ) {
        let lang = self.config.language;
        let name = archive
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| archive.display().to_string());
        let count = paths.len();
        self.drop_copy_in_flight = true;
        self.status_message = tr(lang, Msg::DropCopying)
            .replace("{count}", &count.to_string())
            .replace("{name}", &name);
        self.status_is_error = false;
        if is_active {
            self.busy = true;
            self.progress = None;
            self.busy_label = tr(lang, Msg::DropCopying)
                .replace("{count}", &count.to_string())
                .replace("{name}", &name);
            self.cancel_token = CancelToken::new();
            self.taskbar.set_state(TaskbarState::Indeterminate);
        }
        let tx = self.tx.clone();
        let cancel = if is_active {
            self.cancel_token.clone()
        } else {
            CancelToken::new()
        };
        let cb: Option<ProgressCallback> = if is_active {
            let tx_prog = tx.clone();
            Some(Arc::new(move |ev: ProgressEvent| {
                let _ = tx_prog.send(WorkerMsg::Progress(ev));
            }))
        } else {
            None
        };
        let name_thread = name;
        let restore_dir_msg = restore_dir;
        std::thread::spawn(move || {
            let opts = CompressOptions {
                core_mode,
                password: pwd.clone(),
                ..Default::default()
            };
            let result = HyperEngine::modify_in_dir(
                &archive,
                &target_dir,
                &paths,
                &[],
                None,
                &opts,
                pwd.as_deref(),
                use_vault,
                &cancel,
                cb.as_ref(),
            );
            match result {
                Ok(()) => {
                    let message = tr(lang, Msg::DropCopyDone)
                        .replace("{name}", &name_thread)
                        .replace("{count}", &count.to_string());
                    let _ = tx.send(WorkerMsg::CrossCopyDone {
                        archive,
                        message,
                        restore_dir: restore_dir_msg,
                    });
                }
                Err(e) => {
                    let _ = tx.send(WorkerMsg::CrossCopyFailed {
                        archive,
                        error: e.to_string(),
                        restore_dir: restore_dir_msg,
                    });
                }
            }
        });
    }

    #[allow(clippy::too_many_arguments)]
    fn spawn_cross_copy(
        &mut self,
        archive: PathBuf,
        files: Vec<DroppedStreamFile>,
        restore_dir: String,
        is_active: bool,
        pwd: Option<String>,
        encoding: EncodingChoice,
        use_vault: bool,
        core_mode: CoreMode,
    ) {
        let lang = self.config.language;
        let name = archive
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| archive.display().to_string());
        let count = files.len();
        self.drop_copy_in_flight = true;
        self.status_message = tr(lang, Msg::DropCopying)
            .replace("{count}", &count.to_string())
            .replace("{name}", &name);
        self.status_is_error = false;
        if is_active {
            self.busy = true;
            self.progress = None;
            self.busy_label = tr(lang, Msg::DropCopying)
                .replace("{count}", &count.to_string())
                .replace("{name}", &name);
            self.cancel_token = CancelToken::new();
            self.taskbar.set_state(TaskbarState::Indeterminate);
        }
        let tx = self.tx.clone();
        let cancel = if is_active {
            self.cancel_token.clone()
        } else {
            CancelToken::new()
        };
        let cb: Option<ProgressCallback> = if is_active {
            let tx_prog = tx.clone();
            Some(Arc::new(move |ev: ProgressEvent| {
                let _ = tx_prog.send(WorkerMsg::Progress(ev));
            }))
        } else {
            None
        };
        let name_thread = name;
        std::thread::spawn(move || {
            let result = apply_cross_copy(
                &archive,
                &files,
                &restore_dir,
                pwd.as_deref(),
                encoding,
                use_vault,
                core_mode,
                &cancel,
                cb.as_ref(),
            );
            match result {
                Ok(n) => {
                    let message = tr(lang, Msg::DropCopyDone)
                        .replace("{name}", &name_thread)
                        .replace("{count}", &n.to_string());
                    let _ = tx.send(WorkerMsg::CrossCopyDone {
                        archive,
                        message,
                        restore_dir,
                    });
                }
                Err(error) => {
                    let _ = tx.send(WorkerMsg::CrossCopyFailed {
                        archive,
                        error,
                        restore_dir,
                    });
                }
            }
        });
    }

    pub(crate) fn handle_cross_copy_done(
        &mut self,
        ctx: &Context,
        archive: PathBuf,
        message: String,
        restore_dir: String,
    ) {
        self.drop_copy_in_flight = false;
        let is_active = self.current_path.as_deref() == Some(archive.as_path());
        if is_active {
            self.busy = false;
            self.progress = None;
            self.taskbar.set_state(TaskbarState::NoProgress);
        }
        self.status_message = message;
        self.status_is_error = false;
        self.reload_after_drop(ctx, &archive, restore_dir, is_active);
    }

    pub(crate) fn handle_cross_copy_failed(
        &mut self,
        _ctx: &Context,
        archive: PathBuf,
        error: String,
        _restore_dir: String,
    ) {
        self.drop_copy_in_flight = false;
        let is_active = self.current_path.as_deref() == Some(archive.as_path());
        if is_active {
            self.busy = false;
            self.progress = None;
            self.taskbar.set_state(TaskbarState::NoProgress);
        }
        self.status_message = error;
        self.status_is_error = true;
    }

    fn reload_after_drop(
        &mut self,
        _ctx: &Context,
        archive: &Path,
        restore_dir: String,
        is_active: bool,
    ) {
        if self.find_tab_by_path(archive).is_none() {
            return;
        }
        if is_active {
            if !self.busy {
                self.open_archive_restoring(archive.to_path_buf(), Some(restore_dir));
            }
            return;
        }
        self.reload_inactive_tab(archive, restore_dir);
    }

    /// Refresh an archive open in a background tab without switching the active tab.
    fn reload_inactive_tab(&mut self, archive: &Path, restore_dir: String) {
        let Some(idx) = self.find_tab_by_path(archive) else {
            return;
        };
        let pwd = self.password_for_archive(archive);
        let Some(tab) = self.tabs.get_mut(idx) else {
            return;
        };
        tab.loading = true;
        tab.dir_restore = Some(restore_dir);
        let tab_id = tab.id;
        let path = tab.path.clone();
        let encoding = tab.encoding;
        let use_vault = self.vault_auto_try();
        let tx = self.tx.clone();
        std::thread::spawn(move || {
            match HyperEngine::list(&path, encoding, pwd.as_deref(), use_vault) {
                Ok((info, entries)) => {
                    let entries = Arc::new(entries);
                    let name_lower = Arc::new(build_name_lower(&entries));
                    let risk_report = build_risk_report(&entries);
                    let _ = tx.send(WorkerMsg::ArchiveLoaded {
                        tab_id,
                        info,
                        entries,
                        name_lower,
                        risk_report,
                    });
                }
                Err(e) => {
                    let _ = tx.send(WorkerMsg::ArchiveLoadError {
                        tab_id,
                        error: e.to_string(),
                    });
                }
            }
        });
    }

    /// Filesystem drop with no archive open: open archives as tabs, otherwise route
    /// loose files through the compress dialog (same behavior as `handle_dropped_files`).
    fn route_dropped_paths_without_target(&mut self, paths: Vec<PathBuf>) {
        if paths
            .iter()
            .all(|p| p.is_file() && hyperzip_core::ArchiveFormat::detect(p).is_some())
        {
            for path in paths {
                self.open_archive(path);
            }
            return;
        }
        self.comp_output = compute_unique_archive_path_for_many(&paths, "zip")
            .to_string_lossy()
            .into_owned();
        self.comp_inputs = paths;
        self.dialog = ActiveDialog::Compress;
        self.status_message = tr(self.config.language, Msg::DroppedOpenedCompress).to_string();
        self.status_is_error = false;
    }
}

/// Keep only the final path component and strip characters invalid on Windows.
fn sanitize_base_name(name: &str) -> String {
    let last = name.rsplit(['/', '\\']).next().unwrap_or("");
    let cleaned: String = last
        .chars()
        .filter(|c| !c.is_control() && !matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*'))
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        return String::new();
    }
    trimmed.to_string()
}

/// Pick `base` inside `dir`, appending ` (2)`, ` (3)`, ... before the extension on collision.
fn unique_dest_path(dir: &str, base: &str, taken: &mut HashSet<String>) -> String {
    let dir = dir.trim_matches('/');
    let (stem, ext) = match base.rfind('.') {
        Some(i) if i > 0 => (&base[..i], &base[i..]),
        _ => (base, ""),
    };
    let mut n = 1usize;
    loop {
        let candidate_name = if n == 1 {
            base.to_string()
        } else {
            format!("{stem} ({n}){ext}")
        };
        let full = if dir.is_empty() {
            candidate_name
        } else {
            format!("{dir}/{candidate_name}")
        };
        let key = full.to_lowercase();
        if taken.insert(key) {
            return full;
        }
        n += 1;
        if n > 100_000 {
            return full;
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn apply_cross_copy(
    archive: &Path,
    files: &[DroppedStreamFile],
    restore_dir: &str,
    pwd: Option<&str>,
    encoding: EncodingChoice,
    use_vault: bool,
    core_mode: CoreMode,
    cancel: &CancelToken,
    progress: Option<&ProgressCallback>,
) -> Result<usize, String> {
    let (info, entries) =
        HyperEngine::list(archive, encoding, pwd, use_vault).map_err(|e| e.to_string())?;
    if !format_supports_entry_edit(info.format) {
        return Err("read-only archive format".to_string());
    }
    let mut taken: HashSet<String> = entries
        .iter()
        .map(|e| e.path.replace('\\', "/").trim_matches('/').to_lowercase())
        .collect();
    let base_dir = restore_dir.replace('\\', "/");
    let base_dir = base_dir.trim_matches('/').to_string();
    let mut memory_entries: Vec<MemoryArchiveEntry> = Vec::with_capacity(files.len());
    for f in files {
        let base = sanitize_base_name(&f.name);
        if base.is_empty() {
            continue;
        }
        let dest = unique_dest_path(&base_dir, &base, &mut taken);
        if f.is_dir {
            memory_entries.push(MemoryArchiveEntry {
                archive_path: dest,
                bytes: Vec::new(),
                is_dir: true,
            });
        } else {
            memory_entries.push(MemoryArchiveEntry {
                archive_path: dest,
                bytes: f.bytes.clone(),
                is_dir: false,
            });
        }
    }
    let count = memory_entries.len();
    if count == 0 {
        return Ok(0);
    }
    let opts = CompressOptions {
        format: Some(info.format),
        password: pwd.map(|s| s.to_string()),
        core_mode,
        ..Default::default()
    };
    HyperEngine::modify_entries_from_memory(
        archive,
        &memory_entries,
        &[],
        &opts,
        pwd,
        use_vault,
        cancel,
        progress,
    )
    .map_err(|e| e.to_string())?;
    Ok(count)
}
