//! Multi-tab archive state and window detachment management.

use super::*;

/// Per-archive state stored for every open tab in the main window.
///
/// The currently active tab's fields are synchronized into `HyperZipApp`'s
/// top-level fields so existing table/search/action code continues to operate
/// without invasive rewrites.
pub(crate) struct ArchiveTab {
    pub(crate) id: u64,
    pub(crate) path: PathBuf,
    pub(crate) archive_info: Option<ArchiveInfo>,
    pub(crate) entries: Arc<Vec<ArchiveEntry>>,
    pub(crate) entry_name_lower: Arc<Vec<String>>,
    pub(crate) filtered_indices: Vec<usize>,
    pub(crate) selected_indices: HashSet<usize>,
    pub(crate) last_selected_row: Option<usize>,
    pub(crate) current_dir: String,
    pub(crate) nested_parents: Vec<NestedParent>,
    pub(crate) nested_current: Option<NestedCurrent>,
    pub(crate) dir_restore: Option<String>,
    pub(crate) search_query: String,
    pub(crate) search_scope: SearchScope,
    pub(crate) filter_type: EntryTypeFilter,
    pub(crate) filter_case_sensitive: bool,
    pub(crate) filter_match_path: bool,
    pub(crate) use_regex: bool,
    pub(crate) sf_size: String,
    pub(crate) sf_date: String,
    pub(crate) sort_col: SortColumn,
    pub(crate) sort_asc: bool,
    pub(crate) encoding: EncodingChoice,
    pub(crate) session_password: String,
    pub(crate) risk_report: Option<ArchiveRiskReport>,
    pub(crate) archive_composition: Option<hyperzip_core::ArchiveComposition>,
    /// Detected encryption strength (ZipCrypto risk / AES-256 / …).
    pub(crate) archive_encryption: hyperzip_core::ArchiveEncryption,
    pub(crate) risk_panel_open: bool,
    pub(crate) health_report: Option<HealthReport>,
    pub(crate) health_scanning: bool,
    pub(crate) health_stopped: bool,
    pub(crate) health_progress: Option<(usize, usize)>,
    pub(crate) health_error: Option<String>,
    pub(crate) loading: bool,
    pub(crate) view_mode: ViewMode,
}

impl ArchiveTab {
    pub(crate) fn new(id: u64, path: PathBuf, encoding: EncodingChoice) -> Self {
        Self {
            id,
            path,
            archive_info: None,
            entries: Arc::new(Vec::new()),
            entry_name_lower: Arc::new(Vec::new()),
            filtered_indices: Vec::new(),
            selected_indices: HashSet::new(),
            last_selected_row: None,
            current_dir: String::new(),
            nested_parents: Vec::new(),
            nested_current: None,
            dir_restore: None,
            search_query: String::new(),
            search_scope: SearchScope::Folder,
            filter_type: EntryTypeFilter::All,
            filter_case_sensitive: false,
            filter_match_path: true,
            use_regex: false,
            sf_size: String::new(),
            sf_date: String::new(),
            sort_col: SortColumn::Name,
            sort_asc: true,
            encoding,
            session_password: String::new(),
            risk_report: None,
            archive_composition: None,
            archive_encryption: hyperzip_core::ArchiveEncryption::None,
            risk_panel_open: false,
            health_report: None,
            health_scanning: false,
            health_stopped: false,
            health_progress: None,
            health_error: None,
            loading: true,
            view_mode: ViewMode::List,
        }
    }

    pub(crate) fn title(&self) -> String {
        self.path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| self.path.display().to_string())
    }
}

pub(crate) fn norm_tab_path(p: &Path) -> String {
    let s = p.to_string_lossy().replace('/', "\\");
    #[cfg(windows)]
    {
        s.to_ascii_lowercase()
    }
    #[cfg(not(windows))]
    {
        s
    }
}

impl HyperZipApp {
    /// Save the active top-level archive view fields back into `self.tabs[active_tab]`.
    pub(crate) fn save_active_tab_state(&mut self) {
        let Some(idx) = self.active_tab else {
            return;
        };
        let Some(tab) = self.tabs.get_mut(idx) else {
            return;
        };
        if let Some(ref p) = self.current_path {
            tab.path = p.clone();
        }
        tab.archive_info = self.archive_info.clone();
        tab.entries = self.entries.clone();
        tab.entry_name_lower = self.entry_name_lower.clone();
        tab.filtered_indices = std::mem::take(&mut self.filtered_indices);
        tab.selected_indices = std::mem::take(&mut self.selected_indices);
        tab.last_selected_row = self.last_selected_row;
        tab.current_dir = std::mem::take(&mut self.current_dir);
        tab.nested_parents = std::mem::take(&mut self.nested_parents);
        tab.nested_current = self.nested_current.take();
        tab.dir_restore = self.dir_restore.take();
        tab.search_query = std::mem::take(&mut self.search_query);
        tab.search_scope = self.search_scope;
        tab.filter_type = self.filter_type;
        tab.filter_case_sensitive = self.filter_case_sensitive;
        tab.filter_match_path = self.filter_match_path;
        tab.use_regex = self.use_regex;
        tab.sf_size = std::mem::take(&mut self.sf_size);
        tab.sf_date = std::mem::take(&mut self.sf_date);
        tab.sort_col = self.sort_col;
        tab.sort_asc = self.sort_asc;
        tab.encoding = self.encoding;
        tab.session_password = std::mem::take(&mut self.session_password);
        tab.risk_report = self.risk_report.take();
        tab.archive_composition = self.archive_composition.take();
        tab.archive_encryption = self.archive_encryption;
        tab.risk_panel_open = self.risk_panel_open;
        tab.health_report = self.health_report.take();
        tab.health_scanning = self.health_scanning;
        tab.health_stopped = self.health_stopped;
        tab.health_progress = self.health_progress;
        tab.health_error = self.health_error.take();
        tab.loading = self.busy && tab.archive_info.is_none();
        tab.view_mode = self.view_mode;
    }

    /// Restore `self.tabs[idx]` into the active top-level archive view fields.
    pub(crate) fn restore_tab_state(&mut self, idx: usize) {
        let Some(tab) = self.tabs.get_mut(idx) else {
            return;
        };
        self.active_tab = Some(idx);
        self.current_path = Some(tab.path.clone());
        self.rec_target = tab.path.to_string_lossy().into_owned();
        self.hash_target = tab.path.to_string_lossy().into_owned();
        self.archive_info = tab.archive_info.clone();
        self.entries = tab.entries.clone();
        self.entry_name_lower = tab.entry_name_lower.clone();
        self.filtered_indices = std::mem::take(&mut tab.filtered_indices);
        self.selected_indices = std::mem::take(&mut tab.selected_indices);
        self.last_selected_row = tab.last_selected_row;
        self.drag_select.active = false;
        self.current_dir = std::mem::take(&mut tab.current_dir);
        self.nested_parents = std::mem::take(&mut tab.nested_parents);
        self.nested_current = tab.nested_current.take();
        self.dir_restore = tab.dir_restore.take();
        self.search_query = std::mem::take(&mut tab.search_query);
        self.search_scope = tab.search_scope;
        self.filter_type = tab.filter_type;
        self.filter_case_sensitive = tab.filter_case_sensitive;
        self.filter_match_path = tab.filter_match_path;
        self.use_regex = tab.use_regex;
        self.sf_size = std::mem::take(&mut tab.sf_size);
        self.sf_date = std::mem::take(&mut tab.sf_date);
        self.sort_col = tab.sort_col;
        self.sort_asc = tab.sort_asc;
        self.encoding = tab.encoding;
        self.session_password = std::mem::take(&mut tab.session_password);
        self.risk_report = tab.risk_report.take();
        self.archive_composition = tab.archive_composition.take();
        self.archive_encryption = tab.archive_encryption;
        self.risk_panel_open = tab.risk_panel_open;
        self.health_report = tab.health_report.take();
        self.health_scanning = tab.health_scanning;
        self.health_stopped = tab.health_stopped;
        self.health_progress = tab.health_progress;
        self.health_error = tab.health_error.take();
        self.view_mode = tab.view_mode;
        self.busy = tab.loading;
        self.busy_label = if tab.loading {
            crate::ui::i18n::tr(self.config.language, crate::ui::i18n::Msg::BusyOpening)
                .replace("{path}", &tab.path.display().to_string())
        } else {
            String::new()
        };
        self.close_preview();
        self.show_search_opts = false;
        self.filter_debounce_deadline = None;
        if !self.entries.is_empty() && self.filtered_indices.is_empty() {
            self.rebuild_filter_and_sort();
        }
    }

    /// Clear the top-level archive view fields when no tab is open.
    fn clear_active_archive_fields(&mut self) {
        self.health_cancel.cancel();
        self.active_tab = None;
        self.current_path = None;
        self.archive_info = None;
        self.entries = Arc::new(Vec::new());
        self.entry_name_lower = Arc::new(Vec::new());
        self.filtered_indices.clear();
        self.selected_indices.clear();
        self.last_selected_row = None;
        self.drag_select.active = false;
        if let Some(p) = self.nested_pending.take() {
            remove_nested_temp_file(&p.current.temp_path);
        }
        cleanup_nested_levels(&self.nested_parents, self.nested_current.as_ref());
        self.nested_parents.clear();
        self.nested_current = None;
        self.current_dir.clear();
        self.dir_restore = None;
        self.risk_report = None;
        self.archive_composition = None;
        self.archive_encryption = hyperzip_core::ArchiveEncryption::None;
        self.risk_panel_open = false;
        self.health_report = None;
        self.health_scanning = false;
        self.health_stopped = false;
        self.health_progress = None;
        self.health_error = None;
        self.busy = false;
        self.view_mode = ViewMode::List;
        self.busy_label.clear();
        self.show_search_opts = false;
        self.close_preview();
    }

    /// Find an existing tab index matching `path`.
    pub(crate) fn find_tab_by_path(&self, path: &Path) -> Option<usize> {
        let key = norm_tab_path(path);
        self.tabs.iter().position(|t| norm_tab_path(&t.path) == key)
    }

    /// Switch to the tab at `idx`.
    pub(crate) fn switch_to_tab(&mut self, idx: usize) {
        if idx >= self.tabs.len() || self.active_tab == Some(idx) {
            return;
        }
        self.save_active_tab_state();
        self.restore_tab_state(idx);
    }

    /// Close the tab at `idx`, selecting a neighbor or returning to the welcome view.
    pub(crate) fn close_tab(&mut self, idx: usize) {
        if idx >= self.tabs.len() {
            return;
        }
        let was_active = self.active_tab == Some(idx);
        if was_active {
            self.health_cancel.cancel();
            cleanup_nested_levels(&self.nested_parents, self.nested_current.as_ref());
            self.nested_parents.clear();
            self.nested_current = None;
            if let Some(p) = self.nested_pending.take() {
                remove_nested_temp_file(&p.current.temp_path);
            }
        } else if let Some(tab) = self.tabs.get(idx) {
            cleanup_nested_levels(&tab.nested_parents, tab.nested_current.as_ref());
        }
        let closing_path = self.tabs.get(idx).map(|t| t.path.clone());
        self.tabs.remove(idx);
        // Stop auto write-back watchers for Office/CSV entries of the closed archive.
        if let Some(path) = closing_path {
            self.stop_external_docs_for_archive(&path);
        }

        if self.tabs.is_empty() {
            self.clear_active_archive_fields();
            return;
        }

        if was_active {
            let next_idx = idx.min(self.tabs.len() - 1);
            self.restore_tab_state(next_idx);
        } else if let Some(cur) = self.active_tab {
            if idx < cur {
                self.active_tab = Some(cur - 1);
            }
        }
    }

    /// Reorder a tab inside the tab bar.
    pub(crate) fn move_tab(&mut self, from: usize, to: usize) {
        if from == to || from >= self.tabs.len() || to >= self.tabs.len() {
            return;
        }
        let tab = self.tabs.remove(from);
        self.tabs.insert(to, tab);
        if let Some(cur) = self.active_tab {
            self.active_tab = if cur == from {
                Some(to)
            } else if from < cur && cur <= to {
                Some(cur - 1)
            } else if to <= cur && cur < from {
                Some(cur + 1)
            } else {
                Some(cur)
            };
        }
    }

    /// Spawn an independent HyperZip window, optionally opening the given paths.
    pub(crate) fn spawn_new_window(&mut self, paths: Vec<PathBuf>) -> bool {
        let exe = match std::env::current_exe() {
            Ok(exe) => exe,
            Err(e) => {
                self.status_message = e.to_string();
                self.status_is_error = true;
                return false;
            }
        };
        let mut cmd = std::process::Command::new(exe);
        cmd.arg("--new-window");
        for path in &paths {
            cmd.arg(path);
        }
        match cmd.spawn() {
            Ok(_) => true,
            Err(e) => {
                self.status_message = e.to_string();
                self.status_is_error = true;
                false
            }
        }
    }

    /// Open the currently active archive in a fresh process window.
    pub(crate) fn open_current_in_new_window(&mut self) {
        let paths = self.current_path.clone().into_iter().collect::<Vec<_>>();
        self.spawn_new_window(paths);
    }

    /// Spawn a new independent HyperZip window for `tab_idx` and close it in this window.
    pub(crate) fn detach_tab_to_new_window(&mut self, idx: usize) {
        let Some(tab) = self.tabs.get(idx) else {
            return;
        };
        let path = tab.path.clone();
        if self.spawn_new_window(vec![path]) {
            self.close_tab(idx);
        }
    }

    /// Close every tab except `keep_idx`, activating the kept tab.
    pub(crate) fn close_other_tabs(&mut self, keep_idx: usize) {
        if keep_idx >= self.tabs.len() || self.tabs.len() <= 1 {
            return;
        }
        let keep_id = self.tabs.get(keep_idx).map(|t| t.id);
        // Drop cached nested archives belonging to tabs that are closing.
        for (i, tab) in self.tabs.iter().enumerate() {
            if i != keep_idx {
                cleanup_nested_levels(&tab.nested_parents, tab.nested_current.as_ref());
            }
        }
        let mut removed_paths: Vec<PathBuf> = self
            .tabs
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != keep_idx)
            .map(|(_, t)| t.path.clone())
            .collect();
        if self.active_tab_id() != keep_id {
            if let Some(p) = self.current_path.clone() {
                if !removed_paths.contains(&p) {
                    removed_paths.push(p);
                }
            }
        }
        if self.active_tab == Some(keep_idx) {
            // Top-level fields mirror the kept tab; persist them into its slot first,
            // then move that slot to index 0 and reload it.
            self.save_active_tab_state();
            let keep_tab = self.tabs.remove(keep_idx);
            self.tabs.clear();
            self.tabs.push(keep_tab);
            self.active_tab = Some(0);
            self.restore_tab_state(0);
        } else {
            // The active tab is one of the tabs being discarded.
            self.health_cancel.cancel();
            let keep_tab = self.tabs.remove(keep_idx);
            self.tabs.clear();
            self.tabs.push(keep_tab);
            self.active_tab = None;
            self.restore_tab_state(0);
        }
        for path in removed_paths {
            self.stop_external_docs_for_archive(&path);
        }
    }

    /// Switch tabs by relative offset with wrapping (Ctrl+Tab / Ctrl+Shift+Tab).
    pub(crate) fn switch_tab_relative(&mut self, delta: isize) {
        let n = self.tabs.len();
        if n <= 1 {
            return;
        }
        let cur = self.active_tab.unwrap_or(0) as isize;
        let next = (cur + delta).rem_euclid(n as isize) as usize;
        self.switch_to_tab(next);
    }

    /// Switch to a zero-based tab index (Ctrl+1..9).
    pub(crate) fn switch_tab_index(&mut self, idx: usize) {
        if idx < self.tabs.len() {
            self.switch_to_tab(idx);
        }
    }

    /// Return the id of the currently active tab, if any.
    pub(crate) fn active_tab_id(&self) -> Option<u64> {
        self.active_tab
            .and_then(|idx| self.tabs.get(idx).map(|t| t.id))
    }
}
