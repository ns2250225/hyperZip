//! Nested archive navigation (drill-down into archives inside archives).
//!
//! Double-clicking an archive entry such as `.zip` / `.jar` / `.apk` / `.tar.gz`
//! opens it as a new browsing level instead of only offering preview / extract.
//! Each level is materialized once into a private temp file (in memory first,
//! then cached on disk so random reads / single-entry extraction stay streaming),
//! and ancestor listing snapshots live in `nested_parents` so climbing back up
//! is instant and needs no re-parse of the outer archive.

use super::*;
use crate::ui::i18n::{tr, Msg};

/// Largest inner archive entry we materialize for in-place browsing (2 GiB).
pub(crate) const MAX_NESTED_ARCHIVE_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// Prevent pathological archive-in-archive-in-archive recursion.
pub(crate) const MAX_NESTED_DEPTH: usize = 8;

/// Snapshot of one archive level saved while the user drills into a deeper level.
#[derive(Clone)]
pub(crate) struct NestedParent {
    /// Entry path of this archive inside its parent (`None` for the tab's root archive).
    pub(crate) entry_path: Option<String>,
    /// Short display name shown in the breadcrumb.
    pub(crate) label: String,
    /// On-disk archive path for this level (the user's file, or a cached temp file).
    pub(crate) source_path: PathBuf,
    /// True when `source_path` is a temp file owned by nested navigation.
    pub(crate) is_temp: bool,
    pub(crate) archive_info: ArchiveInfo,
    pub(crate) entries: Arc<Vec<ArchiveEntry>>,
    pub(crate) entry_name_lower: Arc<Vec<String>>,
    pub(crate) risk_report: Option<ArchiveRiskReport>,
    pub(crate) archive_composition: Option<hyperzip_core::ArchiveComposition>,
    pub(crate) current_dir: String,
    pub(crate) health_report: Option<HealthReport>,
    pub(crate) health_stopped: bool,
    pub(crate) health_error: Option<String>,
}

/// Metadata of the deepest (currently displayed) nested archive level.
#[derive(Clone)]
pub(crate) struct NestedCurrent {
    /// Entry path of this archive inside its parent archive.
    pub(crate) entry_path: String,
    /// Short display name shown in the breadcrumb.
    pub(crate) label: String,
    /// Cached temp file holding the inner archive bytes.
    pub(crate) temp_path: PathBuf,
}

/// In-flight nested-archive open request (also holds the parent snapshot so the
/// live listing stays visible until the inner archive has been parsed).
pub(crate) struct NestedPending {
    pub(crate) seq: u64,
    pub(crate) tab_id: u64,
    pub(crate) parent: NestedParent,
    pub(crate) current: NestedCurrent,
}

/// Root directory for nested archive temp caches.
pub(crate) fn nested_temp_root() -> PathBuf {
    std::env::temp_dir().join("HyperZip").join("nested")
}

/// Remove the private temp directory that hosts one cached nested archive.
pub(crate) fn remove_nested_temp_file(path: &Path) {
    if path.starts_with(nested_temp_root()) {
        if let Some(dir) = path.parent() {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

/// Remove every cached temp archive referenced by a set of nested levels.
pub(crate) fn cleanup_nested_levels(parents: &[NestedParent], current: Option<&NestedCurrent>) {
    if let Some(cur) = current {
        remove_nested_temp_file(&cur.temp_path);
    }
    for p in parents {
        if p.is_temp {
            remove_nested_temp_file(&p.source_path);
        }
    }
}

fn sanitize_nested_filename(label: &str) -> String {
    let cleaned: String = label
        .chars()
        .map(|c| {
            if matches!(c, '\\' | '/' | ':' | '*' | '?' | '"' | '<' | '>' | '|') || c.is_control() {
                '_'
            } else {
                c
            }
        })
        .collect();
    let cleaned = cleaned.trim_matches([' ', '.']).to_string();
    if cleaned.is_empty() {
        "inner.archive".to_string()
    } else {
        cleaned
    }
}

/// True when double-clicking this entry should drill into it as a nested archive.
/// Office/ODF documents and e-books are ZIP containers technically but stay on
/// the preview/edit path.
pub(crate) fn is_nested_archive_entry(path: &str) -> bool {
    let name = {
        let p = path.trim_end_matches(['/', '\\']);
        match p.rfind(['/', '\\']) {
            Some(i) => &p[i + 1..],
            None => p,
        }
    };
    if name.is_empty() {
        return false;
    }
    let lower = name.to_ascii_lowercase();
    for skip in [
        ".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm", ".odt", ".ods", ".odp", ".epub",
    ] {
        if lower.ends_with(skip) {
            return false;
        }
    }
    let Some(fmt) = hyperzip_core::ArchiveFormat::from_path_extension(Path::new(name)) else {
        return false;
    };
    use hyperzip_core::ArchiveFormat as F;
    matches!(
        fmt,
        F::Zip
            | F::SevenZ
            | F::Tar
            | F::TarGz
            | F::TarZst
            | F::TarXz
            | F::TarBz2
            | F::TarBr
            | F::TarLz4
            | F::Gz
            | F::Zst
            | F::Xz
            | F::Bz2
            | F::Br
            | F::Rar
            | F::Cab
            | F::Ar
            | F::Deb
            | F::Rpm
            | F::Cpio
            | F::Lzh
            | F::Lz4
    )
}

impl HyperZipApp {
    /// Number of nested archive levels currently drilled into (0 = the archive root).
    pub(crate) fn nested_depth(&self) -> usize {
        self.nested_parents.len()
    }

    /// True while browsing inside an archive that lives inside the outer archive.
    pub(crate) fn in_nested_archive(&self) -> bool {
        self.nested_current.is_some()
    }

    /// Archive file backing the currently displayed listing (cached inner file when nested).
    pub(crate) fn active_archive_path(&self) -> Option<PathBuf> {
        self.nested_current
            .as_ref()
            .map(|c| c.temp_path.clone())
            .or_else(|| self.current_path.clone())
    }

    /// Short label of the archive level currently displayed.
    pub(crate) fn active_archive_label(&self) -> String {
        if let Some(cur) = &self.nested_current {
            return cur.label.clone();
        }
        self.current_path
            .as_ref()
            .and_then(|p| p.file_name())
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| tr(self.config.language, Msg::ArchiveFallbackName).to_string())
    }

    /// Archive-level breadcrumb labels from the outer archive to the current inner archive.
    pub(crate) fn archive_crumb_labels(&self) -> Vec<String> {
        if self.nested_parents.is_empty() {
            return vec![self.active_archive_label()];
        }
        let mut labels: Vec<String> = self
            .nested_parents
            .iter()
            .map(|p| p.label.clone())
            .collect();
        if let Some(cur) = &self.nested_current {
            labels.push(cur.label.clone());
        }
        labels
    }

    /// Drop every nested level of the active tab and remove its cached temp files.
    pub(crate) fn reset_nested_navigation(&mut self) {
        if let Some(p) = self.nested_pending.take() {
            remove_nested_temp_file(&p.current.temp_path);
        }
        cleanup_nested_levels(&self.nested_parents, self.nested_current.as_ref());
        self.nested_parents.clear();
        self.nested_current = None;
        self.nested_seq = self.nested_seq.wrapping_add(1);
    }

    /// Drill into the archive entry at `entry_idx` of the currently displayed level.
    pub(crate) fn enter_nested_archive(&mut self, entry_idx: usize) {
        if self.busy || self.nested_pending.is_some() {
            return;
        }
        let lang = self.config.language;
        if self.nested_parents.len() >= MAX_NESTED_DEPTH {
            self.status_message = tr(lang, Msg::NestedOpenFailedTitle).to_string();
            self.status_is_error = true;
            return;
        }
        let Some(parent_path) = self.active_archive_path() else {
            return;
        };
        let Some(entry) = self.entries.get(entry_idx).cloned() else {
            return;
        };
        if entry.is_dir || !is_nested_archive_entry(&entry.path) {
            return;
        }
        if entry.size > MAX_NESTED_ARCHIVE_BYTES {
            self.feedback_modal = Some(FeedbackState {
                title: tr(lang, Msg::NestedOpenFailedTitle).to_string(),
                message: tr(lang, Msg::NestedArchiveTooLarge)
                    .replace("{limit}", &fmt_bytes(MAX_NESTED_ARCHIVE_BYTES)),
                is_error: true,
            });
            return;
        }
        let Some(info) = self.archive_info.clone() else {
            return;
        };
        let label = {
            let s = short_name(&entry.path);
            if s.is_empty() {
                entry.path.clone()
            } else {
                s.to_string()
            }
        };
        let parent = NestedParent {
            entry_path: self.nested_current.as_ref().map(|c| c.entry_path.clone()),
            label: self.active_archive_label(),
            source_path: parent_path.clone(),
            is_temp: self.nested_current.is_some(),
            archive_info: info,
            entries: self.entries.clone(),
            entry_name_lower: self.entry_name_lower.clone(),
            risk_report: self.risk_report.clone(),
            archive_composition: self.archive_composition.clone(),
            current_dir: self.current_dir.clone(),
            health_report: self.health_report.clone(),
            health_stopped: self.health_stopped,
            health_error: self.health_error.clone(),
        };

        self.nested_seq = self.nested_seq.wrapping_add(1);
        let seq = self.nested_seq;
        let temp_dir = nested_temp_root().join(format!("{}-{}", std::process::id(), seq));
        let temp_path = temp_dir.join(sanitize_nested_filename(&label));
        let current = NestedCurrent {
            entry_path: entry.path.clone(),
            label: label.clone(),
            temp_path: temp_path.clone(),
        };
        let tab_id = self.active_tab_id().unwrap_or(0);
        self.nested_pending = Some(NestedPending {
            seq,
            tab_id,
            parent,
            current,
        });
        self.busy = true;
        self.status_is_error = false;
        self.busy_label = tr(lang, Msg::BusyOpening).replace("{path}", &label);
        self.taskbar.set_state(TaskbarState::Indeterminate);

        let tx = self.tx.clone();
        let enc = self.encoding;
        let pwd = if self.session_password.is_empty() {
            None
        } else {
            Some(self.session_password.clone())
        };
        let use_vault = self.vault_auto_try();
        let max_bytes = MAX_NESTED_ARCHIVE_BYTES.min(usize::MAX as u64) as usize;

        std::thread::spawn(move || {
            let result = (|| -> Result<(ArchiveInfo, Vec<ArchiveEntry>), String> {
                let bytes = HyperEngine::read_entry_bytes(
                    &parent_path,
                    &entry,
                    enc,
                    pwd.as_deref(),
                    use_vault,
                    max_bytes,
                )
                .map_err(|e| e.to_string())?;
                std::fs::create_dir_all(&temp_dir).map_err(|e| e.to_string())?;
                std::fs::write(&temp_path, &bytes).map_err(|e| e.to_string())?;
                drop(bytes);
                HyperEngine::list(&temp_path, enc, pwd.as_deref(), use_vault)
                    .map_err(|e| e.to_string())
            })();
            match result {
                Ok((info, entries)) => {
                    let entries = Arc::new(entries);
                    let name_lower = Arc::new(super::worker::build_name_lower(&entries));
                    let risk_report = super::worker::build_risk_report(&entries);
                    let _ = tx.send(WorkerMsg::NestedLoaded {
                        tab_id,
                        seq,
                        temp_path,
                        info,
                        entries,
                        name_lower,
                        risk_report,
                    });
                }
                Err(error) => {
                    let _ = std::fs::remove_dir_all(&temp_dir);
                    let _ = tx.send(WorkerMsg::NestedLoadFailed { tab_id, seq, error });
                }
            }
        });
    }

    /// Climb one nested level (used by the Up button / Backspace when not inside a folder).
    pub(crate) fn leave_nested_archive(&mut self) {
        let depth = self.nested_parents.len();
        if depth > 0 {
            self.navigate_to_archive_level(depth - 1);
        }
    }

    /// Jump to archive level `target` (0 = outer archive root, `nested_depth()` = current).
    /// Levels deeper than `target` are discarded and their temp caches removed.
    pub(crate) fn navigate_to_archive_level(&mut self, target: usize) {
        let depth = self.nested_parents.len();
        if target >= depth {
            return;
        }
        self.health_cancel.cancel();
        self.health_seq = self.health_seq.wrapping_add(1);
        if let Some(p) = self.nested_pending.take() {
            remove_nested_temp_file(&p.current.temp_path);
        }
        if let Some(cur) = self.nested_current.take() {
            remove_nested_temp_file(&cur.temp_path);
        }
        while self.nested_parents.len() > target + 1 {
            if let Some(p) = self.nested_parents.pop() {
                if p.is_temp {
                    remove_nested_temp_file(&p.source_path);
                }
            }
        }
        let Some(restored) = self.nested_parents.pop() else {
            return;
        };
        if let Some(entry_path) = restored.entry_path.clone() {
            self.nested_current = Some(NestedCurrent {
                entry_path,
                label: restored.label.clone(),
                temp_path: restored.source_path.clone(),
            });
        } else {
            self.nested_current = None;
        }

        self.archive_info = Some(restored.archive_info);
        self.entries = restored.entries;
        self.entry_name_lower = restored.entry_name_lower;
        self.risk_report = restored.risk_report;
        self.archive_composition = restored.archive_composition;
        self.current_dir = restored.current_dir;
        self.health_report = restored.health_report;
        self.health_stopped = restored.health_stopped;
        self.health_error = restored.health_error;
        self.health_scanning = false;
        self.health_progress = None;
        let open_panel = self
            .risk_report
            .as_ref()
            .is_some_and(|rep| rep.critical_count > 0);
        self.risk_panel_open = open_panel;
        self.thumb_cache.clear();
        self.filtered_indices.clear();
        self.selected_indices.clear();
        self.last_selected_row = None;
        self.drag_select.active = false;
        self.close_preview();
        self.rebuild_filter_and_sort();
    }
}
