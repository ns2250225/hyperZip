//! Shared dialog, search, task, and archive-risk state types.

use super::*;

/// Result of one in-archive content match (used by the full-text "find" feature).
#[derive(Debug, Clone)]
pub(crate) struct ContentHit {
    /// Index into `HyperZipApp::entries` of the file containing the match.
    pub(crate) entry_index: usize,
    /// Human-readable entry path inside the archive.
    pub(crate) path: String,
    /// A small line fragment surrounding the first match (for quick scanning).
    pub(crate) snippet: String,
    /// 1-based line number of the first match within the entry.
    pub(crate) line: u32,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum QuickTaskKind {
    SmartExtract,
    ExtractHere,
    ExtractToDest,
    ExtractEach,
    QuickAddZip,
    QuickAdd7z,
}

/// Form state for the batch format conversion dialog.
pub(crate) struct BatchConvertDialogState {
    pub sources: Vec<PathBuf>,
    pub target: hyperzip_core::ArchiveFormat,
    pub output_dir: String,
    /// 0 = unencrypted, 1 = keep source password, 2 = custom password.
    pub pwd_mode_idx: usize,
    pub custom_password: String,
    pub show_password: bool,
    pub encoding: hyperzip_core::encoding::EncodingChoice,
    pub jobs: usize,
    pub preset: CompressionPreset,
}

impl BatchConvertDialogState {
    pub fn new(sources: Vec<PathBuf>, target: hyperzip_core::ArchiveFormat) -> Self {
        Self {
            sources,
            target,
            output_dir: String::new(),
            pwd_mode_idx: 1,
            custom_password: String::new(),
            show_password: false,
            encoding: hyperzip_core::encoding::EncodingChoice::Auto,
            jobs: hyperzip_core::batch::default_convert_jobs(),
            preset: CompressionPreset::Balanced,
        }
    }
}

/// State of the optional WinFsp read-only mount dialog.
pub(crate) struct MountDialogState {
    pub drives: Vec<char>,
    pub drive_idx: usize,
    pub label: String,
    pub password: String,
    pub show_password: bool,
    pub use_vault: bool,
    pub status: String,
    pub is_error: bool,
    pub active: Vec<hyperzip_core::mount::MountRecord>,
}

impl MountDialogState {
    pub fn new(archive: Option<&std::path::Path>) -> Self {
        let drives = hyperzip_core::mount::free_drives();
        let label = archive
            .and_then(|p| p.file_stem())
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        Self {
            drives,
            drive_idx: 0,
            label,
            password: String::new(),
            show_password: false,
            use_vault: true,
            status: String::new(),
            is_error: false,
            active: {
                hyperzip_core::mount::prune_stale_mounts();
                hyperzip_core::mount::active_mounts()
            },
        }
    }

    pub fn selected_drive(&self) -> Option<char> {
        self.drives.get(self.drive_idx).copied()
    }
}

/// User choice when dropping files into a read-only container (e.g. .rar).
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReadonlyDropChoice {
    /// Repack original read-only archive into a writable .7z (dropped files merged in).
    RepackWithDropped,
    /// Repack original read-only archive into a writable .7z (no dropped files).
    RepackAlone,
    /// Dismiss the modal and compress the dropped files as a separate new archive.
    CompressSeparately,
}

/// Rubber-band (drag box) multi-selection state for the archive entry table.
#[derive(Default)]
pub(crate) struct DragSelectState {
    pub(crate) active: bool,
    pub(crate) start: egui::Pos2,
    pub(crate) current: egui::Pos2,
    /// 锚点所在的行号（浮点，含行内偏移）。按内容坐标保存，滚轮/自动滚动时
    /// 选区锚点跟着内容走，而不是固定在屏幕坐标上。
    pub(crate) anchor_row: f32,
    pub(crate) flip_mode: bool,
    pub(crate) snapshot: HashSet<usize>,
    pub(crate) body_rect: Option<egui::Rect>,
    pub(crate) row0_vis: usize,
    pub(crate) row0_top: f32,
    pub(crate) row_step: f32,
    pub(crate) row_height: f32,
    pub(crate) total_rows: usize,
}

#[derive(Clone)]
pub(crate) struct PendingExtractConflict {
    pub(crate) archive_path: PathBuf,
    pub(crate) dest: PathBuf,
    pub(crate) smart: bool,
    pub(crate) selected_entries: Vec<String>,
    pub(crate) count: usize,
    pub(crate) conflicts: Vec<String>,
    /// True when the pending operation should be pushed into the background queue
    /// instead of running immediately (queue extract path).
    pub(crate) to_queue: bool,
    /// Full request-level options captured when the request was made (queue path).
    pub(crate) extract_opts: Option<ExtractOptions>,
}

/// A background `modify_archive` request captured so the user can retry it after a
/// security-shield / bomb-size block, mirroring the shared security-bypass flow.
#[derive(Clone)]
pub(crate) struct PendingExtractRetry {
    pub(crate) archive_path: PathBuf,
    pub(crate) dest: PathBuf,
    pub(crate) smart: bool,
    pub(crate) selected_entries: Vec<String>,
    pub(crate) overwrite_policy: OverwritePolicy,
}

/// Action executed when the user confirms the generic modal (`showConfirm` parity).
pub(crate) enum ConfirmAction {
    /// Delete the given entry paths from the currently open archive.
    DeleteEntries(Vec<String>),
    /// "Extract everything anyway" from the risk panel.
    ExtractAllAnyway,
    /// Retry the blocked extraction with the security shield relaxed.
    SecurityBypass(Box<PendingExtractRetry>),
    /// Close the settings dialog and discard unsaved shell-menu edits.
    DiscardShellChanges,
    /// Discard unsaved built-in editor changes and close the editor modal.
    DiscardEditorChanges,
}

/// Pending generic confirmation modal (Standard `showConfirm`).
pub(crate) struct ConfirmState {
    pub(crate) title: String,
    pub(crate) message: String,
    pub(crate) action: ConfirmAction,
}

/// Pending generic feedback modal (Standard `showFeedback`).
pub(crate) struct FeedbackState {
    pub(crate) title: String,
    pub(crate) message: String,
    pub(crate) is_error: bool,
}

/// Action executed when the user submits the generic prompt modal (`showPrompt` parity).
pub(crate) enum PromptAction {
    /// Assign the built-in shell verb into a brand-new submenu group.
    NewShellGroup(String),
    /// Edit the open archive's comment (empty = remove it).
    EditArchiveComment,
    /// Rename one entry inside the open archive (payload is the old entry path).
    RenameEntry(String),
    /// Move selected entries into a destination folder inside the open archive (payload = entry paths).
    MoveEntries(Vec<String>),
}

/// Pending generic prompt (single-line text) modal.
pub(crate) struct PromptState {
    pub(crate) title: String,
    pub(crate) label: String,
    pub(crate) value: String,
    pub(crate) action: PromptAction,
}

pub(crate) struct ConfirmNewFolderState {
    pub(crate) suggested_folder: String,
    pub(crate) is_desktop: bool,
    pub(crate) scanning: bool,
    pub(crate) summary: Option<hyperzip_core::formats::ArchiveRootSummary>,
}

pub(crate) struct QuickTaskState {
    pub(crate) title: String,
    pub(crate) source_paths: Vec<PathBuf>,
    pub(crate) dest_path: PathBuf,
    pub(crate) kind: QuickTaskKind,
    pub(crate) result_path: Option<PathBuf>,
    pub(crate) reveal_file: bool,
    pub(crate) completed_at: Option<Instant>,
    pub(crate) auto_close: bool,
    pub(crate) password_needed: bool,
    pub(crate) confirm_new_folder: Option<ConfirmNewFolderState>,
}

#[allow(clippy::large_enum_variant)]
pub(crate) enum WorkerMsg {
    Progress(ProgressEvent),
    ArchiveLoaded {
        tab_id: u64,
        info: ArchiveInfo,
        entries: Arc<Vec<ArchiveEntry>>,
        name_lower: Arc<Vec<String>>,
        risk_report: ArchiveRiskReport,
    },
    ArchiveLoadError {
        tab_id: u64,
        error: String,
    },
    /// A nested archive entry finished materializing + listing.
    NestedLoaded {
        tab_id: u64,
        seq: u64,
        temp_path: PathBuf,
        info: ArchiveInfo,
        entries: Arc<Vec<ArchiveEntry>>,
        name_lower: Arc<Vec<String>>,
        risk_report: ArchiveRiskReport,
    },
    /// A nested archive entry could not be read or parsed.
    NestedLoadFailed {
        tab_id: u64,
        seq: u64,
        error: String,
    },
    /// Background filter/sort pass finished. `seq` guards against stale results.
    FilterSortDone {
        seq: u64,
        indices: Vec<usize>,
    },
    /// Encoding re-decode finished on a worker thread.
    EntriesRedecoded {
        entries: Arc<Vec<ArchiveEntry>>,
        name_lower: Arc<Vec<String>>,
        risk_report: ArchiveRiskReport,
        detected: String,
    },
    OperationDone {
        message: String,
        result_path: Option<PathBuf>,
        reveal_file: bool,
    },
    #[allow(dead_code)]
    BatchExtractFinished {
        ok: usize,
        failed: usize,
        total_files: usize,
        cancelled: bool,
        error_details: String,
        result_dir: Option<PathBuf>,
    },
    BatchConvertFinished {
        ok: usize,
        failed: usize,
        cancelled: bool,
        error_details: String,
        result_dir: Option<PathBuf>,
    },
    RepairDone(RepairReport),
    /// In-archive add/delete finished; the archive should be reopened.
    ModifyDone {
        archive: PathBuf,
        message: String,
    },
    /// In-archive add/delete failed.
    ModifyFailed {
        archive: PathBuf,
        error: String,
    },
    HashDone(FileHashes),
    HashBatchDone,
    /// Checksum manifest written to disk on a worker thread.
    HashManifestExported {
        path: PathBuf,
        count: usize,
    },
    ManifestDone(ManifestVerifyReport),
    #[allow(dead_code)]
    Par2CreateDone(Par2CreateReport),
    Par2VerifyDone(Par2VerifyReport),
    #[allow(dead_code)]
    Par2RepairDone(Par2RepairReport),
    HealthDone {
        seq: u64,
        report: HealthReport,
    },
    HealthFailed {
        seq: u64,
        error: String,
    },
    /// Live background health-scan progress.
    HealthProgress {
        seq: u64,
        processed: usize,
        total: usize,
    },
    /// Digest computed by the minimal quick-hash dialog.
    QuickHashDone(String),
    QuickHashFailed(String),
    DiffDone(ArchiveDiffReport),
    DiffFailed(String),
    PatchDone(CompressReport),
    ClipboardCopyDone(usize),
    ClipboardCopyFailed(String),
    Error(String),
    /// Streaming in-archive content search progress (one file scanned).
    ContentSearchProgress {
        scanned: usize,
        total: usize,
    },
    /// A new in-archive content match, streamed as soon as a file yields a hit.
    ContentSearchHit(ContentHit),
    /// In-archive content search finished cleanly.
    ContentSearchDone,
    /// Quick root-layout scan result for the single-file extract new-folder prompt.
    ExtractRootSummary(Option<hyperzip_core::formats::ArchiveRootSummary>),
    /// Background preview read finished.
    PreviewLoaded {
        seq: u64,
        entry_idx: usize,
        path: String,
        size: u64,
        result: Result<Vec<u8>, String>,
    },
    /// Background grid thumbnail decode finished.
    ThumbLoaded {
        gen: u64,
        tab_id: u64,
        entry_idx: usize,
        result: Result<ThumbImage, String>,
    },
    /// Background read for the built-in editor finished.
    EditLoaded {
        seq: u64,
        entry_idx: usize,
        archive: PathBuf,
        path: String,
        result: Result<Vec<u8>, String>,
        truncated: bool,
        prefer_external: bool,
    },
    /// Built-in or external write-back succeeded.
    EntrySaveDone {
        origin: EditSaveOrigin,
        archive: PathBuf,
        entry_path: String,
        session_id: Option<u64>,
        bytes_written: usize,
    },
    /// Built-in or external write-back failed.
    EntrySaveFailed {
        origin: EditSaveOrigin,
        archive: PathBuf,
        entry_path: String,
        session_id: Option<u64>,
        error: String,
    },
    /// Watcher detected a save from the external editor.
    ExternalEditChanged {
        session_id: u64,
        bytes: Vec<u8>,
    },
    /// The third-party app launch for an Office/CSV entry finished (or failed).
    ExternalDocOpened {
        session_id: u64,
        initial_hash: u64,
        result: Result<(), String>,
    },
    /// Cross-archive entry copy (drag & drop) succeeded.
    CrossCopyDone {
        archive: PathBuf,
        message: String,
        restore_dir: String,
    },
    /// Cross-archive entry copy failed.
    CrossCopyFailed {
        archive: PathBuf,
        error: String,
        restore_dir: String,
    },
    /// Background update check finished (manifest signature verified).
    UpdateCheckDone(Result<UpdateCheckResult, String>),
    /// Update asset download progress.
    UpdateProgress {
        downloaded: u64,
        total: u64,
    },
    /// Update asset downloaded and signature-verified.
    UpdateDownloaded(Result<(UpdateCheckResult, VerifiedDownload), String>),
    /// Verified update applied in place (or MSI installer launched).
    UpdateApplied(Result<ApplyOutcome, String>),
}

/// Auto-update workflow state shown in Settings → About and updated from worker messages.
#[allow(clippy::large_enum_variant)]
#[derive(Clone)]
pub(crate) enum UpdatePhase {
    Idle,
    Checking,
    UpToDate {
        latest: String,
    },
    Available(UpdateCheckResult),
    Downloading {
        version: String,
        asset_name: String,
        downloaded: u64,
        total: u64,
    },
    Verifying {
        version: String,
    },
    Applying {
        version: String,
    },
    Installed {
        version: String,
        message: String,
        restart_ready: bool,
    },
    Failed {
        message: String,
    },
}

impl UpdatePhase {
    pub(crate) fn is_busy(&self) -> bool {
        matches!(
            self,
            UpdatePhase::Checking
                | UpdatePhase::Downloading { .. }
                | UpdatePhase::Verifying { .. }
                | UpdatePhase::Applying { .. }
        )
    }
}

/// Where an entry write-back originated.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum EditSaveOrigin {
    Builtin,
    External,
}

/// Watched external-editor session bound to an open editor modal.
pub(crate) struct ExternalEditorSession {
    pub(crate) session_id: u64,
    /// Temp file handed to the external editor (polled for user saves).
    pub(crate) temp_path: PathBuf,
    /// Private temp directory cleaned up when the session ends.
    pub(crate) temp_dir: PathBuf,
    /// Cancels the background file watcher thread.
    pub(crate) cancel: CancelToken,
    /// Human-readable status line (launch / auto write-back result).
    pub(crate) status: String,
    pub(crate) status_is_error: bool,
    pub(crate) write_in_flight: bool,
    /// Latest bytes observed by the watcher while a write was already in flight.
    pub(crate) pending_bytes: Option<Vec<u8>>,
}

/// One write-back of a single entry into an archive. All jobs run one at a time
/// through `HyperZipApp::write_back_queue` so concurrent auto-saves can never
/// rewrite the same archive simultaneously.
pub(crate) struct WriteBackJob {
    pub(crate) archive: PathBuf,
    pub(crate) entry_path: String,
    pub(crate) bytes: Vec<u8>,
    pub(crate) origin: EditSaveOrigin,
    pub(crate) session_id: Option<u64>,
}

/// An Office / CSV entry opened with a third-party application on a private temp
/// copy. The watcher thread keeps that copy in sync with the archive: whenever
/// the app saves the file, the new bytes are recompressed back into the archive.
pub(crate) struct ExternalDocSession {
    pub(crate) session_id: u64,
    pub(crate) archive: PathBuf,
    pub(crate) entry_path: String,
    /// Temp copy handed to the third-party app (watched for saves).
    pub(crate) temp_path: PathBuf,
    /// Private temp directory cleaned up when the session ends.
    pub(crate) temp_dir: PathBuf,
    /// Cancels the background watcher thread.
    pub(crate) cancel: CancelToken,
    /// True once the third-party app launched successfully.
    pub(crate) launched: bool,
    /// False for read-only archive formats (view-only temp copy, no write-back).
    pub(crate) writable: bool,
    pub(crate) write_in_flight: bool,
    /// Latest bytes observed by the watcher while a write was already in flight.
    pub(crate) pending_bytes: Option<Vec<u8>>,
    /// Bytes of the write-back currently queued / running for this session.
    pub(crate) flushing: Option<Vec<u8>>,
    /// Bytes most recently written back into the archive successfully.
    pub(crate) last_forwarded: Option<Vec<u8>>,
    /// Fingerprint of the bytes originally extracted into the temp copy, so
    /// stopping an untouched session does not rewrite the archive needlessly.
    pub(crate) initial_hash: u64,
}

/// Built-in text/config editor state for one archive entry (with optional external-editor session).
pub(crate) struct EditorState {
    pub(crate) archive: PathBuf,
    pub(crate) entry_path: String,
    pub(crate) text: String,
    pub(crate) original_text: String,
    /// Truncated (> MAX_EDIT_BYTES) or non-writable archive: editing disabled.
    pub(crate) read_only: bool,
    pub(crate) truncated: bool,
    /// Initial archive read is still in flight.
    pub(crate) loading: bool,
    pub(crate) save_in_flight: bool,
    pub(crate) error: Option<String>,
    pub(crate) external: Option<ExternalEditorSession>,
    /// True when the user asked to open straight in the external editor.
    pub(crate) prefer_external: bool,
}

impl EditorState {
    pub(crate) fn is_dirty(&self) -> bool {
        !self.read_only && !self.loading && self.text != self.original_text
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ActiveDialog {
    None,
    Compress,
    Hash,
    /// Minimal "compute one digest" dialog opened from the health strip.
    QuickHash,
    Recovery,
    Diff,
    Settings,
    PasswordPrompt,
    MissingVolumeRelocate,
    ExtractConflict,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum SettingsTab {
    General,
    Appearance,
    Associations,
    Security,
    Vault,
    About,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum SortColumn {
    Name,
    Size,
    Packed,
    Ratio,
    Method,
}

/// How the current archive's entries are presented in the workspace.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum ViewMode {
    List,
    Grid,
}

/// Initial view for a newly opened archive tab: comic-book archives (`.cbz` /
/// `.cbr`) open directly in the thumbnail grid; everything else starts as a list.
pub(crate) fn initial_view_mode_for_path(path: &Path) -> ViewMode {
    if is_comic_archive_path(path) {
        ViewMode::Grid
    } else {
        ViewMode::List
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum SearchScope {
    Folder,
    Subfolders,
    Archive,
}

impl SearchScope {
    pub(crate) fn label(self, lang: hyperzip_core::config::Language) -> &'static str {
        match self {
            SearchScope::Folder => match lang {
                hyperzip_core::config::Language::ZhCn => "当前文件夹",
                hyperzip_core::config::Language::EnUs => "Current folder",
                hyperzip_core::config::Language::JaJp => "現在のフォルダー",
            },
            SearchScope::Subfolders => match lang {
                hyperzip_core::config::Language::ZhCn => "含子文件夹",
                hyperzip_core::config::Language::EnUs => "Include subfolders",
                hyperzip_core::config::Language::JaJp => "サブフォルダーを含む",
            },
            SearchScope::Archive => match lang {
                hyperzip_core::config::Language::ZhCn => "整个压缩包",
                hyperzip_core::config::Language::EnUs => "Entire archive",
                hyperzip_core::config::Language::JaJp => "アーカイブ全体",
            },
        }
    }
}

#[derive(Clone)]
pub(crate) struct RiskEntry {
    pub(crate) path: String,
    pub(crate) level: hyperzip_core::RiskLevel,
    pub(crate) reasons: Vec<hyperzip_core::FileRiskKind>,
    pub(crate) summary_zh: String,
    pub(crate) summary_en: String,
}

impl RiskEntry {
    /// Localized risk summary (Japanese falls back to the English text, which the
    /// core layer always provides).
    pub(crate) fn summary(&self, lang: hyperzip_core::config::Language) -> &str {
        match lang {
            hyperzip_core::config::Language::ZhCn => &self.summary_zh,
            hyperzip_core::config::Language::EnUs | hyperzip_core::config::Language::JaJp => {
                &self.summary_en
            }
        }
    }
}

#[derive(Clone)]
pub(crate) struct ArchiveRiskReport {
    pub(crate) critical_count: usize,
    pub(crate) warning_count: usize,
    pub(crate) flagged: Vec<RiskEntry>,
}

impl HyperZipApp {
    /// Risk findings currently visible under the configured security display options.
    pub(crate) fn visible_risk_report(&self) -> Option<ArchiveRiskReport> {
        let rep = self.risk_report.as_ref()?;
        let policy = &self.config.security;
        let flagged: Vec<RiskEntry> = rep
            .flagged
            .iter()
            .filter(|r| hyperzip_core::is_risk_visible(r.level, &r.reasons, policy))
            .cloned()
            .collect();
        let critical_count = flagged
            .iter()
            .filter(|r| r.level == hyperzip_core::RiskLevel::Critical)
            .count();
        Some(ArchiveRiskReport {
            critical_count,
            warning_count: flagged.len() - critical_count,
            flagged,
        })
    }
}

#[derive(Clone)]
pub(crate) struct AdvSearchState {
    pub(crate) include: String,
    pub(crate) phrase: String,
    pub(crate) exclude: String,
    pub(crate) ext: String,
    pub(crate) path: String,
    pub(crate) size_op: String,
    pub(crate) size_val: String,
    pub(crate) size_unit: String,
    pub(crate) size_val2: String,
    pub(crate) size_unit2: String,
    pub(crate) pisize_op: String,
    pub(crate) pisize_val: String,
    pub(crate) pisize_unit: String,
    pub(crate) pisize_val2: String,
    pub(crate) pisize_unit2: String,
    pub(crate) date_mode: String,
    pub(crate) date_from: String,
    pub(crate) date_to: String,
    pub(crate) kind: EntryTypeFilter,
    pub(crate) case_sensitive: bool,
    pub(crate) fullpath: bool,
    pub(crate) regex: bool,
    pub(crate) extra_tokens: Vec<String>,
}

/// 界面缩放变更后的待确认状态：倒计时结束前用户未点击「保留」则自动恢复上一挡位，
/// 防止缩放挡位选错导致界面无法操作。
#[derive(Clone, Copy)]
pub(crate) struct PendingScaleConfirm {
    pub(crate) applied: f32,
    pub(crate) previous: f32,
    pub(crate) deadline: Instant,
}

impl Default for AdvSearchState {
    fn default() -> Self {
        Self {
            include: String::new(),
            phrase: String::new(),
            exclude: String::new(),
            ext: String::new(),
            path: String::new(),
            size_op: String::new(),
            size_val: String::new(),
            size_unit: "mb".to_string(),
            size_val2: String::new(),
            size_unit2: "mb".to_string(),
            pisize_op: String::new(),
            pisize_val: String::new(),
            pisize_unit: "mb".to_string(),
            pisize_val2: String::new(),
            pisize_unit2: "mb".to_string(),
            date_mode: String::new(),
            date_from: String::new(),
            date_to: String::new(),
            kind: EntryTypeFilter::All,
            case_sensitive: false,
            fullpath: false,
            regex: false,
            extra_tokens: Vec::new(),
        }
    }
}
