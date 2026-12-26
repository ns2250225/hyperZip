//! HyperZip Native GPU-Accelerated Desktop Application (`egui` / `eframe`).
//!
//! Features:
//! - Million-entry virtual scrolling table (`TableBuilder::body().rows(...)`)
//! - Live substring & regex filtering + sorting + directory navigation
//! - Instant Spacebar / double-click preview (code syntax highlighting, JSON/XML, Markdown, Images, Hex)
//! - Native Windows virtual file stream drag-and-drop (`IDataObject` + `DoDragDrop`)
//! - Windows `ITaskbarList3` progress bar sync & dark/light theme adaptation
//! - Full dialogs: Create Archive (4 presets, codecs, Smart Store, AES-256, Split Volumes, PAR2 Recovery),
//!   Hash Verifier (BLAKE3/SHA-256/CRC32 + manifest), PAR2 Recovery/Repair, DPAPI Password Vault,
//!   Settings & Win11 Shell Integration, 1M-Entry Virtual List Benchmark Mode.

pub(crate) use crate::ui::preview::{
    build_preview, PreviewContent, PreviewMode, MAX_PREVIEW_BYTES,
};
pub(crate) use crossbeam_channel::{unbounded, Receiver, Sender};
pub(crate) use egui::{Color32, Context, Key, RichText, Ui};
pub(crate) use egui_extras::{Column, TableBuilder};
pub(crate) use hyperzip_core::config::{HyperConfig, ThemeMode};
pub(crate) use hyperzip_core::diff::{ArchiveDiffReport, DiffKind, DiffOptions};
pub(crate) use hyperzip_core::encoding::{redecode_entries, EncodingChoice};
pub(crate) use hyperzip_core::hash::{self, FileHashes, HashAlgorithm, ManifestVerifyReport};
pub(crate) use hyperzip_core::health::HealthReport;
pub(crate) use hyperzip_core::par2::{self, Par2CreateReport, Par2RepairReport, Par2VerifyReport};
pub(crate) use hyperzip_core::types::{
    ArchiveEntry, ArchiveInfo, CancelToken, CodecChoice, CompressOptions, CompressionPreset,
    ExtractOptions, FaultPolicy, OverwritePolicy, ProgressCallback, ProgressEvent, RepairReport,
};
pub(crate) use hyperzip_core::updater::{ApplyOutcome, UpdateCheckResult, VerifiedDownload};
pub(crate) use hyperzip_core::vault::{PasswordVault, VaultEntrySummary};
pub(crate) use hyperzip_core::{CompressReport, HyperEngine};
pub(crate) use hyperzip_win::cpu::{
    detect_cpu_topology, detect_simd, CoreMode, CpuTopology, SimdCapabilities,
};
pub(crate) use hyperzip_win::drag_drop::{start_virtual_file_drag, VirtualDragItem};
pub(crate) use hyperzip_win::taskbar::{TaskbarProgress, TaskbarState};
pub(crate) use hyperzip_win::theme::is_system_dark_mode;
pub(crate) use std::collections::{HashSet, VecDeque};
pub(crate) use std::path::{Path, PathBuf};
pub(crate) use std::sync::Arc;
pub(crate) use std::time::Instant;

pub(crate) use crate::filter::{CompiledFilter, EntryTypeFilter, FilterOptions};

mod appearance;
mod clipboard;
pub(crate) mod hash_history;
mod helpers;
mod launch;
mod lifecycle;
mod nested;
pub(crate) mod queue;
pub(crate) mod single_instance;
mod state;
mod tabs;
mod thumbnails;
mod update;
mod vault;
mod window_activation;
mod worker;

pub(crate) use clipboard::{
    clipboard_read_password, clipboard_write_secret, looks_like_password, preview_clip,
};
pub(crate) use hash_history::{
    load_hash_history, parse_hash_algorithm, write_single_checksum_file, HashHistoryEntry,
};
pub(crate) use launch::is_desktop_dir;
pub use launch::LaunchAction;
pub(crate) use nested::*;
pub(crate) use state::*;
pub(crate) use thumbnails::{
    is_comic_archive_path, is_grid_image_path, spawn_thumbnail_workers, ThumbImage, ThumbLookup,
    ThumbRequest, ThumbnailCache,
};
pub(crate) use window_activation::activate_window;
pub(crate) use worker::{
    format_supports_entry_edit, is_external_app_entry, ratio_percent, short_name,
};

pub(crate) use helpers::{
    compute_unique_archive_path, compute_unique_archive_path_for_many, fmt_bytes, open_in_explorer,
};
pub(crate) use queue::{QueueOp, QueueTask, QueueTaskState, QueueWorkerMsg};
pub(crate) use tabs::{norm_tab_path, ArchiveTab};

pub struct HyperZipApp {
    pub(crate) config: HyperConfig,
    pub(crate) simd: SimdCapabilities,
    pub(crate) topo: CpuTopology,
    pub(crate) taskbar: TaskbarProgress,

    // Current archive state
    pub(crate) tabs: Vec<ArchiveTab>,
    pub(crate) active_tab: Option<usize>,
    pub(crate) next_tab_id: u64,
    pub(crate) dragging_tab_id: Option<u64>,
    pub(crate) dragging_tab_origin: Option<egui::Pos2>,
    pub(crate) tab_bar_rect: Option<egui::Rect>,
    pub(crate) ipc_rx: Option<Receiver<Vec<PathBuf>>>,
    /// Native window handle of the main window, captured for Win32 activation.
    pub(crate) main_hwnd: Option<isize>,
    pub(crate) current_path: Option<PathBuf>,
    pub(crate) archive_info: Option<ArchiveInfo>,
    pub(crate) entries: Arc<Vec<ArchiveEntry>>,
    pub(crate) entry_name_lower: Arc<Vec<String>>,
    pub(crate) filtered_indices: Vec<usize>,
    pub(crate) filter_seq: u64,
    pub(crate) filter_pending: bool,
    /// Whether the in-flight filter pass should show loading indicators.
    /// Pure re-sorts keep this false so the UI never flashes a spinner/progress bar.
    pub(crate) filter_progress: bool,
    pub(crate) filter_debounce_deadline: Option<Instant>,
    pub(crate) search_focus_requested: bool,
    pub(crate) content_search_hint_at: Option<Instant>,
    pub(crate) pending_scale_confirm: Option<PendingScaleConfirm>,
    pub(crate) selected_indices: HashSet<usize>,
    pub(crate) last_selected_row: Option<usize>,
    pub(crate) drag_out_guard: bool,
    pub(crate) drag_select: DragSelectState,
    /// Current archive view: virtual table list or thumbnail grid.
    pub(crate) view_mode: ViewMode,
    /// Screen-space rect of the main workspace (drop target for "add to archive").
    pub(crate) main_workspace_rect: Option<egui::Rect>,
    /// Bounded thumbnail cache + channels for the grid view.
    pub(crate) thumb_cache: ThumbnailCache,
    pub(crate) thumb_tx: Sender<ThumbRequest>,

    // Search, sorting & encoding
    pub(crate) search_query: String,
    pub(crate) filter_type: EntryTypeFilter,
    pub(crate) filter_case_sensitive: bool,
    pub(crate) filter_match_path: bool,
    pub(crate) use_regex: bool,
    pub(crate) show_filter_help: bool,
    pub(crate) sort_col: SortColumn,
    pub(crate) sort_asc: bool,
    pub(crate) encoding: EncodingChoice,
    pub(crate) session_password: String,
    pub(crate) show_session_password: bool,
    pub(crate) remember_session_password: bool,
    pub(crate) password_clip_checked: bool,
    pub(crate) password_clip_hint: String,

    // Nested archive navigation (in-archive archive drill-down)
    pub(crate) nested_parents: Vec<NestedParent>,
    pub(crate) nested_current: Option<NestedCurrent>,
    pub(crate) nested_pending: Option<NestedPending>,
    pub(crate) nested_seq: u64,

    // Standard-layout navigation / search options / pre-extract risk scan
    pub(crate) current_dir: String,
    /// Folder to re-enter once the next archive load finishes (after in-archive modify).
    pub(crate) dir_restore: Option<String>,
    pub(crate) search_scope: SearchScope,
    pub(crate) sf_size: String,
    pub(crate) sf_date: String,
    pub(crate) show_search_opts: bool,
    pub(crate) menu_advanced_open: bool,
    pub(crate) risk_report: Option<ArchiveRiskReport>,
    /// File-type composition of the currently open archive (format badge / high-risk confirm).
    pub(crate) archive_composition: Option<hyperzip_core::ArchiveComposition>,
    /// Detected encryption strength (ZipCrypto risk / AES-256 / …).
    pub(crate) archive_encryption: hyperzip_core::ArchiveEncryption,
    pub(crate) risk_panel_open: bool,
    pub(crate) adv_search_open: bool,
    pub(crate) adv: AdvSearchState,
    pub(crate) repack_modal_open: bool,
    pub(crate) repack_format_7z: bool,
    pub(crate) batch_convert_modal: Option<BatchConvertDialogState>,
    /// Optional WinFsp read-only mount dialog state.
    pub(crate) mount_modal: Option<MountDialogState>,
    /// Live WinFsp dispatcher handles; dropping them unmounts the drives.
    pub(crate) mount_handles: Vec<hyperzip_win::winfsp_mount::MountHandle>,
    /// Phase 3.5: repack dictionary size (MB), 1..=128, default 32.
    pub(crate) repack_dict_mb: u32,

    // Full-text content search (7-Zip "find in archive" style, streaming & non-fully-extracted)
    pub(crate) content_search_active: bool,
    pub(crate) content_query: String,
    pub(crate) content_search_hits: Vec<ContentHit>,
    pub(crate) content_search_done: bool,
    pub(crate) content_search_scanned: usize,
    pub(crate) content_search_total: usize,

    // Preview modal
    pub(crate) show_preview: bool,
    pub(crate) preview_content: Option<PreviewContent>,
    pub(crate) preview_entry_idx: Option<usize>,
    pub(crate) preview_mode: Option<PreviewMode>,
    pub(crate) preview_loading: bool,
    pub(crate) preview_loading_started: Option<Instant>,
    pub(crate) preview_seq: u64,
    // In-archive text/config editor (built-in modal + external editor watcher)
    pub(crate) editor: Option<EditorState>,
    pub(crate) edit_seq: u64,
    pub(crate) next_edit_session: u64,
    /// Entry path to re-select once the next archive reload finishes.
    pub(crate) select_after_reload: Option<String>,
    /// Office / CSV entries opened through a third-party app on a temp copy
    /// (watched for saves, recompressed back into their archive automatically).
    pub(crate) external_docs: Vec<ExternalDocSession>,
    /// Serialized in-archive byte write-backs (built-in editor, external editor,
    /// Office/CSV auto write-back): only one runs at a time.
    pub(crate) write_back_queue: VecDeque<WriteBackJob>,
    pub(crate) write_back_active: bool,

    // Native OLE drop target (cross-window archive-entry drag & drop)
    pub(crate) tab_drop_rects: Vec<(u64, egui::Rect)>,
    pub(crate) drop_tx: Sender<hyperzip_win::drop_target::DropEvent>,
    pub(crate) drop_rx: Receiver<hyperzip_win::drop_target::DropEvent>,
    pub(crate) drop_target_installed: bool,
    pub(crate) drop_target_failed: bool,
    /// A cross-archive entry copy / filesystem drop write is running.
    pub(crate) drop_copy_in_flight: bool,

    // Background task & progress
    pub(crate) tx: Sender<WorkerMsg>,
    pub(crate) rx: Receiver<WorkerMsg>,
    pub(crate) busy: bool,
    pub(crate) busy_label: String,
    pub(crate) progress: Option<ProgressEvent>,
    pub(crate) cancel_token: CancelToken,
    pub(crate) status_message: String,
    pub(crate) status_is_error: bool,

    // Active modal dialog & form states
    pub(crate) dialog: ActiveDialog,
    pub(crate) settings_tab: SettingsTab,
    pub(crate) settings_scroll_reset: bool,
    pub(crate) settings_custom_open: bool,
    pub(crate) settings_hex_input: String,
    /// Filter text for the archive-extension list in the "文件关联" settings tab.
    pub(crate) assoc_search: String,
    /// Snapshot of shell builtin overrides taken when the settings dialog opens
    /// or after a successful save; used for dirty detection.
    pub(crate) shell_overrides_snapshot: Vec<hyperzip_core::config::BuiltinShellItemOverride>,
    /// Verb currently being assigned to a brand-new submenu group (inline editor).
    pub(crate) shell_new_group_for: Option<String>,

    // Create Archive dialog fields
    pub(crate) comp_inputs: Vec<PathBuf>,
    pub(crate) comp_output: String,
    /// Active compress-dialog format pill (index into ui::dialogs::COMPRESS_FORMATS).
    pub(crate) comp_format_idx: usize,
    pub(crate) comp_preset: CompressionPreset,
    pub(crate) comp_codec: CodecChoice,
    pub(crate) comp_level: i32,
    pub(crate) comp_dict_mb: u32,
    pub(crate) comp_smart_store: bool,
    pub(crate) comp_solid_cluster: bool,
    pub(crate) comp_zip_mt_parallel: bool,
    /// Zstd custom dictionary (`.tar.zst` / `.zst`): auto-sample inputs + embed trained dict.
    pub(crate) comp_zstd_dict: bool,
    /// Maximum trained Zstd dictionary size in KB (16..=110).
    pub(crate) comp_zstd_dict_kb: u32,
    /// `.tar.*` hard-link deduplication (duplicate content stored once as TAR hard links).
    pub(crate) comp_tar_hardlink: bool,
    pub(crate) comp_exclude: String,
    /// Multi-line mixed compression strategy rules (one `pattern = codec[:level]` per line).
    pub(crate) comp_rules: String,
    pub(crate) comp_password: String,
    pub(crate) comp_show_password: bool,
    pub(crate) comp_encrypt_headers: bool,
    pub(crate) comp_comment: String,
    pub(crate) comp_split_mb: u32,
    pub(crate) comp_recovery_pct: u8,
    pub(crate) comp_privacy_mode: bool,
    pub(crate) comp_delete_sources: bool,
    pub(crate) comp_save_to_vault: bool,
    /// SFX (self-extracting `.exe`) dialog fields: default extraction dir,
    /// post-extract command, window title, password hint.
    pub(crate) comp_sfx_default_dir: String,
    pub(crate) comp_sfx_run_cmd: String,
    pub(crate) comp_sfx_title: String,
    pub(crate) comp_sfx_pwd_hint: String,
    /// Cached file-type composition of the current compress inputs and the key it was computed for.
    pub(crate) comp_composition: Option<hyperzip_core::ArchiveComposition>,
    pub(crate) comp_composition_key: String,
    /// Background pre-compression smart analysis (duplicates / Top-N usage / suggestions).
    pub(crate) comp_analysis: Option<hyperzip_core::PreCompressAnalysis>,
    pub(crate) comp_analysis_rx:
        Option<std::sync::mpsc::Receiver<Option<hyperzip_core::PreCompressAnalysis>>>,

    /// Hash dialog fields
    pub(crate) hash_target: String,
    pub(crate) hash_results: Vec<FileHashes>,
    pub(crate) hash_history: Vec<HashHistoryEntry>,
    pub(crate) manifest_report: Option<ManifestVerifyReport>,
    /// Algorithm used when exporting a checksum manifest (SHA-256 / BLAKE3 / CRC32).
    pub(crate) hash_export_algo: HashAlgorithm,
    /// Minimal quick-hash dialog state (opened from the health strip).
    pub(crate) qh_algo: HashAlgorithm,
    pub(crate) qh_running: bool,
    pub(crate) qh_result: Option<String>,
    pub(crate) qh_error: Option<String>,
    /// Digital signature/verification state inside the Hash dialog.
    pub(crate) sign_algo: hyperzip_core::SignAlgorithm,
    pub(crate) sign_mode_verify: bool,
    pub(crate) sm2_secret_key: String,
    pub(crate) sm2_public_key: String,
    pub(crate) sm2_dist_id: String,
    pub(crate) sm2_sig_path: String,
    pub(crate) sm2_status: Option<(bool, String)>,

    // Recovery & repair dialog fields
    pub(crate) rec_target: String,
    pub(crate) rec_redundancy: u8,
    pub(crate) rec_status: String,
    /// Cached hardware GPU adapters as `(id, display_name)`.
    pub(crate) gpu_adapters: Vec<(String, String)>,

    // Background health dashboard (auto-runs after opening an archive)
    pub(crate) health_report: Option<HealthReport>,
    pub(crate) health_scanning: bool,
    /// Set when the user cancelled the running scan (shows "已停止校验").
    pub(crate) health_stopped: bool,
    /// Entries verified so far / scheduled total for the running scan.
    pub(crate) health_progress: Option<(usize, usize)>,
    pub(crate) health_error: Option<String>,
    pub(crate) health_seq: u64,
    pub(crate) health_cancel: CancelToken,

    // Archive diff / incremental patch dialog fields
    pub(crate) diff_base: String,
    pub(crate) diff_target: String,
    /// Per-archive passwords (empty = fall back to the session password).
    pub(crate) diff_base_password: String,
    pub(crate) diff_target_password: String,
    /// Whether entries identical on both sides are listed in the report.
    pub(crate) diff_include_identical: bool,
    pub(crate) diff_report: Option<ArchiveDiffReport>,
    pub(crate) diff_status: String,

    // DPAPI Vault fields
    pub(crate) vault_entries: Vec<VaultEntrySummary>,
    pub(crate) vault_new_label: String,
    pub(crate) vault_new_password: String,
    pub(crate) vault_show_password: bool,
    pub(crate) vault_unlocked: bool,
    /// Whether the system exposes a usable Windows Hello authenticator (probed lazily).
    pub(crate) vault_hello_available: Option<bool>,
    pub(crate) vault_hello_status: String,
    pub(crate) vault_status: String,
    pub(crate) vault_edit_id: Option<u64>,
    pub(crate) vault_edit_label: String,
    pub(crate) vault_edit_password: String,
    pub(crate) vault_edit_show: bool,

    // Pending strong confirmation for risky archive entry (RTLO / double ext / script)
    pub(crate) pending_risk_entry: Option<(usize, hyperzip_core::FileRiskReport)>,

    // Pending drop confirmation when user drags files into a read-only archive (e.g. .rar).
    // Holds the dropped file paths waiting for the user to choose repack vs. separate compress.
    pub(crate) pending_readonly_drop: Option<Vec<PathBuf>>,

    // Startup benchmark stats
    pub(crate) startup_ms: f64,

    // Compact shell context-menu quick task state
    pub(crate) quick_task: Option<QuickTaskState>,

    // Pending missing-volume relocation flow: archive path + the missing volume file name.
    pub(crate) pending_missing_volume: Option<(PathBuf, String)>,

    // Pending "ask before overwrite" extraction waiting for a conflict-policy choice.
    pub(crate) pending_conflict: Option<PendingExtractConflict>,
    pub(crate) conflict_remember: bool,

    // Generic modals (feedback / confirm / prompt).
    pub(crate) confirm_modal: Option<ConfirmState>,
    pub(crate) feedback_modal: Option<FeedbackState>,
    pub(crate) prompt_modal: Option<PromptState>,
    /// Last extraction request, kept so a security-shield block can be retried with a bypass.
    pub(crate) pending_extract_retry: Option<PendingExtractRetry>,

    // ---- Background batch task queue ----
    /// Ordered queue of compress / extract operations (running + queued + finished).
    pub(crate) queue: Vec<QueueTask>,
    /// Next monotonically increasing id assigned to an enqueued task.
    pub(crate) next_queue_id: u64,
    /// Worker-channel for queue task progress / completion messages.
    pub(crate) queue_tx: Sender<QueueWorkerMsg>,
    pub(crate) queue_rx: Receiver<QueueWorkerMsg>,
    /// True once the queue has drained and we have fired completion side-effects
    /// (Toast / shutdown). Reset when the queue is cleared.
    pub(crate) queue_shutdown_fired: bool,
    pub(crate) queue_shutdown_pending: bool,
    /// Whether the queue panel window is currently shown.
    pub(crate) queue_panel_open: bool,
    /// Whether the confirmation dialog for enabling auto-shutdown is open.
    pub(crate) queue_auto_shutdown_confirm_open: bool,
    /// Whether the confirmation dialog for closing the queue window with active tasks is open.
    pub(crate) queue_close_confirm_open: bool,
    /// True when closing the main window handed control over to the queue window.
    pub(crate) main_hidden_for_queue: bool,

    // Auto-update check / download / signature verification / in-place replace state
    pub(crate) update_phase: UpdatePhase,
    pub(crate) update_startup_checked: bool,
    pub(crate) update_auto_install_pending: bool,

    // Native window backdrop state (Mica / MicaAlt / Acrylic)
    pub(crate) applied_material: Option<(crate::ui::theme::WindowMaterial, bool)>,
    pub(crate) translucent_active: bool,
}
