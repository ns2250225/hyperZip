//! Background batch task queue.
//!
//! The queue lets the user queue multiple compress / extract operations that run
//! (optionally in parallel) while the main window stays responsive. Each task
//! carries its own [`CancelToken`], runs on a dedicated OS thread, and reports
//! progress / completion / failure back through the main worker channel.
//!
//! Completion side-effects handled here:
//! - Windows Toast notification (when `queue_notify_on_done` is enabled).
//! - Scheduled machine shutdown once the queue drains (when
//!   `queue_auto_shutdown_on_done` is enabled).

use super::*;

/// A queued background operation.
#[allow(clippy::large_enum_variant)]
#[derive(Clone)]
pub(crate) enum QueueOp {
    Compress {
        out_path: PathBuf,
        inputs: Vec<PathBuf>,
        opts: CompressOptions,
        /// When set, assemble a single-file self-extracting `.exe` using these
        /// stub bytes and manifest spec instead of a plain archive.
        sfx: Option<(Vec<u8>, hyperzip_core::SfxSpec)>,
    },
    Extract {
        archive_path: PathBuf,
        dest: PathBuf,
        /// Full request-level options captured at enqueue time (password / encoding /
        /// conflict policy / security), matching the request-level snapshot semantics.
        opts: ExtractOptions,
        /// Delete the original archive (and all its split volumes) after a clean,
        /// complete extraction (right-click "解压并删除原包" forces this on).
        delete_after_extract: bool,
    },
    Par2Create {
        path: PathBuf,
        redundancy_percent: u8,
        gpu_preference: String,
    },
    Par2Verify {
        path: PathBuf,
        par2_path: PathBuf,
    },
    Par2Repair {
        path: PathBuf,
        par2_path: PathBuf,
        gpu_preference: String,
    },
    QuickHash {
        path: PathBuf,
        algo: hyperzip_core::hash::HashAlgorithm,
    },
    HashFiles {
        targets: Vec<PathBuf>,
    },
    SalvageRepair {
        archive: PathBuf,
        output_dir: PathBuf,
        opts: ExtractOptions,
    },
    Diff {
        base: PathBuf,
        target: PathBuf,
        opts: DiffOptions,
    },
    BuildPatch {
        base: PathBuf,
        target: PathBuf,
        out_path: PathBuf,
        diff_opts: DiffOptions,
        compress_opts: CompressOptions,
    },
    ModifyArchive {
        archive: PathBuf,
        /// Archive-internal folder that receives `add_inputs` (empty = archive root).
        target_dir: String,
        add_inputs: Vec<PathBuf>,
        delete_paths: Vec<String>,
        new_comment: Option<Option<String>>,
        password: Option<String>,
        use_vault: bool,
        core_mode: CoreMode,
    },
}

impl QueueOp {
    /// Canonical deduplication key used to ignore accidental duplicate enqueues
    /// while an identical task is already `Queued` or `Running`.
    pub fn dedup_key(&self) -> String {
        fn norm_path(p: &Path) -> String {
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
        fn norm_paths(ps: &[PathBuf]) -> String {
            let mut v: Vec<String> = ps.iter().map(|p| norm_path(p)).collect();
            v.sort();
            v.join("\x1f")
        }
        match self {
            QueueOp::Compress {
                out_path, inputs, ..
            } => format!("compress|{}|{}", norm_path(out_path), norm_paths(inputs)),
            QueueOp::Extract {
                archive_path,
                dest,
                delete_after_extract,
                ..
            } => format!(
                "extract|{}|{}|del={delete_after_extract}",
                norm_path(archive_path),
                norm_path(dest)
            ),
            QueueOp::Par2Create {
                path,
                redundancy_percent,
                ..
            } => format!("par2-create|{}|{redundancy_percent}", norm_path(path)),
            QueueOp::Par2Verify { par2_path, .. } => {
                format!("par2-verify|{}", norm_path(par2_path))
            }
            QueueOp::Par2Repair { par2_path, .. } => {
                format!("par2-repair|{}", norm_path(par2_path))
            }
            QueueOp::QuickHash { path, algo } => {
                format!("quick-hash|{}|{}", norm_path(path), algo.as_str())
            }
            QueueOp::HashFiles { targets } => format!("hash-files|{}", norm_paths(targets)),
            QueueOp::SalvageRepair {
                archive,
                output_dir,
                ..
            } => format!("salvage|{}|{}", norm_path(archive), norm_path(output_dir)),
            QueueOp::Diff { base, target, .. } => {
                format!("diff|{}|{}", norm_path(base), norm_path(target))
            }
            QueueOp::BuildPatch {
                base,
                target,
                out_path,
                ..
            } => format!(
                "patch|{}|{}|{}",
                norm_path(base),
                norm_path(target),
                norm_path(out_path)
            ),
            QueueOp::ModifyArchive {
                archive,
                target_dir,
                add_inputs,
                delete_paths,
                new_comment,
                ..
            } => {
                let mut dels = delete_paths.clone();
                dels.sort();
                format!(
                    "modify|{}|{}|{}|{}|{:?}",
                    norm_path(archive),
                    norm_paths(add_inputs),
                    dels.join("\x1f"),
                    target_dir,
                    new_comment
                )
            }
        }
    }

    /// Short human-readable label used in the queue panel.
    pub fn label(&self, lang: hyperzip_core::config::Language) -> String {
        use crate::ui::i18n::{tr, Msg};
        match self {
            QueueOp::Compress {
                out_path, inputs, ..
            } => {
                let name = out_path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| out_path.display().to_string());
                if inputs.len() == 1 {
                    tr(lang, Msg::QueueCompressOne).replace("{name}", &name)
                } else {
                    tr(lang, Msg::QueueCompressMany)
                        .replace("{count}", &inputs.len().to_string())
                        .replace("{name}", &name)
                }
            }
            QueueOp::Extract {
                archive_path, dest, ..
            } => {
                let name = archive_path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| archive_path.display().to_string());
                tr(lang, Msg::QueueExtract)
                    .replace("{name}", &name)
                    .replace("{dest}", &dest.display().to_string())
            }
            QueueOp::Par2Create {
                path,
                redundancy_percent,
                ..
            } => {
                let name = path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| path.display().to_string());
                tr(lang, Msg::QueuePar2Create)
                    .replace("{pct}", &redundancy_percent.to_string())
                    .replace("{name}", &name)
            }
            QueueOp::Par2Verify { path, .. } => {
                let name = path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| path.display().to_string());
                tr(lang, Msg::QueuePar2Verify).replace("{name}", &name)
            }
            QueueOp::Par2Repair { path, .. } => {
                let name = path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| path.display().to_string());
                tr(lang, Msg::QueuePar2Repair).replace("{name}", &name)
            }
            QueueOp::QuickHash { path, algo } => {
                let name = path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| path.display().to_string());
                tr(lang, Msg::QueueQuickHash)
                    .replace("{algo}", algo.as_str())
                    .replace("{name}", &name)
            }
            QueueOp::HashFiles { targets } => {
                tr(lang, Msg::QueueHashFiles).replace("{count}", &targets.len().to_string())
            }
            QueueOp::SalvageRepair { archive, .. } => {
                let name = archive
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| archive.display().to_string());
                tr(lang, Msg::QueueSalvageRepair).replace("{name}", &name)
            }
            QueueOp::Diff { base, target, .. } => {
                let base_name = base
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| base.display().to_string());
                let target_name = target
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| target.display().to_string());
                tr(lang, Msg::QueueDiff)
                    .replace("{base}", &base_name)
                    .replace("{target}", &target_name)
            }
            QueueOp::BuildPatch { out_path, .. } => {
                let name = out_path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| out_path.display().to_string());
                tr(lang, Msg::QueueBuildPatch).replace("{name}", &name)
            }
            QueueOp::ModifyArchive { archive, .. } => {
                let name = archive
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| archive.display().to_string());
                tr(lang, Msg::QueueModifyArchive).replace("{name}", &name)
            }
        }
    }
}

/// Lifecycle state of one queued task.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum QueueTaskState {
    /// Waiting for a free worker slot.
    Queued,
    /// Currently executing on its own thread.
    Running,
    /// Completed successfully; `result_message` is a short human summary.
    Done,
    /// Failed; `result_message` carries the error text.
    Failed,
    /// User cancelled before completion.
    Cancelled,
}

/// One entry in the global task queue.
pub(crate) struct QueueTask {
    pub id: u64,
    pub op: QueueOp,
    pub state: QueueTaskState,
    /// Last reported progress (only meaningful while `state == Running`).
    pub progress: Option<ProgressEvent>,
    /// Short human-readable summary produced on completion / failure.
    pub result_message: Option<String>,
    /// Path to reveal on demand (output archive or output folder).
    pub result_path: Option<PathBuf>,
    /// Set to true when the user clicked cancel on this task.
    pub cancel_token: CancelToken,
    /// Timestamp when the task transitioned into `Running`.
    pub started_at: Option<std::time::Instant>,
    /// Timestamp when the task left `Running`.
    pub finished_at: Option<std::time::Instant>,
}

impl QueueTask {
    pub fn is_finished(&self) -> bool {
        matches!(
            self.state,
            QueueTaskState::Done | QueueTaskState::Failed | QueueTaskState::Cancelled
        )
    }
}

/// Message emitted by a queue worker thread back to the GUI.
#[derive(Clone)]
pub(crate) enum QueueWorkerMsg {
    /// Progress tick for one running task.
    Progress { id: u64, event: ProgressEvent },
    /// Task finished successfully.
    Done {
        id: u64,
        message: String,
        result_path: Option<PathBuf>,
    },
    /// Task failed with the given error.
    Failed { id: u64, error: String },
}

impl HyperZipApp {
    pub(crate) fn conflict_policy(&self) -> OverwritePolicy {
        self.config
            .extract_conflict_policy
            .resolve(OverwritePolicy::AutoRename)
    }

    /// True if any background queue task is currently running or waiting.
    pub(crate) fn has_active_queue_tasks(&self) -> bool {
        self.queue
            .iter()
            .any(|t| matches!(t.state, QueueTaskState::Queued | QueueTaskState::Running))
    }

    /// Cancel all queued/running tasks in the background queue.
    pub(crate) fn cancel_all_queue_tasks(&mut self) {
        for task in &mut self.queue {
            match task.state {
                QueueTaskState::Running => {
                    task.cancel_token.cancel();
                }
                QueueTaskState::Queued => {
                    task.state = QueueTaskState::Cancelled;
                    task.finished_at = Some(std::time::Instant::now());
                    task.result_message = Some(
                        crate::ui::i18n::tr(
                            self.config.language,
                            crate::ui::i18n::Msg::CancelResult,
                        )
                        .to_string(),
                    );
                }
                _ => {}
            }
        }
    }

    /// Push a new operation onto the queue and immediately schedule as many
    /// queued tasks as allowed by `queue_max_concurrent`.
    ///
    /// Returns `false` if an identical task is already queued or running.
    pub(crate) fn enqueue(&mut self, op: QueueOp) -> bool {
        let key = op.dedup_key();
        let is_dup = self.queue.iter().any(|t| {
            matches!(t.state, QueueTaskState::Queued | QueueTaskState::Running)
                && t.op.dedup_key() == key
        });
        if is_dup {
            let label = op.label(self.config.language);
            self.status_message = crate::ui::i18n::tr(
                self.config.language,
                crate::ui::i18n::Msg::QueueDuplicateSkipped,
            )
            .replace("{name}", &label);
            self.status_is_error = false;
            self.queue_panel_open = true;
            return false;
        }
        // 上一轮批次可能已排定自动关机；新任务入队时先撤销，避免还在排队时机器被关机。
        if self.queue_shutdown_pending {
            self.cancel_pending_shutdown();
        }
        let id = self.next_queue_id;
        self.next_queue_id += 1;
        // A new task arrived, so completion side-effects should fire again once the batch drains.
        self.queue_shutdown_fired = false;
        let cancel_token = CancelToken::new();
        cancel_token.init_core_mode(self.config.queue_core_mode);
        self.queue.push(QueueTask {
            id,
            op,
            state: QueueTaskState::Queued,
            progress: None,
            result_message: None,
            result_path: None,
            cancel_token,
            started_at: None,
            finished_at: None,
        });
        self.pump_queue();
        self.queue_panel_open = true;
        true
    }

    /// Start queued tasks until `queue_max_concurrent` running tasks are active,
    /// then update toast / shutdown side-effects once the queue drains.
    pub(crate) fn pump_queue(&mut self) {
        let max_concurrent = self.config.queue_max_concurrent.max(1);
        let speed_limit_mb = self.config.queue_speed_limit_mb;
        let core_mode = self.config.queue_core_mode;
        let running = self
            .queue
            .iter()
            .filter(|t| t.state == QueueTaskState::Running)
            .count();
        let mut slots = max_concurrent.saturating_sub(running);

        while slots > 0 {
            let Some(pos) = self
                .queue
                .iter()
                .position(|t| t.state == QueueTaskState::Queued)
            else {
                break;
            };
            let task = &mut self.queue[pos];
            task.state = QueueTaskState::Running;
            task.started_at = Some(std::time::Instant::now());
            spawn_queue_task(
                task,
                &self.queue_tx,
                &self.tx,
                speed_limit_mb,
                core_mode,
                self.config.language,
            );
            slots -= 1;
        }

        // Queue drained? Fire completion side-effects.
        let all_finished = !self.queue.is_empty() && self.queue.iter().all(|t| t.is_finished());
        if all_finished && !self.queue_shutdown_fired {
            self.queue_shutdown_fired = true;
            self.fire_queue_completion_side_effects();
        }
    }

    /// Send a Windows Toast summarizing the run, and optionally schedule a
    /// machine shutdown now that every task in the queue has finished.
    fn fire_queue_completion_side_effects(&mut self) {
        let total = self.queue.len();
        let ok = self
            .queue
            .iter()
            .filter(|t| t.state == QueueTaskState::Done)
            .count();
        let failed = total - ok;

        if self.config.queue_notify_on_done {
            let lang = self.config.language;
            use crate::ui::i18n::{tr, Msg};
            let title = if failed == 0 {
                tr(lang, Msg::TrayCompletedAll).replace("{count}", &ok.to_string())
            } else {
                tr(lang, Msg::TrayCompletedPartial)
                    .replace("{ok}", &ok.to_string())
                    .replace("{failed}", &failed.to_string())
            };
            let body = self
                .queue
                .iter()
                .filter_map(|t| {
                    t.result_message
                        .as_ref()
                        .map(|_| format!("• {}", t.op.label(lang)))
                })
                .take(5)
                .collect::<Vec<_>>()
                .join("\n");
            let _ = hyperzip_win::toast::show_toast(&title, &body);
        }

        if self.config.queue_auto_shutdown_on_done && hyperzip_win::power::is_supported() {
            // Give the user 30 seconds to abort from the queue panel.
            if hyperzip_win::power::schedule_power_action(
                hyperzip_win::power::PowerAction::Shutdown,
                30,
            )
            .is_ok()
            {
                self.queue_shutdown_pending = true;
            }
            let lang = self.config.language;
            use crate::ui::i18n::{tr, Msg};
            let _ = hyperzip_win::toast::show_toast(
                tr(lang, Msg::ShutdownNotifyTitle),
                tr(lang, Msg::ShutdownNotifyBody),
            );
        }
    }

    /// Cancel one queued task (running tasks get their cancel token signalled;
    /// queued tasks are simply dropped from the queue).
    pub(crate) fn cancel_task(&mut self, id: u64) {
        let Some(pos) = self.queue.iter().position(|t| t.id == id) else {
            return;
        };
        let task = &mut self.queue[pos];
        match task.state {
            QueueTaskState::Running => {
                task.cancel_token.cancel();
            }
            QueueTaskState::Queued => {
                task.state = QueueTaskState::Cancelled;
                task.finished_at = Some(std::time::Instant::now());
                task.result_message = Some(
                    crate::ui::i18n::tr(self.config.language, crate::ui::i18n::Msg::CancelResult)
                        .to_string(),
                );
            }
            _ => {}
        }
        self.pump_queue();
    }

    /// Remove a single finished task from the queue.
    pub(crate) fn remove_task(&mut self, id: u64) {
        self.queue.retain(|t| !(t.id == id && t.is_finished()));
        if self.queue.is_empty() {
            self.queue_shutdown_fired = false;
        }
    }

    /// Remove all finished tasks from the queue (success / failure / cancelled).
    pub(crate) fn clear_finished(&mut self) {
        self.queue.retain(|t| !t.is_finished());
        // If we just cleared the last finished items and there is nothing left,
        // reset the shutdown latch so a future run can re-trigger side effects.
        if self.queue.is_empty() {
            self.queue_shutdown_fired = false;
        }
    }

    /// Cancel any pending auto-shutdown scheduled by a previous queue run.
    pub(crate) fn cancel_pending_shutdown(&mut self) {
        let _ = hyperzip_win::power::cancel_pending_power_action();
        self.queue_shutdown_pending = false;
    }

    /// Drain messages arriving from queue worker threads and update the matching
    /// [`QueueTask`] entries. Called from the main update loop.
    pub(crate) fn poll_queue_messages(&mut self) {
        while let Ok(msg) = self.queue_rx.try_recv() {
            match msg {
                QueueWorkerMsg::Progress { id, event } => {
                    if let Some(task) = self.queue.iter_mut().find(|t| t.id == id) {
                        task.progress = Some(event);
                    }
                }
                QueueWorkerMsg::Done {
                    id,
                    message,
                    result_path,
                } => {
                    let mut par2_done_path: Option<PathBuf> = None;
                    let mut quick_hash_record: Option<(PathBuf, HashAlgorithm, String)> = None;
                    if let Some(task) = self.queue.iter_mut().find(|t| t.id == id) {
                        let cancelled = task.cancel_token.is_cancelled();
                        task.state = if cancelled {
                            QueueTaskState::Cancelled
                        } else {
                            QueueTaskState::Done
                        };
                        if !cancelled
                            && matches!(
                                task.op,
                                QueueOp::Par2Create { .. } | QueueOp::Par2Repair { .. }
                            )
                        {
                            par2_done_path = result_path.clone();
                        }
                        if !cancelled {
                            if let QueueOp::QuickHash { ref path, algo } = task.op {
                                let prefix = format!("{}: ", algo.as_str());
                                let digest = message
                                    .strip_prefix(&prefix)
                                    .unwrap_or(message.as_str())
                                    .trim()
                                    .to_string();
                                quick_hash_record = Some((path.clone(), algo, digest));
                            }
                        }
                        task.result_message = Some(message.clone());
                        task.result_path = result_path.clone();
                        task.finished_at = Some(std::time::Instant::now());
                        task.progress = None;
                    }
                    if let Some((hp, halgo, hdigest)) = quick_hash_record {
                        self.record_hash_history(hp, halgo, hdigest);
                    }
                    if let Some(ref p) = par2_done_path {
                        self.rec_status = message;
                        self.status_message = self.rec_status.clone();
                        self.status_is_error = false;
                        if self.par2_matches_current(p) {
                            self.start_health_scan();
                        }
                    }
                    if self.remember_session_password && !self.session_password.is_empty() {
                        if let Ok(mut v) = PasswordVault::open_default() {
                            let label = self
                                .quick_task
                                .as_ref()
                                .and_then(|qt| qt.source_paths.first())
                                .or(self.current_path.as_ref())
                                .and_then(|p| p.file_name())
                                .and_then(|n| n.to_str())
                                .unwrap_or("archive")
                                .to_string();
                            let _ = v.add(label, &self.session_password);
                            self.vault_entries = v.list();
                        }
                        self.remember_session_password = false;
                    }
                    if self.quick_task.is_some() {
                        let all_done = !self.queue.is_empty()
                            && self.queue.iter().all(|t| t.state == QueueTaskState::Done);
                        let any_cancelled = self
                            .queue
                            .iter()
                            .any(|t| t.state == QueueTaskState::Cancelled);
                        if let Some(ref mut qt) = self.quick_task {
                            if qt.result_path.is_none() {
                                qt.result_path = result_path;
                            }
                            if any_cancelled {
                                qt.auto_close = false;
                                qt.completed_at = None;
                            } else if all_done && !qt.password_needed {
                                qt.completed_at.get_or_insert_with(Instant::now);
                            }
                        }
                    }
                    self.pump_queue();
                }
                QueueWorkerMsg::Failed { id, error } => {
                    let is_pwd_err = error.to_ascii_lowercase().contains("password");
                    if let Some(task) = self.queue.iter_mut().find(|t| t.id == id) {
                        task.state = if task.cancel_token.is_cancelled() {
                            QueueTaskState::Cancelled
                        } else {
                            QueueTaskState::Failed
                        };
                        task.result_message = Some(error.clone());
                        task.finished_at = Some(std::time::Instant::now());
                        task.progress = None;
                    }
                    if let Some(ref mut qt) = self.quick_task {
                        qt.auto_close = false;
                        qt.completed_at = None;
                        if is_pwd_err {
                            qt.password_needed = true;
                            self.password_clip_checked = false;
                            self.password_clip_hint.clear();
                        }
                    }
                    self.pump_queue();
                }
            }
        }
    }
}

/// Spawn an OS thread that executes `task.op` and reports back through `tx`.
#[allow(clippy::too_many_arguments)]
fn spawn_queue_task(
    task: &QueueTask,
    tx: &Sender<QueueWorkerMsg>,
    app_tx: &Sender<WorkerMsg>,
    speed_limit_mb: u32,
    core_mode: CoreMode,
    lang: hyperzip_core::config::Language,
) {
    let id = task.id;
    let op = task.op.clone();
    let cancel = task.cancel_token.clone();
    let tx_done = tx.clone();
    let app_tx = app_tx.clone();
    let tx_prog = tx.clone();
    let limit_bytes_per_sec = (speed_limit_mb as f64) * 1024.0 * 1024.0;
    let started = std::time::Instant::now();
    let cb: ProgressCallback = Arc::new(move |ev: ProgressEvent| {
        if limit_bytes_per_sec > 0.0 && ev.processed_bytes > 0 {
            let expected_secs = (ev.processed_bytes as f64) / limit_bytes_per_sec;
            let elapsed_secs = started.elapsed().as_secs_f64();
            if expected_secs > elapsed_secs {
                let wait = (expected_secs - elapsed_secs).min(0.5);
                if wait > 0.002 {
                    std::thread::sleep(std::time::Duration::from_secs_f64(wait));
                }
            }
        }
        let _ = tx_prog.send(QueueWorkerMsg::Progress { id, event: ev });
    });

    let initial_item = match &op {
        QueueOp::Compress { out_path, .. } => out_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| out_path.display().to_string()),
        QueueOp::Extract { archive_path, .. } => archive_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| archive_path.display().to_string()),
        QueueOp::Par2Create { path, .. }
        | QueueOp::Par2Verify { path, .. }
        | QueueOp::Par2Repair { path, .. }
        | QueueOp::QuickHash { path, .. } => path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| path.display().to_string()),
        QueueOp::HashFiles { targets } => targets
            .first()
            .and_then(|p| p.file_name())
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default(),
        QueueOp::SalvageRepair { archive, .. } => archive
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| archive.display().to_string()),
        QueueOp::Diff { target, .. } => target
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| target.display().to_string()),
        QueueOp::BuildPatch { out_path, .. } => out_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| out_path.display().to_string()),
        QueueOp::ModifyArchive { archive, .. } => archive
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| archive.display().to_string()),
    };
    let _ = tx.send(QueueWorkerMsg::Progress {
        id,
        event: ProgressEvent {
            stage: "prepare".to_string(),
            current_item: initial_item,
            processed_entries: 0,
            total_entries: 0,
            processed_bytes: 0,
            total_bytes: 0,
            speed_bytes_per_sec: 0.0,
            percent: 0.0,
            current_volume: 0,
            total_volumes: 0,
        },
    });

    std::thread::spawn(move || match op {
        QueueOp::Compress {
            out_path,
            inputs,
            mut opts,
            sfx,
        } => {
            opts.core_mode = core_mode;
            if let Some((stub_bytes, spec)) = sfx {
                match HyperEngine::create_sfx(
                    &out_path,
                    &inputs,
                    &opts,
                    &spec,
                    &stub_bytes,
                    &cancel,
                    Some(&cb),
                ) {
                    Ok(rep) => {
                        use crate::ui::i18n::{tr, Msg};
                        let msg = tr(lang, Msg::SfxCreatedSummary)
                            .replace("{path}", &rep.output_path.display().to_string())
                            .replace("{size}", &fmt_bytes(rep.total_bytes))
                            .replace("{ms}", &rep.elapsed_ms.to_string());
                        let result_file = rep.output_path.clone();
                        let _ = tx_done.send(QueueWorkerMsg::Done {
                            id,
                            message: msg,
                            result_path: Some(result_file),
                        });
                    }
                    Err(e) => {
                        let _ = tx_done.send(QueueWorkerMsg::Failed {
                            id,
                            error: e.to_string(),
                        });
                    }
                }
            } else {
                match HyperEngine::compress(&out_path, &inputs, &opts, &cancel, Some(&cb)) {
                    Ok(rep) => {
                        let result_file = rep
                            .volumes
                            .first()
                            .cloned()
                            .unwrap_or_else(|| rep.output_path.clone());
                        use crate::ui::i18n::{tr, Msg};
                        let msg = tr(lang, Msg::CompressDoneSummary)
                            .replace("{path}", &rep.output_path.display().to_string())
                            .replace("{input}", &fmt_bytes(rep.total_input_bytes))
                            .replace("{output}", &fmt_bytes(rep.archive_bytes))
                            .replace("{ms}", &rep.elapsed_ms.to_string());
                        let _ = tx_done.send(QueueWorkerMsg::Done {
                            id,
                            message: msg,
                            result_path: Some(result_file),
                        });
                    }
                    Err(e) => {
                        let _ = tx_done.send(QueueWorkerMsg::Failed {
                            id,
                            error: e.to_string(),
                        });
                    }
                }
            }
        }
        QueueOp::Extract {
            archive_path,
            dest,
            mut opts,
            delete_after_extract,
        } => {
            opts.core_mode = core_mode;
            match HyperEngine::extract(&archive_path, &dest, &opts, &cancel, Some(&cb)) {
                Ok(rep) => {
                    use crate::ui::i18n::{tr, Msg};
                    let delete_requested = delete_after_extract && opts.selected_entries.is_empty();
                    let deleted_note = if delete_requested && rep.skipped_corrupt.is_empty() {
                        match hyperzip_core::split::delete_archive_and_volumes(&archive_path) {
                            Ok(_) => tr(lang, Msg::ExtractOriginalDeleted),
                            Err(_) => tr(lang, Msg::ExtractOriginalDeleteFailed),
                        }
                    } else {
                        ""
                    };
                    let msg = format!(
                        "{}{}",
                        tr(lang, Msg::ExtractDoneSummary)
                            .replace("{files}", &rep.extracted_files.to_string())
                            .replace("{dirs}", &rep.extracted_dirs.to_string())
                            .replace("{bytes}", &fmt_bytes(rep.total_bytes))
                            .replace("{dest}", &rep.output_dir.display().to_string()),
                        deleted_note
                    );
                    let _ = tx_done.send(QueueWorkerMsg::Done {
                        id,
                        message: msg,
                        result_path: Some(rep.output_dir),
                    });
                }
                Err(e) => {
                    let _ = tx_done.send(QueueWorkerMsg::Failed {
                        id,
                        error: e.to_string(),
                    });
                }
            }
        }
        QueueOp::Par2Create {
            path,
            redundancy_percent,
            gpu_preference,
        } => {
            let opts = par2::Par2CreateOptions {
                redundancy_percent,
                use_gpu: !gpu_preference.trim().eq_ignore_ascii_case("cpu"),
                gpu_preference,
                ..Default::default()
            };
            match par2::create_par2(
                std::slice::from_ref(&path),
                &par2::default_par2_path(&path),
                &opts,
                &cancel,
                Some(&cb),
            ) {
                Ok(rep) => {
                    use crate::ui::i18n::{tr, Msg};
                    let msg = tr(lang, Msg::Par2Created)
                        .replace("{path}", &rep.index_path.display().to_string())
                        .replace("{src}", &rep.total_slices.to_string())
                        .replace("{recovery}", &rep.recovery_slices.to_string());
                    let _ = tx_done.send(QueueWorkerMsg::Done {
                        id,
                        message: msg,
                        result_path: Some(rep.index_path),
                    });
                }
                Err(e) => {
                    let _ = tx_done.send(QueueWorkerMsg::Failed {
                        id,
                        error: e.to_string(),
                    });
                }
            }
        }
        QueueOp::Par2Verify { par2_path, .. } => {
            match par2::verify_par2_with_progress(&par2_path, &cancel, Some(&cb)) {
                Ok(rep) => {
                    use crate::ui::i18n::{tr, Msg};
                    let msg = tr(lang, Msg::Par2VerifyResult)
                        .replace("{complete}", &rep.complete.to_string())
                        .replace("{repairable}", &rep.repairable.to_string())
                        .replace("{done}", &rep.intact_slices.to_string())
                        .replace("{total}", &rep.total_slices.to_string());
                    let _ = app_tx.send(WorkerMsg::Par2VerifyDone(rep));
                    let _ = tx_done.send(QueueWorkerMsg::Done {
                        id,
                        message: msg,
                        result_path: Some(par2_path),
                    });
                }
                Err(e) => {
                    let _ = tx_done.send(QueueWorkerMsg::Failed {
                        id,
                        error: e.to_string(),
                    });
                }
            }
        }
        QueueOp::Par2Repair {
            par2_path,
            gpu_preference,
            ..
        } => {
            match par2::repair_par2_with_gpu(&par2_path, None, &gpu_preference, &cancel, Some(&cb))
            {
                Ok(rep) => {
                    use crate::ui::i18n::{tr, Msg};
                    let msg = if rep.already_complete {
                        tr(lang, Msg::Par2AllIntact).to_string()
                    } else {
                        tr(lang, Msg::Par2RepairDone)
                            .replace("{files}", &rep.repaired_files.to_string())
                            .replace("{shards}", &rep.reconstructed_slices.to_string())
                            .replace("{done}", &rep.verified_files.to_string())
                            .replace("{total}", &rep.total_files.to_string())
                    };
                    let _ = tx_done.send(QueueWorkerMsg::Done {
                        id,
                        message: msg,
                        result_path: Some(rep.par2_path),
                    });
                }
                Err(e) => {
                    let _ = tx_done.send(QueueWorkerMsg::Failed {
                        id,
                        error: e.to_string(),
                    });
                }
            }
        }
        QueueOp::QuickHash { path, algo } => {
            match hyperzip_core::hash::compute_file_single_hash(
                &path,
                algo,
                Some(&cancel),
                Some(&cb),
            ) {
                Ok(digest) => {
                    let _ = app_tx.send(WorkerMsg::QuickHashDone(digest.clone()));
                    let _ = tx_done.send(QueueWorkerMsg::Done {
                        id,
                        message: format!("{}: {digest}", algo.as_str()),
                        result_path: Some(path),
                    });
                }
                Err(e) => {
                    let err = e.to_string();
                    let _ = app_tx.send(WorkerMsg::QuickHashFailed(err.clone()));
                    let _ = tx_done.send(QueueWorkerMsg::Failed { id, error: err });
                }
            }
        }
        QueueOp::HashFiles { targets } => {
            let total = targets.len();
            let mut ok_count = 0usize;
            for (idx, target) in targets.into_iter().enumerate() {
                if cancel.is_cancelled() {
                    let _ = tx_done.send(QueueWorkerMsg::Failed {
                        id,
                        error: "Cancelled".to_string(),
                    });
                    return;
                }
                cb(ProgressEvent {
                    stage: "hash".to_string(),
                    current_item: target
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default(),
                    processed_entries: idx,
                    total_entries: total,
                    processed_bytes: 0,
                    total_bytes: 0,
                    speed_bytes_per_sec: 0.0,
                    percent: if total == 0 {
                        0.0
                    } else {
                        (idx as f32 / total as f32) * 100.0
                    },
                    current_volume: 0,
                    total_volumes: 0,
                });
                match hash::compute_file_hashes_with_progress(&target, Some(&cancel), Some(&cb)) {
                    Ok(h) => {
                        ok_count += 1;
                        let _ = app_tx.send(WorkerMsg::HashDone(h));
                    }
                    Err(e) => {
                        let _ = tx_done.send(QueueWorkerMsg::Failed {
                            id,
                            error: e.to_string(),
                        });
                        return;
                    }
                }
            }
            let _ = app_tx.send(WorkerMsg::HashBatchDone);
            let msg = if ok_count == 1 {
                crate::ui::i18n::tr(lang, crate::ui::i18n::Msg::HashDone).to_string()
            } else {
                crate::ui::i18n::tr(lang, crate::ui::i18n::Msg::HashDoneCount)
                    .replace("{count}", &ok_count.to_string())
            };
            let _ = tx_done.send(QueueWorkerMsg::Done {
                id,
                message: msg,
                result_path: None,
            });
        }
        QueueOp::SalvageRepair {
            archive,
            output_dir,
            mut opts,
        } => {
            opts.core_mode = core_mode;
            match HyperEngine::repair(&archive, &output_dir, &opts, &cancel) {
                Ok(rep) => {
                    let msg = crate::ui::i18n::tr(lang, crate::ui::i18n::Msg::RepairDone)
                        .replace("{ms}", &rep.elapsed_ms.to_string())
                        .replace("{count}", &rep.recovered_entries.to_string())
                        .replace("{detail}", &fmt_bytes(rep.total_recovered_bytes))
                        .replace("{par2}", &rep.used_recovery_record.to_string());
                    let _ = app_tx.send(WorkerMsg::RepairDone(rep));
                    let _ = tx_done.send(QueueWorkerMsg::Done {
                        id,
                        message: msg,
                        result_path: Some(output_dir),
                    });
                }
                Err(e) => {
                    let _ = tx_done.send(QueueWorkerMsg::Failed {
                        id,
                        error: e.to_string(),
                    });
                }
            }
        }
        QueueOp::Diff { base, target, opts } => {
            match hyperzip_core::diff_archives(&base, &target, &opts) {
                Ok(rep) => {
                    let msg = crate::ui::i18n::tr(lang, crate::ui::i18n::Msg::DiffDone)
                        .replace("{added}", &rep.added_count.to_string())
                        .replace(
                            "{modified}",
                            &(rep.modified_count + rep.size_changed_count).to_string(),
                        )
                        .replace("{removed}", &rep.removed_count.to_string())
                        .replace("{unchanged}", &rep.identical_count.to_string());
                    let _ = app_tx.send(WorkerMsg::DiffDone(rep));
                    let _ = tx_done.send(QueueWorkerMsg::Done {
                        id,
                        message: msg,
                        result_path: None,
                    });
                }
                Err(e) => {
                    let err = e.to_string();
                    let _ = app_tx.send(WorkerMsg::DiffFailed(err.clone()));
                    let _ = tx_done.send(QueueWorkerMsg::Failed { id, error: err });
                }
            }
        }
        QueueOp::BuildPatch {
            base,
            target,
            out_path,
            diff_opts,
            mut compress_opts,
        } => {
            compress_opts.core_mode = core_mode;
            match hyperzip_core::build_incremental_patch(
                &base,
                &target,
                &out_path,
                &diff_opts,
                &compress_opts,
                &cancel,
                Some(&cb),
            ) {
                Ok(rep) => {
                    let msg = crate::ui::i18n::tr(lang, crate::ui::i18n::Msg::PatchDone)
                        .replace("{path}", &rep.output_path.display().to_string())
                        .replace("{detail}", &fmt_bytes(rep.archive_bytes))
                        .replace("{count}", &rep.input_files.to_string())
                        .replace("{ms}", &rep.elapsed_ms.to_string());
                    let result_path = Some(rep.output_path.clone());
                    let _ = app_tx.send(WorkerMsg::PatchDone(rep));
                    let _ = tx_done.send(QueueWorkerMsg::Done {
                        id,
                        message: msg,
                        result_path,
                    });
                }
                Err(e) => {
                    let err = e.to_string();
                    let _ = app_tx.send(WorkerMsg::DiffFailed(err.clone()));
                    let _ = tx_done.send(QueueWorkerMsg::Failed { id, error: err });
                }
            }
        }
        QueueOp::ModifyArchive {
            archive,
            target_dir,
            add_inputs,
            delete_paths,
            new_comment,
            password,
            use_vault,
            core_mode: op_core_mode,
        } => {
            use crate::ui::i18n::{tr, Msg};
            let opts = CompressOptions {
                core_mode: if matches!(core_mode, CoreMode::All) {
                    op_core_mode
                } else {
                    core_mode
                },
                ..Default::default()
            };
            let comment_text = new_comment.map(|c| c.unwrap_or_default());
            let comment_ref =
                comment_text
                    .as_ref()
                    .map(|c| if c.is_empty() { None } else { Some(c.as_str()) });
            match HyperEngine::modify_in_dir(
                &archive,
                &target_dir,
                &add_inputs,
                &delete_paths,
                comment_ref,
                &opts,
                password.as_deref(),
                use_vault,
                &cancel,
                Some(&cb),
            ) {
                Ok(()) => {
                    let msg = if add_inputs.is_empty() && delete_paths.is_empty() {
                        tr(lang, Msg::CommentUpdated).to_string()
                    } else if delete_paths.is_empty() {
                        tr(lang, Msg::ModifyAdded).replace("{count}", &add_inputs.len().to_string())
                    } else {
                        tr(lang, Msg::ModifyDeleted)
                            .replace("{count}", &delete_paths.len().to_string())
                    };
                    let result_path = Some(archive.clone());
                    let _ = app_tx.send(WorkerMsg::ModifyDone {
                        archive,
                        message: msg.clone(),
                    });
                    let _ = tx_done.send(QueueWorkerMsg::Done {
                        id,
                        message: msg,
                        result_path,
                    });
                }
                Err(e) => {
                    let err = e.to_string();
                    let _ = app_tx.send(WorkerMsg::ModifyFailed {
                        archive,
                        error: err.clone(),
                    });
                    let _ = tx_done.send(QueueWorkerMsg::Failed { id, error: err });
                }
            }
        }
    });
}
