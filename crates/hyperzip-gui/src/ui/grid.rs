//! Virtual-scrolled thumbnail grid (Grid View) for image packs / comics.
//!
//! Reuses the archive's in-memory entry reads (`HyperEngine::read_entry_bytes`)
//! for lazy thumbnail decoding off the UI thread, and virtualizes rows with
//! `ScrollArea::show_rows` so only visible tiles are painted / requested.

use crate::app::*;
use crate::ui::i18n::{tr, Msg};
use crate::ui::theme;
use hyperzip_core::config::Language;
use std::collections::HashMap;

const GRID_TILE_MIN_W: f32 = 132.0;
const GRID_GAP: f32 = 10.0;
const GRID_LABEL_H: f32 = 40.0;
/// Maximum thumbnail decode requests queued or in flight at once.
const MAX_PENDING_THUMBS: usize = 12;

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct GridMetrics {
    pub(crate) cols: usize,
    pub(crate) tile_w: f32,
    pub(crate) cover_h: f32,
    pub(crate) tile_h: f32,
    pub(crate) row_h: f32,
    pub(crate) total_rows: usize,
}

/// Compute responsive column / tile metrics for a grid inside `avail_w`.
pub(crate) fn grid_metrics(avail_w: f32, total: usize) -> GridMetrics {
    let avail = avail_w.max(1.0);
    let cols = (((avail + GRID_GAP) / (GRID_TILE_MIN_W + GRID_GAP)).floor() as usize).max(1);
    let tile_w = ((avail - GRID_GAP * cols.saturating_sub(1) as f32) / cols as f32)
        .max(64.0)
        .floor();
    let cover_h = tile_w;
    let tile_h = cover_h + GRID_LABEL_H;
    let row_h = tile_h + GRID_GAP;
    let total_rows = total.div_ceil(cols);
    GridMetrics {
        cols,
        tile_w,
        cover_h,
        tile_h,
        row_h,
        total_rows,
    }
}

#[derive(Default)]
struct GridTileAction {
    preview_req: Option<usize>,
    edit_req: Option<usize>,
    risk_confirm_req: Option<(usize, hyperzip_core::FileRiskReport)>,
    dir_nav_req: Option<String>,
    nested_nav_req: Option<usize>,
    drag_out_req: bool,
    ctx_copy_req: bool,
    ctx_delete_req: bool,
    ctx_edit_req: Option<usize>,
    ctx_ext_open_req: Option<usize>,
    ctx_ext_stop_req: Option<usize>,
    ctx_rename_req: bool,
    ctx_move_req: bool,
    ctx_extract_req: bool,
    ctx_reveal_req: bool,
}

impl GridTileAction {
    fn merge(&mut self, other: Self) {
        if other.preview_req.is_some() {
            self.preview_req = other.preview_req;
        }
        if other.edit_req.is_some() {
            self.edit_req = other.edit_req;
        }
        if other.ctx_edit_req.is_some() {
            self.ctx_edit_req = other.ctx_edit_req;
        }
        if other.ctx_ext_open_req.is_some() {
            self.ctx_ext_open_req = other.ctx_ext_open_req;
        }
        if other.ctx_ext_stop_req.is_some() {
            self.ctx_ext_stop_req = other.ctx_ext_stop_req;
        }
        if other.risk_confirm_req.is_some() {
            self.risk_confirm_req = other.risk_confirm_req;
        }
        if other.dir_nav_req.is_some() {
            self.dir_nav_req = other.dir_nav_req;
        }
        if other.nested_nav_req.is_some() {
            self.nested_nav_req = other.nested_nav_req;
        }
        self.drag_out_req |= other.drag_out_req;
        self.ctx_copy_req |= other.ctx_copy_req;
        self.ctx_delete_req |= other.ctx_delete_req;
        self.ctx_rename_req |= other.ctx_rename_req;
        self.ctx_move_req |= other.ctx_move_req;
        self.ctx_extract_req |= other.ctx_extract_req;
        self.ctx_reveal_req |= other.ctx_reveal_req;
    }
}

/// Paint a single-line string centered on `center`, eliding with `…` when wider than `max_w`.
fn paint_ellipsis(
    painter: &egui::Painter,
    text: &str,
    font: egui::FontId,
    color: egui::Color32,
    max_w: f32,
    center: egui::Pos2,
) {
    let mut display = text.to_string();
    let mut galley = painter.layout_no_wrap(display.clone(), font.clone(), color);
    if galley.size().x > max_w {
        let ell = "…";
        let ell_w = painter
            .layout_no_wrap(ell.to_string(), font.clone(), color)
            .size()
            .x;
        let budget = (max_w - ell_w).max(0.0);
        let chars: Vec<char> = display.chars().collect();
        let mut lo = 0usize;
        let mut hi = chars.len();
        while lo < hi {
            let mid = (lo + hi).div_ceil(2);
            let candidate: String = chars[..mid].iter().collect();
            let w = painter
                .layout_no_wrap(candidate, font.clone(), color)
                .size()
                .x;
            if w <= budget {
                lo = mid;
            } else {
                hi = mid - 1;
            }
        }
        let prefix: String = chars[..lo].iter().collect();
        display = format!("{prefix}{ell}");
        galley = painter.layout_no_wrap(display, font, color);
    }
    let pos = egui::pos2(
        center.x - galley.size().x / 2.0,
        center.y - galley.size().y / 2.0,
    );
    painter.galley(pos, galley, color);
}

impl HyperZipApp {
    /// Switch the archive browser between list and grid presentation.
    pub(crate) fn set_view_mode(&mut self, mode: ViewMode) {
        if self.view_mode == mode {
            return;
        }
        self.view_mode = mode;
        self.drag_select.active = false;
    }

    pub(crate) fn toggle_view_mode(&mut self) {
        let next = match self.view_mode {
            ViewMode::List => ViewMode::Grid,
            ViewMode::Grid => ViewMode::List,
        };
        self.set_view_mode(next);
    }

    /// Open the preview modal for the double-clicked / context-menu thumbnail.
    fn grid_click_select(&mut self, entry_idx: usize, vis_idx: usize, ctrl: bool, shift: bool) {
        if shift {
            if let Some(anchor) = self.last_selected_row {
                if let Some(ai) = self.filtered_indices.iter().position(|&x| x == anchor) {
                    let (lo, hi) = if ai <= vis_idx {
                        (ai, vis_idx)
                    } else {
                        (vis_idx, ai)
                    };
                    for &idx in &self.filtered_indices[lo..=hi] {
                        if !self.selected_indices.remove(&idx) {
                            self.selected_indices.insert(idx);
                        }
                    }
                } else {
                    self.selected_indices.clear();
                    self.selected_indices.insert(entry_idx);
                    self.last_selected_row = Some(entry_idx);
                }
            } else {
                self.selected_indices.clear();
                self.selected_indices.insert(entry_idx);
                self.last_selected_row = Some(entry_idx);
            }
        } else if ctrl {
            if !self.selected_indices.remove(&entry_idx) {
                self.selected_indices.insert(entry_idx);
            }
            self.last_selected_row = Some(entry_idx);
        } else {
            self.selected_indices.clear();
            self.selected_indices.insert(entry_idx);
            self.last_selected_row = Some(entry_idx);
        }
    }

    /// Look up the cached thumbnail or enqueue a background decode request.
    fn ensure_grid_thumbnail(
        &mut self,
        ctx: &Context,
        tab_id: u64,
        entry_idx: usize,
    ) -> Option<ThumbLookup> {
        let key = (tab_id, entry_idx);
        if let Some(found) = self.thumb_cache.lookup(key) {
            return Some(found);
        }
        let archive_path = self.active_archive_path()?;
        let entry = self.entries.get(entry_idx).cloned()?;
        if entry.is_dir || !is_grid_image_path(&entry.path) {
            return None;
        }
        // Throttle the worker queue: tiles that cannot be queued yet show the
        // loading placeholder and are requested on a later frame once slots free up.
        if self.thumb_cache.loading_count() >= MAX_PENDING_THUMBS {
            return Some(ThumbLookup::Loading);
        }
        self.thumb_cache.mark_loading(key);
        let req = ThumbRequest {
            generation: self.thumb_cache.generation(),
            tab_id,
            entry_idx,
            archive_path,
            entry,
            encoding: self.encoding,
            password: if self.session_password.is_empty() {
                None
            } else {
                Some(self.session_password.clone())
            },
            use_vault: self.vault_auto_try(),
            ctx: ctx.clone(),
        };
        let _ = self.thumb_tx.send(req);
        Some(ThumbLookup::Loading)
    }

    pub(crate) fn render_virtual_entry_grid(&mut self, ctx: &Context, ui: &mut Ui) {
        let lang = self.config.language;
        let pal = theme::palette(&self.config, self.is_dark(), self.translucent_active);
        let skip_risk_confirm = self.config.security.silent_risk_confirm;
        let total = self.filtered_indices.len();
        if total == 0 {
            return;
        }
        let tab_id = self.active_tab_id().unwrap_or(0);
        self.drag_select.active = false;
        self.thumb_cache.begin_frame();

        let risk_map: HashMap<String, (hyperzip_core::RiskLevel, String)> = self
            .risk_report
            .as_ref()
            .map(|rep| {
                rep.flagged
                    .iter()
                    .filter(|r| {
                        hyperzip_core::is_risk_visible(r.level, &r.reasons, &self.config.security)
                    })
                    .map(|r| {
                        (
                            r.path.clone(),
                            (r.level, r.summary(self.config.language).to_string()),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();

        let scroll_style = ui.spacing().scroll;
        let scroll_reserve = if scroll_style.floating {
            scroll_style.floating_allocated_width
        } else {
            scroll_style.bar_width + scroll_style.bar_inner_margin + scroll_style.bar_outer_margin
        };
        let metrics = grid_metrics((ui.available_width() - scroll_reserve).max(80.0), total);
        let scroll_id = ui.make_persistent_id(("hz_grid_scroll", tab_id, self.current_dir.clone()));
        let mut actions = GridTileAction::default();

        ui.scope(|ui| {
            ui.spacing_mut().item_spacing.y = 0.0;
            egui::ScrollArea::vertical()
                .id_salt(scroll_id)
                .auto_shrink([false, false])
                .show_rows(ui, metrics.row_h, metrics.total_rows, |ui, row_range| {
                    for row in row_range {
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing = egui::vec2(GRID_GAP, 0.0);
                            for col in 0..metrics.cols {
                                let vis_idx = row * metrics.cols + col;
                                if vis_idx >= total {
                                    break;
                                }
                                let entry_idx = self.filtered_indices[vis_idx];
                                let action = self.render_grid_tile(
                                    ui,
                                    ctx,
                                    tab_id,
                                    vis_idx,
                                    entry_idx,
                                    &metrics,
                                    &pal,
                                    lang,
                                    &risk_map,
                                    skip_risk_confirm,
                                );
                                actions.merge(action);
                            }
                        });
                        ui.add_space(GRID_GAP);
                    }
                });
        });

        if let Some(dir) = actions.dir_nav_req {
            self.navigate_to_dir(&dir);
        }
        if let Some(idx) = actions.nested_nav_req {
            self.enter_nested_archive(idx);
        }
        if actions.drag_out_req && !self.drag_out_guard {
            self.trigger_virtual_drag_out();
        }
        if let Some(req) = actions.risk_confirm_req {
            self.pending_risk_entry = Some(req);
        }
        if let Some(idx) = actions.edit_req {
            let prefer_external =
                self.config.edit_open_mode == hyperzip_core::config::EditOpenMode::External;
            self.open_editor_for_entry(ctx, idx, prefer_external);
        }
        if let Some(idx) = actions.ctx_edit_req {
            if !self.busy {
                let prefer_external =
                    self.config.edit_open_mode == hyperzip_core::config::EditOpenMode::External;
                self.open_editor_for_entry(ctx, idx, prefer_external);
            }
        }
        if let Some(idx) = actions.ctx_ext_open_req {
            if !self.busy {
                self.open_entry_in_external_app(ctx, idx);
            }
        }
        if let Some(idx) = actions.ctx_ext_stop_req {
            if let (Some(arc), Some(entry)) =
                (self.current_path.clone(), self.entries.get(idx).cloned())
            {
                if let Some(sid) = self
                    .active_external_doc_session(&arc, &entry.path)
                    .map(|s| s.session_id)
                {
                    self.stop_external_doc_session(sid);
                }
            }
        }
        if let Some(idx) = actions.preview_req {
            self.preview_entry(ctx, idx);
        }
        if actions.ctx_copy_req && !self.busy {
            self.copy_selected_to_clipboard();
        }
        if actions.ctx_delete_req && !self.busy {
            self.delete_selected_entries();
        }
        if actions.ctx_rename_req && !self.busy {
            self.open_rename_selected_prompt();
        }
        if actions.ctx_move_req && !self.busy {
            self.open_move_selected_prompt();
        }
        if actions.ctx_extract_req && !self.busy {
            self.extract_selected_interactive();
        }
        if actions.ctx_reveal_req {
            if let Some(path) = self.current_path.clone() {
                open_in_explorer(&path, true);
                self.status_message =
                    tr(lang, Msg::LocatedInExplorer).replace("{path}", &path.display().to_string());
                self.status_is_error = false;
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn render_grid_tile(
        &mut self,
        ui: &mut Ui,
        ctx: &Context,
        tab_id: u64,
        vis_idx: usize,
        entry_idx: usize,
        metrics: &GridMetrics,
        pal: &theme::Palette,
        lang: Language,
        risk_map: &HashMap<String, (hyperzip_core::RiskLevel, String)>,
        skip_risk_confirm: bool,
    ) -> GridTileAction {
        let mut action = GridTileAction::default();
        let Some((path, is_dir, size)) = self
            .entries
            .get(entry_idx)
            .map(|e| (e.path.clone(), e.is_dir, e.size))
        else {
            return action;
        };
        let is_selected = self.selected_indices.contains(&entry_idx);
        let (risk_level, risk_summary) = risk_map
            .get(&path)
            .cloned()
            .unwrap_or((hyperzip_core::RiskLevel::Safe, String::new()));

        let thumb = if !is_dir && is_grid_image_path(&path) {
            self.ensure_grid_thumbnail(ctx, tab_id, entry_idx)
        } else {
            None
        };

        let (rect, resp) = ui.allocate_exact_size(
            egui::vec2(metrics.tile_w, metrics.tile_h),
            egui::Sense::click_and_drag(),
        );
        let hovered = resp.hovered();
        let painter = ui.painter().clone();
        let radius = egui::CornerRadius::same(pal.radius_sm.max(4));

        // Card background / border.
        let card_fill = if is_selected {
            pal.selection
        } else if hovered {
            pal.wash
        } else {
            pal.faint
        };
        painter.rect_filled(rect, radius, card_fill);
        let stroke = if is_selected {
            egui::Stroke::new(1.5_f32, pal.accent)
        } else if hovered {
            egui::Stroke::new(1.0_f32, pal.border_strong)
        } else {
            egui::Stroke::new(1.0_f32, pal.border)
        };
        painter.rect_stroke(rect, radius, stroke, egui::StrokeKind::Inside);

        // Thumbnail cover area.
        let cover_rect =
            egui::Rect::from_min_size(rect.min, egui::vec2(metrics.tile_w, metrics.cover_h));
        let inner = cover_rect.shrink(6.0);
        painter.rect_filled(
            inner,
            egui::CornerRadius::same(pal.radius_sm.max(3)),
            theme::with_alpha(pal.bg, 0.90),
        );

        let mut failed_msg: Option<String> = None;
        if is_dir {
            let glyph = egui::Rect::from_center_size(inner.center(), egui::vec2(42.0, 42.0));
            theme::paint_folder_glyph(&painter, glyph, pal.folder);
        } else {
            match thumb {
                Some(ThumbLookup::Ready(texture)) => {
                    let ts = texture.size_vec2();
                    if ts.x > 0.0 && ts.y > 0.0 {
                        let scale = (inner.width() / ts.x).min(inner.height() / ts.y);
                        let disp = ts * scale;
                        let img_rect = egui::Rect::from_center_size(inner.center(), disp);
                        painter.image(
                            texture.id(),
                            img_rect,
                            egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
                            egui::Color32::WHITE,
                        );
                    }
                }
                Some(ThumbLookup::Loading) => {
                    let mut child = ui.new_child(egui::UiBuilder::new().max_rect(inner).layout(
                        egui::Layout::centered_and_justified(egui::Direction::TopDown),
                    ));
                    child.add(egui::Spinner::new().size(18.0).color(pal.text_muted));
                }
                Some(ThumbLookup::Failed(err)) => {
                    let glyph =
                        egui::Rect::from_center_size(inner.center(), egui::vec2(34.0, 34.0));
                    theme::paint_file_glyph(&painter, glyph, pal.text_subtle, false);
                    failed_msg = Some(err);
                }
                None => {
                    let glyph =
                        egui::Rect::from_center_size(inner.center(), egui::vec2(34.0, 34.0));
                    theme::paint_file_glyph(&painter, glyph, pal.text_subtle, false);
                }
            }
        }

        // Risk marker overlay on the cover corner.
        if risk_level != hyperzip_core::RiskLevel::Safe {
            let color = if risk_level == hyperzip_core::RiskLevel::Critical {
                pal.danger
            } else {
                pal.warn
            };
            let badge = egui::Rect::from_min_size(
                egui::pos2(inner.right() - 14.0, inner.top() + 2.0),
                egui::vec2(14.0, 14.0),
            );
            painter.circle_filled(badge.center(), 8.0, theme::with_alpha(pal.bg, 0.85));
            theme::paint_icon(&painter, badge, theme::Icon::Warning, color);
        }

        // Filename + secondary metadata line.
        let label_top = cover_rect.bottom();
        let label_w = (metrics.tile_w - 12.0).max(24.0);
        let display_name = {
            let s = short_name(&path);
            if s.is_empty() {
                path.clone()
            } else {
                s.to_string()
            }
        };
        let name_color = match risk_level {
            hyperzip_core::RiskLevel::Critical => pal.danger,
            hyperzip_core::RiskLevel::Warning => pal.warn,
            hyperzip_core::RiskLevel::Safe => pal.text,
        };
        paint_ellipsis(
            &painter,
            &display_name,
            egui::FontId::new(12.0, egui::FontFamily::Proportional),
            name_color,
            label_w,
            egui::pos2(rect.center().x, label_top + 11.0),
        );
        let meta = if is_dir {
            tr(lang, Msg::TypeFolder).to_string()
        } else {
            fmt_bytes(size)
        };
        paint_ellipsis(
            &painter,
            &meta,
            egui::FontId::new(10.5, egui::FontFamily::Proportional),
            pal.text_muted,
            label_w,
            egui::pos2(rect.center().x, label_top + 27.0),
        );

        let mut tip = path.clone();
        if let Some(err) = failed_msg {
            tip.push('\n');
            tip.push_str(&err);
        }
        if risk_level != hyperzip_core::RiskLevel::Safe {
            tip.push('\n');
            tip.push_str(
                &tr(lang, Msg::TableRiskWarning)
                    .replace("{path}", &path)
                    .replace("{summary}", &risk_summary),
            );
        }
        let resp = resp.on_hover_text(tip);

        let single_file_selected = self.selected_indices.len() == 1
            && self
                .selected_indices
                .iter()
                .all(|&i| self.entries.get(i).is_some_and(|e| !e.is_dir));
        let has_selection = !self.selected_indices.is_empty();
        let single_selection = self.selected_indices.len() == 1;
        let can_edit = has_selection && !self.busy;
        let nested_browsing = self.in_nested_archive();
        let writable = !nested_browsing
            && self
                .archive_info
                .as_ref()
                .is_some_and(|info| info.format.is_writable());
        let editor_writable = !nested_browsing
            && self
                .archive_info
                .as_ref()
                .is_some_and(|info| format_supports_entry_edit(info.format));
        let has_archive = self.current_path.is_some();
        let external_entry = is_external_app_entry(&path);
        let nested_archive_entry = is_nested_archive_entry(&path);
        let ext_session_active = self
            .current_path
            .as_deref()
            .map(|arc| self.active_external_doc_session(arc, &path).is_some())
            .unwrap_or(false);

        resp.context_menu(|ui| {
            ui.set_min_width(210.0);
            if ui
                .add_enabled(
                    single_file_selected,
                    egui::Button::new(tr(lang, Msg::BtnPreview)),
                )
                .clicked()
            {
                action.preview_req = Some(entry_idx);
                ui.close_menu();
            }
            if nested_archive_entry
                && ui
                    .add_enabled(
                        single_file_selected && can_edit,
                        egui::Button::new(tr(lang, Msg::CtxEnterNestedArchive)),
                    )
                    .clicked()
            {
                action.nested_nav_req = Some(entry_idx);
                ui.close_menu();
            }
            if ui
                .add_enabled(
                    single_file_selected && can_edit && editor_writable,
                    egui::Button::new(tr(lang, Msg::CtxEditEntry)),
                )
                .clicked()
            {
                action.ctx_edit_req = Some(entry_idx);
                ui.close_menu();
            }
            if external_entry {
                if ext_session_active {
                    if ui
                        .add_enabled(
                            single_file_selected && can_edit,
                            egui::Button::new(tr(lang, Msg::CtxStopExternalApp)),
                        )
                        .clicked()
                    {
                        action.ctx_ext_stop_req = Some(entry_idx);
                        ui.close_menu();
                    }
                } else if ui
                    .add_enabled(
                        single_file_selected && can_edit,
                        egui::Button::new(tr(lang, Msg::CtxOpenExternalApp)),
                    )
                    .clicked()
                {
                    action.ctx_ext_open_req = Some(entry_idx);
                    ui.close_menu();
                }
            }
            if ui
                .add_enabled(can_edit, egui::Button::new(tr(lang, Msg::BtnExtractTo)))
                .clicked()
            {
                action.ctx_extract_req = true;
                ui.close_menu();
            }
            if ui
                .add_enabled(
                    can_edit && writable,
                    egui::Button::new(tr(lang, Msg::BtnDeleteEntries)),
                )
                .clicked()
            {
                action.ctx_delete_req = true;
                ui.close_menu();
            }
            if ui
                .add_enabled(
                    can_edit && writable && single_selection,
                    egui::Button::new(tr(lang, Msg::CtxRenameEntry)),
                )
                .clicked()
            {
                action.ctx_rename_req = true;
                ui.close_menu();
            }
            if ui
                .add_enabled(
                    can_edit && writable,
                    egui::Button::new(tr(lang, Msg::CtxMoveEntries)),
                )
                .clicked()
            {
                action.ctx_move_req = true;
                ui.close_menu();
            }
            if ui
                .add_enabled(
                    can_edit,
                    egui::Button::new(tr(lang, Msg::BtnCopyToClipboard)),
                )
                .clicked()
            {
                action.ctx_copy_req = true;
                ui.close_menu();
            }
            ui.separator();
            if ui
                .add_enabled(
                    has_archive,
                    egui::Button::new(tr(lang, Msg::BtnOpenContaining)),
                )
                .clicked()
            {
                action.ctx_reveal_req = true;
                ui.close_menu();
            }
        });

        if resp.secondary_clicked() && !is_selected {
            self.selected_indices.clear();
            self.selected_indices.insert(entry_idx);
            self.last_selected_row = Some(entry_idx);
        }
        if resp.drag_started() {
            let (shift, ctrl) = ctx.input(|i| (i.modifiers.shift, i.modifiers.ctrl));
            let drag_out_candidate = !shift
                && !ctrl
                && (is_selected
                    || (self.selected_indices.is_empty()
                        && self.last_selected_row == Some(entry_idx)));
            if drag_out_candidate {
                if self.selected_indices.is_empty() {
                    self.selected_indices.insert(entry_idx);
                    self.last_selected_row = Some(entry_idx);
                }
                action.drag_out_req = true;
            }
        }
        if resp.clicked() {
            let (ctrl, shift) = ctx.input(|i| (i.modifiers.ctrl, i.modifiers.shift));
            self.grid_click_select(entry_idx, vis_idx, ctrl, shift);
        }
        if resp.double_clicked() {
            if is_dir {
                action.dir_nav_req = Some(path.clone());
            } else if risk_level != hyperzip_core::RiskLevel::Safe && !skip_risk_confirm {
                action.risk_confirm_req =
                    Some((entry_idx, hyperzip_core::inspect_entry_risk(&path)));
            } else if nested_archive_entry {
                // Nested archive: drill into it like a folder.
                action.nested_nav_req = Some(entry_idx);
            } else if editor_writable && crate::ui::preview::is_editable_text_entry(&path) {
                action.edit_req = Some(entry_idx);
            } else if is_external_app_entry(&path) {
                // Office / CSV: preview & edit via the associated third-party app.
                action.ctx_ext_open_req = Some(entry_idx);
            } else {
                action.preview_req = Some(entry_idx);
            }
        }
        action
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grid_columns_fit_available_width() {
        let m = grid_metrics(900.0, 100);
        assert!(m.cols >= 1);
        assert!(m.tile_w >= GRID_TILE_MIN_W - 1.0);
        let used = m.cols as f32 * m.tile_w + (m.cols - 1) as f32 * GRID_GAP;
        assert!(used <= 900.0 + 0.01);
        assert_eq!(m.total_rows, 100usize.div_ceil(m.cols));
    }

    #[test]
    fn grid_handles_tiny_width_and_empty_list() {
        let m = grid_metrics(40.0, 0);
        assert_eq!(m.cols, 1);
        assert_eq!(m.total_rows, 0);
        assert!(m.tile_w >= 64.0);
    }
}
