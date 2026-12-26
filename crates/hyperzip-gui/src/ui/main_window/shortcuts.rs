use super::*;

impl HyperZipApp {
    pub(super) fn handle_main_window_shortcuts(&mut self, ctx: &Context) {
        // The in-archive editor modal owns its keyboard (Ctrl+S / Esc / typing).
        if self.editor.is_some() {
            return;
        }
        if self.show_preview {
            if ctx.input(|i| i.key_pressed(Key::Escape)) {
                self.close_preview();
            } else if !ctx.wants_keyboard_input() {
                if ctx.input(|i| i.key_pressed(Key::ArrowLeft)) {
                    self.preview_adjacent_entry(ctx, -1);
                } else if ctx.input(|i| i.key_pressed(Key::ArrowRight)) {
                    self.preview_adjacent_entry(ctx, 1);
                }
            }
            return;
        }
        if ctx.wants_keyboard_input() {
            return;
        }

        let (plain_ctrl, ctrl_shift, alt_only, no_mod) = ctx.input(|i| {
            let ctrl = i.modifiers.ctrl;
            let shift = i.modifiers.shift;
            let alt = i.modifiers.alt;
            (
                ctrl && !shift && !alt,
                ctrl && shift && !alt,
                !ctrl && !shift && alt,
                !ctrl && !shift && !alt,
            )
        });
        let pressed = |k: Key| ctx.input(|i| i.key_pressed(k));

        let modal_none = self.dialog == ActiveDialog::None
            && self.pending_risk_entry.is_none()
            && self.pending_readonly_drop.is_none()
            && !self.adv_search_open
            && !self.repack_modal_open
            && self.batch_convert_modal.is_none()
            && self.confirm_modal.is_none()
            && self.feedback_modal.is_none()
            && self.prompt_modal.is_none();

        // Compress dialog still accepts Ctrl+V to append clipboard files to its source list.
        if !modal_none {
            let only_compress_open = self.dialog == ActiveDialog::Compress
                && self.pending_risk_entry.is_none()
                && self.pending_readonly_drop.is_none()
                && !self.adv_search_open
                && !self.repack_modal_open
                && self.batch_convert_modal.is_none()
                && self.confirm_modal.is_none()
                && self.feedback_modal.is_none()
                && self.prompt_modal.is_none();
            if only_compress_open && plain_ctrl && pressed(Key::V) {
                self.paste_clipboard_files();
            }
            return;
        }
        if self.busy {
            return;
        }

        // ---- Window / tab management ----
        if ctrl_shift && pressed(Key::N) {
            self.spawn_new_window(Vec::new());
            return;
        }
        if plain_ctrl && pressed(Key::N) {
            self.dialog = ActiveDialog::Compress;
            return;
        }
        if plain_ctrl && pressed(Key::O) {
            self.pick_and_open_archives();
            return;
        }
        if plain_ctrl && pressed(Key::W) {
            if let Some(idx) = self.active_tab {
                self.close_tab(idx);
            }
            return;
        }
        if plain_ctrl && pressed(Key::Comma) {
            self.settings_scroll_reset = true;
            self.shell_overrides_snapshot = self.config.shell_builtin_overrides.clone();
            self.shell_new_group_for = None;
            self.dialog = ActiveDialog::Settings;
            return;
        }
        if ctrl_shift && pressed(Key::Tab) {
            self.switch_tab_relative(-1);
            return;
        }
        if plain_ctrl && pressed(Key::Tab) {
            self.switch_tab_relative(1);
            return;
        }
        if plain_ctrl && pressed(Key::PageDown) {
            self.switch_tab_relative(1);
            return;
        }
        if plain_ctrl && pressed(Key::PageUp) {
            self.switch_tab_relative(-1);
            return;
        }
        if plain_ctrl {
            let digit_keys = [
                Key::Num1,
                Key::Num2,
                Key::Num3,
                Key::Num4,
                Key::Num5,
                Key::Num6,
                Key::Num7,
                Key::Num8,
                Key::Num9,
            ];
            for (i, k) in digit_keys.iter().enumerate() {
                if pressed(*k) {
                    self.switch_tab_index(i);
                    return;
                }
            }
        }
        if pressed(Key::F5) {
            if let Some(path) = self.current_path.clone() {
                let restore = self.current_dir.clone();
                self.open_archive_restoring(path, Some(restore));
            }
            return;
        }
        if no_mod && pressed(Key::F2) {
            if self.selected_indices.len() == 1 {
                self.open_rename_selected_prompt();
            }
            return;
        }

        // ---- Archive folder navigation ----
        let up_req = (alt_only && (pressed(Key::ArrowLeft) || pressed(Key::ArrowUp)))
            || (no_mod && pressed(Key::Backspace));
        if up_req {
            if !self.current_dir.is_empty() {
                let parent = self
                    .current_dir
                    .rsplit_once('/')
                    .map(|(p, _)| p.to_string())
                    .unwrap_or_default();
                self.navigate_to_dir(&parent);
                return;
            }
            if self.nested_depth() > 0 {
                self.leave_nested_archive();
                return;
            }
        }

        // ---- Selection / clipboard / search ----
        if plain_ctrl
            && pressed(Key::A)
            && self.current_path.is_some()
            && !self.filtered_indices.is_empty()
        {
            self.selected_indices = self.filtered_indices.iter().copied().collect();
            self.last_selected_row = self.filtered_indices.first().copied();
            return;
        }
        if plain_ctrl
            && pressed(Key::C)
            && self.current_path.is_some()
            && !self.selected_indices.is_empty()
        {
            self.copy_selected_to_clipboard();
            return;
        }
        if plain_ctrl && pressed(Key::V) {
            self.paste_clipboard_files();
            return;
        }
        if plain_ctrl && pressed(Key::F) {
            self.search_scope = SearchScope::Folder;
            self.search_focus_requested = true;
            return;
        }
        if ctrl_shift && pressed(Key::F) {
            self.search_scope = SearchScope::Subfolders;
            self.search_focus_requested = true;
            return;
        }
        if plain_ctrl && pressed(Key::K) {
            self.search_scope = SearchScope::Archive;
            self.search_focus_requested = true;
            return;
        }
        if plain_ctrl && pressed(Key::G) && self.current_path.is_some() {
            self.toggle_view_mode();
            ctx.request_repaint();
            return;
        }

        // ---- Entry actions ----
        if no_mod && (pressed(Key::Space) || pressed(Key::Enter)) {
            if let Some(row) = self.last_selected_row {
                self.preview_entry(ctx, row);
            }
            return;
        }
        if no_mod
            && pressed(Key::Delete)
            && !self.selected_indices.is_empty()
            && self.current_path.is_some()
        {
            self.delete_selected_entries();
        }
    }
}
