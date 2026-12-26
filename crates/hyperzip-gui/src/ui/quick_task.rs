//! Compact progress window UI for Windows Explorer right-click quick actions.
//!
//! Merged into the unified background task queue UI ([`crate::ui::queue_panel`])
//! so quick extract/compress actions reuse the same progress bars, pause/resume/cancel
//! controls, speed limit, core limit, and completion actions.

use crate::app::*;

impl HyperZipApp {
    pub(crate) fn render_quick_task_ui(&mut self, ctx: &Context) {
        self.render_queue_contents(ctx, true);
    }
}
