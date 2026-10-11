//! Ручки App для сцен снимков UI-6 (`crate::shots::ui6`, фича
//! `test-harness`): выделение в таблице Функций, журнал консоли со всеми
//! уровнями.

use super::App;
use crate::logs::{LogEntry, LogLevel, LogRing};

impl App {
    /// Выделить `n` строк таблицы Функций вкладки над выбранной функцией
    /// (как Shift+клик) — они на экране: таблица прокручена к выбору.
    pub(crate) fn shots_select_functions(&mut self, image_id: u64, n: usize) {
        let t = self.tables.entry(image_id).or_default();
        let view = t.functions.view();
        let at = t.functions.selected().next().and_then(|s| view.iter().position(|&v| v == s));
        let at = at.unwrap_or(n);
        let picked: Vec<usize> = view[at.saturating_sub(n)..at].to_vec();
        t.functions.replace_selection(picked);
        // Выбор функции не уводит выделение назад на кадре.
        t.synced_rva = self.view.current_rva();
    }

    /// Консоль открыта, в журнале — строки всех пяти уровней. Кольцо
    /// процесса ставит цикл окна; у снимков его нет — ставим своё.
    pub(crate) fn shots_console_levels(&mut self) {
        if crate::logs::global_ring().is_none() {
            crate::logs::install_global_ring(LogRing::new(1024));
        }
        let Some(ring) = crate::logs::global_ring() else {
            return;
        };
        ring.clear();
        let base = 1_791_000_000_000u64;
        let lines = [
            (LogLevel::Trace, "vect_db::discovery", "seed queue drained: 412 seeds, 0 pending"),
            (
                LogLevel::Debug,
                "vect_ui::worker",
                "listing chunk 0x140001000..0x140003000 built in 3.1 ms",
            ),
            (LogLevel::Info, "vect_ui::app", "autoanalysis done: 830 functions, 41 strings"),
            (
                LogLevel::Warn,
                "vect_db::frame",
                "frame of sub_140012A40 not proven: unbalanced push at +0x3C",
            ),
            (LogLevel::Error, "vect_ui::project", "project write refused: the file is read-only"),
            (LogLevel::Info, "vect_ui::mcp_host", "MCP host listening on 127.0.0.1:7392"),
            (LogLevel::Debug, "vect_db::strings", "strings: 41 found in 3 sections"),
            (
                LogLevel::Warn,
                "vect_image::pe",
                "PE1015: relocation block past the image end — skipped",
            ),
        ];
        for (i, (level, target, message)) in lines.into_iter().enumerate() {
            ring.push_entry(LogEntry {
                timestamp_unix_ms: base + i as u64 * 731,
                level,
                target: target.into(),
                message: message.into(),
            });
        }
        self.console_open = true;
    }
}
