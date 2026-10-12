//! Сцены UI-7 (UIA-2): геометрия окна программы переживает перезапуск —
//! окно Hex перетащено за заголовок, раскладка «перезапущена» (контекст
//! забыл окна, как свежий), и окно снова там, где его оставили.

use anyhow::{Result, bail};
use egui_window::WindowPanel;

use super::Stage;
use crate::app::window_layout::HEX;

/// Сцены этого модуля: имя и что делает.
pub(super) const SCENES: &[(&str, &str)] = &[
    ("window-moved", "the Hex window dragged by its title 420 px right, 260 px down"),
    (
        "window-restored",
        "after a layout restart (fresh window memory): Hex reopens where it was left",
    ),
];

/// Насколько тянем окно.
const MOVE: egui::Vec2 = egui::vec2(420.0, 260.0);

impl Stage {
    /// Сцена UI-7 по имени; `None` — не этого модуля.
    pub(super) fn scene_ui7(&mut self, name: &str) -> Option<Result<()>> {
        Some(match name {
            "window-moved" => self.hex_moved().map(|_| ()),
            "window-restored" => self.hex_restored(),
            _ => return None,
        })
    }

    /// Нарисованный прямоугольник окна Hex.
    fn hex_rect(&self) -> Option<egui::Rect> {
        let layer = egui::Id::new(("egui-window", HEX));
        self.ctx.memory(|m| m.area_rect(layer))
    }

    /// Открыть Hex, перетащить за заголовок на [`MOVE`]; итог — новое
    /// место, уже запомненное в `[windows]`.
    fn hex_moved(&mut self) -> Result<egui::Pos2> {
        // С места по умолчанию, как при первом запуске: сцены не зависят
        // от прошлых.
        self.app.shots_restart_window_layout(&self.ctx, false);
        self.settle(vec![])?;
        self.app.shots_set_hex_open(true);
        self.settle(vec![])?;
        let Some(rect) = self.hex_rect() else {
            bail!("the Hex window is not drawn");
        };
        let from = rect.min + egui::vec2(200.0, 12.0);
        let to = from + MOVE;
        let button = |pos, pressed| egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        self.pointer = None;
        self.frame(vec![egui::Event::PointerMoved(from)]);
        self.frame(vec![button(from, true)]);
        self.frame(vec![egui::Event::PointerMoved(from + MOVE / 2.0)]);
        self.frame(vec![egui::Event::PointerMoved(to)]);
        self.frame(vec![button(to, false)]);
        let away = egui::pos2(1590.0, 990.0);
        self.pointer = Some(away);
        self.settle(vec![egui::Event::PointerMoved(away)])?;
        let moved = rect.min + MOVE;
        let Some(pos) = self.app.shots_remembered("hex").and_then(|s| s.pos) else {
            bail!("the drag was not remembered in [windows]");
        };
        if (pos - moved).length() > 1.0 {
            bail!("remembered {pos:?}, the window was dragged to {moved:?}");
        }
        Ok(pos)
    }

    fn hex_restored(&mut self) -> Result<()> {
        let pos = self.hex_moved()?;
        self.app.shots_set_hex_open(false);
        self.settle(vec![])?;
        self.app.shots_restart_window_layout(&self.ctx, true);
        if WindowPanel::state(&self.ctx, HEX).is_some() {
            bail!("the window memory was not cleared");
        }
        self.settle(vec![])?;
        self.app.shots_set_hex_open(true);
        self.settle(vec![])?;
        match self.hex_rect() {
            Some(r) if (r.min - pos).length() <= 1.0 => Ok(()),
            other => bail!("Hex reopened at {other:?}, remembered {pos:?}"),
        }
    }
}
