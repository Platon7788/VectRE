//! Сцены UI-4: копирование «Строк» (меню «Копировать как…», обрезка с
//! уведомлением), «Конфликты», «Сессии», «Отладка» на компонентах.
//! Данные окон, которых нет у корпуса снимков (агенты, сессии хоста,
//! минидамп), подкладывает `App::shots_*` (`app/shots_ui4.rs`).

use anyhow::{Result, bail};

use super::Stage;

/// Сцены этого модуля: имя и что делает.
pub(super) const SCENES: &[(&str, &str)] = &[
    ("strings-copy-as", "the Strings window, row menu with «Копировать как…» open"),
    ("strings-copy-truncated", "Strings: Ctrl+A, Ctrl+C over a 50-row copy limit — the notice"),
    ("conflicts", "the agents panel with 64 conflicts in a table"),
    ("sessions", "the console's MCP channel: sessions and agents as a table"),
    ("debug", "the Debug window (synthetic minidump): handles table"),
    ("debug-threads", "the Debug window: threads tree, the faulting thread open"),
];

/// Нажатие `k` с `modifiers`: модификаторы — до и после клавиши своими
/// кадрами (состояние ввода кадра — последнее `ModifiersChanged`).
fn key(k: egui::Key, modifiers: egui::Modifiers) -> [Vec<egui::Event>; 2] {
    let press = |pressed| egui::Event::Key {
        key: k,
        physical_key: None,
        pressed,
        repeat: false,
        modifiers,
    };
    [
        vec![egui::Event::ModifiersChanged(modifiers), press(true)],
        vec![press(false), egui::Event::ModifiersChanged(egui::Modifiers::NONE)],
    ]
}

impl Stage {
    /// Сцена UI-4 по имени; `None` — не этого модуля.
    pub(super) fn scene_ui4(&mut self, name: &str) -> Option<Result<()>> {
        Some(match name {
            "strings-copy-as" => self.strings_copy_as(),
            "strings-copy-truncated" => self.strings_copy_truncated(),
            "conflicts" => {
                let base = self.app.shots_base(self.lua);
                self.app.shots_conflicts(self.lua, base + 0x1000, 64);
                self.settle(vec![])
            }
            "sessions" => self.sessions(),
            "debug" => self.debug(2),
            "debug-threads" => self.debug(1),
            _ => return None,
        })
    }

    /// Окно строк первой вкладки; итог — место первой строки таблицы (под
    /// заголовком колонки «ТЕКСТ»).
    pub(super) fn strings_open(&mut self) -> Result<egui::Pos2> {
        self.app.open_strings_window();
        let id = self.lua;
        self.wait("the strings load", move |app| app.shots_strings_ready(id))?;
        self.settle(vec![])?;
        let Some(head) = self.text_rect("ТЕКСТ") else {
            bail!("the Strings table header is not painted");
        };
        Ok(egui::pos2(head.left() + 40.0, head.center().y + 21.0))
    }

    fn strings_copy_as(&mut self) -> Result<()> {
        let row = self.strings_open()?;
        self.right_click(row);
        self.settle(vec![])?;
        let Some(item) = self.text_rect("Копировать как…") else {
            bail!("the row menu has no «Копировать как…»");
        };
        // Указатель на пункте: подменю форм открывается наведением.
        let on = item.center();
        self.pointer = Some(on);
        self.settle(vec![egui::Event::PointerMoved(on)])?;
        if self.text_rect("Литерал C").is_none() {
            bail!("the «Копировать как…» submenu did not open");
        }
        Ok(())
    }

    fn strings_copy_truncated(&mut self) -> Result<()> {
        self.app.shots_strings_copy_rows(self.lua, 50);
        let row = self.strings_open()?;
        let click = |pressed| egui::Event::PointerButton {
            pos: row,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        self.frame(vec![egui::Event::PointerMoved(row)]);
        self.frame(vec![click(true)]);
        self.frame(vec![click(false)]);
        for k in [egui::Key::A, egui::Key::C] {
            for events in key(k, egui::Modifiers::COMMAND) {
                self.frame(events);
            }
        }
        // Указатель — в сторону: подсказка ячейки не закрывает уведомление.
        let away = egui::pos2(300.0, 900.0);
        self.pointer = Some(away);
        self.settle(vec![egui::Event::PointerMoved(away)])?;
        if self.text_rect("скопировано 50 из").is_none() {
            bail!(
                "no «скопировано 50 из …» notice; {} toasts queued",
                self.app.shots_toast_count()
            );
        }
        Ok(())
    }

    fn sessions(&mut self) -> Result<()> {
        self.app.shots_mcp_sessions();
        self.settle(vec![])?;
        let Some(at) = self.text_center("Сессии и агенты") else {
            bail!("the «Сессии и агенты» header is not painted");
        };
        let click = |pressed| egui::Event::PointerButton {
            pos: at,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        self.frame(vec![egui::Event::PointerMoved(at)]);
        self.frame(vec![click(true)]);
        self.frame(vec![click(false)]);
        let away = egui::pos2(1500.0, 120.0);
        self.pointer = Some(away);
        self.settle(vec![egui::Event::PointerMoved(away)])
    }

    fn debug(&mut self, section: usize) -> Result<()> {
        let base = self.app.shots_base(self.lua);
        self.app.shots_debug_meta(self.lua, base, section);
        self.settle(vec![])
    }
}
