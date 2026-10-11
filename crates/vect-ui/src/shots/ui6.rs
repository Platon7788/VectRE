//! Сцены UI-6: тема одним объектом (сплиттеры в покое, выделение в
//! таблице, уровни журнала), «Экспорт…» в меню строки, кнопка экспорта в
//! уведомлении о копии, подсказка «Переписи объектов».

use anyhow::{Result, bail};

use super::Stage;

/// Сцены этого модуля: имя и что делает.
pub(super) const SCENES: &[(&str, &str)] = &[
    ("splitters", "the left column and its splitters at rest, 2x (no pointer)"),
    ("table-selection", "Functions: eight rows selected, 2x — the selection tint"),
    ("console", "the console with log lines of all five levels"),
    ("export-menu", "Strings: the row menu, the pointer on «Экспорт…»"),
    ("heaps-census-tip", "Heaps: the pointer on «Перепись объектов» — its cost and gain"),
];

/// Вырез левой колонки: Сегменты, сплиттер, Функции и край листинга.
const COLUMN: ([u32; 2], [u32; 2]) = ([0, 110], [640, 420]);
/// Вырез таблицы Функций вокруг выбранной функции и выделения над ней.
const SELECTION: ([u32; 2], [u32; 2]) = ([0, 440], [640, 280]);

impl Stage {
    /// Сцена UI-6 по имени; `None` — не этого модуля.
    pub(super) fn scene_ui6(&mut self, name: &str) -> Option<Result<()>> {
        Some(match name {
            "splitters" => {
                self.away();
                self.crop = Some(COLUMN);
                self.settle(vec![])
            }
            "table-selection" => {
                self.app.shots_select_functions(self.lua, 8);
                self.away();
                self.crop = Some(SELECTION);
                self.settle(vec![])
            }
            "console" => self.console(),
            "export-menu" => self.export_menu(),
            "heaps-census-tip" => self.census_tip(),
            _ => return None,
        })
    }

    /// Указатель — в угол, где нет ни подсказок, ни наведения.
    fn away(&mut self) {
        let away = egui::pos2(1590.0, 990.0);
        self.pointer = Some(away);
    }

    fn console(&mut self) -> Result<()> {
        self.app.shots_console_levels();
        self.away();
        self.settle(vec![])?;
        if self.text_rect("project write refused").is_none() {
            bail!("the console has no ERROR line");
        }
        Ok(())
    }

    fn export_menu(&mut self) -> Result<()> {
        self.app.open_strings_window();
        let id = self.lua;
        self.wait("the strings load", move |app| app.shots_strings_ready(id))?;
        self.settle(vec![])?;
        let Some(head) = self.text_rect("ТЕКСТ") else {
            bail!("the Strings table header is not painted");
        };
        let row = egui::pos2(head.left() + 40.0, head.center().y + 21.0);
        self.right_click(row);
        self.settle(vec![])?;
        // Ровно «Экспорт…»: у кнопки окна перед подписью значок.
        let Some(on) = self.text_center("Экспорт…") else {
            bail!("the row menu has no «Экспорт…»");
        };
        self.pointer = Some(on);
        self.settle(vec![egui::Event::PointerMoved(on)])?;
        Ok(())
    }

    fn census_tip(&mut self) -> Result<()> {
        let id = self.lua;
        let base = self.app.shots_base(id) + 0x2_0000;
        self.app.shots_heaps(id, base, 3000, 10);
        self.settle(vec![])?;
        let Some(button) = self.text_rect("Перепись объектов") else {
            bail!("the Heaps window has no «Перепись объектов»");
        };
        let on = button.center();
        // Один сдвиг указателя и кадры без событий: подсказка egui ждёт
        // `tooltip_delay` (0,3 с) неподвижного указателя, а повтор
        // `PointerMoved` каждый кадр считается движением.
        self.pointer = None;
        self.settle(vec![egui::Event::PointerMoved(on)])?;
        self.settle(vec![])?;
        if self.text_rect("25–30 с").is_none() {
            bail!("the census tooltip did not open");
        }
        Ok(())
    }
}
