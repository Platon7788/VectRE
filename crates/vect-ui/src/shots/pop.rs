//! Сцена UI-POP: подсказка кнопки (переключатель регулярного выражения окна
//! «Строки»). Вместе со сценами `hex-menu`, `graph-menu`, `tabs-menu`,
//! `windows-menu`, `strings-copy-as` и `typed-data-tip` — снимки до/после
//! UI-POP: одинаковые рамка, тень, отступы, шрифт и разрядка у всех
//! всплывающих слоёв.

use anyhow::{Result, bail};

use super::Stage;

/// Сцены этого модуля: имя и что делает.
pub(super) const SCENES: &[(&str, &str)] = &[
    ("button-tip", "the pointer on the Strings window's «.*» toggle: a button tip"),
    ("c-pane", "the C window of the entry function: the code editor, read-only, with links"),
];

impl Stage {
    /// Сцена UI-POP по имени; `None` — не этого модуля.
    pub(super) fn scene_pop(&mut self, name: &str) -> Option<Result<()>> {
        Some(match name {
            "button-tip" => self.button_tip(),
            "c-pane" => {
                self.app.shots_open_c();
                for _ in 0..20 {
                    let _ = self.frame(vec![]);
                }
                self.settle(vec![])
            }
            _ => return None,
        })
    }

    fn button_tip(&mut self) -> Result<()> {
        self.strings_open()?;
        let Some(r) = self.text_rect(".*") else {
            bail!("the «.*» toggle is not painted");
        };
        let on = r.center();
        // Один `PointerMoved`, без повтора каждым кадром (`self.pointer`):
        // повтор обнулял бы у egui время с последнего движения, и подсказка
        // виджета не открылась бы никогда; позицию egui помнит сам.
        self.pointer = None;
        self.frame(vec![egui::Event::PointerMoved(on)]);
        // Задержка подсказки (`tooltip_delay`) и проход измерения.
        for _ in 0..40 {
            let _ = self.frame(vec![]);
        }
        self.settle(vec![])
    }
}
