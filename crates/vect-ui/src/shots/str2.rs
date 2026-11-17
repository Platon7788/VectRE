//! Сцена STR-2: окно «Строки» эталона `corpus/strings/literals.c` (x64 /O2)
//! после анализа — строки скана и найденные ссылкой: кириллица, иероглифы и
//! хангыль без каны и пробела, тамильский и деванагари, UTF-16BE кириллицей.
//! Знаки рисует системный провайдер шрифтов (`vect_theme::window_font_set`, как у окна)
//! — снимок показывает, нет ли «тофу».

use anyhow::{Context, Result};

use super::Stage;

/// Сцены этого модуля: имя и что делает.
pub(super) const SCENES: &[(&str, &str)] = &[(
    "strings-scripts",
    "the Strings window of the strings reference sample after analysis: Cyrillic, bare Chinese and Korean, Tamil, Hindi, UTF-16BE Cyrillic, found by scan and by reference",
)];

impl Stage {
    /// Сцена STR-2 по имени; `None` — не этого модуля.
    pub(super) fn scene_str2(&mut self, name: &str) -> Option<Result<()>> {
        Some(match name {
            "strings-scripts" => self.strings_scripts(),
            _ => return None,
        })
    }

    fn strings_scripts(&mut self) -> Result<()> {
        let path = self
            .corpus
            .parent()
            .context("the corpus directory")?
            .join("strings")
            .join("build")
            .join("literals-x64-O2.exe");
        let id = match self.app.shots_tab_of(&path) {
            Some(id) => id,
            None => {
                let tabs = self.app.shots_tab_count();
                self.app.shots_open_loose(path.clone());
                self.wait("the sample's tab opens", move |app| app.shots_tab_count() == tabs + 1)?;
                let id = self.app.shots_tab_of(&path).context("the sample's tab")?;
                self.wait("the sample's offer", move |app| app.shots_offer_of(id))?;
                self.app.shots_offer_later();
                id
            }
        };
        self.app.shots_activate(id);
        self.wait("the sample is analysed", move |app| app.shots_tab_ready(id))?;
        self.app.open_strings_window();
        self.wait("the strings with references", move |app| app.shots_strings_with_refs(id))?;
        self.settle(vec![])
    }
}
