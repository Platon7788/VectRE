//! Сцены окна результата прогона: точка входа `lua-x64-O2.exe`, запущенная
//! с умолчаниями, — «Сводка» и «Память» с первым диапазоном, выбранным в
//! таблице (hex приведён к нему).

use anyhow::{Result, bail};

use super::Stage;

/// Сцены этого модуля: имя и что делает.
pub(super) const SCENES: &[(&str, &str)] = &[
    ("emulate-result", "the entry point of lua run with defaults: the result's Summary"),
    (
        "emulate-result-memory",
        "the same run's Memory: the first written range picked, the hex brought to it",
    ),
];

impl Stage {
    /// Сцена окна результата по имени; `None` — не этого модуля.
    pub(super) fn scene_emu(&mut self, name: &str) -> Option<Result<()>> {
        let page = match name {
            "emulate-result" => 0,
            "emulate-result-memory" => 2,
            _ => return None,
        };
        Some(self.emulation_result(page))
    }

    fn emulation_result(&mut self, page: u8) -> Result<()> {
        if !self.app.harness_emulation_result(self.lua, None, page) {
            bail!("the entry point of lua did not run");
        }
        self.settle(vec![])?;
        self.settle(vec![])?;
        Ok(())
    }
}
