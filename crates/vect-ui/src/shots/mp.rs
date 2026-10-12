//! Сцены MP-1: несколько проектов открыты сразу. Второй проект с образцом
//! открыт рядом с проектом сцен — вкладки первого остаются, заголовки
//! вкладок называют проект, строка состояния — активный и число открытых.

use anyhow::{Context, Result, bail};

use super::Stage;

/// Образец второго проекта (не из проекта сцен: DUP-1 — один образец, одна
/// вкладка).
const SECOND: &str = "bits-x64-Od.exe";

/// Сцены этого модуля: имя и что делает.
pub(super) const SCENES: &[(&str, &str)] = &[(
    "mp-two-projects",
    "a second project opened next to the scenes' project: four tabs, each named with its project",
)];

impl Stage {
    /// Сцена MP-1 по имени; `None` — не этого модуля.
    pub(super) fn scene_mp(&mut self, name: &str) -> Option<Result<()>> {
        Some(match name {
            "mp-two-projects" => self.mp_two_projects(),
            _ => return None,
        })
    }

    fn mp_two_projects(&mut self) -> Result<()> {
        let second = self.work.join("second.vectre");
        if !second.is_file() {
            let p = vect_project::Project::create(&second).context("create the second project")?;
            p.add_image(&self.corpus.join(SECOND), None).context(SECOND)?;
        }
        let tabs = self.app.shots_tab_count();
        self.app.shots_open_project(second.clone(), 1);
        self.wait("the second project's sample opens", move |app| {
            app.shots_project_tab(&second, 1).is_some_and(|id| app.shots_tab_ready(id))
        })?;
        if self.app.shots_tab_count() != tabs + 1 {
            bail!("opening the second project changed the first project's tabs");
        }
        self.settle(vec![])
    }
}
