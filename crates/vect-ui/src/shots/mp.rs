//! Сцены MP-1 / MP-2: несколько проектов открыты сразу. Второй проект с
//! образцом открыт рядом с проектом сцен — вкладки первого остаются,
//! заголовки вкладок называют проект, строка состояния — активный и число
//! открытых (MP-1); «Сохранить» — по проекту текущей вкладки, «Сохранить
//! всё» — рядом; брошенный файл при вкладке без проекта — вопрос «в какой
//! проект» (MP-2); тот же образец во втором проекте — вторая вкладка, «Отменить
//! всё агента» — меню проектов (MP-3).

use std::path::PathBuf;

use anyhow::{Context, Result, bail};

use super::Stage;

/// Образец второго проекта (не из проекта сцен: DUP-1 — один образец, одна
/// вкладка).
const SECOND: &str = "bits-x64-Od.exe";
/// Образец без проекта (сцена вопроса — текущая вкладка без проекта).
const LOOSE: &str = "loops-x64-Od.exe";
/// Брошенный файл сцены вопроса (его не добавляют: вопрос открыт).
const DROPPED: &str = "arrays-x64-Od.exe";

/// Сцены этого модуля: имя и что делает.
pub(super) const SCENES: &[(&str, &str)] = &[
    (
        "mp-two-projects",
        "a second project opened next to the scenes' project: four tabs, each named with its project",
    ),
    (
        "mp-save-per-project",
        "two projects; Save on the second project's tab saved it: its Save is plain, Save all is green (the first still has unsaved), the toast names the second",
    ),
    (
        "mp-same-sample",
        "the scenes' sample lua-x64-O2.exe opened in a third project too: two tabs of one file, each named with its project",
    ),
    (
        "mp-undo-menu",
        "two projects open, the agents panel: «Отменить всё агента ▾» opened — one item per project",
    ),
    // Последней из модуля: вкладка без проекта остаётся (сцены после неё
    // её не трогают).
    (
        "mp-drop-ask",
        "two projects, a loose tab current, a file dropped: the question «which project»",
    ),
];

/// Сцены, снимок которых — открытый вопрос (модалка — не утечка).
pub(super) fn wants_modal(name: &str) -> bool {
    name == "mp-drop-ask"
}

impl Stage {
    /// Сцена MP по имени; `None` — не этого модуля.
    pub(super) fn scene_mp(&mut self, name: &str) -> Option<Result<()>> {
        Some(match name {
            "mp-two-projects" => self.mp_two_projects(),
            "mp-save-per-project" => self.mp_save_per_project(),
            "mp-drop-ask" => self.mp_drop_ask(),
            "mp-same-sample" => self.mp_same_sample(),
            "mp-undo-menu" => self.mp_undo_menu(),
            _ => return None,
        })
    }

    fn mp_two_projects(&mut self) -> Result<()> {
        let _ = self.open_second_project()?;
        self.settle(vec![])
    }

    fn mp_save_per_project(&mut self) -> Result<()> {
        let second = self.open_second_project()?;
        if !self.app.shots_unsaved(self.strings) {
            bail!("the scenes' project has nothing unsaved — Save all would not be green");
        }
        self.app.shots_activate(second);
        self.app.shots_save_now();
        self.wait("the second project's index is saved", move |app| !app.shots_unsaved(second))?;
        if !self.app.shots_unsaved(self.strings) {
            bail!("Save of the second project's tab saved the scenes' project too");
        }
        self.settle(vec![])
    }

    fn mp_drop_ask(&mut self) -> Result<()> {
        let _ = self.open_second_project()?;
        let tabs = self.app.shots_tab_count();
        self.app.shots_open_loose(self.corpus.join(LOOSE));
        self.wait("the loose tab opens", move |app| app.shots_tab_count() == tabs + 1)?;
        self.app.shots_drop_file(self.corpus.join(DROPPED));
        // Кадры ожидания снимают и вопрос об анализе образца без проекта.
        self.wait("the question «which project»", |app| {
            app.shots_open_modal() == Some("drop target")
        })?;
        self.settle(vec![])
    }

    /// MP-3: образец проекта сцен ([`super::LUA`]) — и в третьем проекте:
    /// его выбор в хабе открывает вкладку третьего, вкладка проекта сцен
    /// остаётся (до MP-3 — выбиралась она, второй вкладки не было).
    fn mp_same_sample(&mut self) -> Result<()> {
        let third: PathBuf = self.work.join("third.vectre");
        if !third.is_file() {
            let p = vect_project::Project::create(&third).context("create the third project")?;
            p.add_image(&self.corpus.join(super::LUA), None).context(super::LUA)?;
        }
        let tabs = self.app.shots_tab_count();
        self.app.shots_open_project(third.clone(), 1);
        let wanted = third.clone();
        self.wait("the third project's tab of the same sample opens", move |app| {
            app.shots_project_tab(&wanted, 1).is_some_and(|id| app.shots_tab_ready(id))
        })?;
        if self.app.shots_tab_count() != tabs + 1 {
            bail!("the same sample in another project did not get a tab of its own");
        }
        self.settle(vec![])
    }

    /// MP-3: два проекта и агенты в журнале; панель агентов, у первого
    /// агента нажато «Отменить всё агента ▾» — пункт на каждый проект.
    fn mp_undo_menu(&mut self) -> Result<()> {
        let _ = self.open_second_project()?;
        self.app.shots_agents_panel();
        self.settle(vec![])?;
        let Some(at) = self.text_center("Отменить всё агента \u{25BE}") else {
            bail!("no «Отменить всё агента ▾» menu button with two projects open");
        };
        let click = |pressed| egui::Event::PointerButton {
            pos: at,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        self.pointer = Some(at);
        self.frame(vec![egui::Event::PointerMoved(at)]);
        self.frame(vec![click(true)]);
        self.frame(vec![click(false)]);
        self.settle(vec![])?;
        if self.text_rect("в «second»").is_none() {
            bail!("the undo menu has no item for the second project");
        }
        Ok(())
    }

    /// Второй проект (рядом с проектом сцен) с образцом [`SECOND`] —
    /// открыт, вкладка образца готова. Ответ — её id.
    fn open_second_project(&mut self) -> Result<u64> {
        let second: PathBuf = self.work.join("second.vectre");
        if !second.is_file() {
            let p = vect_project::Project::create(&second).context("create the second project")?;
            p.add_image(&self.corpus.join(SECOND), None).context(SECOND)?;
        }
        let tabs = self.app.shots_tab_count();
        self.app.shots_open_project(second.clone(), 1);
        let wanted = second.clone();
        self.wait("the second project's sample opens", move |app| {
            app.shots_project_tab(&wanted, 1).is_some_and(|id| app.shots_tab_ready(id))
        })?;
        if self.app.shots_tab_count() != tabs + 1 {
            bail!("opening the second project changed the first project's tabs");
        }
        self.app.shots_project_tab(&second, 1).context("the second project's tab")
    }
}
