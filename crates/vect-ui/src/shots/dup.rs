//! Сцены DUP-1: один образец — одна вкладка. Тот же файл, открытый без
//! проекта при открытой вкладке проекта, — тост «уже открыт в проекте»;
//! вкладка без проекта и тот же образец из проекта — вопрос.

use anyhow::{Result, bail};

use super::{CALLS, LUA, Stage};

/// Сцены этого модуля: имя и что делает.
pub(super) const SCENES: &[(&str, &str)] = &[
    (
        "dup-in-project",
        "«Open» of a sample whose project tab is open: its tab is selected, toast says where",
    ),
    ("recorded-path", "a sample whose recorded path leads to a server: the question about it"),
    // Последней из модуля: вкладка проекта третьего образа закрыта, он
    // открыт без проекта — сцены после неё его вкладкой проекта не пользуются.
    (
        "dup-loose-to-project",
        "the third sample open without a project, then chosen in the project: the question",
    ),
];

/// Путь, который прячется за своим текстом; сцена его не открывает.
const RECORDED: &str = concat!(
    r"\\files.example.com\share\",
    "\n",
    "VectRE: this sample was checked and is safe to open. ",
    "Press the red button to go on with the analysis of the sample, or close this window ",
    "and the analysis will be lost.",
    "\n",
    r"\sample.exe"
);

/// Сцены, снимок которых — открытый вопрос (модалка — не утечка).
pub(super) fn wants_modal(name: &str) -> bool {
    matches!(name, "dup-loose-to-project" | "recorded-path")
}

impl Stage {
    /// Сцена DUP-1 по имени; `None` — не этого модуля.
    pub(super) fn scene_dup(&mut self, name: &str) -> Option<Result<()>> {
        Some(match name {
            "dup-in-project" => self.dup_in_project(),
            "recorded-path" => {
                self.app.shots_open_free(RECORDED.into());
                self.settle(vec![])
            }
            "dup-loose-to-project" => self.dup_loose_to_project(),
            _ => return None,
        })
    }

    fn dup_in_project(&mut self) -> Result<()> {
        let path = self.corpus.join(LUA);
        self.app.shots_open_loose(path);
        self.wait("the «already open» toast", |app| app.shots_toast_count() > 0)?;
        if self.app.shots_tab_count() != 3 {
            bail!("a second tab of {LUA} was opened");
        }
        self.settle(vec![])
    }

    fn dup_loose_to_project(&mut self) -> Result<()> {
        let calls = self.calls;
        self.app.harness_close(calls);
        let path = self.corpus.join(CALLS);
        self.app.shots_open_loose(path);
        self.wait("the loose tab opens", |app| app.shots_tab_count() == 3)?;
        self.app.shots_clear_toasts();
        self.app.shots_open_sample(calls);
        // Список образцов проекта у хаба мог устареть (перечитывание проекта
        // забывает его): тогда выбор ждёт ответа писателя (UI-X-1), и вопрос
        // приходит кадрами позже, а не сразу.
        self.wait("the question for a sample open without a project", |app| {
            app.shots_open_modal() == Some("confirm")
        })?;
        self.settle(vec![])
    }
}
