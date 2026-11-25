//! MP-3: проекты GUI для агента — какой проект он назвал, `project_open` /
//! `project_save` любого открытого (не только активного), `undo_origin` в
//! одном проекте. Догадки нет: несколько открытых и проект не назван — отказ
//! со списком.

use super::*;
use crate::workspace::ids::project_label;

/// Где вкладка — для текстов: `project <имя>` или `without a project`.
pub(crate) fn place(project: Option<&Path>) -> String {
    match project {
        Some(p) => format!("project {}", project_label(p)),
        None => "without a project".to_owned(),
    }
}

/// Открытые проекты для текста отказа: `alpha (D:\w\alpha.vectre), …`.
fn open_list(ctx: &GuiContext) -> String {
    ctx.projects
        .iter()
        .map(|p| format!("{} ({})", project_label(&p.path), p.path.display()))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Открытый проект GUI, названный `asked` (путь `.vectre` или имя без
/// расширения, без учёта регистра). Звать из блокирующего потока: путь
/// сравнивается через `canonicalize` — после отказа сетевым путям и
/// устройствам по тексту (как у `open`).
fn find_project(ctx: &GuiContext, asked: &str) -> Result<PathBuf, String> {
    let as_path = Path::new(asked.trim());
    if ctx.projects.is_empty() {
        return Err(format!("the GUI has no project open: open {asked} in the GUI"));
    }
    let by_name: Vec<&GuiProject> = ctx
        .projects
        .iter()
        .filter(|p| project_label(&p.path).eq_ignore_ascii_case(asked.trim()))
        .collect();
    if let [one] = by_name.as_slice() {
        return Ok(one.path.clone());
    }
    if by_name.len() > 1 {
        return Err(format!(
            "{asked} names several projects open in the GUI: {}; pass the path",
            by_name.iter().map(|p| p.path.display().to_string()).collect::<Vec<_>>().join(", ")
        ));
    }
    if !vect_project::is_share_or_device(as_path)
        && let Some(p) = ctx.projects.iter().find(|p| paths_eq(&p.path, as_path))
    {
        return Ok(p.path.clone());
    }
    Err(format!("project {asked} is not open in the GUI; open projects: {}", open_list(ctx)))
}

impl Gui {
    /// Путь открытого проекта GUI, названного агентом (см. [`find_project`]).
    pub(in crate::workspace) async fn pick_project(
        &self,
        asked: String,
    ) -> Result<PathBuf, String> {
        let ctx = self.link.context();
        tokio::task::spawn_blocking(move || find_project(&ctx, &asked))
            .await
            .map_err(|e| e.to_string())?
    }

    /// Проект записи без образа (`undo_origin`): названный — он; не назван —
    /// единственный открытый; несколько — отказ со списком.
    async fn target_project(&self, asked: Option<String>) -> Result<PathBuf, ProjectFailure> {
        if let Some(asked) = asked {
            return self.pick_project(asked).await.map_err(ProjectFailure::Gui);
        }
        let ctx = self.link.context();
        match ctx.projects.as_slice() {
            [] => Err(ProjectFailure::NoProject),
            [one] => Ok(one.path.clone()),
            _ => Err(ProjectFailure::Gui(format!(
                "several projects are open in the GUI: {}; pass `project`",
                open_list(&ctx)
            ))),
        }
    }

    /// `undo_origin` (MCP-1; MP-3 — в одном проекте): писатель проекта GUI
    /// откатывает правки `origin` в нём. Итог — откачено, пропущено и
    /// проект.
    pub(in crate::workspace) async fn undo_origin(
        &self,
        origin: String,
        project: Option<String>,
        image: Option<&ImageSlot>,
    ) -> Result<(usize, Vec<String>, PathBuf), ProjectFailure> {
        // SCR-2: образ вкладки без проекта — её хранилище образца; образ
        // проекта — проект его вкладки.
        let tab = image.and_then(|slot| {
            let gui = slot.gui_tab()?;
            self.link.context().tabs.iter().find(|t| t.tab == gui).cloned()
        });
        let project = match tab.and_then(|t| t.project.or(t.store)) {
            Some(file) => file,
            None => self.target_project(project).await?,
        };
        let cmd = AgentCmd::UndoOrigin { origin, project: project.clone() };
        let reply =
            self.link.command(cmd).await.map_err(|e| ProjectFailure::Internal(e.to_string()))?;
        match reply {
            AgentReply::Undone { reverted, skipped } => Ok((reverted, skipped, project)),
            AgentReply::Refused(text) => Err(ProjectFailure::Refused(text)),
            AgentReply::Failed(text) => Err(ProjectFailure::Gui(text)),
            AgentReply::Gone(TabGone::NoProject) => Err(ProjectFailure::NoProject),
            AgentReply::Gone(_) => Err(ProjectFailure::Gui(format!(
                "project {} is no longer open in the GUI",
                project.display()
            ))),
            other => Err(ProjectFailure::Internal(format!(
                "unexpected reply of the GUI to undo_origin: {other:?}"
            ))),
        }
    }

    /// `project_open`: только проект, открытый в GUI (спек §6.2; MP-3 —
    /// любой из открытых, не только активный).
    pub(in crate::workspace) fn project_open(
        &self,
        path: &Path,
    ) -> Result<ProjectInfo, ProjectFailure> {
        self.same_project(path, "open")
    }

    /// `project_save`: образы уже в проекте GUI — scratch-вкладки в него не
    /// добавляются (это решение пользователя).
    pub(in crate::workspace) fn project_save(
        &self,
        path: &Path,
    ) -> Result<ProjectInfo, ProjectFailure> {
        self.same_project(path, "create or open")
    }

    fn same_project(&self, path: &Path, verb: &str) -> Result<ProjectInfo, ProjectFailure> {
        let shown = path.to_string_lossy().into_owned();
        if vect_project::is_share_or_device(path) {
            return Err(ProjectFailure::NotAFile { path: shown });
        }
        let ctx = self.link.context();
        if ctx.projects.is_empty() {
            return Err(ProjectFailure::Gui(format!(
                "the GUI has no project open: {verb} {shown} in the GUI"
            )));
        }
        match ctx.projects.iter().find(|p| paths_eq(&p.path, path)) {
            Some(p) => Ok(ProjectInfo { path: shown, images: p.images, migrated: None }),
            None => Err(ProjectFailure::Gui(format!(
                "the GUI has {} open: {verb} {shown} in the GUI",
                open_list(&ctx)
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx(paths: &[&str]) -> GuiContext {
        GuiContext {
            projects: paths
                .iter()
                .map(|p| GuiProject { path: PathBuf::from(p), ..GuiProject::default() })
                .collect(),
            ..GuiContext::default()
        }
    }

    #[test]
    fn a_project_is_named_by_its_path_or_its_name_and_never_guessed() {
        let two = ctx(&[r"D:\w\alpha.vectre", r"D:\w\beta.vectre"]);
        assert_eq!(find_project(&two, "BETA"), Ok(PathBuf::from(r"D:\w\beta.vectre")));
        assert_eq!(
            find_project(&two, r"D:\w\alpha.vectre"),
            Ok(PathBuf::from(r"D:\w\alpha.vectre"))
        );
        let e = find_project(&two, "gamma").unwrap_err();
        assert!(e.starts_with("project gamma is not open in the GUI; open projects: alpha"), "{e}");
        let same = ctx(&[r"D:\a\x.vectre", r"D:\b\x.vectre"]);
        let e = find_project(&same, "x").unwrap_err();
        assert!(e.contains("names several projects"), "{e}");
        let none = ctx(&[]);
        assert!(find_project(&none, "x").unwrap_err().starts_with("the GUI has no project open"));
        assert_eq!(place(Some(Path::new(r"D:\w\beta.vectre"))), "project beta");
        assert_eq!(place(None), "without a project");
    }
}
