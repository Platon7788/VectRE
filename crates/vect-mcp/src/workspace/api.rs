//! Асинхронный API инструментов: один на оба хоста.

use super::*;

impl Workspace {
    /// `open` инструмента: отдельный сервер — [`Self::open_registered`] в
    /// блокирующем потоке; GUI-хост — вкладка файла или новая вкладка.
    pub async fn open_image(
        self: &Arc<Self>,
        path: String,
    ) -> Result<(ImageId, Arc<ImageSlot>, Option<String>), OpenFailure> {
        match &self.backend {
            Backend::Headless(_) => {
                let ws = Arc::clone(self);
                tokio::task::spawn_blocking(move || ws.open_registered(Path::new(&path)))
                    .await
                    .map_err(|e| OpenFailure::Internal(join_text(&e)))?
            }
            Backend::Gui(g) => g.open(path).await,
        }
    }

    /// Overlay образа для свёртки имён ([`Self::overlay_for`]); у отдельного
    /// сервера — в блокирующем потоке (redb и `stat` файла).
    pub async fn overlay(
        self: &Arc<Self>,
        slot: &Arc<ImageSlot>,
    ) -> Result<Option<Arc<BTreeMap<u64, String>>>, ProjectFailure> {
        match &self.backend {
            Backend::Headless(_) => {
                let ws = Arc::clone(self);
                let slot = Arc::clone(slot);
                tokio::task::spawn_blocking(move || ws.overlay_for(&slot))
                    .await
                    .map_err(|e| ProjectFailure::Internal(join_text(&e)))?
            }
            Backend::Gui(g) => Ok(g.overlay(slot)),
        }
    }

    /// Запись в проект: отдельный сервер — `write` в блокирующем потоке,
    /// GUI-хост — команда `App` из `cmd`.
    async fn write<T: Send + 'static>(
        self: &Arc<Self>,
        slot: &Arc<ImageSlot>,
        write: impl FnOnce(&Self, &ImageSlot) -> Result<T, ProjectFailure> + Send + 'static,
        cmd: impl FnOnce(TabRef) -> AgentCmd,
        from_gui: impl FnOnce(bool) -> T,
    ) -> Result<T, ProjectFailure> {
        match &self.backend {
            Backend::Headless(_) => {
                let ws = Arc::clone(self);
                let slot = Arc::clone(slot);
                tokio::task::spawn_blocking(move || write(&ws, &slot))
                    .await
                    .map_err(|e| ProjectFailure::Internal(join_text(&e)))?
            }
            Backend::Gui(g) => g.write(slot, cmd).await.map(from_gui),
        }
    }

    /// `rename` инструмента: отдельный сервер — [`Self::rename_by`] с
    /// происхождением вызова, GUI-хост — команда GUI. `expect` — имя,
    /// которое агент видел (MCP-1).
    pub async fn rename(
        self: &Arc<Self>,
        slot: &Arc<ImageSlot>,
        addr: u64,
        name: String,
        expect: Option<Expect>,
    ) -> Result<(), ProjectFailure> {
        let origin = crate::caller::current().origin();
        let (shown, gui_origin) = (name.clone(), origin.clone());
        let gui_expect = expect.as_ref().map(|e| e.want.clone());
        self.write(
            slot,
            move |ws, slot| ws.rename_by(slot, addr, &name, &origin, expect.as_ref()).map(drop),
            |tab| AgentCmd::Rename {
                tab,
                addr,
                name: shown,
                origin: gui_origin,
                expect: gui_expect,
            },
            drop,
        )
        .await
    }

    /// `set_comment` инструмента (см. [`Self::rename`]).
    pub async fn comment(
        self: &Arc<Self>,
        slot: &Arc<ImageSlot>,
        addr: u64,
        text: String,
        expect: Option<Expect>,
    ) -> Result<(), ProjectFailure> {
        let origin = crate::caller::current().origin();
        let (shown, gui_origin) = (text.clone(), origin.clone());
        let gui_expect = expect.as_ref().map(|e| e.want.clone());
        self.write(
            slot,
            move |ws, slot| ws.comment_by(slot, addr, &text, &origin, expect.as_ref()).map(drop),
            |tab| AgentCmd::Comment {
                tab,
                addr,
                text: shown,
                origin: gui_origin,
                expect: gui_expect,
            },
            drop,
        )
        .await
    }

    /// `make_function` инструмента; `true` — seed новый.
    pub async fn make_function(
        self: &Arc<Self>,
        slot: &Arc<ImageSlot>,
        addr: u64,
    ) -> Result<bool, ProjectFailure> {
        let origin = crate::caller::current().origin();
        let gui_origin = origin.clone();
        self.write(
            slot,
            move |ws, slot| ws.make_function_by(slot, addr, &origin),
            |tab| AgentCmd::MakeFunction { tab, addr, origin: gui_origin },
            std::convert::identity,
        )
        .await
    }

    /// `undo_origin` инструмента: правки происхождения вызова — прочь (в
    /// обратном порядке, пропуская позже изменённые другим). Отчёт:
    /// откачено, пропущено (кем).
    pub async fn undo_origin(self: &Arc<Self>) -> Result<(usize, Vec<String>), ProjectFailure> {
        let origin = crate::caller::current().origin();
        match &self.backend {
            Backend::Headless(_) => {
                let ws = Arc::clone(self);
                let report = tokio::task::spawn_blocking(move || ws.undo_origin_sync(&origin))
                    .await
                    .map_err(|e| ProjectFailure::Internal(join_text(&e)))??;
                let skipped = report
                    .skipped
                    .iter()
                    .map(|(kind, _, rva, by)| {
                        format!(
                            "{} at rva {rva:#x}: later changed by {}",
                            kind.word(),
                            vect_project::origin::label(by)
                        )
                    })
                    .collect();
                Ok((report.reverted, skipped))
            }
            Backend::Gui(g) => g.undo_origin(origin).await,
        }
    }

    /// `project_open` / `project_save` / `project_close` инструментов — в
    /// блокирующем потоке (у GUI-хоста без ввода-вывода, но `paths_eq`
    /// зовёт `canonicalize`).
    async fn project_op<T: Send + 'static>(
        self: &Arc<Self>,
        op: impl FnOnce(&Self) -> Result<T, ProjectFailure> + Send + 'static,
    ) -> Result<T, ProjectFailure> {
        let ws = Arc::clone(self);
        tokio::task::spawn_blocking(move || op(&ws))
            .await
            .map_err(|e| ProjectFailure::Internal(join_text(&e)))?
    }

    pub async fn open_project(
        self: &Arc<Self>,
        path: String,
    ) -> Result<ProjectInfo, ProjectFailure> {
        self.project_op(move |ws| ws.project_open(Path::new(&path))).await
    }

    pub async fn save_project(
        self: &Arc<Self>,
        path: String,
    ) -> Result<ProjectInfo, ProjectFailure> {
        self.project_op(move |ws| ws.project_save(Path::new(&path))).await
    }

    /// `project_close` инструмента: `true` — проект был открыт; GUI-хост —
    /// отказ, проект принадлежит GUI.
    pub async fn close_project(self: &Arc<Self>) -> Result<bool, ProjectFailure> {
        if self.is_gui() {
            return Err(ProjectFailure::Gui(
                "the project belongs to the GUI: close it in the GUI".to_owned(),
            ));
        }
        self.project_op(|ws| Ok(ws.project_close())).await
    }
}
