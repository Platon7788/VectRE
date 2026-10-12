//! Бэкенд GUI-хоста: чтения слота вкладки, вкладки и `imgN`, открытие, записи, вид.

use super::*;

impl GuiSlot {
    pub(in crate::workspace) fn version(&self) -> u64 {
        self.link.slot_version(self.tab)
    }

    /// Контракт — [`ImageSlot::with_db`]: задание в пул GUI, повтор после
    /// отмены записью не больше [`MAX_ATTEMPTS`] раз.
    pub(in crate::workspace) async fn with_db<T, F>(
        &self,
        prio: AgentPriority,
        ct: CancellationToken,
        root: String,
        f: F,
    ) -> Result<T, ReadError>
    where
        T: Send + 'static,
        F: Fn(&Database, ImageInput) -> T + Send + Sync + 'static,
    {
        let f = Arc::new(f);
        for _ in 0..MAX_ATTEMPTS {
            if ct.is_cancelled() {
                return Err(ReadError::Cancelled);
            }
            let stop = QueryStop::named(root.clone());
            // Уроненное будущее останавливает задание — и начатое (флаг и
            // отмена salsa клона), и ждущее в очереди (`run` его не
            // исполнит).
            let _stop_on_drop = StopOnDrop(stop.clone());
            let (value_tx, mut value_rx) = oneshot::channel::<T>();
            let each = f.clone();
            let (job, done) = AgentJob::new(
                stop.clone(),
                Box::new(move |db, img| {
                    let _ = value_tx.send(each(db, img));
                }),
            );
            if self.link.run_on_slot(self.tab, prio, job).is_err() {
                return Err(ReadError::Closed(self.id.to_string()));
            }
            let end = tokio::select! {
                biased;
                end = done => end,
                () = ct.cancelled() => {
                    stop.stop();
                    return Err(ReadError::Cancelled);
                }
            };
            match end {
                // Задание уронено, не исполнившись: очередь закрыта.
                Err(_) => return Err(ReadError::GuiGone),
                Ok(JobEnd::Ran { queued }) => {
                    crate::journal::add_queued(queued);
                    return value_rx.try_recv().map_err(|_| {
                        ReadError::Panicked("the agent job ran without an answer".to_owned())
                    });
                }
                // Отмена записью seed'ов — повтор на новой ревизии; отмена
                // запроса — отказ на входе следующей попытки.
                Ok(JobEnd::Cancelled { queued }) => {
                    crate::journal::add_queued(queued);
                    // MEM-1b: остановил сторож памяти GUI — отказ, не повтор.
                    if let Some(refusal) = stop.refusal() {
                        return Err(ReadError::MemoryCeiling(refusal.to_string()));
                    }
                }
                Ok(JobEnd::SlotGone) => return Err(ReadError::Closed(self.id.to_string())),
                Ok(JobEnd::Panicked(text)) => return Err(ReadError::Panicked(text)),
            }
        }
        Err(ReadError::Starved(MAX_ATTEMPTS))
    }
}

/// Текст ответа, когда GUI не может ответить.
fn gone(e: GuiGone) -> String {
    e.to_string()
}

impl Gui {
    pub(in crate::workspace) fn new(link: Arc<dyn GuiLink>) -> Self {
        Self { link, ids: Mutex::default() }
    }

    fn ids(&self) -> std::sync::MutexGuard<'_, IdBook> {
        self.ids.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn slot(&self, e: &IdEntry, tab: &TabInfo, image: Arc<Image>) -> Arc<ImageSlot> {
        Arc::new(ImageSlot {
            path: e.shown.clone(),
            key: tab.path.clone(),
            image,
            id: OnceLock::from(e.id.clone()),
            backend: SlotBackend::Gui(GuiSlot {
                link: Arc::clone(&self.link),
                tab: tab.tab,
                id: e.id.clone(),
            }),
            open_reports: tab.open_report.clone().into_iter().collect(),
        })
    }

    pub(in crate::workspace) fn project_path(&self) -> Option<PathBuf> {
        self.link.context().project.as_ref().map(|p| p.path.clone())
    }

    /// Вкладки со слотом в пуле; каждой — идентификатор при первом показе.
    pub(in crate::workspace) fn list(&self) -> Vec<(ImageId, Arc<ImageSlot>)> {
        let ctx = self.link.context();
        let mut out: BTreeMap<u32, (ImageId, Arc<ImageSlot>)> = BTreeMap::new();
        let mut ids = self.ids();
        for tab in &ctx.tabs {
            let Some(image) = &tab.image else { continue };
            let n = ids.issue(&tab.path, || tab.path.to_string_lossy().into_owned());
            if out.contains_key(&n) {
                continue;
            }
            let Some(e) = ids.get(n) else { continue };
            out.insert(n, (e.id.clone(), self.slot(e, tab, Arc::clone(image))));
        }
        out.into_values().collect()
    }

    pub(in crate::workspace) fn resolve(
        &self,
        id: &ImageId,
    ) -> Result<Arc<ImageSlot>, NoSuchImage> {
        let unknown = || super::super::ids::unknown(id);
        let entry = {
            let ids = self.ids();
            let n = ids.lookup(&id.0).ok_or_else(unknown)?;
            ids.get(n).cloned().ok_or_else(unknown)?
        };
        let key = entry.key.clone();
        let ctx = self.link.context();
        ctx.tabs
            .iter()
            .find_map(|t| t.image.as_ref().filter(|_| t.path == key).map(|i| (t, Arc::clone(i))))
            .map(|(tab, image)| self.slot(&entry, tab, image))
            .ok_or_else(|| NoSuchImage::Closed(id.to_string()))
    }

    /// Агент забывает идентификатор; вкладка пользователя остаётся.
    pub(in crate::workspace) fn close(&self, id: &ImageId) -> bool {
        let mut ids = self.ids();
        let Some(n) = ids.lookup(&id.0) else { return false };
        ids.remove(n).is_some()
    }

    /// Вкладка файла `key` со слотом — её `imgN` (выданный, если его ещё
    /// нет) и слот.
    fn tab_slot(&self, key: &Path, shown: &str) -> Option<(ImageId, Arc<ImageSlot>)> {
        let ctx = self.link.context();
        let (tab, image) = ctx
            .tabs
            .iter()
            .find_map(|t| t.image.as_ref().filter(|_| t.path == key).map(|i| (t, Arc::clone(i))))?;
        let entry = {
            let mut ids = self.ids();
            let n = ids.issue(key, || shown.to_owned());
            ids.get(n).cloned()?
        };
        Some((entry.id.clone(), self.slot(&entry, tab, image)))
    }

    /// Вкладка `gui_id` со слотом — её `imgN` (по пути вкладки) и слот.
    /// Путь вкладки — не `asked` (копия того же образца) — имя нового
    /// `imgN` по пути вкладки, не по пути агента.
    fn tab_slot_of(
        &self,
        gui_id: u64,
        asked: &Path,
        shown: &str,
    ) -> Option<(ImageId, Arc<ImageSlot>)> {
        let key = {
            let ctx = self.link.context();
            ctx.tabs.iter().find(|t| t.tab.gui_id == gui_id && t.image.is_some())?.path.clone()
        };
        if key == asked {
            self.tab_slot(&key, shown)
        } else {
            self.tab_slot(&key, &key.display().to_string())
        }
    }

    /// `open`: файл, уже открытый вкладкой, — её слот; иначе GUI открывает
    /// его новой вкладкой (как drop), с проектом — в проект.
    pub(in crate::workspace) async fn open(
        &self,
        path: String,
    ) -> Result<(ImageId, Arc<ImageSlot>, Option<String>), OpenFailure> {
        let key = {
            let path = path.clone();
            tokio::task::spawn_blocking(move || local_file_key(Path::new(&path), &canonical_path))
                .await
                .map_err(|e| OpenFailure::Internal(e.to_string()))??
        };
        if let Some((id, slot)) = self.tab_slot(&key, &path) {
            return Ok((id, slot, None));
        }
        // Вкладка этого файла без слота (вкладка проекта ждёт решения об
        // анализе): её путь — как в проекте или как его бросили, сравнение —
        // по каноническому пути, с файловой системой, поэтому здесь, а не на
        // UI-потоке GUI.
        let slotless: Vec<(TabRef, PathBuf)> = self
            .link
            .context()
            .tabs
            .iter()
            .filter(|t| t.image.is_none())
            .map(|t| (t.tab, t.path.clone()))
            .collect();
        let tab = if slotless.is_empty() {
            None
        } else {
            let want = key.clone();
            tokio::task::spawn_blocking(move || {
                slotless.into_iter().find_map(|(tab, p)| {
                    (p == want || canonical_path(&p).is_ok_and(|c| c == want)).then_some(tab)
                })
            })
            .await
            .map_err(|e| OpenFailure::Internal(e.to_string()))?
        };
        let cmd = AgentCmd::Open { path: key.clone(), shown: path.clone(), tab };
        let reply = self.link.command(cmd).await.map_err(|e| OpenFailure::Internal(gone(e)))?;
        match reply {
            AgentReply::Opened { gui_id, warning } => {
                // DUP-1: GUI держит одну вкладку на образец — копия того же
                // файла под другим путём получает вкладку, что уже открыта
                // (её путь, её `imgN`), не вторую.
                let (id, slot) = self.tab_slot_of(gui_id, &key, &path).ok_or_else(|| {
                    OpenFailure::Gui(format!("{path}: the GUI has no slot for it after opening"))
                })?;
                Ok((id, slot, warning))
            }
            AgentReply::Refused(text) | AgentReply::Failed(text) => {
                // GUI отказал своим путём (проба формата, разбор в пуле) —
                // агенту текст отдельного сервера: разбор тем же путём, что у
                // него (`headless::open_slot`). Только на отказе; разобрался —
                // значит, дело не в файле, и остаётся текст GUI.
                let shown = path.clone();
                let parsed = tokio::task::spawn_blocking(move || {
                    let path = Path::new(&shown);
                    vect_db::open_path_with_sidecar(path, &vect_image::Cancel::none()).err()
                })
                .await;
                match parsed {
                    Ok(Some(source)) => Err(OpenFailure::Parse { path, source }),
                    _ => Err(OpenFailure::Gui(text)),
                }
            }
            AgentReply::Done { .. }
            | AgentReply::Gone(_)
            | AgentReply::Undone { .. }
            | AgentReply::Went { .. }
            | AgentReply::Highlighted { .. }
            | AgentReply::Ticket { .. } => {
                Err(OpenFailure::Internal(format!("{path}: unexpected reply of the GUI to `open`")))
            }
        }
    }

    /// Overlay вкладки — как на экране. `None` — в GUI нет проекта; вкладка
    /// не в проекте — пустая карта (как у отдельного сервера).
    pub(in crate::workspace) fn overlay(
        &self,
        slot: &ImageSlot,
    ) -> Option<Arc<BTreeMap<u64, String>>> {
        self.link.context().project.as_ref()?;
        let SlotBackend::Gui(gui) = &slot.backend else { return Some(Arc::default()) };
        Some(self.link.overlay(gui.tab.gui_id).unwrap_or_default())
    }

    /// Запись агента — команда `App`; отказы проекта — теми же текстами,
    /// что у отдельного сервера.
    pub(in crate::workspace) async fn write(
        &self,
        slot: &ImageSlot,
        make: impl FnOnce(TabRef) -> AgentCmd,
    ) -> Result<bool, ProjectFailure> {
        let ctx = self.link.context();
        if ctx.project.is_none() {
            return Err(ProjectFailure::NoProject);
        }
        let SlotBackend::Gui(gui) = &slot.backend else {
            return Err(ProjectFailure::Internal("a headless slot in the GUI host".to_owned()));
        };
        let in_project = ctx.tabs.iter().any(|t| t.tab == gui.tab && t.in_project);
        if !in_project {
            return Err(ProjectFailure::NotInProject { path: slot.path.clone() });
        }
        let reply = self
            .link
            .command(make(gui.tab))
            .await
            .map_err(|e| ProjectFailure::Internal(gone(e)))?;
        match reply {
            AgentReply::Done { changed, change } => {
                if let Some(change) = change {
                    crate::journal::note_change(change);
                }
                Ok(changed)
            }
            AgentReply::Refused(text) => Err(ProjectFailure::Refused(text)),
            AgentReply::Failed(text) => Err(ProjectFailure::Gui(text)),
            AgentReply::Gone(why) => Err(match why {
                TabGone::Closed => {
                    ProjectFailure::Gui(NoSuchImage::Closed(gui.id.to_string()).to_string())
                }
                TabGone::ProjectChanged => {
                    ProjectFailure::Gui(NoSuchImage::ProjectChanged(gui.id.to_string()).to_string())
                }
                TabGone::NoProject => ProjectFailure::NoProject,
                TabGone::NotInProject => ProjectFailure::NotInProject { path: slot.path.clone() },
            }),
            AgentReply::Opened { .. }
            | AgentReply::Went { .. }
            | AgentReply::Undone { .. }
            | AgentReply::Highlighted { .. }
            | AgentReply::Ticket { .. } => {
                Err(ProjectFailure::Internal("unexpected reply of the GUI to a write".to_owned()))
            }
        }
    }

    /// `undo_origin` (MCP-1): команда GUI — писатель проекта GUI откатывает
    /// правки `origin`; без проекта — отказ, как у записи.
    pub(in crate::workspace) async fn undo_origin(
        &self,
        origin: String,
    ) -> Result<(usize, Vec<String>), ProjectFailure> {
        if self.link.context().project.is_none() {
            return Err(ProjectFailure::NoProject);
        }
        let reply = self
            .link
            .command(AgentCmd::UndoOrigin { origin })
            .await
            .map_err(|e| ProjectFailure::Internal(gone(e)))?;
        match reply {
            AgentReply::Undone { reverted, skipped } => Ok((reverted, skipped)),
            AgentReply::Refused(text) => Err(ProjectFailure::Refused(text)),
            AgentReply::Failed(text) => Err(ProjectFailure::Gui(text)),
            AgentReply::Gone(TabGone::NoProject) => Err(ProjectFailure::NoProject),
            other => Err(ProjectFailure::Internal(format!(
                "unexpected reply of the GUI to undo_origin: {other:?}"
            ))),
        }
    }

    /// MCP-2: знания вкладки, как их опубликовал GUI.
    pub(crate) fn knowledge(&self, gui_id: u64) -> Option<Arc<super::super::Knowledge>> {
        self.link.knowledge(gui_id)
    }

    // --- Инструменты `gui_*` (MG-5): вид GUI, не проект. ---

    pub(crate) fn context(&self) -> Arc<GuiContext> {
        self.link.context()
    }

    pub(crate) fn wait_context(
        &self,
        since: u64,
        on: ContextWatch,
        timeout: Duration,
    ) -> BoxFuture<Result<Arc<GuiContext>, GuiGone>> {
        self.link.wait_context(since, on, timeout)
    }

    /// `imgN` и путь (как в `images`) каждой вкладки контекста со слотом —
    /// выданные при первом показе, как у `images`. Вкладка без слота
    /// (открывается, ждёт решения об анализе) номера не получает.
    pub(crate) fn shown_tabs(&self, ctx: &GuiContext) -> BTreeMap<u64, (ImageId, String)> {
        let mut ids = self.ids();
        ctx.tabs
            .iter()
            .filter(|t| t.image.is_some())
            .map(|t| {
                let n = ids.issue(&t.path, || t.path.to_string_lossy().into_owned());
                let e = ids.get(n).expect("just issued");
                (t.tab.gui_id, (e.id.clone(), e.shown.clone()))
            })
            .collect()
    }

    /// Команда вида GUI (`gui_*`) — без проверок проекта: вид не проект,
    /// шлюз записей её не касается (спек MG §12, итог MG-4).
    pub(crate) fn view_command(&self, cmd: AgentCmd) -> BoxFuture<Result<AgentReply, GuiGone>> {
        self.link.command(cmd)
    }
}

impl ImageSlot {
    /// Вкладка GUI слота (`None` — слот отдельного сервера).
    pub(crate) fn gui_tab(&self) -> Option<TabRef> {
        match &self.backend {
            SlotBackend::Gui(g) => Some(g.tab),
            SlotBackend::Own(_) => None,
        }
    }
}

impl Gui {
    /// `project_open`: только проект, открытый в GUI (спек §6.2).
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
        match &self.link.context().project {
            Some(p) if paths_eq(&p.path, path) => Ok(ProjectInfo { path: shown, images: p.images }),
            Some(p) => Err(ProjectFailure::Gui(format!(
                "the GUI has {} open: switch projects in the GUI",
                p.path.display()
            ))),
            None => Err(ProjectFailure::Gui(format!(
                "the GUI has no project open: {verb} {shown} in the GUI"
            ))),
        }
    }
}
