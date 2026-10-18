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
                project: tab.project.clone(),
            }),
            open_reports: tab.open_report.clone().into_iter().collect(),
        })
    }

    /// Активный проект GUI.
    pub(in crate::workspace) fn project_path(&self) -> Option<PathBuf> {
        self.link.context().project().map(|p| p.path.clone())
    }

    /// MP-3: все открытые проекты GUI.
    pub(in crate::workspace) fn project_paths(&self) -> Vec<PathBuf> {
        self.link.context().projects.iter().map(|p| p.path.clone()).collect()
    }

    /// Номер образа вкладки `tab` (MP-3: по её проекту и пути).
    fn issue(ids: &mut IdBook, tab: &TabInfo) -> u32 {
        ids.issue_in(tab.project.as_deref(), &tab.path, || tab.path.to_string_lossy().into_owned())
    }

    /// Вкладки со слотом в пуле; каждой — идентификатор при первом показе.
    pub(in crate::workspace) fn list(&self) -> Vec<(ImageId, Arc<ImageSlot>)> {
        let ctx = self.link.context();
        let mut out: BTreeMap<u32, (ImageId, Arc<ImageSlot>)> = BTreeMap::new();
        let mut ids = self.ids();
        for tab in &ctx.tabs {
            let Some(image) = &tab.image else { continue };
            let n = Self::issue(&mut ids, tab);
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
        let entry = {
            let ids = self.ids();
            let n = ids.resolve(&id.0).map_err(|m| m.into_error(id))?;
            ids.get(n).cloned().ok_or_else(|| super::super::ids::unknown(id))?
        };
        let ctx = self.link.context();
        let found = ctx.tabs.iter().find_map(|t| {
            let same = t.path == entry.key && t.project == entry.project;
            t.image.as_ref().filter(|_| same).map(|i| (t, Arc::clone(i)))
        });
        match found {
            Some((tab, image)) => Ok(self.slot(&entry, tab, image)),
            // MP-3: идентификатор называет проект — проекта больше нет в GUI
            // (закрыт, переименован): не вкладка того же файла в другом.
            None if entry.project.as_ref().is_some_and(|p| ctx.project_at(p).is_none()) => {
                Err(NoSuchImage::ProjectChanged(id.to_string()))
            }
            None => Err(NoSuchImage::Closed(id.to_string())),
        }
    }

    /// Агент забывает идентификатор; вкладка пользователя остаётся.
    pub(in crate::workspace) fn close(&self, id: &ImageId) -> bool {
        let mut ids = self.ids();
        let Some(n) = ids.lookup(&id.0) else { return false };
        ids.remove(n).is_some()
    }

    /// Вкладка `tab` со слотом — её `imgN` (выданный, если его ещё нет,
    /// с путём `shown`) и слот.
    fn slot_of_tab(&self, tab: &TabInfo, shown: &str) -> Option<(ImageId, Arc<ImageSlot>)> {
        let image = Arc::clone(tab.image.as_ref()?);
        let entry = {
            let mut ids = self.ids();
            let n = ids.issue_in(tab.project.as_deref(), &tab.path, || shown.to_owned());
            ids.get(n).cloned()?
        };
        Some((entry.id.clone(), self.slot(&entry, tab, image)))
    }

    /// Вкладка файла `key` со слотом (MP-3: `project` — только его; `None`
    /// — любая). Несколько — отказ со списком: один файл открыт вкладками
    /// двух проектов, и какая нужна, решает агент.
    fn tab_slot(
        &self,
        key: &Path,
        project: Option<&Path>,
        shown: &str,
    ) -> Result<Option<(ImageId, Arc<ImageSlot>)>, OpenFailure> {
        let ctx = self.link.context();
        let tabs: Vec<&TabInfo> = ctx
            .tabs
            .iter()
            .filter(|t| t.image.is_some() && t.path == key)
            .filter(|t| project.is_none_or(|p| t.project.as_deref() == Some(p)))
            .collect();
        match tabs.as_slice() {
            [] => Ok(None),
            [tab] => Ok(self.slot_of_tab(tab, shown)),
            many => {
                let ids: Vec<String> = many
                    .iter()
                    .filter_map(|t| self.slot_of_tab(t, &t.path.display().to_string()))
                    .map(|(id, slot)| format!("{id} ({})", place(slot.gui_project())))
                    .collect();
                Err(OpenFailure::Gui(format!(
                    "{shown} is open in the GUI as {} tabs: {}; pass `project` or use one of \
                     these ids",
                    ids.len(),
                    ids.join(", ")
                )))
            }
        }
    }

    /// Вкладка `gui_id` со слотом — её `imgN` (по проекту и пути вкладки)
    /// и слот. Путь вкладки — не `asked` (копия того же образца) — имя
    /// нового `imgN` по пути вкладки, не по пути агента.
    fn tab_slot_of(
        &self,
        gui_id: u64,
        asked: &Path,
        shown: &str,
    ) -> Option<(ImageId, Arc<ImageSlot>)> {
        let ctx = self.link.context();
        let tab = ctx.tabs.iter().find(|t| t.tab.gui_id == gui_id && t.image.is_some())?;
        if tab.path == asked {
            self.slot_of_tab(tab, shown)
        } else {
            self.slot_of_tab(tab, &tab.path.display().to_string())
        }
    }

    /// `open`: файл, уже открытый вкладкой, — её слот; иначе GUI открывает
    /// его новой вкладкой (как drop). MP-3: `project` (путь или имя
    /// открытого проекта) — вкладка этого проекта; файл в нём не открыт —
    /// GUI открывает его образец проекта (не образец — отказ).
    pub(in crate::workspace) async fn open(
        &self,
        path: String,
        project: Option<String>,
    ) -> Result<(ImageId, Arc<ImageSlot>, Option<String>), OpenFailure> {
        let key = {
            let path = path.clone();
            tokio::task::spawn_blocking(move || local_file_key(Path::new(&path), &canonical_path))
                .await
                .map_err(|e| OpenFailure::Internal(e.to_string()))??
        };
        let project = match project {
            None => None,
            Some(asked) => Some(self.pick_project(asked).await.map_err(OpenFailure::Gui)?),
        };
        if let Some((id, slot)) = self.tab_slot(&key, project.as_deref(), &path)? {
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
            .filter(|t| project.as_ref().is_none_or(|p| t.project.as_ref() == Some(p)))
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
        let cmd = AgentCmd::Open { path: key.clone(), shown: path.clone(), tab, project };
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

    /// Overlay вкладки — как на экране. SCR-2: вкладка с файлом знаний
    /// (проект или хранилище образца) — её overlay; иначе `None`, если в GUI
    /// нет проекта, и пустая карта, если вкладка не в проекте (как у
    /// отдельного сервера).
    pub(in crate::workspace) fn overlay(
        &self,
        slot: &ImageSlot,
    ) -> Option<Arc<BTreeMap<u64, String>>> {
        let ctx = self.link.context();
        let SlotBackend::Gui(gui) = &slot.backend else {
            return (!ctx.projects.is_empty()).then(Arc::default);
        };
        // Хранилище, которого ещё нет, имён не даёт: вывод — как без
        // проекта (тот же, что у `vectre-mcp` и `vectre`).
        let known = ctx.tabs.iter().any(|t| {
            t.tab == gui.tab
                && (t.project.is_some() || t.store.as_deref().is_some_and(Path::is_file))
        });
        if !known && ctx.projects.is_empty() {
            return None;
        }
        Some(self.link.overlay(gui.tab.gui_id).unwrap_or_default())
    }

    /// SCR-2: запись в образ слота возможна — у вкладки есть файл знаний;
    /// иначе отказ теми же словами, что и у записи (`NoProject` без
    /// проектов, `NotInProject` рядом с ними).
    pub(in crate::workspace) fn can_write(&self, slot: &ImageSlot) -> Result<(), ProjectFailure> {
        let ctx = self.link.context();
        let SlotBackend::Gui(gui) = &slot.backend else {
            return Err(ProjectFailure::Internal("a headless slot in the GUI host".to_owned()));
        };
        if ctx.tabs.iter().any(|t| t.tab == gui.tab && t.writable()) {
            return Ok(());
        }
        if ctx.projects.is_empty() {
            return Err(ProjectFailure::NoProject);
        }
        Err(ProjectFailure::NotInProject { path: slot.path.clone() })
    }

    /// Запись агента — команда `App`; отказы проекта — теми же текстами,
    /// что у отдельного сервера.
    pub(in crate::workspace) async fn write(
        &self,
        slot: &ImageSlot,
        make: impl FnOnce(TabRef) -> AgentCmd,
    ) -> Result<bool, ProjectFailure> {
        let ctx = self.link.context();
        let SlotBackend::Gui(gui) = &slot.backend else {
            return Err(ProjectFailure::Internal("a headless slot in the GUI host".to_owned()));
        };
        // MP-3: запись — в проект вкладки, которую агент получил: проекта
        // больше нет в GUI — `ProjectChanged`, не запись мимо (вкладка той
        // же эпохи с другим проектом невозможна: id вкладки несёт слот).
        if let Some(p) = &gui.project
            && ctx.project_at(p).is_none()
        {
            let gone = NoSuchImage::ProjectChanged(gui.id.to_string());
            return Err(ProjectFailure::Gui(gone.to_string()));
        }
        // SCR-2: вкладка без проекта с хранилищем образца — тоже цель записи.
        if !ctx.tabs.iter().any(|t| t.tab == gui.tab && t.writable()) {
            return Err(if ctx.projects.is_empty() {
                ProjectFailure::NoProject
            } else {
                ProjectFailure::NotInProject { path: slot.path.clone() }
            });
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
                let n = Self::issue(&mut ids, t);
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

    /// MP-3: проект вкладки GUI слота (`None` — вкладка без проекта или
    /// слот отдельного сервера).
    pub(crate) fn gui_project(&self) -> Option<&Path> {
        match &self.backend {
            SlotBackend::Gui(g) => g.project.as_deref(),
            SlotBackend::Own(_) => None,
        }
    }
}
