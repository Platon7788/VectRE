//! Открытия агента и публикация контекста GUI.

use std::path::PathBuf;
use std::sync::Arc;

use vect_mcp::{
    AgentReply, CurrentView, GuiContext, GuiFunction, GuiProject, MAX_HIGHLIGHT, TabInfo, TabRef,
    TabState,
};

use super::{AgentTab, App, CtxKey, OpenReq, TabKey, agent_tag};
use crate::mcp_host::Envelope;
use crate::view::{LoadState, is_scratch};
use crate::worker::{Job, Msg};

// Только для ссылок в доках (`cargo doc --document-private-items`).
#[cfg(doc)]
use super::is_agent_tag;

impl App {
    /// `open` агента (спек MG §8): файл со слотом — его вкладка; вкладка
    /// этого файла без слота (`tab`, её нашла сторона MCP) — она же, анализ
    /// разблокирован; иначе — новой вкладкой, как drop. MP-3: `project` —
    /// вкладка этого открытого проекта (его образец; не образец — отказ);
    /// без него файл, открытый вкладками нескольких проектов, — отказ.
    pub(super) fn agent_open(
        &mut self,
        env: Envelope,
        key: PathBuf,
        shown: String,
        tab: Option<TabRef>,
        project: Option<PathBuf>,
    ) {
        if let Some(p) = &project
            && self.view.project_slot(p).is_none()
        {
            let text = format!("{shown}: project {} is not open in the GUI", p.display());
            env.reply(AgentReply::Failed(text));
            return;
        }
        let mut holders: Vec<u64> = self
            .agent
            .tabs
            .iter()
            .filter(|(id, t)| {
                t.key == key
                    && project.as_deref().is_none_or(|p| self.view.project_of_tab(**id) == Some(p))
            })
            .map(|(&id, _)| id)
            .collect();
        holders.sort_unstable();
        match holders.as_slice() {
            [] => {}
            [gui_id] => {
                let gui_id = *gui_id;
                self.agent.ready.push((env, AgentReply::Opened { gui_id, warning: None }));
                return;
            }
            many => {
                env.reply(AgentReply::Failed(self.ambiguous_open(&shown, many)));
                return;
            }
        }
        // MG-4: вкладка файла открыта (вкладка проекта или брошенный файл
        // ждёт решения об анализе) — не вторая вкладка того же файла.
        if let Some(t) = tab
            && self.tab_open(t.gui_id)
            && self.image_epoch.get(&t.gui_id).copied().unwrap_or(0) == t.epoch
        {
            let id = t.gui_id;
            self.analysis_unlocked.insert(id);
            self.agent.unlock.insert(id);
            self.agent.waiting.push((id, OpenReq { env, shown, project }));
            return;
        }
        // Файл проекта открыл бы проект в GUI — это решение пользователя.
        if key.extension().is_some_and(|e| e.eq_ignore_ascii_case("vectre")) {
            let text = format!("{shown}: a .vectre project opens in the GUI, not as an image");
            env.reply(AgentReply::Failed(text));
            return;
        }
        let tag = agent_tag();
        self.agent.opening.insert(tag, OpenReq { env, shown, project });
        self.worker.send_tagged(tag, Job::Open { path: key });
    }

    /// Отказ `open`: файл держат вкладки нескольких проектов, агент не
    /// назвал какой (MP-3).
    fn ambiguous_open(&self, shown: &str, tabs: &[u64]) -> String {
        let places: Vec<String> = tabs
            .iter()
            .map(|&id| match self.view.project_of_tab(id) {
                Some(p) => p.display().to_string(),
                None => "without a project".to_owned(),
            })
            .collect();
        format!(
            "{shown} is open in the GUI as {} tabs ({}): pass `project`",
            tabs.len(),
            places.join(", ")
        )
    }

    /// MP-3: `open(path, project)` — файл открыт воркером без проекта
    /// (образ с хешем); вкладка — его образец в проекте `project`.
    /// Вкладка без проекта того же образца — решение пользователя (вопрос
    /// DUP-1), агенту отказ; не образец проекта — отказ (добавление образца
    /// от имени агента — SCR-2).
    fn agent_open_in_project(&mut self, image: &crate::view::ImageTab, req: OpenReq) {
        self.analysis.finish();
        let Some(project) = req.project.clone() else { return };
        let shown = &req.shown;
        let fail = |text: String| AgentReply::Failed(text);
        let place = project.display().to_string();
        let Some(slot) = self.view.project_slot(&project) else {
            let text = format!("{shown}: project {place} is not open in the GUI");
            self.agent.ready.push((req.env, fail(text)));
            return;
        };
        let loose = self.view.tabs_of_sample(&image.sha256).into_iter().find(|&id| is_scratch(id));
        if loose.is_some() {
            let text = format!(
                "{shown} is open in the GUI without a project: moving it into {place} is the \
                 user's decision"
            );
            self.agent.ready.push((req.env, fail(text)));
            return;
        }
        let record = match self.project_modal.peek(&project) {
            Some(crate::project_hub::SamplesPeek::Ready(list)) => list
                .iter()
                .find(|r| r.sha256 == image.sha256 && image.sha256 != [0u8; 32])
                .map(|r| r.image_id),
            _ => {
                let text = format!("{shown}: the sample list of {place} is not read yet — retry");
                self.agent.ready.push((req.env, fail(text)));
                return;
            }
        };
        let Some(id) = record.and_then(|r| crate::view::project_tab_id(slot, r)) else {
            let text = format!(
                "{shown} is not a sample of {place}: the GUI does not add a sample to a \
                 project on an agent's behalf (the human does it in the project hub)"
            );
            self.agent.ready.push((req.env, fail(text)));
            return;
        };
        let file = crate::app::recorded::NamedFile::opened(image.path.clone());
        self.open_project_sample_named(id, Some(file));
        if !self.tab_open(id) {
            let text = format!("{shown}: the GUI did not open its tab in {place}");
            self.agent.ready.push((req.env, fail(text)));
            return;
        }
        self.analysis_unlocked.insert(id);
        self.agent.unlock.insert(id);
        self.agent.waiting.push((id, req));
    }

    /// Ответ воркера на открытие агента (метка [`is_agent_tag`]).
    pub(in crate::app) fn on_agent_reply(&mut self, tag: u64, msg: Msg) {
        match msg {
            Msg::OpenedScratch { image } => {
                // MP-3: агент назвал проект — вкладка его образца.
                if self.agent.opening.get(&tag).is_some_and(|r| r.project.is_some()) {
                    let req = self.agent.opening.remove(&tag).expect("just seen");
                    self.agent_open_in_project(&image, req);
                    return;
                }
                // MP-3: образец держат вкладки нескольких проектов, проект не
                // назван — отказ, не первая попавшаяся.
                let holders = self.project_holders_of(&image);
                if holders.len() > 1 {
                    self.analysis.finish();
                    if let Some(req) = self.agent.opening.remove(&tag) {
                        let text = self.ambiguous_open(&req.shown, &holders);
                        self.agent.ready.push((req.env, AgentReply::Failed(text)));
                    }
                    return;
                }
                // DUP-1: образец уже открыт (вкладка проекта, копия под
                // другим путём) — агенту id той вкладки, второй нет.
                let id = self.opened_scratch(image, true);
                if let Some(req) = self.agent.opening.remove(&tag) {
                    // Анализ — без предложения: агент на него не ответит.
                    self.analysis_unlocked.insert(id);
                    self.agent.unlock.insert(id);
                    self.agent.waiting.push((id, req));
                }
                // Предложение анализа, поставленное пробой новой вкладки,
                // снимает `resolve_agent_opens` по `unlock`.
            }
            // RGN-3: агенту не модалка — отказ с нужными аргументами
            // (`base`, `bits`, `code` у `open` / `gui_open`).
            Msg::RegionAsk { why: err, .. } | Msg::OpenFailed { err } => {
                // Ошибка агента — ему, не тостом пользователю (спек MG §15).
                self.analysis.finish();
                tracing::info!(%err, "agent open failed");
                if let Some(req) = self.agent.opening.remove(&tag) {
                    self.agent.ready.push((req.env, AgentReply::Failed(err)));
                }
            }
            other => self.handle_msg(other),
        }
    }

    /// Открытия, ждущие слота: слот есть — ответ; вкладку закрыли или
    /// загрузка не удалась — отказ. Предложение анализа вкладки агента
    /// снимается само.
    pub(super) fn resolve_agent_opens(&mut self) {
        if let Some(id) = self.sample_offer.as_ref().map(|o| o.image_id)
            && self.agent.unlock.remove(&id)
        {
            self.dismiss_sample_offer(false);
        }
        let waiting = std::mem::take(&mut self.agent.waiting);
        for (id, req) in waiting {
            if self.agent.tabs.contains_key(&id) {
                self.agent.ready.push((req.env, AgentReply::Opened { gui_id: id, warning: None }));
            } else if !self.tab_open(id) {
                let text = format!("{}: the tab was closed in the GUI", req.shown);
                self.agent.ready.push((req.env, AgentReply::Failed(text)));
            } else if let Some(LoadState::Failed(err)) = self.view.functions_of(id) {
                // Текст пула (`parsing <путь вкладки>: …`); сторона MCP
                // заменит его текстом отдельного сервера, если дело в файле.
                self.agent.ready.push((req.env, AgentReply::Failed(err.clone())));
            } else {
                self.agent.waiting.push((id, req));
            }
        }
    }

    /// `Msg::Opened`: слот вкладки открыт — образ и ключ для агента.
    pub(in crate::app) fn note_agent_slot(
        &mut self,
        image_id: u64,
        image: Option<Arc<vect_image::Image>>,
        key: Option<PathBuf>,
    ) {
        match (image, key) {
            (Some(image), Some(key)) => {
                let new = self.agent.tabs.insert(image_id, AgentTab { image, key }).is_none();
                if new {
                    self.note_tab_opened(image_id);
                }
            }
            _ => {
                self.agent.tabs.remove(&image_id);
            }
        }
    }

    /// LOG-1: отчёт об открытии слота вкладки — в `_meta` ответа `open`.
    pub(in crate::app) fn note_agent_report(
        &mut self,
        image_id: u64,
        report: &vect_perf::PerfReport,
    ) {
        if matches!(report.detail, vect_perf::Detail::Open(_)) {
            self.agent.reports.insert(image_id, report.clone());
        }
        // MCP-2: список функций — из индекса проекта или найден заново.
        if let vect_perf::Detail::Discovery(d) = &report.detail {
            self.agent.mcp2.index_restored.insert(image_id, d.cached);
        }
    }

    /// Ключ контекста — то, что видит агент (см. модуль).
    fn agent_ctx_key(&self) -> CtxKey {
        // MP-3: агенту — все открытые проекты, активный и проект каждой
        // вкладки (его идентификаторы образов — по паре проекта и пути).
        let projects = self.view.project_paths();
        let active = self.view.active_project().map(PathBuf::from);
        let tabs = self
            .view
            .images()
            .iter()
            .map(|img| {
                let id = img.image_id;
                let slot = self.agent.tabs.contains_key(&id);
                let (state, functions) = match self.view.functions_of(id) {
                    Some(LoadState::Ready(rows)) if self.view.functions_final(id) => {
                        (TabState::Ready, Some(rows.len()))
                    }
                    Some(LoadState::Ready(rows)) if slot => {
                        (TabState::Discovering { found: rows.len() }, None)
                    }
                    _ if slot => (TabState::Discovering { found: 0 }, None),
                    _ => (TabState::Opening, None),
                };
                TabKey {
                    gui_id: id,
                    epoch: self.image_epoch.get(&id).copied().unwrap_or(0),
                    slot,
                    state,
                    functions,
                    analyzed: self.autoanalyze.get(&id).map_or(0, |a| a.done),
                    names_version: self.view.names_version(id),
                    project: self.view.project_of_tab(id).map(PathBuf::from),
                    store: self.sample_store_path(id),
                    highlights: self.view.agent_highlight_count(id),
                    analysis: self.tab_analysis(id),
                }
            })
            .collect();
        let current = self.view.current_tab().map(|id| {
            let highlighted = self.view.highlighted_listing_addrs();
            // Переход, который листинг исполнит в следующем кадре, — уже
            // курсор: агент, получивший ответ `gui_goto`, видит адрес.
            let pending = self.tables.get(&id).and_then(|t| t.pending_goto);
            CurrentView {
                gui_id: id,
                function: self.view.current_row().map(|r| GuiFunction {
                    addr: r.addr,
                    name: r.name.clone(),
                    display: r.shown(self.view.name_display()).to_owned(),
                }),
                cursor: pending.or_else(|| self.listing_cursor(id)),
                highlighted: highlighted[..highlighted.len().min(MAX_HIGHLIGHT)].to_vec(),
            }
        });
        CtxKey {
            projects,
            active,
            tabs,
            current,
            following: self.agent.lane.following.clone(),
            close_requests: self.agent.mcp2.close_requests.clone(),
            samples_dir: self.sample_store_dir(),
        }
    }

    /// Опубликовать контекст и overlay вкладок проекта, если что-то
    /// сменилось (спек MG §7).
    pub(super) fn publish_agent_context(&mut self) {
        let key = self.agent_ctx_key();
        let Some(bridge) = self.agent.hosting.as_ref().map(|h| Arc::clone(&h.bridge)) else {
            return;
        };
        // MCP-2: знания вкладок проекта с происхождением (`comments`,
        // `names`) — по своему ключу (версии имён, комментариев, владельцев),
        // не по ключу контекста: FIX-RN — комментарий агента в ключ контекста
        // не входит, и `comments` отвечал старым, пока пользователь не
        // шевельнётся (повтор записи с `expect` по прочитанному — conflict).
        let in_project: Vec<(u64, u64)> = key
            .tabs
            .iter()
            .filter(|t| t.project.is_some() || t.store.is_some())
            .map(|t| (t.gui_id, t.names_version))
            .collect();
        self.publish_knowledge(&bridge, &in_project);
        if self.agent.last_key.as_ref() == Some(&key) {
            return;
        }
        let _prof = prof_core::profile_scope!("app::publish_agent_context", category = "ui");
        // Overlay — только вкладкам с файлом знаний (проект или, SCR-2,
        // хранилище образца) и только по смене версии имён.
        for t in key.tabs.iter().filter(|t| t.project.is_some() || t.store.is_some()) {
            if bridge.ctx.overlay_version(t.gui_id) != Some(t.names_version) {
                let overlay = Arc::new(self.view.overlay_of_image(t.gui_id));
                bridge.ctx.set_overlay(t.gui_id, t.names_version, overlay);
            }
        }
        bridge.ctx.retain_overlays(|id| {
            key.tabs.iter().any(|t| t.gui_id == id && (t.project.is_some() || t.store.is_some()))
        });
        let tabs = key
            .tabs
            .iter()
            .filter_map(|t| {
                let img = self.view.images().iter().find(|i| i.image_id == t.gui_id)?;
                let agent = self.agent.tabs.get(&t.gui_id);
                Some(TabInfo {
                    tab: TabRef { gui_id: t.gui_id, epoch: t.epoch },
                    path: agent.map_or_else(|| img.path.clone(), |a| a.key.clone()),
                    state: t.state,
                    functions: t.functions,
                    analyzed: t.analyzed,
                    names_version: t.names_version,
                    project: t.project.clone(),
                    store: t.store.clone(),
                    highlights: t.highlights,
                    image: agent.map(|a| Arc::clone(&a.image)),
                    open_report: self.agent.reports.get(&t.gui_id).cloned(),
                    analysis: t.analysis.clone(),
                })
            })
            .collect();
        // Образов в проекте — список хаба (прочитан писателем при открытии
        // проекта); пока его нет — вкладки этого проекта.
        let projects = key.projects.iter().map(|path| self.gui_project(path)).collect();
        bridge.ctx.publish(GuiContext {
            projects,
            active_project: key.active.clone(),
            tabs,
            current: key.current.clone(),
            following: key.following.clone(),
            close_requests: key.close_requests.clone(),
            samples_dir: key.samples_dir.clone(),
            ..GuiContext::default()
        });
        self.agent.last_key = Some(key);
    }

    /// Проект `path` для агента: образцы — список хаба, пока его нет —
    /// вкладки этого проекта (MP-3: не вкладки других проектов).
    fn gui_project(&self, path: &std::path::Path) -> GuiProject {
        let sample = |i: &crate::view::ImageTab| vect_mcp::GuiSample {
            path: i.path.clone(),
            kind: i.kind.as_str().to_owned(),
            sha256: Some(i.sha256),
        };
        let (images, samples) = match self.project_modal.peek(path) {
            Some(crate::project_hub::SamplesPeek::Ready(list)) => {
                (list.len(), list.iter().map(sample).collect())
            }
            _ => {
                let own: Vec<vect_mcp::GuiSample> = self
                    .view
                    .images()
                    .iter()
                    .filter(|i| self.view.project_of_tab(i.image_id) == Some(path))
                    .map(sample)
                    .collect();
                (own.len(), own)
            }
        };
        GuiProject { path: path.to_path_buf(), images, samples }
    }
}
