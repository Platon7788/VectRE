//! MG-3: сторона `App` у GUI-хоста MCP (спек MG §3, §4.3, §7, §13, §14).
//!
//! - **Жизненный цикл** ([`App::sync_mcp_host`]): настройки `[mcp] gui`,
//!   `gui_port`, `gui_token`, `gui_no_token` → запуск / перезапуск /
//!   остановка хоста ([`McpHost`] — на своём потоке, UI не ждёт). Токен
//!   генерируется при первом включении. Отказ запуска (порт занят) — тост и
//!   строка состояния в Настройках, не паника.
//! - **Вкладки агента** ([`AgentSide::tabs`]): образ слота (тот же `Arc`,
//!   что в базе) и канонический путь — из `Msg::Opened`, всегда, включён
//!   хост или нет: включённый позже хост видит и вкладки, открытые раньше.
//! - **Контекст** ([`App::publish_agent_context`]): после каждого тика, только
//!   при изменении ключа (вкладки, их состояние, проект, текущий вид);
//!   overlay вкладки проекта — по смене её версии имён.
//! - **Команды** ([`App::agent_command`]): `Open` — как drop, новой вкладкой
//!   (анализ разблокирован без предложения — агент на него не ответит),
//!   ответ — когда слот вкладки открыт и опубликован. Записи — MG-4,
//!   `gui_*` — MG-5.
//!
//! Порядок тика: команды → ожидания открытий → публикация → ответы: агент,
//! получивший ответ, уже видит опубликованную вкладку.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::Receiver;

use vect_mcp::{
    AgentCmd, AgentReply, CurrentView, GuiContext, GuiProject, TabInfo, TabRef, TabState,
};

use super::App;
use crate::i18n::Key;
use crate::mcp_host::{Bridge, Envelope, HostConfig, HostStatus, McpHost, UiLink, Waker};
use crate::view::{LoadState, is_scratch};
use crate::worker::{Job, Msg};

/// Метка заданий открытия от агента (как `HUB_TAG` у хаба): ответ воркера с
/// ней — ответ ровно этого открытия. Эпохи вкладок — малые числа, хаб —
/// бит 62.
const AGENT_TAG: u64 = 1 << 61;

static NEXT_TAG: AtomicU64 = AtomicU64::new(1);

fn agent_tag() -> u64 {
    AGENT_TAG | NEXT_TAG.fetch_add(1, Ordering::Relaxed)
}

/// Метка — открытие агента.
pub(super) fn is_agent_tag(tag: u64) -> bool {
    tag & AGENT_TAG != 0 && tag & crate::project_hub::HUB_TAG == 0
}

/// Отказ записей агента до шлюза записей MG-4.
const WRITES_LATER: &str = "agent writes are not available in this VectRE GUI build yet";

/// Подсветка в контексте — не больше (спек MG §7).
const MAX_HIGHLIGHTED: usize = 4096;

/// Вкладка со слотом, как её видит агент.
pub(super) struct AgentTab {
    image: Arc<vect_image::Image>,
    /// Канонический путь файла — ключ `imgN`.
    key: PathBuf,
}

/// Открытие агента, ждущее ответа.
struct OpenReq {
    env: Envelope,
    shown: String,
}

/// Запущенный хост и его мост.
struct Hosting {
    host: McpHost,
    bridge: Arc<Bridge>,
    rx: Receiver<Envelope>,
    /// Связь текущего запуска; `None` — хост остановлен.
    link: Option<Arc<UiLink>>,
}

/// Ключ изменений контекста: публикуем, только когда он сменился.
#[derive(Debug, Clone, PartialEq, Eq)]
struct CtxKey {
    project: Option<PathBuf>,
    tabs: Vec<TabKey>,
    current: Option<CurrentView>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TabKey {
    gui_id: u64,
    epoch: u64,
    slot: bool,
    state: TabState,
    functions: Option<usize>,
    analyzed: usize,
    names_version: u64,
    in_project: bool,
}

/// Состояние стороны App (см. модуль).
pub(crate) struct AgentSide {
    /// Будильник UI — для потока хоста и команд.
    wake: Waker,
    pub(super) tabs: HashMap<u64, AgentTab>,
    /// LOG-1: отчёт об открытии слота вкладки (приходит раньше `Opened`).
    reports: HashMap<u64, vect_perf::PerfReport>,
    hosting: Option<Hosting>,
    /// Задания открытия агента в полёте: метка → запрос.
    opening: HashMap<u64, OpenReq>,
    /// Открытые вкладкой и ждущие слота: `image_id` → запросы.
    waiting: Vec<(u64, OpenReq)>,
    /// Вкладки, открытые агентом: их предложение анализа снимается само.
    unlock: HashSet<u64>,
    /// Ответы, уходящие после публикации контекста.
    ready: Vec<(Envelope, AgentReply)>,
    last_key: Option<CtxKey>,
    /// Конфигурация, с которой хост запущен (`None` — выключен).
    applied: Option<HostConfig>,
    restart: bool,
    seen_status: HostStatus,
    /// Настройки → MCP: токен показан.
    pub(crate) show_token: bool,
}

impl AgentSide {
    pub(super) fn new(wake: Waker) -> Self {
        Self {
            wake,
            tabs: HashMap::new(),
            reports: HashMap::new(),
            hosting: None,
            opening: HashMap::new(),
            waiting: Vec::new(),
            unlock: HashSet::new(),
            ready: Vec::new(),
            last_key: None,
            applied: None,
            restart: false,
            seen_status: HostStatus::Off,
            show_token: false,
        }
    }

    /// Состояние хоста для Настроек.
    pub(crate) fn status(&self) -> HostStatus {
        self.hosting.as_ref().map_or(HostStatus::Off, |h| h.host.status())
    }

    /// «Перезапустить» в Настройках.
    pub(crate) fn request_restart(&mut self) {
        self.restart = true;
    }

    /// Ответы в полёте — «VectRE GUI is closing» (конверты уронены).
    fn drop_requests(&mut self) {
        self.opening.clear();
        self.waiting.clear();
        self.ready.clear();
    }
}

impl App {
    /// Желаемая конфигурация хоста из настроек; `None` — выключен.
    fn desired_host(&self) -> Option<HostConfig> {
        let m = &self.settings.mcp;
        m.gui.then(|| HostConfig {
            port: m.gui_port,
            token: (!m.gui_no_token).then(|| m.gui_token.clone()),
        })
    }

    /// Тик GUI-хоста на UI-потоке — после разбора ответов пула (см. модуль).
    pub(super) fn agent_tick(&mut self) {
        let _prof = prof_core::profile_scope!("app::agent_tick", category = "ui");
        self.sync_mcp_host();
        let Some(hosting) = &self.agent.hosting else { return };
        let commands: Vec<Envelope> = hosting.rx.try_iter().collect();
        for env in commands {
            self.agent_command(env);
        }
        self.resolve_agent_opens();
        if self.agent.hosting.as_ref().is_some_and(|h| h.link.is_some()) {
            self.publish_agent_context();
        }
        for (env, reply) in std::mem::take(&mut self.agent.ready) {
            env.reply(reply);
        }
    }

    /// Настройки → запуск / перезапуск / остановка; смена состояния хоста →
    /// тост об отказе.
    fn sync_mcp_host(&mut self) {
        if self.settings.mcp.ensure_gui_token(vect_mcp::http::fresh_token) {
            self.save_settings();
        }
        let want = self.desired_host();
        if want != self.agent.applied || std::mem::take(&mut self.agent.restart) {
            self.apply_host(want.clone());
            self.agent.applied = want;
        }
        let status = self.agent.status();
        if status != self.agent.seen_status {
            if let HostStatus::Failed(err) = &status {
                let text = self.locale().t(Key::McpHostFailed).replace("{err}", err);
                self.toasts.push_error(text);
            }
            self.agent.seen_status = status;
        }
    }

    fn apply_host(&mut self, want: Option<HostConfig>) {
        if let Some(h) = &mut self.agent.hosting
            && let Some(old) = h.link.take()
        {
            old.close();
        }
        self.agent.drop_requests();
        self.agent.last_key = None;
        let Some(cfg) = want else {
            if let Some(h) = &self.agent.hosting {
                h.host.stop();
            }
            return;
        };
        if self.agent.hosting.is_none() {
            let wake = Arc::clone(&self.agent.wake);
            match McpHost::spawn(Arc::clone(&wake)) {
                Ok(host) => {
                    let (bridge, rx) = Bridge::new(wake);
                    self.agent.hosting = Some(Hosting { host, bridge, rx, link: None });
                }
                Err(e) => {
                    let err = format!("the MCP host thread: {e}");
                    let text = self.locale().t(Key::McpHostFailed).replace("{err}", &err);
                    self.toasts.push_error(text);
                    return;
                }
            }
        }
        let port = self.worker.port();
        let Some(h) = &mut self.agent.hosting else { return };
        let link = UiLink::new(port, Arc::clone(&h.bridge));
        h.link = Some(Arc::clone(&link));
        h.host.start(cfg, link);
    }

    /// Выход из GUI (спек MG §13): хост — до пула; его вызовы получают
    /// «VectRE GUI is closing», соединения сливаются не дольше
    /// [`crate::mcp_host::GRACE`].
    pub(super) fn shutdown_mcp_host(&mut self) {
        let Some(mut h) = self.agent.hosting.take() else { return };
        if let Some(link) = h.link.take() {
            link.close();
        }
        self.agent.drop_requests();
        h.host.shutdown(crate::mcp_host::GRACE * 2 + std::time::Duration::from_millis(500));
    }

    /// Команда агента на UI-потоке.
    fn agent_command(&mut self, mut env: Envelope) {
        env.accept();
        match env.cmd.clone() {
            AgentCmd::Open { path, shown } => self.agent_open(env, path, shown),
            AgentCmd::Rename { .. } | AgentCmd::Comment { .. } | AgentCmd::MakeFunction { .. } => {
                env.reply(AgentReply::Refused(WRITES_LATER.to_owned()));
            }
            AgentCmd::Goto { .. }
            | AgentCmd::Highlight { .. }
            | AgentCmd::Focus { .. }
            | AgentCmd::Message { .. } => {
                env.reply(AgentReply::Failed("this GUI command is not available yet".to_owned()));
            }
        }
    }

    /// `open` агента (спек MG §8): файл со слотом — его вкладка; иначе —
    /// новой вкладкой, как drop.
    fn agent_open(&mut self, env: Envelope, key: PathBuf, shown: String) {
        if let Some((&gui_id, _)) = self.agent.tabs.iter().find(|(_, t)| t.key == key) {
            self.agent.ready.push((env, AgentReply::Opened { gui_id, warning: None }));
            return;
        }
        // Файл проекта открыл бы проект в GUI — это решение пользователя.
        if key.extension().is_some_and(|e| e.eq_ignore_ascii_case("vectre")) {
            let text = format!("{shown}: a .vectre project opens in the GUI, not as an image");
            env.reply(AgentReply::Failed(text));
            return;
        }
        let tag = agent_tag();
        self.agent.opening.insert(tag, OpenReq { env, shown });
        self.worker.send_tagged(tag, Job::Open { path: key });
    }

    /// Ответ воркера на открытие агента (метка [`is_agent_tag`]).
    pub(super) fn on_agent_reply(&mut self, tag: u64, msg: Msg) {
        match msg {
            Msg::OpenedScratch { image } => {
                let id = image.image_id;
                if let Some(req) = self.agent.opening.remove(&tag) {
                    // Анализ — без предложения: агент на него не ответит.
                    self.analysis_unlocked.insert(id);
                    self.agent.unlock.insert(id);
                    self.agent.waiting.push((id, req));
                }
                self.handle_msg(Msg::OpenedScratch { image });
            }
            Msg::OpenFailed { err } => {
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
    fn resolve_agent_opens(&mut self) {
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
    pub(super) fn note_agent_slot(
        &mut self,
        image_id: u64,
        image: Option<Arc<vect_image::Image>>,
        key: Option<PathBuf>,
    ) {
        match (image, key) {
            (Some(image), Some(key)) => {
                self.agent.tabs.insert(image_id, AgentTab { image, key });
            }
            _ => {
                self.agent.tabs.remove(&image_id);
            }
        }
    }

    /// LOG-1: отчёт об открытии слота вкладки — в `_meta` ответа `open`.
    pub(super) fn note_agent_report(&mut self, image_id: u64, report: &vect_perf::PerfReport) {
        if matches!(report.detail, vect_perf::Detail::Open(_)) {
            self.agent.reports.insert(image_id, report.clone());
        }
    }

    /// Вкладку закрыли: агент её больше не видит.
    pub(super) fn forget_agent_tab(&mut self, image_id: u64) {
        self.agent.tabs.remove(&image_id);
        self.agent.reports.remove(&image_id);
        self.agent.unlock.remove(&image_id);
    }

    /// Ключ контекста — то, что видит агент (см. модуль).
    fn agent_ctx_key(&self) -> CtxKey {
        let project = self.view.project_path().map(PathBuf::from);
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
                    in_project: project.is_some() && !is_scratch(id),
                }
            })
            .collect();
        let current = self.view.current_tab().map(|id| {
            let base = self.view.image_base(id).unwrap_or(0);
            let highlighted = self.view.highlighted_listing_addrs();
            CurrentView {
                gui_id: id,
                function: self.view.current_row().map(|r| base.wrapping_add(r.rva)),
                cursor: self.listing_cursor(id),
                highlighted: highlighted[..highlighted.len().min(MAX_HIGHLIGHTED)].to_vec(),
            }
        });
        CtxKey { project, tabs, current }
    }

    /// Опубликовать контекст и overlay вкладок проекта, если что-то
    /// сменилось (спек MG §7).
    fn publish_agent_context(&mut self) {
        let key = self.agent_ctx_key();
        if self.agent.last_key.as_ref() == Some(&key) {
            return;
        }
        let _prof = prof_core::profile_scope!("app::publish_agent_context", category = "ui");
        let Some(bridge) = self.agent.hosting.as_ref().map(|h| Arc::clone(&h.bridge)) else {
            return;
        };
        // Overlay — только вкладкам проекта и только по смене версии имён.
        for t in key.tabs.iter().filter(|t| t.in_project) {
            if bridge.ctx.overlay_version(t.gui_id) != Some(t.names_version) {
                let overlay = Arc::new(self.view.overlay_of_image(t.gui_id));
                bridge.ctx.set_overlay(t.gui_id, t.names_version, overlay);
            }
        }
        bridge.ctx.retain_overlays(|id| key.tabs.iter().any(|t| t.gui_id == id && t.in_project));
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
                    in_project: t.in_project,
                    image: agent.map(|a| Arc::clone(&a.image)),
                    open_report: self.agent.reports.get(&t.gui_id).cloned(),
                })
            })
            .collect();
        // Образов в проекте — список хаба (прочитан писателем при открытии
        // проекта); пока его нет — вкладки проекта.
        let project = key.project.clone().map(|path| {
            let images = match self.project_modal.peek(&path) {
                Some(crate::project_hub::SamplesPeek::Ready(list)) => list.len(),
                _ => self.view.images().iter().filter(|i| !is_scratch(i.image_id)).count(),
            };
            GuiProject { path, images }
        });
        bridge.ctx.publish(GuiContext { version: 0, project, tabs, current: key.current.clone() });
        self.agent.last_key = Some(key);
    }
}

/// Ход App без окна для [`crate::harness`]: те же шаги, что у свёрнутого
/// окна (`tick_background`), плюс «пользователь согласился на анализ».
#[cfg(any(test, feature = "test-harness"))]
impl App {
    pub(crate) fn harness_prepare(&mut self) {
        self.phase = super::Phase::Main;
        // Настройки хоста — сразу, как первый кадр окна.
        self.agent_tick();
    }

    pub(crate) fn harness_tick(&mut self) {
        self.tick_background();
        if self.sample_offer.is_some() {
            self.dismiss_sample_offer(false);
        }
        // Ожидания открытий агента, созревшие этим тиком, — сразу.
        self.agent_tick();
    }

    /// Пользователь бросил файл в окно.
    pub(crate) fn harness_open(&mut self, path: PathBuf) {
        self.handle_dropped_path(path);
    }

    /// Вкладка файла `key` (канонический путь или путь вкладки).
    pub(crate) fn harness_tab(&self, key: &std::path::Path) -> Option<crate::harness::TabProbe> {
        let id =
            self.agent.tabs.iter().find(|(_, t)| t.key == key).map(|(&id, _)| id).or_else(
                || self.view.images().iter().find(|i| i.path == key).map(|i| i.image_id),
            )?;
        Some(crate::harness::TabProbe {
            image_id: id,
            slot: self.agent.tabs.contains_key(&id),
            ready: self.view.functions_final(id),
        })
    }

    /// Пользователь закрыл вкладку.
    pub(crate) fn harness_close(&mut self, image_id: u64) {
        self.close_sample_tab(image_id);
    }

    pub(crate) fn harness_select_tab(&mut self, image_id: u64) {
        self.activate_sample(image_id);
    }

    pub(crate) fn harness_current_tab(&self) -> Option<u64> {
        self.view.current_tab()
    }

    /// Окно строк вкладки: открыто ли, сколько строк, фильтр.
    pub(crate) fn harness_strings(&self, image_id: u64) -> Option<crate::harness::StringsProbe> {
        let win = &self.tables.get(&image_id)?.strings;
        let rows = match self.view.strings_of(image_id) {
            Some(crate::view::LoadState::Ready(rows)) => Some(rows.len()),
            _ => None,
        };
        Some(crate::harness::StringsProbe { open: win.open, rows, filter: win.filter.text.clone() })
    }

    pub(crate) fn harness_strings_filter(&mut self, image_id: u64, text: String) {
        self.tables.entry(image_id).or_default().strings.filter.text = text;
    }

    pub(crate) fn harness_settings(&mut self, f: impl FnOnce(&mut crate::settings::Settings)) {
        f(&mut self.settings);
        self.agent_tick();
    }

    pub(crate) fn harness_restart(&mut self) {
        self.agent.request_restart();
        self.agent_tick();
    }

    pub(crate) fn harness_host(&self) -> HostStatus {
        self.agent.status()
    }

    pub(crate) fn harness_token(&self) -> Option<String> {
        let m = &self.settings.mcp;
        (!m.gui_no_token && !m.gui_token.is_empty()).then(|| m.gui_token.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agent_tags_do_not_collide_with_hub_tags_or_epochs() {
        let t = agent_tag();
        assert!(is_agent_tag(t));
        assert!(!crate::project_hub::is_hub_tag(t));
        assert!(!is_agent_tag(crate::project_hub::HUB_TAG | 5));
        assert!(!is_agent_tag(42), "a tab epoch is not an agent tag");
    }
}
