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
//!   (анализ разблокирован без предложения — агент на него не ответит), а
//!   файл, уже открытый вкладкой без слота, — эта вкладка (MG-4); ответ —
//!   когда слот вкладки открыт и опубликован.
//! - **Вид** (MG-5, `gui_*`, спек §8): `Goto` (листинг на адрес, функция —
//!   как Ctrl+G), `Highlight` (подсветка агента вкладки в `ViewState`, своя
//!   у каждой вкладки), `Focus` (вкладка текущая + просьба внимания окну —
//!   флаг, который хост окна забирает после кадра / тика:
//!   [`App::take_attention_request`]), `Message` (тост «Агент: …», не чаще
//!   [`MESSAGE_INTERVAL`]). Это команды вида, не записи проекта: шлюз
//!   записей их не касается. Ответ — после публикации контекста: агент уже
//!   видит в `gui_context` то, что сделал.
//! - **Записи** (MG-4, спек §6, §12): `Rename` / `Comment` / `MakeFunction`
//!   проходят **один** шлюз [`App::agent_write`] с политикой
//!   [`WritePolicy`] (`agent_writes` в Настройках, читается на каждой
//!   записи). `Direct` — путь пользователя (`write_rename`, `apply_comment`,
//!   `write_user_function` + `ApplySeeds`): вид и overlay сразу, писателю —
//!   задание с номером правки; ответ агенту — по подтверждению писателя
//!   ([`App::agent_write_acked`], «ответ = записано», как у отдельного
//!   сервера). `Paused` — отказ, вид не тронут.
//!
//! Порядок тика: команды → ожидания открытий → публикация → ответы: агент,
//! получивший ответ, уже видит опубликованную вкладку и overlay своей
//! записи.
//!
//! Запись, ушедшая писателю, отвечается только его подтверждением — и после
//! закрытия вкладки, и после смены проекта (писатель пишет в тот `.vectre`,
//! куда она шла), и после выключения хоста: отказ при записи, которая всё
//! же легла в файл, был бы ложью. Запись, пришедшая, когда вкладки уже нет,
//! — отказ «closed in the GUI» / «the project changed in the GUI», ничего не
//! записано. Выход из GUI ждёт подтверждений не дольше [`WRITE_SETTLE`].

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::Receiver;
use std::time::{Duration, Instant};

use vect_mcp::journal::WriteChange;
use vect_mcp::{
    AgentCmd, AgentReply, CurrentView, GuiContext, GuiFunction, GuiProject, HighlightMode,
    MAX_HIGHLIGHT, MESSAGE_INTERVAL, MessageLevel, TabGone, TabInfo, TabRef, TabState,
};

use super::App;
use crate::i18n::Key;
use crate::mcp_host::{
    Bridge, Envelope, HostConfig, HostStatus, McpHost, McpJournal, UiLink, Waker,
};
use crate::settings::model::{JournalArgs, WritePolicy};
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

/// Отказ шлюза записей на паузе (спек MG §12).
pub(crate) const WRITES_PAUSED: &str = "agent writes are paused in the GUI";

/// Выход из GUI ждёт подтверждений писателя для записей агента не дольше
/// этого (спек MG §13: клиент видит ошибку или разрыв, но не отказ при
/// записи, легшей в файл, — пока писатель отвечает в срок).
pub(crate) const WRITE_SETTLE: Duration = Duration::from_millis(1500);

/// `make_function` агента, подтверждённый писателем, ждёт своего seed'а во
/// входе живого слота не дольше этого (страховка от зависания: слот
/// отвечает за доли секунды после конца discovery).
const SEED_WAIT: Duration = Duration::from_secs(10);

/// Запись агента, ушедшая писателю (MG-4).
struct PendingWrite {
    env: Envelope,
    /// `make_function`: образ и `rev` множества seed'ов, ушедшего живому
    /// слоту, — ответ ждёт и его (следующий `functions` агента видит
    /// функцию, как у отдельного сервера). `None` — ждать нечего.
    seed: Option<(u64, u64)>,
    /// Ответ по подтверждению писателя, ждущий seed'а в слоте, и когда он
    /// пришёл.
    acked: Option<(AgentReply, Instant)>,
    /// MG-6: прежнее и новое значение записи — в ответе, для журнала
    /// вызовов (спек MG §12). `make_function` — `None`.
    change: Option<WriteChange>,
}

/// Запись агента в проект (спек MG §12) — всё, что проходит шлюз
/// [`App::agent_write`]. RX-6 добавит `Type`, `Class`…
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AgentWrite {
    Rename { tab: TabRef, addr: u64, name: String },
    Comment { tab: TabRef, addr: u64, text: String },
    MakeFunction { tab: TabRef, addr: u64 },
}

impl AgentWrite {
    fn tab(&self) -> TabRef {
        match self {
            Self::Rename { tab, .. }
            | Self::Comment { tab, .. }
            | Self::MakeFunction { tab, .. } => *tab,
        }
    }

    fn addr(&self) -> u64 {
        match self {
            Self::Rename { addr, .. }
            | Self::Comment { addr, .. }
            | Self::MakeFunction { addr, .. } => *addr,
        }
    }

    /// Инструмент MCP, чья это запись (тест шлюза сверяет с `tools/list`).
    /// Читает только журнал шлюза тестов (`gate_log`) — под той же cfg.
    #[cfg(any(test, feature = "test-harness"))]
    pub(crate) fn tool(&self) -> &'static str {
        match self {
            Self::Rename { .. } => "rename",
            Self::Comment { .. } => "set_comment",
            Self::MakeFunction { .. } => "make_function",
        }
    }
}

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
    /// Адресов в подсветке агента (MG-5).
    highlights: usize,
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
    /// MG-4: записи агента, ушедшие писателю: номер правки → запрос.
    /// Отвечаются только подтверждением писателя (см. модуль).
    writes: HashMap<u64, PendingWrite>,
    /// MG-4: старший `rev` множества seed'ов, которое живой слот образа уже
    /// держит (`Msg::SeedsApplied`).
    live_seeds: HashMap<u64, u64>,
    /// MG-4: вкладки `(gui_id, эпоха)`, унесённые последней сменой проекта
    /// — запись в них отвечает «the project changed in the GUI».
    gone_with_project: HashSet<(u64, u64)>,
    /// Тест шлюза: инструменты записей, прошедших [`App::agent_write`].
    #[cfg(any(test, feature = "test-harness"))]
    pub(super) gate_log: Vec<&'static str>,
    last_key: Option<CtxKey>,
    /// Конфигурация, с которой хост запущен (`None` — выключен).
    applied: Option<HostConfig>,
    restart: bool,
    seen_status: HostStatus,
    /// Настройки → MCP: токен показан.
    pub(crate) show_token: bool,
    /// MG-5: когда показан последний `gui_message` (предел частоты — на весь
    /// GUI: протокол без сессий, отличить агентов нечем).
    last_message: Option<Instant>,
    /// MG-5: `gui_focus` просит внимания пользователя — забирает хост окна
    /// ([`App::take_attention_request`]).
    attention: bool,
    /// MG-6: журнал вызовов — канал «MCP» консоли. Живёт всё время (кольцо
    /// переживает перезапуск хоста), хост пишет в него с каждого старта.
    pub(crate) journal: Arc<McpJournal>,
}

impl AgentSide {
    pub(super) fn new(wake: Waker) -> Self {
        let journal = Arc::new(McpJournal::new());
        {
            let wake = Arc::clone(&wake);
            journal.set_waker(move || wake());
        }
        Self {
            journal,
            wake,
            tabs: HashMap::new(),
            reports: HashMap::new(),
            hosting: None,
            opening: HashMap::new(),
            waiting: Vec::new(),
            unlock: HashSet::new(),
            ready: Vec::new(),
            writes: HashMap::new(),
            live_seeds: HashMap::new(),
            gone_with_project: HashSet::new(),
            #[cfg(any(test, feature = "test-harness"))]
            gate_log: Vec::new(),
            last_key: None,
            applied: None,
            restart: false,
            seen_status: HostStatus::Off,
            show_token: false,
            last_message: None,
            attention: false,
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

    /// Хост останавливается: открытия в полёте — «VectRE GUI is closing»
    /// (конверты уронены); готовые ответы уходят сразу; записи агента,
    /// ушедшие писателю, ждут его подтверждения (см. модуль).
    fn drop_requests(&mut self) {
        self.opening.clear();
        self.waiting.clear();
        for (env, reply) in self.ready.drain(..) {
            env.reply(reply);
        }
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
        // Страховка: seed, который слот так и не подтвердил, — ответ по
        // подтверждению писателя (запись в проекте есть).
        let now = Instant::now();
        self.release_seed_waits(|_, _, at| now.duration_since(at) >= SEED_WAIT);
        if self.agent.hosting.as_ref().is_some_and(|h| h.link.is_some()) {
            self.publish_agent_context();
        }
        self.flush_agent_replies();
    }

    /// Конец кадра: опубликовать то, что кадр изменил (ключ не сменился —
    /// ничего).
    pub(super) fn publish_agent_frame(&mut self) {
        if self.agent.hosting.as_ref().is_some_and(|h| h.link.is_some()) {
            self.publish_agent_context();
        }
    }

    fn flush_agent_replies(&mut self) {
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
        // MG-6: режим аргументов журнала — для следующих вызовов.
        self.agent.journal.set_args_full(self.settings.mcp.journal_args == JournalArgs::Full);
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
        h.host.start(cfg, link, Arc::clone(&self.agent.journal));
    }

    /// Выход из GUI (спек MG §13): хост — до пула; его вызовы получают
    /// «VectRE GUI is closing», соединения сливаются не дольше
    /// [`crate::mcp_host::GRACE`]. Записи агента, ушедшие писателю, — сначала
    /// их подтверждения (не дольше [`WRITE_SETTLE`]): агент получает
    /// «записано», а не ошибку при записи, легшей в файл.
    pub(super) fn shutdown_mcp_host(&mut self) {
        self.settle_agent_writes(WRITE_SETTLE);
        let Some(mut h) = self.agent.hosting.take() else { return };
        if let Some(link) = h.link.take() {
            link.close();
        }
        self.agent.drop_requests();
        h.host.shutdown(crate::mcp_host::GRACE * 2 + std::time::Duration::from_millis(500));
    }

    /// Ждать подтверждений писателя для записей агента не дольше `limit`,
    /// разбирая ответы пула обычным путём; готовые ответы — агенту.
    fn settle_agent_writes(&mut self, limit: Duration) {
        let deadline = Instant::now() + limit;
        let unacked = |app: &Self| app.agent.writes.values().any(|w| w.acked.is_none());
        while unacked(self) && Instant::now() < deadline {
            self.poll_worker();
            if unacked(self) {
                std::thread::sleep(Duration::from_millis(2));
            }
        }
        // Подтверждённые писателем — «записано»: seed'а в слоте на выходе
        // ждать незачем.
        self.release_seed_waits(|_, _, _| true);
        if !self.agent.writes.is_empty() {
            tracing::warn!(
                pending = self.agent.writes.len(),
                "agent writes not acknowledged by the project writer before exit"
            );
        }
        self.flush_agent_replies();
    }

    /// Команда агента на UI-потоке. Записи — только через шлюз
    /// [`Self::agent_write`] (перечень исчерпывающий: новая команда записи
    /// не соберётся, пока её не отнесли сюда).
    fn agent_command(&mut self, mut env: Envelope) {
        env.accept();
        let policy = self.settings.mcp.agent_writes;
        match env.cmd.clone() {
            AgentCmd::Open { path, shown, tab } => self.agent_open(env, path, shown, tab),
            AgentCmd::Rename { tab, addr, name } => {
                self.agent_write(env, AgentWrite::Rename { tab, addr, name }, policy);
            }
            AgentCmd::Comment { tab, addr, text } => {
                self.agent_write(env, AgentWrite::Comment { tab, addr, text }, policy);
            }
            AgentCmd::MakeFunction { tab, addr } => {
                self.agent_write(env, AgentWrite::MakeFunction { tab, addr }, policy);
            }
            // Вид, не проект (MG-5): мимо шлюза записей.
            AgentCmd::Goto { tab, addr, activate } => self.agent_goto(env, tab, addr, activate),
            AgentCmd::Highlight { tab, addrs, mode } => {
                self.agent_highlight(env, tab, &addrs, mode);
            }
            AgentCmd::Focus { tab } => self.agent_focus(env, tab),
            AgentCmd::Message { text, level } => self.agent_message(env, &text, level),
        }
    }

    /// Ответ команды вида — после публикации контекста этого тика.
    fn view_reply(&mut self, env: Envelope, reply: AgentReply) {
        self.agent.ready.push((env, reply));
    }

    /// `gui_goto` (спек MG §8.2): адрес уже проверен по образу стороной
    /// MCP. Функция — как у Ctrl+G (наибольшее начало не выше адреса), но
    /// только для адреса в исполняемой секции: у данных «функции до них» нет.
    /// Текущая вкладка (или `activate`) — переход сейчас; фоновая — намерение
    /// перехода её листинга, исполнится, когда пользователь её откроет.
    fn agent_goto(&mut self, env: Envelope, tab: TabRef, addr: u64, activate: bool) {
        let (id, image) = match self.live_tab(tab) {
            Ok(t) => t,
            Err(why) => return self.view_reply(env, AgentReply::Gone(why)),
        };
        let in_code = image.sections().iter().any(|s| s.executable && s.contains(addr));
        let row = in_code.then(|| self.view.row_containing(id, addr)).flatten();
        let function = row.map(|r| GuiFunction { addr: r.addr, name: r.name.clone() });
        let rva = row.map(|r| r.rva);
        if activate && self.view.current_tab() != Some(id) {
            self.activate_sample(id);
        }
        if self.view.current_tab() == Some(id) {
            if let Some(rva) = rva {
                let _ = self.view.select_function(rva);
            }
            self.view.select_listing(addr);
            self.listing_goto(addr);
        } else {
            self.tables.entry(id).or_default().pending_goto = Some(addr);
        }
        self.view_reply(env, AgentReply::Went { function });
    }

    /// `gui_highlight` (спек MG §8.3): подсветка агента вкладки; больше
    /// [`MAX_HIGHLIGHT`] адресов — отказ, подсветка не тронута.
    fn agent_highlight(&mut self, env: Envelope, tab: TabRef, addrs: &[u64], mode: HighlightMode) {
        let id = match self.live_tab(tab) {
            Ok((id, _)) => id,
            Err(why) => return self.view_reply(env, AgentReply::Gone(why)),
        };
        let reply = match self.view.set_agent_highlight(id, addrs, mode, MAX_HIGHLIGHT) {
            Ok(count) => AgentReply::Highlighted { count },
            Err(would) => AgentReply::Refused(format!(
                "the tab would have {would} highlighted addresses, at most {MAX_HIGHLIGHT}: \
                 replace or clear first"
            )),
        };
        self.view_reply(env, reply);
    }

    /// `gui_focus` (спек MG §8.4): вкладка текущая; окно не выводится вперёд
    /// (кража фокуса), а просит внимания — хост окна мигает кнопкой в
    /// панели задач, если окно не в фокусе.
    fn agent_focus(&mut self, env: Envelope, tab: TabRef) {
        let id = match self.live_tab(tab) {
            Ok((id, _)) => id,
            Err(why) => return self.view_reply(env, AgentReply::Gone(why)),
        };
        let changed = self.view.current_tab() != Some(id);
        if changed {
            self.activate_sample(id);
        }
        self.agent.attention = true;
        self.view_reply(env, AgentReply::Done { changed, change: None });
    }

    /// `gui_message` (спек MG §8.5): тост «Агент: …» — простой текст (метка
    /// egui разметку не разбирает, ссылки не активны), текст уже проверен
    /// стороной MCP. Не чаще [`MESSAGE_INTERVAL`] на весь GUI.
    fn agent_message(&mut self, env: Envelope, text: &str, level: MessageLevel) {
        let now = Instant::now();
        if let Some(last) = self.agent.last_message
            && let Some(left) = MESSAGE_INTERVAL.checked_sub(now.duration_since(last))
            && !left.is_zero()
        {
            let reply = AgentReply::Refused(format!(
                "rate limited: at most one gui_message per second, retry in {} ms",
                left.as_millis().max(1)
            ));
            return self.view_reply(env, reply);
        }
        self.agent.last_message = Some(now);
        let shown = self.locale().t(Key::McpAgentMessage).replace("{text}", text);
        match level {
            MessageLevel::Info => self.toasts.push_info(shown),
            MessageLevel::Warn => self.toasts.push_warn(shown),
        }
        self.view_reply(env, AgentReply::Done { changed: true, change: None });
    }

    /// Хост окна: `gui_focus` попросил внимания пользователя с прошлого
    /// вызова (флаг снимается).
    pub(crate) fn take_attention_request(&mut self) -> bool {
        std::mem::take(&mut self.agent.attention)
    }

    /// Шлюз записей агента (спек MG §12) — единственная дверь агента в
    /// проект: каждая [`AgentWrite`] проходит здесь политику `policy`, затем
    /// путь пользователя. Ответ — по подтверждению писателя
    /// ([`Self::agent_write_acked`]) или отказ сразу (пауза, вкладки записи
    /// в проекте GUI нет); отказ ничего не меняет.
    pub(super) fn agent_write(&mut self, env: Envelope, write: AgentWrite, policy: WritePolicy) {
        #[cfg(any(test, feature = "test-harness"))]
        self.agent.gate_log.push(write.tool());
        if policy == WritePolicy::Paused {
            env.reply(AgentReply::Refused(WRITES_PAUSED.to_owned()));
            return;
        }
        let (image_id, image) = match self.write_target(write.tab()) {
            Ok(target) => target,
            Err(why) => {
                // После публикации: контекст агента уже без этой вкладки.
                self.agent.ready.push((env, AgentReply::Gone(why)));
                return;
            }
        };
        let Some(project) = self.annotation_project(image_id) else {
            self.agent.ready.push((env, AgentReply::Gone(TabGone::NotInProject)));
            return;
        };
        // Адрес — как у отдельного сервера (`input_annotation_key`: у PE
        // адрес ниже базы — уже RVA); вид ключует VA — по базе образа.
        let base = image.base();
        let kind = if image.is_dump() {
            vect_project::ImageKind::Minidump
        } else {
            vect_project::ImageKind::Pe
        };
        let key = vect_project::input_annotation_key(write.addr(), base, kind);
        let va = vect_project::annotation_va(key, base);
        // MG-6: прежнее значение — как его видел пользователь в момент записи,
        // новое — как вид показывает после неё.
        let mut change = None;
        let ticket = match write {
            AgentWrite::Rename { name, .. } => {
                let before = self.shown_function_name(image_id, key, va);
                let ticket = self.write_rename(image_id, key, name);
                let after = self.shown_function_name(image_id, key, va);
                change = Some(WriteChange::new(&before, &after));
                ticket.map(|t| (t, None))
            }
            AgentWrite::Comment { text, .. } => {
                let before = self.view.comment(image_id, va).unwrap_or_default().to_owned();
                let ticket = self.apply_comment(image_id, va, &text, true);
                let after = self.view.comment(image_id, va).unwrap_or_default();
                change = Some(WriteChange::new(&before, after));
                ticket.map(|t| (t, None))
            }
            AgentWrite::MakeFunction { .. } => self
                .write_user_function(project, image_id, va, true)
                .map(|(t, rev)| (t, rev.map(|rev| (image_id, rev)))),
        };
        match ticket {
            Some((ticket, seed)) => {
                self.agent.writes.insert(ticket, PendingWrite { env, seed, acked: None, change });
            }
            // Образ проекта без базы в виде: до шлюза это не доходит — у
            // вкладки агента есть слот, база пришла с ним.
            None => self.agent.ready.push((
                env,
                AgentReply::Failed("the GUI could not write this: the tab is not ready".to_owned()),
            )),
        }
    }

    /// Имя функции `rva` образа, как его показывает вид: строка Функций,
    /// без строки — overlay, без него — пусто.
    fn shown_function_name(&self, image_id: u64, rva: u64, va: u64) -> String {
        self.view
            .row_at_addr(image_id, va)
            .map(|r| r.name.clone())
            .or_else(|| self.view.overlay_name(image_id, rva).map(str::to_owned))
            .unwrap_or_default()
    }

    /// Вкладка записи агента: открыта той же эпохой, со слотом, в проекте
    /// GUI — её id и образ; иначе — почему нет (контекст, по которому судил
    /// инструмент, мог устареть).
    fn write_target(&self, tab: TabRef) -> Result<(u64, Arc<vect_image::Image>), TabGone> {
        let (id, image) = self.live_tab(tab)?;
        if self.view.project_path().is_none() {
            return Err(TabGone::NoProject);
        }
        if is_scratch(id) {
            return Err(TabGone::NotInProject);
        }
        Ok((id, image))
    }

    /// Вкладка команды агента ещё та же: открыта той же эпохой и со слотом —
    /// её id и образ; иначе — закрыта или унесена сменой проекта.
    fn live_tab(&self, tab: TabRef) -> Result<(u64, Arc<vect_image::Image>), TabGone> {
        let id = tab.gui_id;
        let live = self.tab_open(id) && self.image_epoch.get(&id) == Some(&tab.epoch);
        let image = self.agent.tabs.get(&id).map(|t| Arc::clone(&t.image));
        image.filter(|_| live).map(|image| (id, image)).ok_or_else(|| {
            if self.agent.gone_with_project.contains(&(id, tab.epoch)) {
                TabGone::ProjectChanged
            } else {
                TabGone::Closed
            }
        })
    }

    /// Писатель подтвердил правку `ticket` (или отказал): если это запись
    /// агента — ответ ему (после публикации контекста этого тика).
    /// `make_function` после конца discovery ждёт ещё своего seed'а во входе
    /// живого слота; пока discovery идёт, seed ляжет после неё — ответ сразу
    /// (спек MG §15).
    pub(super) fn agent_write_acked(&mut self, ticket: u64, result: Result<bool, String>) {
        let Some(mut w) = self.agent.writes.remove(&ticket) else { return };
        let ok = result.is_ok();
        let reply = match result {
            Ok(changed) => AgentReply::Done { changed, change: w.change.take() },
            Err(err) => AgentReply::Failed(err),
        };
        let wait = w.seed.is_some_and(|(image_id, rev)| {
            ok && self.tab_open(image_id)
                && self.view.functions_final(image_id)
                && self.agent.live_seeds.get(&image_id).is_none_or(|&live| live < rev)
        });
        if wait {
            w.acked = Some((reply, Instant::now()));
            self.agent.writes.insert(ticket, w);
        } else {
            self.agent.ready.push((w.env, reply));
        }
    }

    /// `Msg::SeedsApplied`: множество `rev` во входе слота (или слоту его уже
    /// не записать) — подтверждённые `make_function` образа отвечают.
    pub(super) fn agent_seeds_applied(
        &mut self,
        image_id: u64,
        rev: u64,
        outcome: &crate::worker::SeedsOutcome,
    ) {
        use crate::worker::SeedsOutcome as O;
        let upto = match outcome {
            O::Applied | O::Unchanged => {
                let live = self.agent.live_seeds.entry(image_id).or_insert(0);
                *live = (*live).max(rev);
                *live
            }
            O::NotLoaded | O::Failed(_) => u64::MAX,
            O::Deferred | O::Superseded => return,
        };
        self.release_seed_waits(|seed_image, seed_rev, _| {
            seed_image == image_id && seed_rev <= upto
        });
    }

    /// Подтверждённые записи, ждущие seed'а, для которых `done(образ, rev,
    /// с каких пор)` — ответ.
    fn release_seed_waits(&mut self, done: impl Fn(u64, u64, Instant) -> bool) {
        let tickets: Vec<u64> = self
            .agent
            .writes
            .iter()
            .filter_map(|(&t, w)| {
                let (image_id, rev) = w.seed?;
                let (_, at) = w.acked.as_ref()?;
                done(image_id, rev, *at).then_some(t)
            })
            .collect();
        for t in tickets {
            if let Some(PendingWrite { env, acked: Some((reply, _)), .. }) =
                self.agent.writes.remove(&t)
            {
                self.agent.ready.push((env, reply));
            }
        }
    }

    /// Смена проекта (`forget_project_state`): вкладки прежнего проекта —
    /// запись агента в них отвечает «the project changed in the GUI».
    pub(super) fn note_project_change(&mut self) {
        self.agent.gone_with_project = self
            .image_epoch
            .iter()
            .filter(|(id, _)| !is_scratch(**id))
            .map(|(&id, &epoch)| (id, epoch))
            .collect();
    }

    /// `open` агента (спек MG §8): файл со слотом — его вкладка; вкладка
    /// этого файла без слота (`tab`, её нашла сторона MCP) — она же, анализ
    /// разблокирован; иначе — новой вкладкой, как drop.
    fn agent_open(&mut self, env: Envelope, key: PathBuf, shown: String, tab: Option<TabRef>) {
        if let Some((&gui_id, _)) = self.agent.tabs.iter().find(|(_, t)| t.key == key) {
            self.agent.ready.push((env, AgentReply::Opened { gui_id, warning: None }));
            return;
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
            self.agent.waiting.push((id, OpenReq { env, shown }));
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

    /// Вкладку закрыли: агент её больше не видит; `make_function`, ждущий
    /// seed'а в её слоте, отвечает подтверждением писателя.
    pub(super) fn forget_agent_tab(&mut self, image_id: u64) {
        self.release_seed_waits(|seed_image, _, _| seed_image == image_id);
        self.agent.live_seeds.remove(&image_id);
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
                    highlights: self.view.agent_highlight_count(id),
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
                function: self
                    .view
                    .current_row()
                    .map(|r| GuiFunction { addr: r.addr, name: r.name.clone() }),
                cursor: pending.or_else(|| self.listing_cursor(id)),
                highlighted: highlighted[..highlighted.len().min(MAX_HIGHLIGHT)].to_vec(),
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
                    highlights: t.highlights,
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
        bridge.ctx.publish(GuiContext {
            project,
            tabs,
            current: key.current.clone(),
            ..GuiContext::default()
        });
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

    /// `accept_offers` — «пользователь» соглашается на анализ каждой вкладки
    /// сам; без него вкладка ждёт решения (слота нет).
    pub(crate) fn harness_tick(&mut self, accept_offers: bool) {
        self.tick_background();
        if accept_offers && self.sample_offer.is_some() {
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

    /// Пользователь открыл проект и в хабе — образ `sample` вкладкой.
    pub(crate) fn harness_open_project(&mut self, project: PathBuf, sample: u64) {
        self.pending_hub_sample = Some(sample);
        self.queue_open(project);
    }

    /// Вкладки файла: сколько их в полосе (путь вкладки или канонический).
    pub(crate) fn harness_tab_count(&self, key: &std::path::Path) -> usize {
        self.view
            .images()
            .iter()
            .filter(|i| {
                i.path == key
                    || self.agent.tabs.get(&i.image_id).is_some_and(|t| t.key == key)
                    || vect_project::canonical_path(&i.path).is_ok_and(|c| c == key)
            })
            .count()
    }

    /// Имя строки Функций по VA (`None` — строки нет).
    pub(crate) fn harness_row_name(&self, image_id: u64, addr: u64) -> Option<String> {
        match self.view.functions_of(image_id)? {
            LoadState::Ready(rows) => rows.iter().find(|r| r.addr == addr).map(|r| r.name.clone()),
            _ => None,
        }
    }

    pub(crate) fn harness_names_version(&self, image_id: u64) -> u64 {
        self.view.names_version(image_id)
    }

    /// Overlay вкладки, опубликованный агенту (ключ — annotation key).
    pub(crate) fn harness_published_overlay(
        &self,
        image_id: u64,
    ) -> Option<std::collections::BTreeMap<u64, String>> {
        let h = self.agent.hosting.as_ref()?;
        h.bridge.ctx.overlay(image_id).map(|o| (*o).clone())
    }

    pub(crate) fn harness_comment(&self, image_id: u64, addr: u64) -> Option<String> {
        self.view.comment(image_id, addr).map(str::to_owned)
    }

    /// Пользователь переименовал функцию `addr` (F2).
    pub(crate) fn harness_user_rename(&mut self, image_id: u64, addr: u64, name: String) {
        let Some(base) = self.view.image_base(image_id) else { return };
        self.apply_rename(image_id, crate::view::rva_of(addr, base), name);
        // Как конец кадра окна.
        self.publish_agent_frame();
    }

    pub(crate) fn harness_has_unsaved(&self, image_id: u64) -> bool {
        self.has_unsaved(image_id)
    }

    /// Настройки → MCP: «Пауза записей агента».
    pub(crate) fn harness_agent_writes(&mut self, policy: WritePolicy) {
        self.settings.mcp.agent_writes = policy;
    }

    /// Инструменты записей, прошедших шлюз, по порядку.
    pub(crate) fn harness_gate_log(&self) -> Vec<&'static str> {
        self.agent.gate_log.clone()
    }

    /// Ctrl+R: перечитать overlay проекта с диска.
    pub(crate) fn harness_reload_project(&mut self) {
        if let Some(project) = self.view.project_path().map(PathBuf::from) {
            self.send_job(Job::ReloadProjectOverlay { project });
        }
    }

    /// Вкладка, как её адресует агент.
    pub(crate) fn harness_tab_ref(&self, image_id: u64) -> Option<TabRef> {
        let epoch = *self.image_epoch.get(&image_id)?;
        Some(TabRef { gui_id: image_id, epoch })
    }

    /// Команда агента мимо HTTP (как принятая UI-потоком).
    pub(crate) fn harness_inject(
        &mut self,
        cmd: AgentCmd,
    ) -> tokio::sync::oneshot::Receiver<AgentReply> {
        let (env, rx) = Envelope::for_test(cmd);
        self.agent_command(env);
        rx
    }

    /// Записи агента, ждущие подтверждения писателя.
    pub(crate) fn harness_pending_writes(&self) -> usize {
        self.agent.writes.len()
    }

    /// MG-6: записи журнала вызовов MCP, старые первыми.
    pub(crate) fn harness_mcp_journal(&self) -> Vec<Arc<vect_mcp::journal::CallRecord>> {
        self.agent.journal.snapshot().1
    }

    pub(crate) fn harness_select_tab(&mut self, image_id: u64) {
        self.activate_sample(image_id);
    }

    pub(crate) fn harness_current_tab(&self) -> Option<u64> {
        self.view.current_tab()
    }

    /// MG-5: тексты тостов на экране.
    pub(crate) fn harness_toasts(&self) -> Vec<String> {
        self.toasts.texts().into_iter().map(str::to_owned).collect()
    }

    /// MG-5: флаг «внимание пользователя» — забрать, как хост окна.
    pub(crate) fn harness_take_attention(&mut self) -> bool {
        self.take_attention_request()
    }

    /// MG-5: пользователь щёлкнул строку листинга текущей вкладки.
    pub(crate) fn harness_click_listing(&mut self, addr: u64) {
        self.view.select_listing(addr);
        self.publish_agent_frame();
    }

    /// MG-8: пользователь выбрал функцию `addr` вкладки `image_id` в
    /// Функциях — вкладка текущая, следующий тик просит полный снимок
    /// (листинг, C, граф, перекрёстки), как кадр окна. `false` — нет строки.
    pub(crate) fn harness_click_function(&mut self, image_id: u64, addr: u64) -> bool {
        let Some(base) = self.view.image_base(image_id) else { return false };
        self.activate_sample(image_id);
        self.view.select_function(crate::view::rva_of(addr, base))
    }

    /// MG-8: полный снимок функции пришёл (`Some(true)`) или отказал
    /// (`Some(false)`); `None` — ещё нет (или только light).
    pub(crate) fn harness_full_snapshot(&self, image_id: u64, addr: u64) -> Option<bool> {
        let base = self.view.image_base(image_id)?;
        match self.view.snapshot_of(image_id, crate::view::rva_of(addr, base))? {
            LoadState::Ready(s) if !s.light => Some(true),
            LoadState::Failed(_) => Some(false),
            _ => None,
        }
    }

    /// MG-5: подсветка агента вкладки.
    pub(crate) fn harness_agent_highlight(&self, image_id: u64) -> Vec<u64> {
        self.view.agent_highlight(image_id).map(|s| s.iter().copied().collect()).unwrap_or_default()
    }

    /// MG-5: намерение перехода листинга вкладки (исполнит кадр листинга).
    pub(crate) fn harness_pending_goto(&self, image_id: u64) -> Option<u64> {
        self.tables.get(&image_id)?.pending_goto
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
