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

use vect_mcp::{AgentCmd, AgentReply, CurrentView, TabRef, TabState};

use super::App;
use crate::i18n::Key;
use crate::mcp_host::{
    Bridge, Envelope, HostConfig, HostStatus, McpHost, McpJournal, UiLink, Waker,
};
use crate::settings::model::JournalArgs;
// `super::Phase` в `harness_api` (дочерний модуль) идёт через этот импорт.
#[cfg(any(test, feature = "test-harness"))]
use super::Phase;

// Только для ссылок в доках (`cargo doc --document-private-items`).
#[cfg(doc)]
use crate::settings::model::WritePolicy;
#[cfg(doc)]
use vect_mcp::MESSAGE_INTERVAL;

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
    /// Метаданные агента не меняют вид и журнал до успешной записи.
    annotation: Option<writes::PendingAnnotation>,
}

/// Запись агента в проект (спек MG §12) — всё, что проходит шлюз
/// [`App::agent_write`]. RX-6 добавит `Type`, `Class`… MCP-1: `origin` —
/// кто пишет, `expect` — что он видел.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AgentWrite {
    Rename { tab: TabRef, addr: u64, name: String, origin: String, expect: Option<String> },
    Comment { tab: TabRef, addr: u64, text: String, origin: String, expect: Option<String> },
    MakeFunction { tab: TabRef, addr: u64, origin: String },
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

    fn origin(&self) -> &str {
        match self {
            Self::Rename { origin, .. }
            | Self::Comment { origin, .. }
            | Self::MakeFunction { origin, .. } => origin,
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
    /// MP-3: проект, чьей вкладкой должен стать файл (агент его назвал).
    project: Option<PathBuf>,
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
    /// MP-3: открытые проекты и активный.
    projects: Vec<PathBuf>,
    active: Option<PathBuf>,
    tabs: Vec<TabKey>,
    current: Option<CurrentView>,
    /// MCP-1: за кем пользователь следует.
    following: Vec<String>,
    /// MCP-2: просьбы агентов закрыть вкладку.
    close_requests: Vec<vect_mcp::CloseRequest>,
    /// SCR-2: каталог хранилищ образцов GUI.
    samples_dir: Option<PathBuf>,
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
    /// MP-3: проект вкладки; `None` — вкладка без проекта.
    project: Option<PathBuf>,
    /// SCR-2: хранилище образца вкладки без проекта.
    store: Option<PathBuf>,
    /// Адресов в подсветке агента (MG-5).
    highlights: usize,
    /// MCP-2: ход анализа вкладки (`analysis_status`).
    analysis: vect_mcp::TabAnalysis,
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
    /// Сцены снимков UI-4: учёт сессий без запущенного хоста.
    #[cfg(feature = "test-harness")]
    pub(crate) shots_sessions: Option<vect_mcp::sessions::SessionsSnapshot>,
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
    /// MCP-1: кольцо изменений GUI (записи человека и агентов, вкладки,
    /// анализ) — живёт дольше запуска хоста.
    pub(crate) changes: Arc<vect_mcp::changes::ChangeRing>,
    /// MCP-1: полоса агента — предложения, следование, мигание строк.
    pub(crate) lane: lane::AgentLane,
    /// MCP-1: тосты полосы (очередь `egui-toast`).
    pub(crate) lane_toasts: lane_toasts::LaneToasts,
    /// MCP-1: кто поставил имя/комментарий/seed: `(образ, вид, ключ)` →
    /// происхождение (см. `provenance`).
    pub(crate) owners: HashMap<(u64, vect_project::ItemKind, u64), String>,
    /// MCP-1: правки после последнего `Job::ReadOwners` — его ответ их не
    /// видел (писатель исполняет задания по порядку), они ложатся поверх.
    pub(crate) owners_since_read: HashMap<(u64, vect_project::ItemKind, u64), String>,
    /// MCP-1: отмены по агенту у писателя: номер → (агент, ответ агенту,
    /// проект отмены — MP-1).
    undos: HashMap<u64, (String, Option<Envelope>, std::path::PathBuf)>,
    /// MCP-1: видимые адреса листинга вкладки (первая и последняя строка).
    pub(crate) visible: HashMap<u64, (u64, u64)>,
    /// MCP-1: вкладки, о конце анализа которых кольцо уже знает.
    analysed: HashSet<u64>,
    /// MCP-1: файл обнаружения GUI (`gui-host.json`) и файл ключей агентов;
    /// `None` — не писать (харнесс, тесты: файлы пользователя не трогаются).
    pub(crate) discovery: Option<PathBuf>,
    pub(crate) credentials: Option<PathBuf>,
    /// MCP-1: учёт сессий хоста — общий с консолью.
    pub(crate) sessions: Arc<vect_mcp::sessions::SessionBook>,
    /// MCP-1: ключ моста `vectre-mcp --stdio` запущенного хоста.
    bridge_key: Option<String>,
    /// MCP-1: что о хосте записано в файл обнаружения (порт или «выключен»).
    announced: Option<Option<u16>>,
    /// MCP-1: «Подключить агента» в Настройках — между кадрами.
    pub(crate) connect: crate::settings::view::ConnectState,
    /// MCP-2: просьбы закрыть, конфликты, ход анализа, знания вкладок.
    pub(crate) mcp2: requests::Mcp2Side,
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
            changes: Arc::default(),
            lane: lane::AgentLane::default(),
            lane_toasts: lane_toasts::LaneToasts::default(),
            owners: HashMap::new(),
            owners_since_read: HashMap::new(),
            undos: HashMap::new(),
            visible: HashMap::new(),
            analysed: HashSet::new(),
            discovery: None,
            credentials: None,
            sessions: Arc::default(),
            bridge_key: None,
            announced: None,
            connect: crate::settings::view::ConnectState::default(),
            mcp2: requests::Mcp2Side::default(),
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
            #[cfg(feature = "test-harness")]
            shots_sessions: None,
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
            credentials: self.agent.credentials.clone(),
            bridge_key: None,
            sessions: Arc::clone(&self.agent.sessions),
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
        self.note_analysis_done();
        self.tick_close_requests();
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
        self.announce_host(&status);
        if status != self.agent.seen_status {
            if let HostStatus::Failed(err) = &status {
                let text = self.locale().t(Key::McpHostFailed).replace("{err}", err);
                self.toasts.push_error(text);
            }
            self.agent.seen_status = status;
        }
    }

    fn apply_host(&mut self, want: Option<HostConfig>) {
        self.emulation.expire_agent_reviews();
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
                    let (bridge, rx) = Bridge::new(wake, Arc::clone(&self.agent.changes));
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
        // MCP-1: ключ моста — новый на каждый запуск, в файл обнаружения.
        let bridge_key = vect_mcp::http::fresh_token();
        self.agent.bridge_key = Some(bridge_key.clone());
        let mut cfg = cfg;
        cfg.bridge_key = Some(bridge_key);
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
        // MCP-1: файл обнаружения — прочь: мост больше не найдёт этот GUI.
        if let Some(path) = &self.agent.discovery {
            vect_mcp::discovery::remove_own(path);
        }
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
            AgentCmd::Open { path, shown, tab, project } => {
                self.agent_open(env, path, shown, tab, project);
            }
            AgentCmd::Rename { tab, addr, name, origin, expect } => {
                self.agent_write(
                    env,
                    AgentWrite::Rename { tab, addr, name, origin, expect },
                    policy,
                );
            }
            AgentCmd::Comment { tab, addr, text, origin, expect } => {
                self.agent_write(
                    env,
                    AgentWrite::Comment { tab, addr, text, origin, expect },
                    policy,
                );
            }
            AgentCmd::MakeFunction { tab, addr, origin } => {
                self.agent_write(env, AgentWrite::MakeFunction { tab, addr, origin }, policy);
            }
            // MCP-1: отмена своих правок — тоже запись, через ту же паузу.
            AgentCmd::UndoOrigin { origin, project } => {
                if policy == crate::settings::model::WritePolicy::Paused {
                    env.reply(AgentReply::Refused(WRITES_PAUSED.to_owned()));
                } else {
                    self.undo_agent(origin, Some(project), Some(env));
                }
            }
            // Вид, не проект (MG-5): мимо шлюза записей; MCP-1 — полоса агента.
            AgentCmd::Goto { tab, addr, activate, origin } => {
                self.agent_goto(env, tab, addr, activate, &origin);
            }
            AgentCmd::Highlight { tab, addrs, mode, .. } => {
                self.agent_highlight(env, tab, &addrs, mode);
            }
            AgentCmd::Focus { tab, origin } => self.agent_focus(env, tab, &origin),
            AgentCmd::Message { text, level, origin } => {
                self.agent_message(env, &text, level, &origin);
            }
            // MCP-2: просьба закрыть — решает человек (вид, не проект).
            AgentCmd::CloseRequest { tab, origin } => {
                self.agent_close_request(env, tab, &origin);
            }
            AgentCmd::Emulate { tab, proposal } => {
                let reply = if let Err(why) = self.live_tab(tab) {
                    AgentReply::Gone(why)
                } else if self.offer_emulation(tab, proposal) {
                    AgentReply::Done { changed: true, change: None }
                } else {
                    AgentReply::Refused(
                        "not a current PE function or already awaiting review".into(),
                    )
                };
                env.reply(reply);
            }
            // MCP-2: пауза автоанализа — через политику записей агента.
            AgentCmd::Analysis { tab, pause, .. } => {
                self.agent_analysis(env, tab, pause, policy);
            }
        }
    }

    /// Проект слота `slot` закрывается (`App::close_project`): вкладки этого
    /// проекта — запись агента в них отвечает «the project changed in the
    /// GUI». MP-1: вкладки других открытых проектов этим не помечаются;
    /// пометки прежних закрытий остаются (эпохи уникальны за сессию).
    pub(super) fn note_project_change(&mut self, slot: u32) {
        let gone: Vec<(u64, u64)> = self
            .image_epoch
            .iter()
            .filter(|(id, _)| crate::view::slot_of(**id) == Some(slot))
            .map(|(&id, &epoch)| (id, epoch))
            .collect();
        self.agent.gone_with_project.extend(gone);
    }

    /// Вкладку закрыли: агент её больше не видит; `make_function`, ждущий
    /// seed'а в её слоте, отвечает подтверждением писателя.
    pub(super) fn forget_agent_tab(&mut self, image_id: u64) {
        self.release_seed_waits(|seed_image, _, _| seed_image == image_id);
        self.agent.live_seeds.remove(&image_id);
        if self.agent.tabs.remove(&image_id).is_some() {
            let origin = vect_project::origin::HUMAN;
            let kind = vect_mcp::changes::ChangeKind::TabClose;
            self.push_change(kind, image_id, None, None, None, origin);
        }
        self.agent.reports.remove(&image_id);
        self.agent.unlock.remove(&image_id);
        self.agent.lane.forget_tab(image_id);
        self.agent.visible.remove(&image_id);
        self.agent.analysed.remove(&image_id);
    }
}

mod conflicts;
mod discovery;
mod lane;
mod lane_toasts;
mod lane_ui;
mod opens;
mod provenance;
pub(crate) mod requests;
mod view_cmds;
mod writes;

pub(crate) use lane::color_of;
pub(in crate::app) use provenance::Edit;

#[cfg(any(test, feature = "test-harness"))]
mod harness_api;

#[cfg(test)]
mod tests;
