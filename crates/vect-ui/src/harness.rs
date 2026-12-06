//! App без окна для интеграционных тестов (фича `test-harness`, спек MG
//! §16.1): настоящие пул, слоты, писатель проекта, публикация контекста и
//! GUI-хост MCP на свободном порту — без окна, GPU, трея и `VectRE.app`.
//!
//! `App` живёт на своём потоке (`vect-ui-harness`) и крутится, как
//! свёрнутое окно (`tick_background`), паркуясь до будильника (ответ пула,
//! команда агента) или 20 мс. Тест управляет им, как пользователь: бросает
//! файл, закрывает вкладку, меняет настройки MCP; агент говорит с хостом по
//! HTTP.
//!
//! Предложение анализа (сплэш образца) харнесс принимает сам — «анализ
//! разблокирован, без автоанализа».

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use std::collections::BTreeMap;

use vect_mcp::{AgentCmd, AgentReply, TabRef};

use crate::app::App;
use crate::mcp_host::HostStatus;
use crate::settings::model::WritePolicy;

/// Вкладка глазами теста.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TabProbe {
    pub image_id: u64,
    /// Слот вкладки открыт в пуле (агент её видит).
    pub slot: bool,
    /// Список функций окончательный (discovery кончилась).
    pub ready: bool,
}

/// Окно «Строки» вкладки глазами теста (STR-UI).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StringsProbe {
    /// Окно открыто.
    pub open: bool,
    /// Строк образа загружено (`None` — ещё нет).
    pub rows: Option<usize>,
    /// Текст фильтра окна.
    pub filter: String,
}

/// Окно «Диагностики» вкладки глазами теста (LST-4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiagnosticsProbe {
    /// Окно открыто.
    pub open: bool,
    /// Сводки групп (`DiagGroup::summary`), как пришли от воркера; `None` —
    /// ещё не пришли, `Some(Err)` — воркер отказал.
    pub groups: Option<Result<Vec<String>, String>>,
}

/// Состояние GUI-хоста глазами теста.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostState {
    Off,
    Starting,
    Running(SocketAddr),
    Failed(String),
    Stopping,
}

impl From<HostStatus> for HostState {
    fn from(s: HostStatus) -> Self {
        match s {
            HostStatus::Off => Self::Off,
            HostStatus::Starting => Self::Starting,
            HostStatus::Running { addr } => Self::Running(addr),
            HostStatus::Failed(e) => Self::Failed(e),
            HostStatus::Stopping => Self::Stopping,
        }
    }
}

/// Как запустить.
#[derive(Debug, Clone)]
pub struct HarnessOptions {
    /// GUI-хост MCP включён сразу.
    pub host: bool,
    /// Порт хоста; `0` — любой свободный.
    pub port: u16,
    /// С токеном (сгенерированным) или явно без.
    pub token: bool,
    /// «Пользователь» сам соглашается на анализ каждой вкладки; `false` —
    /// вкладка ждёт решения (слота нет), пока её не разблокирует агент.
    pub accept_offers: bool,
    /// MCP-1: каталог приложения харнесса — `gui-host.json` и
    /// `mcp/credentials.json` пишутся сюда; `None` — нигде (файлы
    /// пользователя тесты не трогают никогда).
    pub app_dir: Option<PathBuf>,
    /// SCR-2: каталог артефактов харнесса — хранилища образцов вкладок без
    /// проекта (`<каталог>\samples\…`); `None` — их нет (как прежде).
    pub artifacts_dir: Option<PathBuf>,
}

impl Default for HarnessOptions {
    fn default() -> Self {
        Self {
            host: true,
            port: 0,
            token: true,
            accept_offers: true,
            app_dir: None,
            artifacts_dir: None,
        }
    }
}

/// MCP-1: вид пользователя глазами теста — то, что агент не должен двигать.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ViewProbe {
    pub tab: Option<u64>,
    /// Функция, выбранная в Функциях текущей вкладки.
    pub function: Option<u64>,
    /// Переход, который листинг текущей вкладки исполнит в своём кадре.
    pub pending_goto: Option<u64>,
    /// Выделение пользователя (строки листинга, C, граф).
    pub selection: Vec<u64>,
    /// Прокрутка листинга текущей вкладки (строка, ×1000).
    pub scroll_milli: i64,
}

type Cmd = Box<dyn FnOnce(&mut App) + Send>;

/// Запущенный App без окна (см. модуль). Уронить — выйти из App, как
/// окно (`App::shutdown`: хост, писатель, пул).
pub struct GuiHarness {
    tx: Option<mpsc::Sender<Cmd>>,
    thread: Option<thread::JoinHandle<bool>>,
    app_thread: thread::Thread,
}

/// Стек потока App — как у пула (запросы на нём не считаются, но разбор
/// ответов и отрисовки нет — запас не мешает).
const STACK: usize = 8 << 20;

impl GuiHarness {
    /// Хост включён, порт свободный, токен сгенерирован.
    pub fn start() -> Self {
        Self::start_with(HarnessOptions::default())
    }

    pub fn start_with(opts: HarnessOptions) -> Self {
        let (tx, rx) = mpsc::channel::<Cmd>();
        let (ready_tx, ready_rx) = mpsc::channel();
        let thread = thread::Builder::new()
            .name("vect-ui-harness".to_owned())
            .stack_size(STACK)
            .spawn(move || {
                let me = thread::current();
                let _ = ready_tx.send(me.clone());
                let mut settings = crate::settings::Settings::default();
                settings.mcp.gui = opts.host;
                settings.mcp.gui_port = opts.port;
                settings.mcp.gui_no_token = !opts.token;
                if let Some(dir) = &opts.artifacts_dir {
                    settings.application.artifacts_dir = dir.display().to_string();
                }
                let mut app = App::headless(settings, move || me.unpark());
                if let Some(dir) = &opts.app_dir {
                    app.announce_gui_in(
                        Some(dir.join("gui-host.json")),
                        Some(dir.join("mcp").join("credentials.json")),
                    );
                }
                app.harness_prepare();
                let accept_offers = opts.accept_offers;
                loop {
                    loop {
                        match rx.try_recv() {
                            Ok(cmd) => cmd(&mut app),
                            Err(mpsc::TryRecvError::Empty) => break,
                            Err(mpsc::TryRecvError::Disconnected) => return app.shutdown(),
                        }
                    }
                    app.harness_tick(accept_offers);
                    thread::park_timeout(Duration::from_millis(20));
                }
            })
            .expect("the harness thread");
        let app_thread = ready_rx.recv().expect("the harness thread starts");
        Self { tx: Some(tx), thread: Some(thread), app_thread }
    }

    /// `f` на потоке App; ответ — его итог.
    fn run<T: Send + 'static>(&self, f: impl FnOnce(&mut App) -> T + Send + 'static) -> T {
        let (rtx, rrx) = mpsc::channel();
        let cmd: Cmd = Box::new(move |app| {
            let _ = rtx.send(f(app));
        });
        self.tx.as_ref().expect("the harness is running").send(cmd).expect("the App thread");
        self.app_thread.unpark();
        rrx.recv().expect("the App thread answers")
    }

    /// Ждать, пока `f` не вернёт `Some`, не дольше `limit` (опрос раз в
    /// 5 мс на потоке App).
    fn wait<T: Send + 'static>(
        &self,
        limit: Duration,
        f: impl Fn(&mut App) -> Option<T> + Send + Sync + Clone + 'static,
    ) -> Option<T> {
        let deadline = Instant::now() + limit;
        loop {
            if let Some(v) = self.run(f.clone()) {
                return Some(v);
            }
            if Instant::now() >= deadline {
                return None;
            }
            thread::sleep(Duration::from_millis(5));
        }
    }

    pub fn host(&self) -> HostState {
        self.run(|app| app.harness_host()).into()
    }

    /// Simulate the operator reviewing a pending proposal and pressing Run.
    pub fn approve_emulation(&self) -> bool {
        self.run(App::harness_approve_emulation)
    }

    /// A completed local review reports whether the originating credential was revoked.
    pub fn emulation_credential_revoked(&self) -> Option<bool> {
        self.run(|app| app.harness_emulation_credential_revoked())
    }

    /// Ждать устойчивого состояния хоста (не `Starting` / `Stopping`).
    pub fn wait_host(&self, limit: Duration) -> HostState {
        self.wait(limit, |app| match app.harness_host() {
            HostStatus::Starting | HostStatus::Stopping => None,
            other => Some(HostState::from(other)),
        })
        .unwrap_or_else(|| self.host())
    }

    /// URL хоста (`http://127.0.0.1:<порт>/mcp`), если он слушает.
    pub fn url(&self) -> Option<String> {
        match self.wait_host(Duration::from_secs(30)) {
            HostState::Running(addr) => Some(format!("http://{addr}/mcp")),
            _ => None,
        }
    }

    /// Токен хоста (`None` — без токена).
    pub fn token(&self) -> Option<String> {
        self.run(|app| app.harness_token())
    }

    /// Пользователь бросил файл в окно.
    pub fn open(&self, path: &Path) {
        let path = path.to_path_buf();
        self.run(move |app| app.harness_open(path));
    }

    /// MG-7: пути второго запуска `vect-ui.exe`, принятые слушателем, —
    /// как в цикле событий (`App::open_paths`).
    pub fn forward(&self, paths: Vec<PathBuf>) {
        self.run(move |app| app.open_paths(paths));
    }

    /// Вкладка файла `path` (канонический путь или путь вкладки).
    pub fn tab(&self, path: &Path) -> Option<TabProbe> {
        let path = path.to_path_buf();
        self.run(move |app| app.harness_tab(&path))
    }

    /// Ждать вкладку `path` со слотом и готовым списком функций.
    pub fn wait_tab(&self, path: &Path, limit: Duration) -> Option<TabProbe> {
        let path: PathBuf = path.to_path_buf();
        self.wait(limit, move |app| app.harness_tab(&path).filter(|t| t.slot && t.ready))
    }

    /// MP-3: ждать вкладку `path` проекта `project` (`None` — без проекта)
    /// со слотом и готовым списком функций.
    pub fn wait_tab_in(
        &self,
        project: Option<&Path>,
        path: &Path,
        limit: Duration,
    ) -> Option<TabProbe> {
        let (project, path) = (project.map(Path::to_path_buf), path.to_path_buf());
        self.wait(limit, move |app| {
            app.harness_tab_in(project.as_deref(), &path).filter(|t| t.slot && t.ready)
        })
    }

    /// Пользователь закрыл вкладку.
    pub fn close_tab(&self, image_id: u64) {
        self.run(move |app| app.harness_close(image_id));
    }

    /// MP-1: пользователь закрыл проект `project` в хабе (другие открытые
    /// остаются).
    pub fn close_project(&self, project: &Path) {
        let project = project.to_path_buf();
        self.run(move |app| app.harness_close_project(&project));
    }

    /// MP-1: проект `project` открыт в GUI (среди открытых).
    pub fn project_open(&self, project: &Path) -> bool {
        let project = project.to_path_buf();
        self.run(move |app| app.harness_project_open(&project))
    }

    /// Пользователь открыл проект `project` и в хабе — его образ `sample`.
    pub fn open_project(&self, project: &Path, sample: u64) {
        let project = project.to_path_buf();
        self.run(move |app| app.harness_open_project(project, sample));
    }

    /// Open a sample tab without reopening its project or forcing a reload.
    pub fn open_project_sample(&self, image_id: u64) {
        self.run(move |app| app.harness_open_project_sample(image_id));
    }

    /// Ждать, пока `f` на App не станет `true` (опрос), не дольше `limit`.
    fn wait_true(
        &self,
        limit: Duration,
        f: impl Fn(&mut App) -> bool + Send + Sync + Clone + 'static,
    ) -> bool {
        self.wait(limit, move |app| f(app).then_some(())).is_some()
    }

    /// Вкладок файла `path` в полосе (путь вкладки или канонический).
    pub fn tab_count(&self, path: &Path) -> usize {
        let path = path.to_path_buf();
        self.run(move |app| app.harness_tab_count(&path))
    }

    /// Имя строки Функций вкладки по VA; `None` — строки нет.
    pub fn row_name(&self, image_id: u64, addr: u64) -> Option<String> {
        self.run(move |app| app.harness_row_name(image_id, addr))
    }

    /// Ждать строку Функций `addr` с именем `name` (или любую — `None`).
    pub fn wait_row(&self, image_id: u64, addr: u64, name: Option<&str>, limit: Duration) -> bool {
        let name = name.map(str::to_owned);
        self.wait_true(limit, move |app| {
            app.harness_row_name(image_id, addr)
                .is_some_and(|n| name.as_ref().is_none_or(|w| *w == n))
        })
    }

    /// Версия имён вкладки (растёт с каждой правкой имён).
    pub fn names_version(&self, image_id: u64) -> u64 {
        self.run(move |app| app.harness_names_version(image_id))
    }

    /// Overlay вкладки, опубликованный агенту (ключ — annotation key).
    pub fn published_overlay(&self, image_id: u64) -> Option<BTreeMap<u64, String>> {
        self.run(move |app| app.harness_published_overlay(image_id))
    }

    /// Комментарий листинга по VA.
    pub fn comment(&self, image_id: u64, addr: u64) -> Option<String> {
        self.run(move |app| app.harness_comment(image_id, addr))
    }

    /// Пользователь переименовал функцию `addr` (F2).
    pub fn user_rename(&self, image_id: u64, addr: u64, name: &str) {
        let name = name.to_owned();
        self.run(move |app| app.harness_user_rename(image_id, addr, name));
    }

    /// Кнопка «Сохранить» зелёная (`App::has_unsaved`).
    pub fn has_unsaved(&self, image_id: u64) -> bool {
        self.run(move |app| app.harness_has_unsaved(image_id))
    }

    /// Настройки → MCP: «Пауза записей агента».
    pub fn pause_agent_writes(&self, paused: bool) {
        let policy = if paused { WritePolicy::Paused } else { WritePolicy::Direct };
        self.run(move |app| app.harness_agent_writes(policy));
    }

    /// Инструменты записей агента, прошедших шлюз записей, по порядку.
    pub fn gate_log(&self) -> Vec<&'static str> {
        self.run(|app| app.harness_gate_log())
    }

    /// Ctrl+R: перечитать overlay проекта с диска (как после внешнего
    /// писателя — watcher делает то же с дребезгом 500 мс).
    pub fn reload_project(&self) {
        self.run(|app| app.harness_reload_project());
    }

    /// Вкладка `image_id`, как её адресует агент (`None` — эпохи нет).
    pub fn tab_ref(&self, image_id: u64) -> Option<TabRef> {
        self.run(move |app| app.harness_tab_ref(image_id))
    }

    /// Команда агента прямо в App (мимо HTTP и проверок стороны MCP) —
    /// например, с устаревшей вкладкой.
    pub fn inject(&self, cmd: AgentCmd) -> tokio::sync::oneshot::Receiver<AgentReply> {
        self.run(move |app| app.harness_inject(cmd))
    }

    /// Записи агента, ждущие подтверждения писателя.
    pub fn pending_writes(&self) -> usize {
        self.run(|app| app.harness_pending_writes())
    }

    /// MG-6: записи журнала вызовов MCP (канал «MCP» консоли), старые первыми.
    pub fn mcp_journal(&self) -> Vec<std::sync::Arc<vect_mcp::journal::CallRecord>> {
        self.run(|app| app.harness_mcp_journal())
    }

    /// Пользователь щёлкнул вкладку образа.
    pub fn select_tab(&self, image_id: u64) {
        self.run(move |app| app.harness_select_tab(image_id));
    }

    /// Текущая вкладка образа.
    pub fn current_tab(&self) -> Option<u64> {
        self.run(|app| app.harness_current_tab())
    }

    /// MEM-2: давление памяти вместо сторожа процесса (`None` — сторож) —
    /// для всего процесса: вид, слоты пула, переписи агента.
    pub fn set_memory_pressure(&self, p: Option<vect_perf::governor::Pressure>) {
        vect_perf::governor::override_pressure(p);
        self.run(move |app| app.set_pressure_override(p));
    }

    /// MEM-2: сколько полных снимков держит вид (LRU, текущие закреплены).
    pub fn full_snapshots(&self) -> usize {
        self.run(|app| app.harness_full_snapshots())
    }

    /// MEM-2: барьеры вытеснения слотов пула — слившиеся, не слившиеся,
    /// самое долгое ожидание `get` за барьером.
    pub fn barrier_stats(&self) -> vect_db::slot::BarrierStats {
        self.run(|app| app.harness_barrier_stats())
    }

    /// MG-5: тексты тостов на экране.
    pub fn toasts(&self) -> Vec<String> {
        self.run(|app| app.harness_toasts())
    }

    /// MG-5: `gui_focus` попросил внимания пользователя (флаг снимается, как
    /// его снимает хост окна).
    pub fn take_attention(&self) -> bool {
        self.run(|app| app.harness_take_attention())
    }

    /// MG-5: пользователь щёлкнул строку листинга текущей вкладки.
    pub fn click_listing(&self, addr: u64) {
        self.run(move |app| app.harness_click_listing(addr));
    }

    /// MG-8: пользователь щёлкнул функцию `addr` в Функциях вкладки
    /// `image_id`; `false` — такой строки нет.
    pub fn click_function(&self, image_id: u64, addr: u64) -> bool {
        self.run(move |app| app.harness_click_function(image_id, addr))
    }

    /// MG-8: ждать полный снимок функции (листинг, C, граф) после клика;
    /// `Some(false)` — снимок отказал, `None` — не пришёл за `limit`.
    pub fn wait_full_snapshot(&self, image_id: u64, addr: u64, limit: Duration) -> Option<bool> {
        self.wait(limit, move |app| app.harness_full_snapshot(image_id, addr))
    }

    /// MEM-1a: запустить автоанализ вкладки (снимки, затем прогрев сигнатур).
    pub fn start_autoanalysis(&self, image_id: u64) {
        self.run(move |app| app.harness_start_autoanalysis(image_id));
    }

    /// MEM-1a: `(снимки автоанализа идут, прогрев сигнатур идёт, (снимков
    /// сделано, всего))`.
    pub fn analysis_busy(&self, image_id: u64) -> (bool, bool, (usize, usize)) {
        self.run(move |app| app.harness_analysis_busy(image_id))
    }

    /// MEM-1a: ждать чанк листинга с адресом `addr` (запрошен, как при
    /// прокрутке); `false` — не пришёл за `limit`.
    pub fn wait_listing_chunk(&self, image_id: u64, addr: u64, limit: Duration) -> bool {
        self.wait(limit, move |app| app.harness_listing_chunk(image_id, addr).then_some(()))
            .is_some()
    }

    /// MEM-1b: ждать **полный** чанк с `addr` — собранный после фактов
    /// образа (сигнатуры, перекрёстки), а не первый показ.
    pub fn wait_full_listing_chunk(&self, image_id: u64, addr: u64, limit: Duration) -> bool {
        self.wait(limit, move |app| app.harness_full_listing_chunk(image_id, addr).then_some(()))
            .is_some()
    }

    /// MCP-1: вид пользователя (вкладка, функция, переход листинга,
    /// выделение, прокрутка).
    pub fn view_probe(&self) -> ViewProbe {
        self.run(|app| app.harness_view_probe())
    }

    /// MCP-1: предложения агентов: (агент `agent:<имя>`, вкладка, адрес).
    pub fn suggestions(&self) -> Vec<(String, u64, u64)> {
        self.run(|app| app.harness_suggestions())
    }

    /// MCP-1: пользователь следует за агентом `origin` (`agent:<имя>`) или нет.
    pub fn follow(&self, origin: &str, yes: bool) {
        let origin = origin.to_owned();
        self.run(move |app| app.harness_follow(&origin, yes));
    }

    /// MCP-1: число на бейдже агентов вкладки.
    pub fn agent_badge(&self, image_id: u64) -> usize {
        self.run(move |app| app.harness_agent_badge(image_id))
    }

    /// MCP-1: пользователь нажал «Перейти» в предложении агента.
    pub fn accept_suggestion(&self, origin: &str, image_id: u64) {
        let origin = origin.to_owned();
        self.run(move |app| app.accept_suggestion(&origin, image_id));
    }

    /// MCP-1: пользователь нажал «Отменить всё агента» (консоль, панель).
    pub fn undo_agent(&self, origin: &str) {
        let origin = origin.to_owned();
        self.run(move |app| app.undo_agent(origin, None, None));
    }

    /// MCP-1: настройка «агенты могут менять мои имена».
    pub fn set_agents_may_overwrite_human(&self, yes: bool) {
        self.run(move |app| app.harness_settings(|s| s.mcp.agents_may_overwrite_human = yes));
    }

    /// MCP-1: учёт сессий GUI-хоста.
    pub fn sessions(&self) -> vect_mcp::sessions::SessionsSnapshot {
        self.run(|app| app.agent.sessions.snapshot())
    }

    /// MCP-1: пользователь прокрутил листинг текущей вкладки к строке `line`.
    pub fn scroll_listing(&self, line: f64) {
        self.run(move |app| app.harness_scroll_listing(line));
    }

    /// MG-5: подсветка агента вкладки по возрастанию.
    pub fn agent_highlight(&self, image_id: u64) -> Vec<u64> {
        self.run(move |app| app.harness_agent_highlight(image_id))
    }

    /// MG-5: переход, который листинг вкладки исполнит в своём кадре.
    pub fn pending_goto(&self, image_id: u64) -> Option<u64> {
        self.run(move |app| app.harness_pending_goto(image_id))
    }

    /// Пользователь нажал «Строки» на панели инструментов; `false` — чип
    /// выключен (нет вкладки образца).
    pub fn click_strings(&self) -> bool {
        self.run(|app| app.open_strings_window())
    }

    /// Окно «Строки» вкладки `image_id` (`None` — у вкладки его не было).
    pub fn strings(&self, image_id: u64) -> Option<StringsProbe> {
        self.run(move |app| app.harness_strings(image_id))
    }

    /// Ждать, пока у окна строк вкладки загрузятся строки.
    pub fn wait_strings(&self, image_id: u64, limit: Duration) -> Option<StringsProbe> {
        self.wait(limit, move |app| app.harness_strings(image_id).filter(|p| p.rows.is_some()))
    }

    /// Пользователь набрал фильтр в окне строк вкладки.
    pub fn set_strings_filter(&self, image_id: u64, text: &str) {
        let text = text.to_owned();
        self.run(move |app| app.harness_strings_filter(image_id, text));
    }

    /// Пользователь нажал «Диагностики» на панели инструментов; `false` —
    /// нет вкладки образца.
    pub fn click_diagnostics(&self) -> bool {
        self.run(|app| app.open_diagnostics_window())
    }

    /// Окно «Диагностики» вкладки `image_id` (`None` — вкладки нет).
    pub fn diagnostics(&self, image_id: u64) -> Option<DiagnosticsProbe> {
        self.run(move |app| app.harness_diagnostics(image_id))
    }

    /// Ждать, пока воркер ответит группами диагностик вкладки.
    pub fn wait_diagnostics(&self, image_id: u64, limit: Duration) -> Option<DiagnosticsProbe> {
        self.wait(limit, move |app| {
            app.harness_diagnostics(image_id).filter(|p| p.groups.is_some())
        })
    }

    /// Настройки → MCP: включатель.
    pub fn set_host(&self, enabled: bool) {
        self.run(move |app| app.harness_settings(|s| s.mcp.gui = enabled));
    }

    /// Настройки → MCP: порт.
    pub fn set_port(&self, port: u16) {
        self.run(move |app| app.harness_settings(|s| s.mcp.gui_port = port));
    }

    /// Настройки → MCP: «Сгенерировать заново».
    pub fn regenerate_token(&self) {
        let token = vect_mcp::http::fresh_token();
        self.run(move |app| app.harness_settings(|s| s.mcp.gui_token = token));
    }

    /// Настройки → MCP: «Перезапустить».
    pub fn restart_host(&self) {
        self.run(|app| app.harness_restart());
    }

    /// Выйти из App, как окно, и дождаться потока; `true` — пул остановился
    /// в срок (`App::shutdown`).
    pub fn shutdown(mut self) -> bool {
        self.stop()
    }

    fn stop(&mut self) -> bool {
        self.tx = None;
        self.app_thread.unpark();
        self.thread.take().is_none_or(|t| t.join().unwrap_or(false))
    }
}

impl Drop for GuiHarness {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}
