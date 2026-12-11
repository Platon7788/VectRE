//! MCP-сервер VectRE: инструменты — зеркало запросов `vect-db`, текст —
//! из `vect-print`, слово в слово как у `vectre`.
//!
//! Что здесь есть. [`Workspace`] — открытые образы (по базе на образ),
//! [`ImageSlot::with_db`] — чтение на снимке в `spawn_blocking` с повтором
//! после патча, [`VectServer`] — обработчик MCP с маршрутизатором
//! инструментов, [`router`] — HTTP (Streamable HTTP на `127.0.0.1`, токен
//! `Bearer`). Анализа здесь нет и salsa не виден: сервер знает только
//! `vect_db::{open, patch, catch_cancelled, queries}` и принтеры.
//!
//! Хостов два, код инструментов один (стадия MG): [`Workspace::new`] —
//! отдельный `vectre-mcp` со своими базами, [`Workspace::gui`] — GUI-хост:
//! вкладки, база и проект запущенного GUI за трейтом [`GuiLink`]
//! (реализация — в vect-ui). [`journal`] — запись на каждый вызов.
//!
//! Транспорт — Streamable HTTP; протокол 2026-07-28 без сессий, поэтому
//! состояние (открытые образы) — серверное и общее для всех клиентов.

#![forbid(unsafe_code)]

pub mod bridge;
pub mod caller;
pub mod catalog;
pub mod changes;
pub mod check;
pub mod credentials;
pub mod discovery;
mod emulation;
pub mod folder_watch;
pub mod help;
pub mod http;
pub mod inflight;
pub mod journal;
pub mod resources;
pub mod sessions;
mod standalone_emulation;
pub mod status;
pub mod tasks;
#[cfg(feature = "test-hooks")]
pub mod test_hooks;
#[cfg(feature = "testkit")]
pub mod testkit;
pub mod tools;
pub mod workspace;

use std::sync::Arc;

use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::handler::server::tool::ToolCallContext;
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CancelTaskParams, CreateTaskResult, GetTaskParams,
    GetTaskResult, Implementation, ListResourceTemplatesResult, ListResourcesResult,
    PaginatedRequestParams, ReadResourceRequestParams, ReadResourceResponse, ReadResourceResult,
    ResourceContents, ResourceUpdatedNotificationParam, ServerCapabilities, ServerConfig,
    SubscribeRequestParams, SubscriptionFilter, UnsubscribeRequestParams, UpdateTaskParams,
};
use rmcp::service::{RequestContext, SubscriptionContext};
use rmcp::task_manager::TaskManager;
use rmcp::{ErrorData as McpError, RoleServer, ServerHandler, tool_handler};
use tokio_util::sync::CancellationToken;

pub use emulation::EmulationProposal;
pub use http::{HttpConfig, router};
pub use standalone_emulation::serve_approved_stdio;
pub use tasks::{DEFAULT_TTL_MS, PROGRESS_EVERY, TASK_THRESHOLD};
pub use tools::{both, parse_hex};
pub use workspace::{
    AgentCmd, AgentJob, AgentPriority, AgentReply, AppliedPatch, CLOSE_TTL, CloseRequest,
    CloseState, ContextWatch, CurrentView, Delivered, Expect, GuiContext, GuiFunction, GuiGone,
    GuiLink, GuiProject, GuiSample, HighlightMode, ImageId, ImageSlot, Knowledge, KnownItem,
    MAX_ATTEMPTS, MAX_HIGHLIGHT, MESSAGE_INTERVAL, MessageLevel, NoSuchImage, OpenFailure,
    PatchFailure, PatchOutcome, ReadError, Reexecuted, SlotGone, TabAnalysis, TabGone, TabInfo,
    TabRef, TabState, Workspace, context_moved,
};

/// `instructions` отдельного `vectre-mcp` (ответ `initialize`).
pub const INSTRUCTIONS: &str = "VectRE (отдельный сервер `vectre-mcp`, без GUI: вкладок \
     пользователя ты не видишь; `server_info` — какой хост перед тобой и запущен ли GUI): \
     статический анализ PE-образов x86/x64. Сначала `open(path)` — \
     он даёт идентификатор образа (имя файла, `Engine.dll`; путь тоже \
     годится) для остальных инструментов; \
     `project_open` / `project_save` держат `.vectre` с overlay имён для \
     `functions` и `decompile` (`rename`, `set_comment`, `make_function` пишут \
     в него с твоим именем агента; имя или комментарий человека не \
     перезаписываются — isError `human_owned`; `expect` — что ты видел; \
     `undo_origin` откатывает твои правки); \
     `changes(since)` — кто что изменил после твоего прошлого вопроса; \
     `images` перечисляет открытые, `close` освобождает. Каждый ответ — \
     структура (structuredContent) и текст, совпадающий с выводом `vectre`; \
     у `vir`, `ssa`, `structure`, `decompile`, `deobf` тот же текст — ещё и \
     в поле `text` структуры. \
     Адреса в аргументах — числа; ответ с isError — отказ образа с текстом \
     `vectre`, ошибка протокола — неверный аргумент. Ресурсы \
     `vectre://{image}/function|disasm|ssa/{addr}` дают тот же текст, что \
     инструменты `function`, `disasm`, `ssa`. `patch` пишет байты в базу \
     сервера (файл не меняется), `patches` показывает журнал. Клиенту с \
     расширением tasks переписи `ssa_census` и `census` (на больших образах) \
     отвечают задачей: ход — в statusMessage `tasks/get`, отмена — \
     `tasks/cancel`.";

/// `instructions` GUI-хоста (MCP внутри VectRE GUI, MG-5): тот же анализ,
/// но образы — вкладки пользователя, проект — его, и есть инструменты вида.
pub const GUI_INSTRUCTIONS: &str = "VectRE GUI (хост `vectre-gui` внутри запущенного окна \
     VectRE — ты видишь вкладки пользователя): статический анализ PE-образов \
     x86/x64 рядом с пользователем. Образы — вкладки GUI: \
     `images` перечисляет открытые вкладки (идентификатор — имя файла, \
     `Engine.dll`; путь тоже годится), `open(path)` открывает файл новой вкладкой или \
     отдаёт уже открытую, `close` только забывает идентификатор (вкладка \
     остаётся у пользователя). Анализ — тот, что GUI уже посчитал: \
     `functions`, `decompile` и остальные отвечают без повторного поиска \
     функций, тем же текстом, что `vectre`. Проект `.vectre` — проект GUI: \
     `rename`, `set_comment`, `make_function` пишут в него через GUI (видно \
     пользователю сразу, на месте, с твоим именем; имя или комментарий \
     человека не перезаписываются — isError `human_owned`; на паузе записей \
     агента — ответ с isError), \
     `project_open` / `project_save` — только путь проекта, открытого в GUI, \
     `project_close` — отказ; `patch` и `patches` здесь нет (только в \
     отдельном `vectre-mcp`). Где пользователь — `gui_context` (текущая \
     вкладка, функция, курсор, выделение); ждать его перехода — \
     `gui_context(since=view_version)` в цикле (длинный опрос до 30 с). \
     Вид пользователя ты не двигаешь: `gui_goto` — предложение (метка у \
     строки, бейдж вкладки, «Перейти»), вид переходит, только если \
     пользователь следует за тобой; `changes(since)` — кто что изменил. \
     Показать пользователю место — `gui_goto` (адрес в листинге), \
     `gui_highlight` (отметки у строк листинга), `gui_focus` (вкладка и \
     мигание окна), `gui_message` (короткое уведомление, не чаще раза в \
     секунду). Адреса в аргументах — числа; ответ с isError — отказ \
     (адрес вне образа, пауза, предел частоты), ошибка протокола — неверный \
     аргумент или закрытая вкладка (`no such image: … (closed in the GUI)`).";

/// Инструменты только GUI-хоста (MG-5, спек MG §8, [`tools::gui`]; MCP-2 —
/// `gui_open`, `close_request`, `close_status`, `analysis_control`): у
/// отдельного `vectre-mcp` их нет в `tools/list`.
pub const GUI_ONLY: &[&str] = &[
    "gui_context",
    "gui_goto",
    "gui_highlight",
    "gui_focus",
    "gui_message",
    "gui_open",
    "close_request",
    "close_status",
    "analysis_control",
    "emulate_request",
    "emulate_status",
];

/// Инструменты, которых у GUI-хоста нет (спек MG §5.6): патч изменил бы базу
/// под глазами пользователя, а GUI не умеет показать патч как патч.
pub const NOT_IN_GUI: &[&str] = &["patch", "patches"];

/// Как хост слушает и чем открыта дверь — то, что `server_info` говорит
/// агенту о транспорте (MCP-1).
#[derive(Debug, Clone)]
pub struct HostInfo {
    /// `http` или `stdio`.
    pub transport: &'static str,
    /// Адрес прослушивания (HTTP).
    pub listen: Option<std::net::SocketAddr>,
    /// `token`, `keys`, `token+keys`, `no-token`, `stdio`.
    pub door: &'static str,
    /// Файл обнаружения GUI ([`discovery`]) — отдельный сервер говорит по
    /// нему, запущен ли GUI.
    pub discovery: Option<std::path::PathBuf>,
    /// Учёт сессий HTTP (тот же, что в [`HttpConfig::sessions`]).
    pub sessions: Option<Arc<sessions::SessionBook>>,
    /// Предел живых сессий.
    pub sessions_max: usize,
}

impl Default for HostInfo {
    fn default() -> Self {
        Self {
            transport: "http",
            listen: None,
            door: "no-token",
            discovery: discovery::default_path(),
            sessions: None,
            sessions_max: sessions::MAX_SESSIONS,
        }
    }
}

/// Обработчик MCP. `Clone` — фабрика транспорта создаёт обработчик на каждый
/// запрос без сессии; всё состояние за `Arc`, и клоны делят один
/// [`Workspace`] и один [`TaskManager`] (задачи переживают запрос, который
/// их создал, — иначе `tasks/get` следующего запроса их бы не нашёл).
#[derive(Clone)]
pub struct VectServer {
    ws: Arc<Workspace>,
    tool_router: ToolRouter<Self>,
    tasks: TaskManager,
    /// TTL задач (`tasks::DEFAULT_TTL_MS`, если не менять): истёк — задача
    /// `failed`, её будущее уронено, обход остановлен.
    task_ttl_ms: Option<u64>,
    /// Остановка сервера (Ctrl-C в `main`): переписи обычных инструментов
    /// смотрят на него между функциями. В rmcp 3.3 остановка транспорта и так
    /// гасит токен запроса (через `disconnect_guard`), так что это второй ремень,
    /// который не зависит от внутренностей SDK. По умолчанию — токен, который
    /// никто не гасит.
    shutdown: CancellationToken,
    /// Журнал вызовов ([`journal`]); `None` — не журналировать.
    journal: Option<Arc<journal::Journal>>,
    /// MCP-1: имя агента по умолчанию — `--name` моста/stdio, когда запрос
    /// сам не назвался ([`caller::Caller::of`]).
    default_name: Option<Arc<str>>,
    /// MCP-1: вызовы в полёте — пределы на агента и всего.
    inflight: Arc<inflight::InFlight>,
    /// MCP-1: как хост слушает и чем открыта дверь — для `server_info`.
    host: Arc<HostInfo>,
    emulation: Arc<std::sync::Mutex<emulation::Proposals>>,
    /// Засов обходов переписи — только для тестов (фича `test-hooks`).
    #[cfg(feature = "test-hooks")]
    walk_gate: Option<Arc<test_hooks::WalkGate>>,
}

impl VectServer {
    /// Обработчик над рабочим пространством `ws`. Хост — свойство `ws`
    /// ([`Workspace::is_gui`]): у GUI-хоста в `tools/list` нет
    /// [`NOT_IN_GUI`] и есть инструменты вида `gui_*` ([`tools::gui`],
    /// MG-5); остальные инструменты у обоих хостов одни и те же (и
    /// `heaps` и `diagnostics` — свои маршрутизаторы, [`tools::heaps`],
    /// [`tools::diagnostics`], у обоих).
    pub fn new(ws: Arc<Workspace>) -> Self {
        let mut tool_router = Self::tool_router();
        tool_router.merge(Self::images_tool_router());
        tool_router.merge(Self::image_tool_router());
        tool_router.merge(Self::decomp_tool_router());
        tool_router.merge(Self::patches_tool_router());
        tool_router.merge(Self::server_info_tool_router());
        tool_router.merge(Self::changes_tool_router());
        tool_router.merge(Self::writes_tool_router());
        tool_router.merge(Self::heaps_tool_router());
        tool_router.merge(Self::data_map_tool_router());
        tool_router.merge(Self::diagnostics_tool_router());
        tool_router.merge(Self::triage_tool_router());
        tool_router.merge(Self::threads_tool_router());
        tool_router.merge(Self::objects_tool_router());
        tool_router.merge(Self::receivers_tool_router());
        tool_router.merge(Self::samples_tool_router());
        tool_router.merge(Self::knowledge_tool_router());
        tool_router.merge(Self::analysis_tool_router());
        tool_router.merge(Self::dump_tool_router());
        tool_router.merge(Self::strings_tool_router());
        tool_router.merge(Self::classes_tool_router());
        tool_router.merge(Self::emulate_tool_router());
        if ws.is_gui() {
            for name in NOT_IN_GUI {
                tool_router.remove_route(name);
            }
            tool_router.merge(Self::gui_tool_router());
            tool_router.merge(Self::gui_requests_tool_router());
            tool_router.merge(Self::gui_emulation_tool_router());
        }
        // MCP-2: конверт `status` — в схеме ответа каждого инструмента.
        for route in tool_router.map.values_mut() {
            if let Some(out) = route.attr.output_schema.as_mut() {
                status::inject_schema(Arc::make_mut(out));
            }
        }
        Self {
            ws,
            tool_router,
            emulation: Arc::default(),
            tasks: TaskManager::new(),
            task_ttl_ms: Some(tasks::DEFAULT_TTL_MS),
            shutdown: CancellationToken::new(),
            journal: None,
            default_name: None,
            inflight: Arc::default(),
            host: Arc::default(),
            #[cfg(feature = "test-hooks")]
            walk_gate: None,
        }
    }

    /// Журналировать каждый вызов инструмента, чтение ресурса и завершённую
    /// задачу в `sink` ([`journal::CallSink`]): `vectre-mcp` —
    /// [`journal::TracingSink`], GUI-хост — канал «MCP» консоли.
    pub fn with_journal(mut self, sink: Arc<dyn journal::CallSink>) -> Self {
        self.journal = Some(journal::Journal::new(sink));
        self
    }

    /// Начать запись журнала вызова `name` (если журнал есть); порядок
    /// полей сводки — свойства входной схемы инструмента.
    pub(crate) fn journal_begin(
        &self,
        kind: journal::CallKind,
        name: &str,
        args: Option<&serde_json::Map<String, serde_json::Value>>,
    ) -> Option<journal::Pending> {
        let journal = self.journal.as_ref()?;
        let schema = self.tool_router.get(name).map(|t| Arc::clone(&t.input_schema));
        let order: Vec<&str> = schema
            .as_deref()
            .and_then(|s| s.get("properties"))
            .and_then(serde_json::Value::as_object)
            .map(|p| p.keys().map(String::as_str).collect())
            .unwrap_or_default();
        // The capability ticket and proposed guest inputs never enter logs,
        // even in the optional full-arguments mode.
        let args = if emulation::is_tool(name) { None } else { args };
        Some(journal.begin(kind, name, args, &order))
    }

    /// Перепись для клиента с `tasks` — задача ([`tasks`]); всё остальное —
    /// маршрутизатор, как сгенерировал бы `tool_handler`.
    async fn dispatch_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        // SEP-2663: задачу можно вернуть только клиенту, объявившему
        // расширение.
        if context.client_capabilities().is_some_and(|c| c.supports_tasks())
            && let Some(task) = self.task_for(&request, &context).await?
        {
            return Ok(CallToolResponse::Task(CreateTaskResult::new(task)));
        }
        let tcc = ToolCallContext::new(self, request, context);
        self.tool_router.call(tcc).await
    }

    /// Токен остановки сервера: погашен — идущие переписи обычных
    /// инструментов останавливаются на ближайшей функции. HTTP-слой
    /// ([`router`]) берёт от него дочерний токен для транспорта SDK.
    pub fn with_shutdown_token(mut self, token: CancellationToken) -> Self {
        self.shutdown = token;
        self
    }

    /// Токен остановки — тот, что дал [`Self::with_shutdown_token`].
    pub fn shutdown_token(&self) -> &CancellationToken {
        &self.shutdown
    }

    /// Уронить все задачи (`TaskManager::shutdown`): их обходы
    /// останавливаются через стража на токене вычисления.
    pub fn shutdown_tasks(&self) {
        self.tasks.shutdown();
    }

    /// Задать TTL задач; `None` — хранить без предела.
    pub fn with_task_ttl_ms(mut self, ttl_ms: impl Into<Option<u64>>) -> Self {
        self.task_ttl_ms = ttl_ms.into();
        self
    }

    /// Поставить засов в обходы переписи (задачи и обычные инструменты):
    /// тест держит обход посреди работы, пока не отпустит
    /// ([`test_hooks::WalkGate`]). Только фича `test-hooks`.
    #[cfg(feature = "test-hooks")]
    pub fn with_walk_gate(mut self, gate: Arc<test_hooks::WalkGate>) -> Self {
        self.walk_gate = Some(gate);
        self
    }

    pub fn workspace(&self) -> &Arc<Workspace> {
        &self.ws
    }

    /// Как хост слушает и чем открыта дверь (`server_info`).
    pub fn with_host_info(mut self, host: HostInfo) -> Self {
        self.host = Arc::new(host);
        self
    }

    /// Имя агента, когда запрос сам не назвался (`vectre-mcp --stdio --name`).
    pub fn with_default_name(mut self, name: Option<&str>) -> Self {
        self.default_name = name.and_then(caller::clean_name).map(Arc::from);
        self
    }

    /// Пределы вызовов в полёте (тесты; по умолчанию — [`inflight::PER_ORIGIN`],
    /// [`inflight::TOTAL`]).
    pub fn with_in_flight(mut self, per_origin: usize, total: usize) -> Self {
        self.inflight = Arc::new(inflight::InFlight::new(per_origin, total));
        self
    }

    /// Счёт вызовов в полёте.
    pub fn in_flight(&self) -> &Arc<inflight::InFlight> {
        &self.inflight
    }
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for VectServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(
            ServerCapabilities::builder()
                .enable_tools()
                // MCP-2 (MCP-01): мост `--stdio` говорит `tools/list_changed`,
                // когда сменился хост за ним.
                .enable_tool_list_changed()
                .enable_resources()
                .enable_resources_subscribe()
                .enable_tasks()
                .build(),
        )
        .with_server_info(Implementation::new("vect-mcp", env!("CARGO_PKG_VERSION")))
        .with_instructions(if self.ws.is_gui() { GUI_INSTRUCTIONS } else { INSTRUCTIONS })
    }

    /// Вызов инструмента (`dispatch_tool`) и его запись в журнал:
    /// одна точка на все инструменты, запись при любом исходе (задача —
    /// по своём завершении).
    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        // MCP-1: кто зовёт — для записей, журнала и пределов.
        let who = caller::Caller::of_request(&context, self.default_name.as_deref());
        let mut pending =
            self.journal_begin(journal::CallKind::Tool, &request.name, request.arguments.as_ref());
        if let Some(p) = pending.as_mut() {
            p.set_origin(&who.label);
        }
        let ct = context.ct.clone();
        let flight = match self.inflight.enter(&who.label) {
            Ok(f) => f,
            Err(text) => {
                let mut refusal = tools::refused(text);
                status::stamp(&request.name, &mut refusal);
                let out = Ok(CallToolResponse::Complete(refusal));
                if let Some(pending) = pending {
                    pending.finish_response(&out, false);
                }
                return out;
            }
        };
        // MEM-1b: чтения вызова назовут инструмент сторожу памяти.
        let tool = request.name.to_string();
        let tool_name = tool.clone();
        let call = workspace::with_tool(tool, self.dispatch_tool(request, context));
        let (mut out, measured) = journal::measure_call(caller::with_caller(who, call)).await;
        // MCP-2: конверт состояния у каждого ответа и каждой ошибки.
        match &mut out {
            Ok(CallToolResponse::Complete(result)) => status::stamp(&tool_name, result),
            Err(e) => status::stamp_error(e),
            Ok(_) => {}
        }
        drop(flight);
        if let Some(mut pending) = pending {
            pending.add_measured(measured);
            pending.finish_response(&out, ct.is_cancelled());
        }
        out
    }

    /// MCP-1 (2026-07-28): подписка `subscriptions/listen` — только на
    /// ресурс кольца изменений.
    fn accepted_subscription_filter(
        &self,
        requested: &SubscriptionFilter,
    ) -> Option<SubscriptionFilter> {
        let wants =
            requested.resource_subscriptions.as_ref()?.iter().any(|u| u == changes::CHANGES_URI);
        wants.then(|| {
            SubscriptionFilter::builder().resource_subscription(changes::CHANGES_URI).build()
        })
    }

    /// Каждое новое событие кольца — `resources/updated` без данных
    /// (несколько подряд сливаются в одно), до отмены подписки или
    /// остановки сервера.
    async fn listen(&self, context: SubscriptionContext) -> Result<(), McpError> {
        let mut rx = self.ws.changes().subscribe();
        loop {
            tokio::select! {
                () = context.cancelled() => return Ok(()),
                () = self.shutdown.cancelled() => return Ok(()),
                changed = rx.changed() => {
                    if changed.is_err()
                        || context.sink().notify_resource_updated(changes::CHANGES_URI).await.is_err()
                    {
                        return Ok(());
                    }
                }
            }
        }
    }

    /// Старые протоколы: `resources/subscribe` на кольцо изменений —
    /// уведомления идут, пока жива сессия (отписка — её конец).
    #[allow(deprecated)]
    async fn subscribe(
        &self,
        request: SubscribeRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<(), McpError> {
        if request.uri != changes::CHANGES_URI {
            return Err(McpError::resource_not_found(
                format!("only {} can be subscribed to", changes::CHANGES_URI),
                None,
            ));
        }
        let peer = context.peer.clone();
        let mut rx = self.ws.changes().subscribe();
        let stop = self.shutdown.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    () = stop.cancelled() => return,
                    changed = rx.changed() => {
                        let param = ResourceUpdatedNotificationParam::new(changes::CHANGES_URI);
                        if changed.is_err() || peer.notify_resource_updated(param).await.is_err() {
                            return;
                        }
                    }
                }
            }
        });
        Ok(())
    }

    #[allow(deprecated)]
    async fn unsubscribe(
        &self,
        _request: UnsubscribeRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<(), McpError> {
        Ok(())
    }

    async fn get_task(
        &self,
        request: GetTaskParams,
        _ctx: RequestContext<RoleServer>,
    ) -> Result<GetTaskResult, McpError> {
        Ok(GetTaskResult::new(self.tasks.get_task(&request.task_id)?))
    }

    async fn update_task(
        &self,
        request: UpdateTaskParams,
        _ctx: RequestContext<RoleServer>,
    ) -> Result<(), McpError> {
        self.tasks.update_task(&request.task_id, request.input_responses)
    }

    async fn cancel_task(
        &self,
        request: CancelTaskParams,
        _ctx: RequestContext<RoleServer>,
    ) -> Result<(), McpError> {
        self.tasks.cancel_task(&request.task_id)
    }

    async fn list_resources(
        &self,
        _request: Option<PaginatedRequestParams>,
        _ctx: RequestContext<RoleServer>,
    ) -> Result<ListResourcesResult, McpError> {
        let mut list = resources::list(&self.ws);
        list.push(resources::changes_resource());
        Ok(ListResourcesResult { resources: list, ..Default::default() })
    }

    async fn list_resource_templates(
        &self,
        _request: Option<PaginatedRequestParams>,
        _ctx: RequestContext<RoleServer>,
    ) -> Result<ListResourceTemplatesResult, McpError> {
        let mut resource_templates = resources::templates();
        // MCP-2: справка по инструменту — полный текст, аргументы, поля.
        resource_templates.push(help::template());
        Ok(ListResourceTemplatesResult { resource_templates, ..Default::default() })
    }

    async fn read_resource(
        &self,
        request: ReadResourceRequestParams,
        ctx: RequestContext<RoleServer>,
    ) -> Result<ReadResourceResponse, McpError> {
        // MCP-2: справка по инструменту.
        if let Some(tool) = request.uri.strip_prefix(help::PREFIX) {
            let Some(text) = help::text(&self.tool_router, tool) else {
                return Err(McpError::resource_not_found(
                    format!("no tool {tool:?} for help (see tools/list)"),
                    None,
                ));
            };
            return Ok(
                ReadResourceResult::new(vec![ResourceContents::text(text, request.uri)]).into()
            );
        }
        // MCP-1: кольцо изменений — последние события текстом `changes`.
        if request.uri == changes::CHANGES_URI {
            let since =
                self.ws.changes().last_seq().saturating_sub(tools::changes::DEFAULT_LIMIT as u64);
            let text = self.changes_out(since, tools::changes::DEFAULT_LIMIT).text;
            return Ok(
                ReadResourceResult::new(vec![ResourceContents::text(text, request.uri)]).into()
            );
        }
        let parsed = resources::parse(&request.uri);
        let pending = self.journal.as_ref().map(|j| {
            let (name, args) = resources::journal_entry(&request.uri, parsed.as_ref());
            j.begin(journal::CallKind::Resource, &name, Some(&args), &[])
        });
        let ct = ctx.ct.clone();
        let read = async {
            let Some(parsed) = parsed else {
                return Err(McpError::resource_not_found(
                    format!("not a VectRE resource: {}", request.uri),
                    None,
                ));
            };
            self.read_resource_text(&parsed, ctx.ct).await
        };
        let (text, queued) = journal::measure_queued(read).await;
        if let Some(mut pending) = pending {
            pending.add_queued(queued);
            pending.finish_resource(&text, ct.is_cancelled());
        }
        Ok(ReadResourceResult::new(vec![ResourceContents::text(text?, request.uri)]).into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// [`GUI_ONLY`] — ровно маршрутизаторы GUI-хоста (`gui_*` и MCP-2), и
    /// ни один из них не общий: отдельный хост их не видит, GUI-хост видит
    /// все.
    #[test]
    fn gui_only_is_the_gui_router_and_nothing_shared() {
        let mut router = VectServer::gui_tool_router();
        router.merge(VectServer::gui_requests_tool_router());
        router.merge(VectServer::gui_emulation_tool_router());
        let gui: Vec<String> = router.list_all().iter().map(|t| t.name.to_string()).collect();
        let mut want: Vec<String> = GUI_ONLY.iter().map(|s| (*s).to_owned()).collect();
        let mut got = gui.clone();
        want.sort();
        got.sort();
        assert_eq!(got, want);
        let shared = VectServer::tool_router();
        for name in GUI_ONLY {
            assert!(!shared.has_route(name), "{name} is a shared tool");
            // Вид или вкладку меняют все, кроме чтений и открытия вкладки.
            let reads = ["gui_context", "close_status", "gui_open", "emulate_status"];
            assert_eq!(journal::is_write(name), !reads.contains(name), "{name}");
        }
    }
}
