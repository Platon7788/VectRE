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
//! Транспорт — Streamable HTTP; протокол 2026-07-28 без сессий, поэтому
//! состояние (открытые образы) — серверное и общее для всех клиентов.

#![forbid(unsafe_code)]

pub mod http;
pub mod journal;
pub mod resources;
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
    ResourceContents, ServerCapabilities, ServerConfig, UpdateTaskParams,
};
use rmcp::service::RequestContext;
use rmcp::task_manager::TaskManager;
use rmcp::{ErrorData as McpError, RoleServer, ServerHandler, tool_handler};
use tokio_util::sync::CancellationToken;

pub use http::{HttpConfig, router};
pub use tasks::{DEFAULT_TTL_MS, PROGRESS_EVERY, TASK_THRESHOLD};
pub use tools::{both, parse_hex};
pub use workspace::{
    AgentCmd, AgentJob, AgentPriority, AgentReply, AppliedPatch, GuiContext, GuiGone, GuiLink,
    GuiProject, ImageId, ImageSlot, MAX_ATTEMPTS, NoSuchImage, OpenFailure, PatchFailure,
    PatchOutcome, ReadError, Reexecuted, SlotGone, TabInfo, TabRef, TabState, Workspace,
};

/// Инструменты, которых у GUI-хоста нет (спек MG §5.6): патч изменил бы базу
/// под глазами пользователя, а GUI не умеет показать патч как патч.
pub const NOT_IN_GUI: &[&str] = &["patch", "patches"];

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
    /// Засов обходов переписи — только для тестов (фича `test-hooks`).
    #[cfg(feature = "test-hooks")]
    walk_gate: Option<Arc<test_hooks::WalkGate>>,
}

impl VectServer {
    /// Обработчик над рабочим пространством `ws`. Хост — свойство `ws`
    /// ([`Workspace::is_gui`]): у GUI-хоста в `tools/list` нет
    /// [`NOT_IN_GUI`]; остальные инструменты у обоих хостов одни и те же.
    pub fn new(ws: Arc<Workspace>) -> Self {
        let mut tool_router = Self::tool_router();
        if ws.is_gui() {
            for name in NOT_IN_GUI {
                tool_router.remove_route(name);
            }
        }
        Self {
            ws,
            tool_router,
            tasks: TaskManager::new(),
            task_ttl_ms: Some(tasks::DEFAULT_TTL_MS),
            shutdown: CancellationToken::new(),
            #[cfg(feature = "test-hooks")]
            walk_gate: None,
        }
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
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for VectServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(
            ServerCapabilities::builder().enable_tools().enable_resources().enable_tasks().build(),
        )
        .with_server_info(Implementation::new("vect-mcp", env!("CARGO_PKG_VERSION")))
        .with_instructions(
            "VectRE: статический анализ PE-образов x86/x64. Сначала `open(path)` — \
             он даёт идентификатор образа (`img1`, …) для остальных инструментов; \
             `project_open` / `project_save` держат `.vectre` с overlay имён для \
             `functions` и `decompile`; \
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
             `tasks/cancel`.",
        )
    }

    /// Перепись для клиента с `tasks` — задача ([`tasks`]); всё остальное —
    /// маршрутизатор, как сгенерировал бы `tool_handler`.
    async fn call_tool(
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
        Ok(ListResourcesResult { resources: resources::list(&self.ws), ..Default::default() })
    }

    async fn list_resource_templates(
        &self,
        _request: Option<PaginatedRequestParams>,
        _ctx: RequestContext<RoleServer>,
    ) -> Result<ListResourceTemplatesResult, McpError> {
        Ok(ListResourceTemplatesResult {
            resource_templates: resources::templates(),
            ..Default::default()
        })
    }

    async fn read_resource(
        &self,
        request: ReadResourceRequestParams,
        ctx: RequestContext<RoleServer>,
    ) -> Result<ReadResourceResponse, McpError> {
        let Some(parsed) = resources::parse(&request.uri) else {
            return Err(McpError::resource_not_found(
                format!("not a VectRE resource: {}", request.uri),
                None,
            ));
        };
        let text = self.read_resource_text(&parsed, ctx.ct).await?;
        Ok(ReadResourceResult::new(vec![ResourceContents::text(text, request.uri)]).into())
    }
}
