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
pub mod resources;
pub mod tools;
pub mod workspace;

use std::sync::Arc;

use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::model::{
    Implementation, ListResourceTemplatesResult, ListResourcesResult, PaginatedRequestParams,
    ReadResourceRequestParams, ReadResourceResponse, ReadResourceResult, ResourceContents,
    ServerCapabilities, ServerInfo,
};
use rmcp::service::RequestContext;
use rmcp::{ErrorData as McpError, RoleServer, ServerHandler, tool_handler};

pub use http::{HttpConfig, router};
pub use tools::both;
pub use workspace::{
    AppliedPatch, ImageId, ImageSlot, MAX_ATTEMPTS, OpenFailure, PatchOutcome, ReadError,
    Reexecuted, Workspace,
};

/// Обработчик MCP. `Clone` — фабрика транспорта создаёт обработчик на каждый
/// запрос без сессии; всё состояние за `Arc`, и клоны делят один
/// [`Workspace`].
#[derive(Clone)]
pub struct VectServer {
    ws: Arc<Workspace>,
    tool_router: ToolRouter<Self>,
}

impl VectServer {
    pub fn new(ws: Arc<Workspace>) -> Self {
        Self { ws, tool_router: Self::tool_router() }
    }

    pub fn workspace(&self) -> &Arc<Workspace> {
        &self.ws
    }
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for VectServer {
    fn get_info(&self) -> ServerInfo {
        ServerInfo::new(ServerCapabilities::builder().enable_tools().enable_resources().build())
            .with_server_info(Implementation::new("vect-mcp", env!("CARGO_PKG_VERSION")))
            .with_instructions(
                "VectRE: статический анализ PE-образов x86/x64. Сначала `open(path)` — \
                 он даёт идентификатор образа (`img1`, …) для остальных инструментов; \
                 `images` перечисляет открытые, `close` освобождает. Каждый ответ — \
                 структура (structuredContent) и текст, совпадающий с выводом `vectre`. \
                 Адреса в аргументах — числа; ответ с isError — отказ образа с текстом \
                 `vectre`, ошибка протокола — неверный аргумент. Ресурсы \
                 `vectre://{image}/function|disasm|ssa/{addr}` дают тот же текст, что \
                 инструменты `function`, `disasm`, `ssa`.",
            )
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
