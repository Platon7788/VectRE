//! Инструменты — зеркало запросов `vect-db`. Каждый отвечает двумя блоками:
//! структурой (`structured_content`, схема из `schemars`) и текстом; у
//! инструментов с подкомандой `vectre` текст — её stdout дословно, из
//! `vect-print`.
//!
//! Анализа здесь нет: инструмент достаёт слот, берёт снимок через
//! [`ImageSlot::with_db`], зовёт запрос и принтер. Ошибка ядра —
//! `invalid_params` с её текстом; ошибка сервера (поток упал, запрос
//! отменён) — `internal_error`.

pub mod args;

use std::path::Path;

use rmcp::handler::server::common::schema_for_type;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{CallToolResult, ContentBlock};
use rmcp::service::RequestContext;
use rmcp::{ErrorData as McpError, RoleServer, tool, tool_router};
use serde::Serialize;

use crate::VectServer;
use crate::workspace::{ImageId, ImageSlot, ReadError};
use args::{
    Closed, FunctionItem, FunctionsArgs, FunctionsOut, ImageArgs, ImageInfo, ImagesOut, OpenArgs,
    Opened, SectionOut,
};

/// Ответ инструмента из текста и структуры: `structured_content` — `value`,
/// `content` — один текстовый блок `text` (а не JSON-строка, которую кладёт
/// `CallToolResult::structured`).
pub fn both<T: Serialize>(text: impl Into<String>, value: &T) -> Result<CallToolResult, McpError> {
    let value = serde_json::to_value(value)
        .map_err(|e| McpError::internal_error(format!("serialising the result: {e}"), None))?;
    let mut result = CallToolResult::structured(value);
    result.content = vec![ContentBlock::text(text)];
    Ok(result)
}

/// Ошибка ядра или аргумента — `invalid_params` с её текстом.
pub fn invalid(e: impl std::fmt::Display) -> McpError {
    McpError::invalid_params(e.to_string(), None)
}

/// Ошибка чтения снимка — не вина клиента.
pub fn read_failed(e: ReadError) -> McpError {
    McpError::internal_error(e.to_string(), None)
}

impl VectServer {
    /// Слот по идентификатору из аргументов; нет такого — `invalid_params`.
    pub fn slot(&self, image: &str) -> Result<std::sync::Arc<ImageSlot>, McpError> {
        self.ws
            .get(&ImageId(image.to_owned()))
            .ok_or_else(|| invalid(format!("no such image: {image}")))
    }
}

#[tool_router(vis = "pub(crate)")]
impl VectServer {
    #[tool(
        name = "open",
        description = "Открыть PE-образ; возвращает идентификатор образа для остальных инструментов",
        output_schema = schema_for_type::<Opened>()
    )]
    async fn open(
        &self,
        Parameters(OpenArgs { path }): Parameters<OpenArgs>,
    ) -> Result<CallToolResult, McpError> {
        // Чтение файла и разбор — в блокирующем потоке: исполнитель tokio не
        // ждёт диска.
        let (id, slot) = {
            let ws = self.ws.clone();
            let path = path.clone();
            tokio::task::spawn_blocking(move || ws.open(Path::new(&path)))
                .await
                .map_err(|e| McpError::internal_error(e.to_string(), None))?
                .map_err(invalid)?
        };
        let image = slot.image();
        let out = Opened {
            image: id.0.clone(),
            path,
            bits: image.bits(),
            base: image.base(),
            entry: image.entry_point(),
            sections: image
                .sections()
                .iter()
                .map(|s| SectionOut {
                    name: s.name.clone(),
                    start: s.start,
                    end: s.end,
                    executable: s.executable,
                })
                .collect(),
        };
        let entry = match out.entry {
            Some(e) => format!("entry {e:#x}"),
            None => "no entry point".to_owned(),
        };
        both(
            format!(
                "{id}: {}: {}-bit, base {:#x}, {entry}, {} sections",
                out.path,
                out.bits,
                out.base,
                out.sections.len()
            ),
            &out,
        )
    }

    #[tool(
        name = "close",
        description = "Закрыть образ; его идентификатор больше не действует",
        output_schema = schema_for_type::<Closed>()
    )]
    async fn close(
        &self,
        Parameters(ImageArgs { image }): Parameters<ImageArgs>,
    ) -> Result<CallToolResult, McpError> {
        if !self.ws.close(&ImageId(image.clone())) {
            return Err(invalid(format!("no such image: {image}")));
        }
        both(format!("closed {image}"), &Closed::default())
    }

    #[tool(
        name = "images",
        description = "Открытые образы: идентификатор, путь, разрядность, число патчей",
        output_schema = schema_for_type::<ImagesOut>()
    )]
    async fn images(&self) -> Result<CallToolResult, McpError> {
        let images: Vec<ImageInfo> = self
            .ws
            .list()
            .into_iter()
            .map(|(id, slot)| ImageInfo {
                image: id.0,
                path: slot.path.clone(),
                bits: slot.bits(),
                patches: slot.patch_count(),
            })
            .collect();
        let text = if images.is_empty() {
            "no images open\n".to_owned()
        } else {
            images
                .iter()
                .map(|i| {
                    format!("{}: {}: {}-bit, {} patches\n", i.image, i.path, i.bits, i.patches)
                })
                .collect()
        };
        both(text, &ImagesOut { images })
    }

    #[tool(
        name = "functions",
        description = "Найденные функции образа: адреса входов; текст — как `vectre functions`",
        output_schema = schema_for_type::<FunctionsOut>()
    )]
    async fn functions(
        &self,
        Parameters(FunctionsArgs { image, cursor: _, limit: _ }): Parameters<FunctionsArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let slot = self.slot(&image)?;
        let path = slot.path.clone();
        let (text, found) = slot
            .with_db(ctx.ct, move |db, img| {
                let found = vect_db::queries::functions(db, img).clone();
                let image = img.parsed(db);
                (vect_print::functions(&path, image.bits(), image.base(), &found), found)
            })
            .await
            .map_err(read_failed)?;
        let out = FunctionsOut {
            total: found.len(),
            items: found.into_iter().map(|addr| FunctionItem { addr }).collect(),
        };
        both(text, &out)
    }
}
