//! `diagnostics` (LST-4): что сказали загрузка образа и обходы его
//! директорий, релокаций и куч — **группами** по месту и коду, с уровнем по
//! реестру rdex (`vect_db::image_diagnostic_groups`). Та же раскладка, что
//! окно «Диагностики» GUI; у обоих хостов один код, свой маршрутизатор
//! ([`VectServer::diagnostics_tool_router`]), слитый с общим в
//! `VectServer::new`.
//!
//! У дампа запрос обходит цепочки релокаций модулей и кучи (как баннер
//! вкладки GUI) — раз на образ, общий memo, отменяемо.

use std::fmt::Write as _;

use rmcp::handler::server::common::schema_for_type;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::CallToolResult;
use rmcp::service::RequestContext;
use rmcp::{ErrorData as McpError, RoleServer, tool, tool_router};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::args::ImageArgs;
use super::{both, read_failed};
use crate::VectServer;

/// Группа диагностик: одна строка на место и код.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct DiagGroupOut {
    /// `info` (послабление загрузчика, результат полон), `warn` (результат
    /// неполон и сказано чего нет), `error` (читатель отказал целиком).
    pub level: String,
    /// Код rdex (`PE1011`); `null` — строка без кода.
    pub code: Option<String>,
    /// Где: текст перед кодом (`image load`, `relocation directory of X at
    /// 0x…`); пусто — по коду без места или строка без кода.
    pub place: String,
    /// Сколько строк в группе.
    pub count: usize,
    /// О чём строки — первое имя в обратных кавычках каждой (секция,
    /// модуль), без повторов.
    pub subjects: Vec<String>,
    /// Строка о группе: `PE1011 ×10 (image load): .text, … — смысл`; у
    /// одиночной — сама строка.
    pub summary: String,
    /// Строки группы как есть.
    pub lines: Vec<String>,
}

/// Ответ `diagnostics`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct DiagnosticsOut {
    /// Всего строк.
    pub total: usize,
    pub info: usize,
    pub warn: usize,
    pub error: usize,
    /// Группы: уровень по убыванию, внутри — по первой строке в образе.
    pub groups: Vec<DiagGroupOut>,
}

impl DiagnosticsOut {
    /// Ответ по группам образа.
    #[must_use]
    pub fn of(groups: &[vect_db::DiagGroup]) -> Self {
        let c = vect_db::diagnostic_counts(groups);
        Self {
            total: c.total(),
            info: c.info,
            warn: c.warn,
            error: c.error,
            groups: groups
                .iter()
                .map(|g| DiagGroupOut {
                    level: g.level.key().to_owned(),
                    code: g.code.clone(),
                    place: g.context.clone(),
                    count: g.count(),
                    subjects: g.subjects.clone(),
                    summary: g.summary(),
                    lines: g.lines.clone(),
                })
                .collect(),
        }
    }

    /// Текст ответа: заголовок со счётом, строка на группу.
    #[must_use]
    pub fn text(&self, path: &str) -> String {
        if self.groups.is_empty() {
            return format!("{path}: no diagnostics");
        }
        let counts = vect_db::DiagCounts {
            info: self.info,
            warn: self.warn,
            error: self.error,
            groups: self.groups.len(),
        };
        let mut text = format!("{path}: diagnostics: {}", counts.text());
        for g in &self.groups {
            let _ = write!(text, "\n  [{}] {}", g.level, g.summary);
        }
        text
    }
}

#[tool_router(router = diagnostics_tool_router, vis = "pub(crate)")]
impl VectServer {
    #[tool(
        name = "diagnostics",
        description = "Диагностики образа группами по месту и коду rdex: уровень (`info` — послабление загрузчика, анализ не затронут; `warn` — чего-то нет и сказано чего; `error` — читатель отказал), код, место, число строк, имена (секции, модули), строка о группе и все строки как есть. У дампа — и обходы релокаций модулей и куч. Тот же список, что окно «Диагностики» GUI",
        output_schema = schema_for_type::<DiagnosticsOut>()
    )]
    async fn diagnostics(
        &self,
        Parameters(ImageArgs { image }): Parameters<ImageArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let slot = self.slot(&image)?;
        let path = slot.path.clone();
        let out = slot
            .with_db(ctx.ct, |db, img| {
                DiagnosticsOut::of(vect_db::image_diagnostic_groups(db, img))
            })
            .await
            .map_err(read_failed)?;
        both(out.text(&path), &out)
    }
}
