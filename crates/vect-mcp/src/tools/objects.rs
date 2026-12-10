//! `objects` (W1, rdex K2): перепись живых объектов C++ дампа по классам —
//! то, что GUI считает кнопкой переписи в окне «Кучи», а `vectre objects`
//! печатает. Вид и текст — [`vect_db::object_census`]. Перепись дорогая
//! (на больших дампах — десятки секунд) и не кэшируется: идёт в очереди
//! долгих чтений, отменяется вместе с запросом. PE — отказ, как у `heaps`.

use rmcp::handler::server::common::schema_for_type;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::CallToolResult;
use rmcp::service::RequestContext;
use rmcp::{ErrorData as McpError, RoleServer, tool, tool_router};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use vect_db::{CensusSummary, ObjectCensus, census_text, object_census};

use super::cursor::{self, scope_of};
use super::{both, invalid, page_limit, read_failed, refused};
use crate::VectServer;

/// `objects(image, cursor?, limit?)`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct ObjectsArgs {
    /// Идентификатор образа из `open` (minidump).
    pub image: String,
    /// Курсор из предыдущего ответа (`next_cursor`) по списку классов.
    #[serde(default)]
    pub cursor: Option<String>,
    /// Сколько классов вернуть за раз: по умолчанию 500, от 1 до 10 000.
    #[serde(default)]
    #[schemars(range(min = 1, max = 10_000))]
    pub limit: Option<usize>,
}

/// Ответ `objects`.
#[derive(Serialize, JsonSchema)]
pub struct ObjectsOut {
    /// `ok` или `refused:cap` (скан остановлен потолком слов).
    pub scan: &'static str,
    /// Слов, похожих на vptr.
    pub candidates: u64,
    /// Из них — без доказательства объекта.
    pub unverified: u64,
    pub objects: u64,
    /// Почему типы не доказаны полными; пусто — доказаны.
    pub types_open: Vec<&'static str>,
    /// Объектов с неизвестным временем жизни.
    pub undecided: u64,
    /// Отказы переписи: код, сколько раз, первая фраза.
    pub refusals: Vec<RefusalOut>,
    /// Классов всего; `classes` — страница по убыванию числа объектов.
    pub total: usize,
    pub classes: Vec<ClassOut>,
    pub next_cursor: Option<String>,
}

#[derive(Serialize, JsonSchema)]
pub struct RefusalOut {
    pub code: String,
    pub count: u64,
    pub first: String,
}

#[derive(Clone, Serialize, JsonSchema)]
pub struct ClassOut {
    pub vftable: u64,
    /// Модуль vftable; `null` — вне модулей.
    pub module: Option<String>,
    /// Имя по RTTI модуля; `null` — типы модуля его не назвали.
    pub class: Option<String>,
    pub objects: u64,
    /// `live`, `stale`, `embedded`, `array_element` → сколько.
    pub by_state: std::collections::BTreeMap<&'static str, u64>,
    /// `proven`, `observed`, `candidate` → сколько.
    pub by_tier: std::collections::BTreeMap<&'static str, u64>,
    /// Объектов, чей класс назван «не меньше» (`at_least`), а не точно.
    pub at_least: u64,
}

fn classes(s: &CensusSummary) -> Vec<ClassOut> {
    s.classes
        .iter()
        .map(|c| ClassOut {
            vftable: c.vftable,
            module: c.module.as_ref().map(|m| m.display()),
            class: c.class.as_ref().map(|n| n.display()),
            objects: c.objects,
            by_state: c.by_state.clone(),
            by_tier: c.by_tier.clone(),
            at_least: c.at_least,
        })
        .collect()
}

#[tool_router(router = objects_tool_router, vis = "pub(crate)")]
impl VectServer {
    #[tool(
        name = "objects",
        description = "Перепись живых объектов C++ дампа (только minidump; rdex K2): классы по убыванию числа объектов — модуль, имя по RTTI, vftable, объекты по состоянию (`live`, `stale`, …) и ступени доказательства (`proven`, `observed`, `candidate`); отказы переписи кодом, почему типы не доказаны полными. Дорого (на больших дампах — десятки секунд), не кэшируется; `cursor`/`limit` — по списку классов. Тот же вид, что `vectre objects`. PE — отказ",
        output_schema = schema_for_type::<ObjectsOut>()
    )]
    async fn objects(
        &self,
        Parameters(ObjectsArgs { image, cursor, limit }): Parameters<ObjectsArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let slot = self.slot(&image)?;
        let limit = page_limit(limit)?;
        let path = slot.path.clone();
        let got = slot
            .with_db_bulk(ctx.ct, |db, img| match object_census(db, img) {
                ObjectCensus::Done(_, summary) => Ok(summary),
                ObjectCensus::NotADump => Err(None),
                ObjectCensus::Unavailable(why) => Err(Some(why)),
            })
            .await
            .map_err(read_failed)?;
        let summary = match got {
            Ok(s) => s,
            Err(None) => {
                return Ok(refused(format!(
                    "{path} is not a minidump: objects belong to a captured process, and a PE \
                     file has none (open a .dmp)"
                )));
            }
            Err(Some(why)) => return Ok(refused(format!("{path}: {why}"))),
        };
        let all = classes(&summary);
        let scope = scope_of("objects", slot.id(), "classes");
        let (page, next_cursor) =
            cursor::page(&all, cursor.as_deref(), &scope, limit, slot.version())
                .map_err(|e| invalid(e.to_string()))?;
        let out = ObjectsOut {
            scan: summary.status,
            candidates: summary.candidates,
            unverified: summary.unverified,
            objects: summary.objects,
            types_open: summary.types_open.clone(),
            undecided: summary.undecided,
            refusals: summary
                .refusals
                .iter()
                .map(|(code, count, first)| RefusalOut {
                    code: code.clone(),
                    count: *count,
                    first: vect_image::GuestText::line(first).display(),
                })
                .collect(),
            total: all.len(),
            classes: page,
            next_cursor,
        };
        both(format!("{path}: {}", census_text(&summary)), &out)
    }
}
