//! `data_map` (F21, rdex K3, FACTS 21): карта данных модуля — каждый
//! элемент секций данных с видом, типом, именем, ступенью и доказательством
//! rdex. У обоих хостов один код, свой маршрутизатор
//! (`VectServer::data_map_tool_router`), слитый с общим в `VectServer::new`.
//!
//! Ответ — проекция `vect_db::module_data_types`: раз на модуль, общий memo с
//! листингом вкладки GUI, отменяемый. PE — сам образ (дверь по файлу);
//! дамп — модуль, которому принадлежит `module` (дверь модуля дампа rdex или
//! по памяти). Карта, у которой rdex достиг потолка или источник отказал, —
//! `done: false` (конверт `partial`), строки диагностики с кодом — как есть.

use std::fmt::Write as _;

use rmcp::handler::server::common::schema_for_type;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::CallToolResult;
use rmcp::service::RequestContext;
use rmcp::{ErrorData as McpError, RoleServer, tool, tool_router};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::cursor::{self, scope_of};
use super::{both, invalid, page_limit, read_failed, refused};
use crate::VectServer;

/// `data_map(image, module?, addr?, kind?, cursor?, limit?)`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct DataMapArgs {
    /// Идентификатор образа из `open`.
    pub image: String,
    /// Адрес внутри модуля, чья карта нужна (у дампа — любой адрес модуля);
    /// по умолчанию — база образа (у PE — он сам, у дампа — главный модуль).
    #[serde(default)]
    pub module: Option<u64>,
    /// Адрес: элементы, в которые он попадает (снаружи внутрь) — `at`.
    /// Без `module` модуль берётся по нему.
    #[serde(default)]
    pub addr: Option<u64>,
    /// Только элементы этого вида rdex (`global`, `structure`, `string`,
    /// `vtable`, `rtti`, `pointer-table`, `crt-table`, `import-slot`,
    /// `pointer`, `unknown`).
    #[serde(default)]
    pub kind: Option<String>,
    /// Курсор из предыдущего ответа (`next_cursor`) того же модуля и вида.
    #[serde(default)]
    pub cursor: Option<String>,
    /// Сколько элементов вернуть за раз: по умолчанию 500, от 1 до 10 000.
    #[serde(default)]
    #[schemars(range(min = 1, max = 10_000))]
    pub limit: Option<usize>,
}

/// Элемент карты.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct DataItemOut {
    pub start: u64,
    /// Конец (исключая).
    pub end: u64,
    /// Глубина в дереве rdex: 0 — верхний уровень.
    pub depth: u8,
    /// Вид rdex.
    pub kind: String,
    /// Тип в написании C, если он есть у вида.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ty: Option<String>,
    /// Имя из артефакта (экспорт, импорт, RTTI, структура карты функций).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Имя по соглашению MSVC CRT для заголовочного элемента без имени из
    /// артефакта (`__security_cookie`, `_tls_used`) — VectRE, не rdex.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conventional: Option<String>,
    /// `proven`, `inferred`, `candidate`, `observed (…)`.
    pub tier: String,
    /// Первые доказательства текстом rdex и `(+N more)`.
    pub proof: String,
    /// Конец сказан источником (`false` — «не меньше»).
    pub stated: bool,
    /// Откуда значение: `file`, `zero-fill`, `dump=file`, `dump≠file`,
    /// `not-captured`, `memory`.
    pub value: String,
    /// Текущее значение ширины указателя у дампа.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub word: Option<u64>,
    /// Спорных заявок на элементе (`PE0257`).
    pub contested: u32,
}

/// Ответ `data_map`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct DataMapOut {
    /// База модуля.
    pub module: u64,
    /// Дверь rdex: `file`, `dump-module`, `memory`.
    pub door: String,
    /// Карта полна (`false` — потолок rdex или отказ источника: `status`).
    pub done: bool,
    /// `complete` или `partial: …`.
    pub map_status: String,
    /// Элементов в карте (все уровни).
    pub items_total: usize,
    /// Таблиц CRT найдено и не найдено, обёрток CRT, регистраций `atexit`.
    pub crt_found: usize,
    pub crt_not_found: usize,
    pub crt_wrappers: usize,
    pub atexit: usize,
    /// Строки диагностики карты, код первым (`data map: PE0247: …`).
    pub diagnostics: Vec<String>,
    /// Элементы, в которые попадает `addr`, снаружи внутрь.
    pub at: Vec<DataItemOut>,
    /// Страница элементов (вида `kind`, если он задан), по возрастанию.
    pub items: Vec<DataItemOut>,
    /// Элементов в списке страницы (с фильтром `kind`).
    pub total: usize,
    pub next_cursor: Option<String>,
}

fn item(r: &vect_db::DataTypeRow) -> DataItemOut {
    DataItemOut {
        start: r.start,
        end: r.end,
        depth: r.depth,
        kind: r.kind.to_owned(),
        ty: r.ty.clone(),
        name: r.name.clone(),
        conventional: r.conventional.map(str::to_owned),
        tier: r.tier.clone(),
        proof: r.proof.clone(),
        stated: r.stated,
        value: r.value.to_owned(),
        word: r.word,
        contested: r.contested,
    }
}

/// Элементы, в которые попадает `addr`: верхний уровень и его потомки,
/// чей диапазон его держит.
fn path_at(t: &vect_db::DataTypes, addr: u64) -> Vec<DataItemOut> {
    let Some(top) = t.top_containing(addr) else { return Vec::new() };
    let from = t.rows.partition_point(|r| r.start < top.start);
    t.rows[from..]
        .iter()
        .take_while(|r| r.start <= addr)
        .filter(|r| r.start <= addr && addr < r.end)
        .map(item)
        .collect()
}

fn text_of(path: &str, out: &DataMapOut) -> String {
    let mut text = format!(
        "{path}: data map of the module at {:#x} ({} door): {} item(s), {}; CRT tables {} found, \
         {} not found, {} wrapper(s), {} atexit\n",
        out.module,
        out.door,
        out.items_total,
        out.map_status,
        out.crt_found,
        out.crt_not_found,
        out.crt_wrappers,
        out.atexit
    );
    for d in &out.diagnostics {
        let _ = writeln!(text, "    {d}");
    }
    let line = |text: &mut String, i: &DataItemOut| {
        let pad = "  ".repeat(usize::from(i.depth) + 1);
        let name = i.name.as_deref().or(i.conventional.as_deref()).unwrap_or("");
        let ty = i.ty.as_deref().unwrap_or("");
        let _ = writeln!(
            text,
            "{pad}{:#x}..{:#x} {} {ty} {name} [{}] {}{}",
            i.start,
            i.end,
            i.kind,
            i.tier,
            i.proof,
            i.word.map(|w| format!(" = {w:#x}")).unwrap_or_default()
        );
    };
    if !out.at.is_empty() {
        text.push_str("  at:\n");
        for i in &out.at {
            line(&mut text, i);
        }
    }
    for i in &out.items {
        line(&mut text, i);
    }
    // Курсор — только в структуре: он несёт версию слота своего хоста, и
    // текст у GUI-хоста и `vectre-mcp` один.
    if out.next_cursor.is_some() {
        let _ = writeln!(text, "  … {} in all; next page: `next_cursor`", out.total);
    }
    text
}

#[tool_router(router = data_map_tool_router, vis = "pub(crate)")]
impl VectServer {
    #[tool(
        name = "data_map",
        description = "Карта данных модуля (rdex K3): элементы секций данных — вид (`global`, `structure`, `string`, `vtable`, `rtti`, `pointer-table`, `crt-table`, `import-slot`, `pointer`, `unknown`), тип C, имя из артефакта (у заголовочных без имени — соглашение MSVC CRT: `__security_cookie`, `_tls_used`), ступень и доказательство; у дампа — откуда значение и текущее слово. `module` — адрес в модуле (у PE не нужен), `addr` — элементы по адресу (`at`), `kind` — фильтр, `cursor`/`limit` как у `functions`. `done: false` — потолок rdex или отказ источника (`diagnostics` с кодом)",
        output_schema = schema_for_type::<DataMapOut>()
    )]
    async fn data_map(
        &self,
        Parameters(DataMapArgs { image, module, addr, kind, cursor, limit }): Parameters<
            DataMapArgs,
        >,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let slot = self.slot(&image)?;
        let limit = page_limit(limit)?;
        let path = slot.path.clone();
        let versioned = slot.clone();
        let got = slot
            .with_db(ctx.ct, move |db, img| {
                let parsed = img.parsed(db);
                let at = module.or(addr).unwrap_or_else(|| parsed.base());
                let Some(base) = vect_db::module_base_of(parsed, at) else {
                    return Err(Ok(format!("{at:#x} is in no module of the image")));
                };
                let t = vect_db::module_data_types(db, img, vect_db::ModuleBase::new(db, base));
                let rows: Vec<DataItemOut> = t
                    .rows
                    .iter()
                    .filter(|r| kind.as_deref().is_none_or(|k| r.kind == k))
                    .map(item)
                    .collect();
                let scope = scope_of(
                    "data_map",
                    versioned.id(),
                    &format!("{base:x}/{}", kind.as_deref().unwrap_or("")),
                );
                let (page, next) =
                    cursor::page(&rows, cursor.as_deref(), &scope, limit, versioned.version())
                        .map_err(|e| Err(e.to_string()))?;
                Ok(DataMapOut {
                    module: base,
                    door: t.door.unwrap_or("none").to_owned(),
                    done: t.status == "complete",
                    map_status: t.status.clone(),
                    items_total: t.rows.len(),
                    crt_found: t.crt_found,
                    crt_not_found: t.crt_not_found,
                    crt_wrappers: t.crt_wrappers,
                    atexit: t.atexit,
                    diagnostics: t.diagnostics.clone(),
                    at: addr.map(|a| path_at(t, a)).unwrap_or_default(),
                    items: page,
                    total: rows.len(),
                    next_cursor: next,
                })
            })
            .await
            .map_err(read_failed)?;
        match got {
            Ok(out) => both(text_of(&path, &out), &out),
            Err(Ok(text)) => Ok(refused(format!("{path}: {text}"))),
            Err(Err(text)) => Err(invalid(text)),
        }
    }
}
