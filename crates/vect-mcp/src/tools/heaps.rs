//! `heaps` (F17, rdex K1): кучи захваченного процесса — у обоих хостов
//! (отдельного `vectre-mcp` и GUI) один код, свой маршрутизатор
//! (`VectServer::heaps_tool_router`), слитый с общим в `VectServer::new`.
//!
//! Обход — запрос `vect_db::dump_heaps`: раз на образ, общий с вкладкой GUI
//! (её баннер обходит кучи в фоне после открытия), отменяемый. PE-файл —
//! ответ-отказ «не дамп», не пустой список. Отказы rdex — кодом и фразой;
//! `signature_scan` — «найдена, не в списке» (`listed: false`).

mod args;
mod convert;

use std::fmt::Write as _;

use rdex::facts::DumpHeaps;
use rmcp::handler::server::common::schema_for_type;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::CallToolResult;
use rmcp::service::RequestContext;
use rmcp::{ErrorData as McpError, RoleServer, tool, tool_router};
use vect_image::HeapWalk;

use super::cursor::{self, Cursor, CursorError};
use super::{both, invalid, page_limit, read_failed, refused, scope_of};
use crate::VectServer;
pub use args::{
    CrtBlockOut, HeapBlockCounts, HeapBlockOut, HeapGapBytes, HeapGapOut, HeapListArg, HeapNoteOut,
    HeapOut, HeapPlaceOut, HeapRefOut, HeapRefusalOut, HeapsArgs, HeapsOut,
};

/// Чем кончился запрос `heaps` внутри снимка, кроме ответа.
enum Fail {
    /// Образ — не дамп: текст отказа.
    NotADump,
    /// Снимок процесса, у которого кучи не обойти (RGN-1: папка дампа).
    Unavailable(&'static str),
    /// Курсор или список — ошибка аргумента.
    Arg(String),
}

/// Текст отказа для PE: кучи есть только у процесса.
fn not_a_dump(path: &str) -> String {
    format!(
        "{path} is not a minidump: heaps belong to a captured process, and a PE file has none \
         (open a .dmp)"
    )
}

/// Страница блоков всех куч по возрастанию адреса — без копии всего
/// списка: пропуск до места курсора по итератору rdex.
fn blocks_page(
    heaps: &DumpHeaps,
    cursor: Option<&str>,
    scope: &str,
    limit: usize,
    version: u64,
) -> Result<(Vec<HeapBlockOut>, usize, Option<String>), CursorError> {
    let total = heaps.blocks().count();
    let start = match Cursor::resume(cursor, scope, version)? {
        None => 0,
        Some(c) => {
            let at = usize::try_from(c.pos).unwrap_or(usize::MAX);
            if at > total {
                return Err(CursorError::PastEnd(at));
            }
            at
        }
    };
    let page: Vec<HeapBlockOut> =
        heaps.blocks().skip(start).take(limit).map(|(h, b)| convert::block(h, b)).collect();
    let end = start + page.len();
    let next = (end < total).then(|| Cursor::at(scope, end as u64, version).encode());
    Ok((page, total, next))
}

/// Ответ `heaps` над обойдённым дампом.
fn answer(
    heaps: &DumpHeaps,
    image: &str,
    addr: Option<u64>,
    list: HeapListArg,
    cursor: Option<&str>,
    limit: usize,
    version: u64,
) -> Result<HeapsOut, Fail> {
    let arg = |e: CursorError| Fail::Arg(e.to_string());
    let mut out = HeapsOut {
        heap_count: heaps.heaps.len(),
        block_count: heaps.heaps.iter().map(|h| h.blocks.len()).sum(),
        refusals: convert::world_refusals(heaps),
        notes: convert::notes(heaps),
        place: addr.map(|a| convert::place(a, heaps.place_at(a))),
        list: String::new(),
        heaps: Vec::new(),
        blocks: Vec::new(),
        total: 0,
        next_cursor: None,
    };
    match list {
        HeapListArg::Heaps => {
            out.list = "heaps".to_owned();
            let all: Vec<HeapOut> = heaps.heaps.iter().map(convert::heap).collect();
            let scope = scope_of("heaps", image, "heaps");
            let (page, next) = cursor::page(&all, cursor, &scope, limit, version).map_err(arg)?;
            (out.heaps, out.total, out.next_cursor) = (page, all.len(), next);
        }
        HeapListArg::Blocks => {
            out.list = "blocks".to_owned();
            let scope = scope_of("heaps", image, "blocks");
            let (page, total, next) =
                blocks_page(heaps, cursor, &scope, limit, version).map_err(arg)?;
            (out.blocks, out.total, out.next_cursor) = (page, total, next);
        }
        HeapListArg::None => {
            out.list = "none".to_owned();
            if cursor.is_some() {
                return Err(Fail::Arg("a cursor needs a list (`list`: heaps or blocks)".into()));
            }
        }
    }
    Ok(out)
}

fn refusal_line(text: &mut String, r: &HeapRefusalOut) {
    let world = r.width.map(|w| format!("{w}-bit world: ")).unwrap_or_default();
    let at = r.at.map(|a| format!(" at {a:#x}")).unwrap_or_default();
    let _ = writeln!(text, "    refused {world}{}{at}: {}", r.code, r.sentence);
}

fn heap_head(h: &HeapRefOut) -> String {
    let mut s = format!("{}-bit {} heap at {:#x} ({}", h.width, h.kind, h.base, h.discovery);
    if !h.listed {
        s.push_str(", found, not listed");
    }
    if let Some(layout) = &h.layout {
        let _ = write!(s, ", {layout}");
    }
    s.push(')');
    s
}

fn block_line(text: &mut String, b: &HeapBlockOut) {
    let state = b.internal.as_deref().map_or_else(|| b.state.clone(), |k| format!("internal {k}"));
    let _ = write!(text, "  {:#018x}  {:#8x}  {state:<24}", b.addr, b.block_size);
    if let (Some(ua), Some(us)) = (b.user_addr, b.user_size) {
        let _ = write!(text, "  user {ua:#x}+{us:#x}");
    }
    let _ = writeln!(text, "  {} {}  heap {:#x}", b.origin, b.proof, b.heap);
}

/// Текст ответа: заголовок, отказы и заметки, место адреса, страница.
fn text_of(path: &str, out: &HeapsOut) -> String {
    let mut text = format!("{path}: {} heap(s), {} block(s)\n", out.heap_count, out.block_count);
    for r in &out.refusals {
        refusal_line(&mut text, r);
    }
    for n in &out.notes {
        let _ = writeln!(text, "    note {}: {}", n.code, n.sentence);
    }
    if let Some(p) = &out.place {
        let _ = write!(text, "{:#x}: {}", p.addr, p.kind.replace('_', " "));
        if let Some(h) = &p.heap {
            let _ = write!(text, " in the {}", heap_head(h));
        }
        text.push('\n');
        if let Some(b) = &p.block {
            block_line(&mut text, b);
        }
        if let Some(g) = &p.gap {
            let why = g.code.as_deref().map(|c| format!(" {c}")).unwrap_or_default();
            let _ = write!(text, "  gap {:#x}..{:#x} {}{why}", g.start, g.end, g.kind);
            match &g.sentence {
                Some(s) => {
                    let _ = writeln!(text, ": {s}");
                }
                None => text.push('\n'),
            }
        }
        if let Some(r) = &p.refusal {
            refusal_line(&mut text, r);
        }
    }
    for h in &out.heaps {
        let c = &h.blocks;
        let _ = writeln!(
            text,
            "  {}: {} segment(s), busy {} free {} internal {} ({} container(s)), {} refusal(s)",
            heap_head(&h.heap),
            h.segments,
            c.busy,
            c.free,
            c.internal,
            c.containers,
            h.refusals.len()
        );
        for r in &h.refusals {
            refusal_line(&mut text, r);
        }
    }
    for b in &out.blocks {
        block_line(&mut text, b);
    }
    if let Some(next) = &out.next_cursor {
        let _ = writeln!(text, "  … {} in all; next_cursor {next}", out.total);
    }
    text
}

#[tool_router(router = heaps_tool_router, vis = "pub(crate)")]
impl VectServer {
    #[tool(
        name = "heaps",
        description = "Кучи захваченного процесса (только minidump; rdex K1): число куч и блоков, отказы обхода кодом и фразой; `addr` — что по адресу (`place`: блок с состоянием и доказательством, зазор, куча, которую обход не закончил, вне куч); `list` — страница сводок куч (`heaps`, по умолчанию без `addr`) или блоков всех куч по адресу (`blocks`), `cursor`/`limit` как у `functions`. `signature_scan` — куча найдена, но ни в одном списке (`listed: false`). PE — отказ (кучи только у процесса)",
        output_schema = schema_for_type::<HeapsOut>()
    )]
    async fn heaps(
        &self,
        Parameters(HeapsArgs { image, addr, list, cursor, limit }): Parameters<HeapsArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let slot = self.slot(&image)?;
        let limit = page_limit(limit)?;
        let list =
            list.unwrap_or(if addr.is_some() { HeapListArg::None } else { HeapListArg::Heaps });
        let path = slot.path.clone();
        let versioned = slot.clone();
        let got = slot
            .with_db(ctx.ct, move |db, img| match vect_db::dump_heaps(db, img) {
                HeapWalk::NotADump => Err(Fail::NotADump),
                HeapWalk::Unavailable(why) => Err(Fail::Unavailable(why)),
                HeapWalk::Walked(heaps) => answer(
                    heaps,
                    versioned.id(),
                    addr,
                    list,
                    cursor.as_deref(),
                    limit,
                    versioned.version(),
                ),
            })
            .await
            .map_err(read_failed)?;
        match got {
            Ok(out) => both(text_of(&path, &out), &out),
            Err(Fail::NotADump) => Ok(refused(not_a_dump(&path))),
            Err(Fail::Unavailable(why)) => Ok(refused(format!("{path}: {why}"))),
            Err(Fail::Arg(text)) => Err(invalid(text)),
        }
    }
}
