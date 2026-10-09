//! MCP-2 (дизайн §5.3): дамп — `modules` (список модулей, скрытые мимо
//! списка, выгруженные; есть ли страница заголовков, образ с диска) и
//! `regions` (захваченные регионы памяти с модулем и правами). У PE —
//! `not_applicable` / `not_a_dump`, ответ без ошибки.

use super::args::{
    HiddenModuleOut, ImageArgs, ModuleOut, ModulesOut, PagedImageArgs, RegionOut, RegionsOut,
};
use super::*;
use crate::status::{Status, both_with, code};

/// Текст `not_a_dump` для `tool`.
fn pe_says(tool: &str, path: &str) -> String {
    format!("{path} is a PE file, not a minidump: {tool} belong to a captured process")
}

#[tool_router(router = dump_tool_router, vis = "pub(crate)")]
impl VectServer {
    #[tool(
        name = "modules",
        description = "Модули дампа: имя, база, размер, захвачена ли страница заголовков и пришёл ли образ модуля с диска; скрытые мимо списка дампа (`hidden`, с доказательством) и выгруженные (`unloaded`). У PE — пусто и `status` `not_applicable`/`not_a_dump` (не ошибка).",
        output_schema = schema_for_type::<ModulesOut>()
    )]
    async fn modules(
        &self,
        Parameters(ImageArgs { image }): Parameters<ImageArgs>,
    ) -> Result<CallToolResult, McpError> {
        let slot = self.slot(&image)?;
        let img = slot.image();
        let Some(meta) = img.dump_meta() else {
            let empty =
                ModulesOut { modules: Vec::new(), hidden: Vec::new(), unloaded: Vec::new() };
            let text = pe_says("modules", &slot.path);
            let status = Status::not_applicable(code::NOT_A_DUMP, text.clone());
            return both_with(format!("{text}\n"), &empty, &status);
        };
        let headerless = |base: u64| meta.headerless_modules.iter().find(|h| h.base == base);
        let modules: Vec<ModuleOut> = img
            .modules()
            .iter()
            .map(|m| ModuleOut {
                name: m.name.clone(),
                base: m.base,
                size: m.size,
                headers_captured: headerless(m.base).is_none(),
                from_disk: headerless(m.base).is_some_and(|h| h.from_disk),
            })
            .collect();
        let hidden = meta
            .hidden_modules
            .iter()
            .map(|h| HiddenModuleOut {
                base: h.base,
                size: h.size,
                name: h.name.clone(),
                evidence: format!("{:?}", h.evidence),
            })
            .collect();
        let unloaded = meta
            .unloaded_modules
            .iter()
            .map(|m| ModuleOut {
                name: m.name.clone(),
                base: m.base,
                size: m.size,
                headers_captured: false,
                from_disk: false,
            })
            .collect();
        let out = ModulesOut { modules, hidden, unloaded };
        let mut text = format!(
            "{}: {} modules, {} hidden, {} unloaded\n",
            slot.path,
            out.modules.len(),
            out.hidden.len(),
            out.unloaded.len()
        );
        for m in &out.modules {
            let _ = writeln!(
                text,
                "  {:#018x} {:#10x}  {}{}",
                m.base,
                m.size,
                m.name,
                match (m.headers_captured, m.from_disk) {
                    (true, _) => "",
                    (false, true) => "  (headers from disk)",
                    (false, false) => "  (no headers)",
                }
            );
        }
        for h in &out.hidden {
            let _ = writeln!(
                text,
                "  hidden {:#018x} {:#10x}  {}  {}",
                h.base,
                h.size,
                h.name.as_deref().unwrap_or("?"),
                h.evidence
            );
        }
        both(text, &out)
    }

    #[tool(
        name = "regions",
        description = "Захваченные регионы памяти дампа по возрастанию адреса: начало, конец, модуль (пусто — память процесса), исполняемый ли, только ли чтение (права известны); `guessed_protection` — регионов с угаданными правами. Страницами. У PE — пусто и `status` `not_applicable`/`not_a_dump` (секции PE — `sections`).",
        output_schema = schema_for_type::<RegionsOut>()
    )]
    async fn regions(
        &self,
        Parameters(PagedImageArgs { image, cursor, limit }): Parameters<PagedImageArgs>,
    ) -> Result<CallToolResult, McpError> {
        let slot = self.slot(&image)?;
        let limit = page_limit(limit)?;
        let img = slot.image();
        let Some(meta) = img.dump_meta() else {
            let empty = RegionsOut {
                regions: Vec::new(),
                total: 0,
                next_cursor: None,
                guessed_protection: 0,
            };
            let text = pe_says("regions", &slot.path);
            let status = Status::not_applicable(code::NOT_A_DUMP, text.clone());
            return both_with(format!("{text}\n"), &empty, &status);
        };
        let mut all: Vec<RegionOut> = img
            .sections()
            .iter()
            .map(|s| RegionOut {
                start: s.start,
                end: s.end,
                module: s.name.clone(),
                executable: s.executable,
                read_only: img.is_read_only(s.start, s.end - s.start),
            })
            .collect();
        all.sort_by_key(|r| r.start);
        let scope = scope_of("regions", slot.id(), "");
        let (page, next_cursor) =
            cursor::page(&all, cursor.as_deref(), &scope, limit, slot.version())
                .map_err(invalid)?;
        let mut text = format!("{}: {} captured regions\n", slot.path, all.len());
        for r in &page {
            let _ = writeln!(
                text,
                "  {:#018x}-{:#018x} {}{} {}",
                r.start,
                r.end,
                if r.executable { "x" } else { "-" },
                if r.read_only { "r" } else { "w" },
                r.module
            );
        }
        let out = RegionsOut {
            regions: page,
            total: all.len(),
            next_cursor,
            guessed_protection: meta.guessed_protection.regions,
        };
        both(text, &out)
    }
}
