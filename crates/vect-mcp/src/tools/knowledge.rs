//! MCP-2 (дизайн §5.3): знания образа с происхождением — `comments` и
//! `names`: что поставили человек и агенты (и, у `names` с `origin=auto`,
//! имена самого образа: экспорт, PDB, rdex).

use super::args::{KnowledgeArgs, KnowledgeOut, KnownOut};
use super::*;
use crate::workspace::KnownItem;

/// Подходит ли происхождение `origin` фильтру `want`.
fn origin_fits(want: Option<&str>, origin: &str) -> bool {
    match want {
        None => true,
        Some("human") => origin == vect_project::origin::HUMAN,
        Some("agent") => vect_project::origin::is_agent(origin),
        Some(exact) => origin == exact,
    }
}

/// Фильтр происхождения: проверить слово.
fn check_origin(want: Option<&str>, auto: bool) -> Result<(), McpError> {
    match want {
        None | Some("human" | "agent") => Ok(()),
        Some("auto") if auto => Ok(()),
        Some(w) if w.starts_with("agent:") && w.len() > 6 => Ok(()),
        Some(w) => Err(invalid(format!(
            "origin {w:?}: expected `human`, `agent`, `agent:<name>`{}",
            if auto { " or `auto`" } else { "" }
        ))),
    }
}

/// Режим показа имён из аргумента `names`.
pub(crate) fn name_mode(names: Option<&str>) -> Result<Option<vect_db::NameDisplay>, McpError> {
    names
        .map(|n| {
            vect_db::NameDisplay::from_key(n).ok_or_else(|| {
                invalid(format!("names {n:?}: expected `short`, `full` or `mangled`"))
            })
        })
        .transpose()
}

pub(super) fn known_out(k: &KnownItem, mode: Option<vect_db::NameDisplay>) -> KnownOut {
    KnownOut {
        addr: k.addr,
        text: k.text.clone(),
        origin: k.origin.clone(),
        at_ms: k.at_ms,
        display: mode.map(|m| vect_db::shown_name(&k.text, m).into_owned()),
    }
}

/// Страница, которую просит вызов: курсор и предел.
struct PageAsk<'a> {
    cursor: Option<&'a str>,
    limit: Option<usize>,
}

impl VectServer {
    pub(super) async fn project_knowledge(
        &self,
        slot: &Arc<ImageSlot>,
    ) -> Result<Option<Arc<crate::workspace::Knowledge>>, McpError> {
        match self.ws.knowledge(slot).await {
            Ok(known) => Ok(known),
            Err(crate::workspace::ProjectFailure::NoProject) => Ok(None),
            Err(e) => Err(invalid(e)),
        }
    }

    /// Страница знаний `items` (уже по адресу) инструмента `tool`.
    fn knowledge_page(
        &self,
        tool: &str,
        slot: &ImageSlot,
        items: Vec<KnownOut>,
        args: &str,
        ask: PageAsk<'_>,
        no_project: bool,
    ) -> Result<CallToolResult, McpError> {
        let PageAsk { cursor, limit } = ask;
        let limit = page_limit(limit)?;
        let scope = scope_of(tool, slot.id(), args);
        let (page, next_cursor) =
            cursor::page(&items, cursor, &scope, limit, slot.version()).map_err(invalid)?;
        let mut text = format!("{}: {} {tool}\n", slot.path, items.len());
        if no_project {
            text.push_str("  (no project open: names and comments live in a .vectre)\n");
        }
        for k in &page {
            let shown = k.display.as_deref().unwrap_or(&k.text);
            let _ =
                writeln!(text, "  {:#x}  {}  [{}]", k.addr, shown.replace('\n', "\\n"), k.origin);
        }
        let out = KnowledgeOut { items: page, total: items.len(), next_cursor, no_project };
        both(text, &out)
    }
}

#[tool_router(router = knowledge_tool_router, vis = "pub(crate)")]
impl VectServer {
    #[tool(
        name = "comments",
        description = "Комментарии образа в проекте (без проекта — в хранилище образца) с происхождением: адрес, текст, кто поставил (`human`, `agent:<имя>`) и когда. `origin` — фильтр (`human`, `agent`, `agent:<имя>`); страницами (`cursor`, `limit`). Ни проекта, ни хранилища — пусто, `no_project: true`.",
        output_schema = schema_for_type::<KnowledgeOut>()
    )]
    async fn comments(
        &self,
        Parameters(KnowledgeArgs { image, origin, names: _, cursor, limit }): Parameters<
            KnowledgeArgs,
        >,
    ) -> Result<CallToolResult, McpError> {
        check_origin(origin.as_deref(), false)?;
        let slot = self.slot(&image)?;
        let known = self.project_knowledge(&slot).await?;
        let no_project = known.is_none();
        let items: Vec<KnownOut> = known
            .iter()
            .flat_map(|k| &k.comments)
            .filter(|k| origin_fits(origin.as_deref(), &k.origin))
            .map(|k| known_out(k, None))
            .collect();
        let args = format!("origin={}", origin.as_deref().unwrap_or(""));
        let ask = PageAsk { cursor: cursor.as_deref(), limit };
        self.knowledge_page("comments", &slot, items, &args, ask, no_project)
    }

    #[tool(
        name = "names",
        description = "Имена функций образа с происхождением: overlay проекта — кто поставил (`human`, `agent:<имя>`) и когда; `origin=auto` — имена самого образа (экспорт, PDB, rdex) без overlay. `names` = `short`/`full`/`mangled` — форма показа в `display` (настройку человека не меняет). Страницами.",
        output_schema = schema_for_type::<KnowledgeOut>()
    )]
    async fn names(
        &self,
        Parameters(KnowledgeArgs { image, origin, names, cursor, limit }): Parameters<
            KnowledgeArgs,
        >,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        check_origin(origin.as_deref(), true)?;
        let mode = name_mode(names.as_deref())?;
        let slot = self.slot(&image)?;
        let args = format!(
            "origin={};names={}",
            origin.as_deref().unwrap_or(""),
            names.as_deref().unwrap_or("")
        );
        if origin.as_deref() == Some("auto") {
            let path = slot.path.clone();
            let items = slot
                .with_db(ctx.ct, move |db, img| {
                    let (found, _) = listed(db, img, &path);
                    vect_db::plain_function_names(db, img, found)
                        .into_iter()
                        .filter(|(_, n)| !n.starts_with("sub_"))
                        .map(|(addr, text)| {
                            let k =
                                KnownItem { addr, text, origin: "auto".to_owned(), at_ms: None };
                            known_out(&k, mode)
                        })
                        .collect::<Vec<_>>()
                })
                .await
                .map_err(read_failed)?;
            return self.knowledge_page(
                "names",
                &slot,
                items,
                &args,
                PageAsk { cursor: cursor.as_deref(), limit },
                false,
            );
        }
        let known = self.project_knowledge(&slot).await?;
        let no_project = known.is_none();
        let items: Vec<KnownOut> = known
            .iter()
            .flat_map(|k| &k.names)
            .filter(|k| origin_fits(origin.as_deref(), &k.origin))
            .map(|k| known_out(k, mode))
            .collect();
        let ask = PageAsk { cursor: cursor.as_deref(), limit };
        self.knowledge_page("names", &slot, items, &args, ask, no_project)
    }
}
