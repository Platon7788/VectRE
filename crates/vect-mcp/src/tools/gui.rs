//! Инструменты только GUI-хоста (MG-5, спек MG §8): агент видит, где
//! пользователь, и ведёт его — переход в листинге, подсветка, активная
//! вкладка, сообщение. Это команды **вида**, не записи проекта: шлюз записей
//! (`App::agent_write`, спек §12) их не касается, файл `.vectre` они не
//! трогают.
//!
//! Маршрутизатор — свой (`VectServer::gui_tool_router`); `VectServer::new`
//! сливает его с общим только у GUI-хоста (`Workspace::is_gui`): у
//! отдельного `vectre-mcp` этих инструментов нет в `tools/list`.
//!
//! Каждый ответ — структура с полем `text`, равным блоку `content` (контракт
//! H6: клиент, читающий только `structuredContent`, видит то же).
//!
//! `gui_context` с `since` — длинный опрос вместо push (протокол без
//! сессий): ожидание `watch` на исполнителе tokio, без потока пула и без
//! снимка базы; отмена запроса и остановка хоста кончают его сразу, предел —
//! [`MAX_WAIT_MS`].

use std::fmt::Write as _;
use std::time::Duration;

use rmcp::handler::server::common::schema_for_type;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::CallToolResult;
use rmcp::service::RequestContext;
use rmcp::{ErrorData as McpError, RoleServer, tool, tool_router};
use vect_image::Image;

use super::args::{
    GuiContextArgs, GuiContextOut, GuiCurrentOut, GuiFocusOut, GuiFunctionOut, GuiGotoArgs,
    GuiGotoOut, GuiHighlightArgs, GuiHighlightOut, GuiMessageArgs, GuiMessageOut, GuiTabOut,
    HighlightModeArg, ImageArgs, MessageLevelArg, WatchArg,
};
use super::{both, invalid, read_failed, refused};
use crate::VectServer;
use crate::workspace::gui::Gui;
use crate::workspace::{
    AgentCmd, AgentReply, ContextWatch, Delivered, GuiContext, GuiFunction, GuiGone, HighlightMode,
    MAX_HIGHLIGHT, MessageLevel, NoSuchImage, ReadError, TabGone, TabState,
};

/// `gui_context` с `since` ждёт по умолчанию столько.
pub const DEFAULT_WAIT_MS: u64 = 10_000;
/// Дольше `gui_context` не ждёт: дольше — `invalid_params`. HTTP-запрос
/// длинного опроса держится открытым всё ожидание — клиенты с коротким
/// таймаутом запроса ставят `timeout_ms` меньше своего.
pub const MAX_WAIT_MS: u64 = 30_000;
/// Длиннее `gui_message` не показывает (байт UTF-8).
pub const MAX_MESSAGE: usize = 1024;

/// Инструмент `gui_*` у отдельного хоста — его там нет в `tools/list`; это
/// страховка API.
fn not_gui() -> McpError {
    invalid("gui_* tools exist only in the GUI host (MCP inside the VectRE GUI)")
}

/// GUI не может ответить (закрывается, UI-поток не отвечает) — не вина
/// клиента.
fn gone(e: GuiGone) -> McpError {
    McpError::internal_error(e.to_string(), None)
}

/// Ответ GUI, который не успех команды вида: отказ (`is_error`), ошибка
/// аргумента, вкладки уже нет.
fn view_failed(reply: AgentReply, image: &str) -> Result<CallToolResult, McpError> {
    match reply {
        AgentReply::Refused(text) => Ok(refused(text)),
        AgentReply::Failed(text) => Err(invalid(text)),
        AgentReply::Gone(TabGone::ProjectChanged) => {
            Err(invalid(NoSuchImage::ProjectChanged(image.to_owned())))
        }
        AgentReply::Gone(_) => Err(invalid(NoSuchImage::Closed(image.to_owned()))),
        other => Err(McpError::internal_error(
            format!("unexpected reply of the GUI to a view command: {other:?}"),
            None,
        )),
    }
}

/// Есть ли байт `addr` в образе — тот же смысл, что «`… is not in <путь>`»
/// у `set_comment` (у GUI-хоста патчей нет, страницы кода — из образа).
fn in_image(image: &Image, addr: u64) -> bool {
    image.bytes_from(addr, 1).is_some()
}

/// Текст для показа пользователю (`gui_message`): простой, до
/// [`MAX_MESSAGE`] байт, без управляющих символов (кроме перевода строки) и
/// без знаков направления текста — ими подделывают видимый порядок букв.
fn check_message(text: &str) -> Result<String, McpError> {
    let text = text.replace("\r\n", "\n");
    let text = text.trim();
    if text.is_empty() {
        return Err(invalid("text is empty"));
    }
    if text.len() > MAX_MESSAGE {
        return Err(invalid(format!("text is {} bytes, at most {MAX_MESSAGE}", text.len())));
    }
    let bidi = |c: char| matches!(c, '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}');
    if let Some(c) = text.chars().find(|&c| (c.is_control() && c != '\n') || bidi(c)) {
        return Err(invalid(format!("text contains the control character {c:?}")));
    }
    Ok(text.to_owned())
}

fn function_out(f: &GuiFunction) -> GuiFunctionOut {
    GuiFunctionOut::of(f)
}

fn state_word(state: TabState) -> (&'static str, Option<usize>) {
    match state {
        TabState::Opening => ("opening", None),
        TabState::Discovering { found } => ("discovering", Some(found)),
        TabState::Ready => ("ready", None),
    }
}

/// Структура и текст `gui_context` из опубликованного контекста.
fn context_out(
    gui: &Gui,
    ctx: &GuiContext,
    changed: bool,
    waited: Option<u64>,
    changes: Option<super::args::ChangesOut>,
) -> GuiContextOut {
    let shown = gui.shown_tabs(ctx);
    let image_of = |gui_id: u64| shown.get(&gui_id).map(|(id, _)| id.0.clone());
    let path_of = |gui_id: u64, fallback: &std::path::Path| {
        shown
            .get(&gui_id)
            .map_or_else(|| fallback.to_string_lossy().into_owned(), |(_, p)| p.clone())
    };
    let current_id = ctx.current.as_ref().map(|c| c.gui_id);
    let tabs: Vec<GuiTabOut> = ctx
        .tabs
        .iter()
        .map(|t| {
            let (state, found) = state_word(t.state);
            GuiTabOut {
                image: image_of(t.tab.gui_id),
                path: path_of(t.tab.gui_id, &t.path),
                state: state.to_owned(),
                functions: found.or(t.functions),
                analyzed: t.analyzed,
                highlights: t.highlights,
                current: current_id == Some(t.tab.gui_id),
            }
        })
        .collect();
    let current = ctx.current.as_ref().and_then(|c| {
        let tab = ctx.tabs.iter().find(|t| t.tab.gui_id == c.gui_id)?;
        Some(GuiCurrentOut {
            image: image_of(c.gui_id),
            path: path_of(c.gui_id, &tab.path),
            function: c.function.as_ref().map(function_out),
            cursor: c.cursor,
            selection: c.highlighted.clone(),
            highlights: tab.highlights,
        })
    });
    let project = ctx.project.as_ref().map(|p| p.path.to_string_lossy().into_owned());

    let mut text =
        format!("GUI context: version {}, view_version {}\n", ctx.version, ctx.view_version);
    if let Some(ms) = waited
        && !changed
    {
        let _ = writeln!(text, "no change in {ms} ms");
    }
    let _ = writeln!(text, "project: {}", project.as_deref().unwrap_or("none"));
    match &current {
        None => text.push_str("current: none (no tabs open)\n"),
        Some(c) => {
            let _ = writeln!(text, "current: {} {}", c.image.as_deref().unwrap_or("-"), c.path);
            match &c.function {
                Some(f) => {
                    let _ = writeln!(text, "  function: {:#x} {}", f.addr, f.name);
                }
                None => text.push_str("  function: none\n"),
            }
            match c.cursor {
                Some(a) => {
                    let _ = writeln!(text, "  cursor: {a:#x}");
                }
                None => text.push_str("  cursor: none\n"),
            }
            let sel: Vec<String> = c.selection.iter().take(8).map(|a| format!("{a:#x}")).collect();
            let more = c.selection.len().saturating_sub(sel.len());
            let _ = write!(text, "  selection: {} addresses", c.selection.len());
            if !sel.is_empty() {
                let _ = write!(text, " [{}{}]", sel.join(", "), if more > 0 { ", …" } else { "" });
            }
            text.push('\n');
            let _ = writeln!(text, "  agent highlight: {} addresses", c.highlights);
        }
    }
    let following: Vec<String> =
        ctx.following.iter().map(|o| vect_project::origin::label(o).to_owned()).collect();
    if !following.is_empty() {
        let _ = writeln!(text, "the user follows: {}", following.join(", "));
    }
    let _ = writeln!(text, "tabs: {}", tabs.len());
    for t in &tabs {
        let _ = write!(text, "  {} {}  {}", t.image.as_deref().unwrap_or("-"), t.path, t.state);
        if let Some(n) = t.functions {
            let _ = write!(text, ", {n} functions");
        }
        let _ = write!(text, ", {} analyzed", t.analyzed);
        if t.highlights > 0 {
            let _ = write!(text, ", {} highlighted", t.highlights);
        }
        if t.current {
            text.push_str("  (current)");
        }
        text.push('\n');
    }
    if let Some(c) = &changes {
        text.push_str(&c.text);
    }
    GuiContextOut {
        following,
        changes,
        version: ctx.version,
        view_version: ctx.view_version,
        changed,
        project,
        current,
        tabs,
        text,
    }
}

impl VectServer {
    /// Бэкенд GUI-хоста или отказ (у отдельного хоста `gui_*` не
    /// маршрутизируются вовсе).
    fn gui(&self) -> Result<&Gui, McpError> {
        self.ws.gui_backend().ok_or_else(not_gui)
    }
}

#[tool_router(router = gui_tool_router, vis = "pub(crate)")]
impl VectServer {
    #[tool(
        name = "gui_context",
        description = "Где сейчас пользователь VectRE GUI: текущая вкладка (образ — имя файла, `Engine.dll`), выбранная функция, курсор и выделение листинга, все вкладки с ходом анализа, открытый проект, за кем из агентов он следует.
Зови первым, чтобы узнать, на что смотрит пользователь: `current.image` и `current.function.addr` годятся в аргументы остальных инструментов (`decompile`, `xrefs`, …). Ждать, пока пользователь перейдёт (длинный опрос вместо уведомлений): передать `since` = `view_version` из прошлого ответа — ответ придёт, как только пользователь сменит вкладку, функцию, курсор или выделение, или по `timeout_ms` (по умолчанию 10 000, не больше 30 000) с `changed: false`; повторять в цикле. `watch: \"any\"` (с `since` = `version`) будит и на любую другую перемену (вкладки, ход анализа, имена). `changes_since` = `next_seq` прошлого ответа — изменения (кто что переименовал, прокомментировал, открыл) в поле `changes`; с `since` ответ приходит и на новое изменение. `following` — агенты, за которыми пользователь сейчас следует. Ничего не меняет.",
        output_schema = schema_for_type::<GuiContextOut>()
    )]
    async fn gui_context(
        &self,
        Parameters(GuiContextArgs { since, timeout_ms, watch, changes_since }): Parameters<
            GuiContextArgs,
        >,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let gui = self.gui()?;
        let on = match watch.unwrap_or(WatchArg::View) {
            WatchArg::View => ContextWatch::View,
            WatchArg::Any => ContextWatch::Any,
        };
        let wait_ms = timeout_ms.unwrap_or(DEFAULT_WAIT_MS);
        if wait_ms > MAX_WAIT_MS {
            return Err(invalid(format!("timeout_ms is {wait_ms}, at most {MAX_WAIT_MS}")));
        }
        let (snapshot, changed, waited) = match since {
            None => (gui.context(), true, None),
            Some(since) => {
                let wait = gui.wait_context(since, on, Duration::from_millis(wait_ms));
                // MCP-1: с `changes_since` будит и новое событие кольца.
                let ring = self.ws.changes();
                let ring_wait = async {
                    match changes_since {
                        Some(c) => ring.wait_after(c, Duration::from_millis(wait_ms)).await,
                        None => std::future::pending().await,
                    }
                };
                // Отмена запроса и остановка сервера кончают ожидание сразу:
                // будущее ожидания уронено, ни потока, ни снимка оно не держит.
                let got = tokio::select! {
                    biased;
                    () = ctx.ct.cancelled() => return Err(read_failed(ReadError::Cancelled)),
                    () = self.shutdown.cancelled() => return Err(gone(GuiGone::Closing)),
                    got = wait => got.map_err(gone)?,
                    () = ring_wait => gui.context(),
                };
                let changed =
                    on.moved(&got, since) || changes_since.is_some_and(|c| ring.last_seq() != c);
                (got, changed, Some(wait_ms))
            }
        };
        let changes = changes_since.map(|c| self.changes_out(c, super::changes::DEFAULT_LIMIT));
        let out = context_out(gui, &snapshot, changed, waited, changes);
        both(out.text.clone(), &out)
    }

    #[tool(
        name = "gui_goto",
        description = "Предложить пользователю адрес. Вид пользователя (вкладка, прокрутка, выделение) по умолчанию НЕ двигается: у строки листинга появляется твоя метка, на вкладке — бейдж, всплывает «Агент <ты> предлагает: <функция> — Перейти / Следовать»; одно предложение на тебя и вкладку (новое заменяет прежнее). Вид переходит сам (как Ctrl+G), только если пользователь включил «Следовать за агентом» для тебя. Ответ: `delivered` — `suggested` или `moved`, `following`, образ и путь, адрес, функция адреса (`null` вне кода). Адрес вне образа — isError `<addr> is not in <path>`; вкладку закрыли — ошибка `no such image: … (closed in the GUI)`. Файл и проект не меняются.",
        output_schema = schema_for_type::<GuiGotoOut>()
    )]
    async fn gui_goto(
        &self,
        Parameters(GuiGotoArgs { image, addr, activate }): Parameters<GuiGotoArgs>,
    ) -> Result<CallToolResult, McpError> {
        let gui = self.gui()?;
        let slot = self.slot(&image)?;
        let tab = slot.gui_tab().ok_or_else(not_gui)?;
        if !in_image(slot.image(), addr) {
            return Ok(refused(format!("{addr:#x} is not in {}", slot.path)));
        }
        let activate = activate.unwrap_or(true);
        let origin = crate::caller::current().origin();
        let reply =
            gui.view_command(AgentCmd::Goto { tab, addr, activate, origin }).await.map_err(gone)?;
        let (function, delivered, following) = match reply {
            AgentReply::Went { function, delivered, following } => (function, delivered, following),
            other => return view_failed(other, &image),
        };
        let image = slot.id().to_owned();
        let moved = delivered == Delivered::Moved;
        let mut text = format!(
            "{image}: {} {addr:#x}",
            if moved { "listing moved to" } else { "suggested to the user:" }
        );
        if let Some(f) = &function {
            let _ = write!(text, " in {} ({:#x})", f.name, f.addr);
        }
        text.push_str(if moved {
            " (the user follows you)\n"
        } else {
            " — the user's view stays where it is (marker, tab badge, toast «Перейти»)\n"
        });
        let out = GuiGotoOut {
            image,
            path: slot.path.clone(),
            addr,
            delivered: if moved { "moved" } else { "suggested" }.to_owned(),
            following,
            activated: moved && activate,
            function: function.as_ref().map(function_out),
            text,
        };
        both(out.text.clone(), &out)
    }

    #[tool(
        name = "gui_highlight",
        description = "Подсветить адреса в листинге вкладки образа — отметка агента в поле слева от строк (например, места вызова, найденные `xrefs`); клик пользователя её не снимает.
`mode`: `replace` (по умолчанию) — подсветка вкладки становится ровно `addrs`; `add` — добавить; `clear` — снять `addrs`, а с пустым `addrs` — всю. Не больше 4096 адресов за вызов и на вкладке; у каждой вкладки своя подсветка. Адрес вне образа — ответ с isError. Ответ: сколько адресов подсвечено на вкладке теперь. Вкладку не переключает (для этого `gui_goto` или `gui_focus`).",
        output_schema = schema_for_type::<GuiHighlightOut>()
    )]
    async fn gui_highlight(
        &self,
        Parameters(GuiHighlightArgs { image, addrs, mode }): Parameters<GuiHighlightArgs>,
    ) -> Result<CallToolResult, McpError> {
        let gui = self.gui()?;
        if addrs.len() > MAX_HIGHLIGHT {
            return Err(invalid(format!(
                "addrs has {} addresses, at most {MAX_HIGHLIGHT}",
                addrs.len()
            )));
        }
        let slot = self.slot(&image)?;
        let tab = slot.gui_tab().ok_or_else(not_gui)?;
        let mode = match mode.unwrap_or(HighlightModeArg::Replace) {
            HighlightModeArg::Replace => HighlightMode::Replace,
            HighlightModeArg::Add => HighlightMode::Add,
            HighlightModeArg::Clear => HighlightMode::Clear,
        };
        // Снять можно и то, чего в образе нет; подсветить — только байт образа.
        if mode != HighlightMode::Clear
            && let Some(bad) = addrs.iter().find(|&&a| !in_image(slot.image(), a))
        {
            return Ok(refused(format!("{bad:#x} is not in {}", slot.path)));
        }
        let origin = crate::caller::current().origin();
        let reply = gui
            .view_command(AgentCmd::Highlight { tab, addrs, mode, origin })
            .await
            .map_err(gone)?;
        let count = match reply {
            AgentReply::Highlighted { count } => count,
            other => return view_failed(other, &image),
        };
        let image = slot.id().to_owned();
        let text = format!("{image}: {count} addresses highlighted\n");
        let out = GuiHighlightOut { image, path: slot.path.clone(), count, text };
        both(out.text.clone(), &out)
    }

    #[tool(
        name = "gui_focus",
        description = "Позвать пользователя к вкладке образа: бейдж на вкладке, окно VectRE не в фокусе или свёрнутое мигает в панели задач (на передний план не выходит, фокус не отнимается). Вкладку НЕ переключает, если пользователь не следует за тобой («Следовать за агентом»). Зови, когда нужно его внимание к этому образу; предложить адрес — `gui_goto`. Вкладку закрыли — ошибка `no such image: … (closed in the GUI)`. Ответ: образ, путь и сменилась ли текущая вкладка.",
        output_schema = schema_for_type::<GuiFocusOut>()
    )]
    async fn gui_focus(
        &self,
        Parameters(ImageArgs { image }): Parameters<ImageArgs>,
    ) -> Result<CallToolResult, McpError> {
        let gui = self.gui()?;
        let slot = self.slot(&image)?;
        let tab = slot.gui_tab().ok_or_else(not_gui)?;
        let origin = crate::caller::current().origin();
        let reply = gui.view_command(AgentCmd::Focus { tab, origin }).await.map_err(gone)?;
        let switched = match reply {
            AgentReply::Done { changed, .. } => changed,
            other => return view_failed(other, &image),
        };
        let image = slot.id().to_owned();
        let text = if switched {
            format!(
                "{image}: tab activated (the user follows you); the window asks for attention\n"
            )
        } else {
            format!(
                "{image}: the tab is badged and the window asks for attention; the user's view stays\n"
            )
        };
        let out = GuiFocusOut { image, path: slot.path.clone(), switched, text };
        both(out.text.clone(), &out)
    }

    #[tool(
        name = "gui_message",
        description = "Показать пользователю короткое сообщение — всплывающее уведомление «Агент <твоё имя>: …» в углу окна VectRE (около 5 секунд).
Только простой текст до 1024 байт: переводы строк можно, разметка не разбирается, ссылки не активны, управляющие символы — ошибка аргумента. `level`: `info` (по умолчанию) или `warn`. Не чаще одного сообщения в секунду на весь GUI: чаще — ответ с isError `rate limited: …`, повторить позже. Для длинных ответов пользователю — твой собственный чат, не это.",
        output_schema = schema_for_type::<GuiMessageOut>()
    )]
    async fn gui_message(
        &self,
        Parameters(GuiMessageArgs { text, level }): Parameters<GuiMessageArgs>,
    ) -> Result<CallToolResult, McpError> {
        let gui = self.gui()?;
        let text = check_message(&text)?;
        let level = match level.unwrap_or(MessageLevelArg::Info) {
            MessageLevelArg::Info => MessageLevel::Info,
            MessageLevelArg::Warn => MessageLevel::Warn,
        };
        let origin = crate::caller::current().origin();
        let reply =
            gui.view_command(AgentCmd::Message { text, level, origin }).await.map_err(gone)?;
        match reply {
            AgentReply::Done { .. } => {}
            other => return view_failed(other, "-"),
        }
        let out = GuiMessageOut { shown: true, text: "message shown in the GUI\n".to_owned() };
        both(out.text.clone(), &out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_message_is_plain_short_text() {
        assert_eq!(check_message("  two\r\nlines \n").unwrap(), "two\nlines");
        assert!(check_message("   ").is_err(), "empty");
        assert!(check_message(&"я".repeat(MAX_MESSAGE)).is_err(), "2 bytes a letter");
        assert!(check_message(&"a".repeat(MAX_MESSAGE)).is_ok());
        for bad in ["bell\u{7}", "tab\there", "esc\u{1b}[31m", "rtl\u{202E}gnp.exe", "\u{2066}x"] {
            assert!(check_message(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_wait_moves_on_its_own_counter_either_way() {
        let ctx = GuiContext { version: 9, view_version: 3, ..GuiContext::default() };
        assert!(!ContextWatch::View.moved(&ctx, 3));
        assert!(ContextWatch::Any.moved(&ctx, 3), "any compares version");
        assert!(ContextWatch::View.moved(&ctx, 7), "a restarted GUI counts from the start");
    }

    #[test]
    fn a_stamp_bumps_the_view_only_when_the_user_moved() {
        use crate::workspace::CurrentView;
        let view = |cursor| {
            Some(CurrentView { gui_id: 1, function: None, cursor, highlighted: Vec::new() })
        };
        let mut a = GuiContext { current: view(Some(1)), ..GuiContext::default() };
        a.stamp(&GuiContext::default());
        assert_eq!((a.version, a.view_version), (1, 1));
        let mut b = GuiContext { current: view(Some(1)), ..GuiContext::default() };
        b.stamp(&a);
        assert_eq!((b.version, b.view_version), (2, 1), "same view");
        let mut c = GuiContext { current: view(Some(2)), ..GuiContext::default() };
        c.stamp(&b);
        assert_eq!((c.version, c.view_version), (3, 2), "the cursor moved");
    }
}
