//! MCP-2 (дизайн §5.3), только GUI-хост: `gui_open` — открыть образ
//! вкладкой; `close_request` / `close_status` — попросить человека закрыть
//! вкладку (GUI сам ничего не закрывает: решает человек, просьба истекает
//! через [`crate::CLOSE_TTL`]); `analysis_control` — пауза и продолжение
//! автоанализа вкладки через шлюз записей агента.

use std::time::Duration;

use super::args::{
    AnalysisControlArgs, AnalysisControlOut, CloseOut, CloseRequestArgs, CloseStatusArgs,
    GuiOpenArgs, GuiOpenOut,
};
use super::*;
use crate::status::{Status, both_with, code};
use crate::workspace::{
    AgentCmd, AgentReply, CloseRequest, CloseState, ContextWatch, GuiActionFailure, GuiContext,
};

/// Дольше `close_status` не ждёт.
pub const MAX_CLOSE_WAIT_MS: u64 = 30_000;

/// Ошибка действия GUI как ответ: отказ — `is_error` с текстом, вкладки нет
/// — `invalid_params` «no such image», прочее — по роду.
fn action_failed(e: GuiActionFailure) -> Result<CallToolResult, McpError> {
    match e {
        GuiActionFailure::Refused(text) => Ok(refused(text)),
        GuiActionFailure::Internal(text) => Err(McpError::internal_error(text, None)),
        e => Err(invalid(e)),
    }
}

/// Ответ о просьбе `r`: решённая человеком — `ok` или отказ с кодом;
/// ждущая — `pending` с билетом.
fn close_answer(r: &CloseRequest) -> Result<CallToolResult, McpError> {
    let out = CloseOut {
        ticket: r.ticket,
        decision: r.state.key().to_owned(),
        path: r.path.display().to_string(),
        origin: r.origin.clone(),
    };
    let path = &out.path;
    match r.state {
        CloseState::Pending => {
            let text = format!(
                "close request {} for {path}: waiting for the user (the GUI shows «агент просит \
                 закрыть» with Close / No; it expires in {} min)",
                r.ticket,
                crate::CLOSE_TTL.as_secs() / 60
            );
            let status = Status::pending(code::AWAITING_HUMAN, r.ticket.to_string(), text.clone());
            both_with(format!("{text}\n"), &out, &status)
        }
        CloseState::Approved => {
            both(format!("close request {}: the user closed {path}\n", r.ticket), &out)
        }
        CloseState::Declined => Ok(refused(format!(
            "declined_by_human: the user declined to close {path} (close request {})",
            r.ticket
        ))),
        CloseState::Expired => Ok(refused(format!(
            "expired: the user did not answer the close request {} for {path} in {} min",
            r.ticket,
            crate::CLOSE_TTL.as_secs() / 60
        ))),
    }
}

fn find_request(ctx: &GuiContext, ticket: u64) -> Option<&CloseRequest> {
    ctx.close_requests.iter().find(|r| r.ticket == ticket)
}

#[tool_router(router = gui_requests_tool_router, vis = "pub(crate)")]
impl VectServer {
    #[tool(
        name = "gui_open",
        description = "Открыть образ (PE, дамп, папку дампа, сырой регион — аргументы как у `open`) в GUI вкладкой — как перетаскивание; уже открытый — его вкладка (одна на образец в каждом проекте и одна без проекта; копия под другим путём — та же). Ответ: идентификатор, вкладка, `in_project` и `project`. `project` — открытый проект GUI (путь или имя), чьей вкладкой станет файл: его образец, иначе отказ; файл во вкладках нескольких проектов без `project` — отказ со списком. Файл вне проектов — вкладка без проекта (правки — в хранилище образца); `into_project: true` образец в проект не добавляет (это делает человек), ответ — `warning`. `open` у GUI-хоста делает то же.",
        output_schema = schema_for_type::<GuiOpenOut>()
    )]
    async fn gui_open(
        &self,
        Parameters(GuiOpenArgs { path, project, into_project, region }): Parameters<GuiOpenArgs>,
    ) -> Result<CallToolResult, McpError> {
        if self.ws.gui_backend().is_none() {
            return Err(invalid(GuiActionFailure::NotGui("gui_open")));
        }
        self.remember_region_args(&path, &region)?;
        let (id, slot, warning) =
            self.ws.open_image_in(path.clone(), project).await.map_err(open_failed)?;
        let tab = slot.gui_tab().map_or(0, |t| t.gui_id);
        let project = slot.gui_project().map(|p| p.display().to_string());
        let in_project = project.is_some();
        let mut warnings: Vec<String> = warning.into_iter().collect();
        if into_project && !in_project {
            warnings.push(
                "into_project: the GUI does not add a sample to a project on an agent's behalf \
                 (the human does it in the project hub); the file is open as a tab without the \
                 project, its edits go to the sample store"
                    .to_owned(),
            );
        }
        let warning = (!warnings.is_empty()).then(|| warnings.join("; "));
        let mut text = format!(
            "{id}: {path} open in the GUI (tab {tab}, {})",
            match &project {
                Some(p) => format!("in the project {p}"),
                None => "without a project".to_owned(),
            }
        );
        if let Some(w) = &warning {
            let _ = write!(text, "\nwarning: {w}");
        }
        super::images::region_notes(slot.image(), &mut text);
        text.push('\n');
        let out = GuiOpenOut { image: id.0, path, tab, in_project, project, warning };
        both(text, &out)
    }

    #[tool(
        name = "close_request",
        description = "Попросить пользователя закрыть вкладку образа. GUI ничего не закрывает сам: в панели агентов появляется «агент <ты> просит закрыть <образ> [Закрыть] [Нет]»; ответ — `pending` с билетом (`status.ticket`). Решение — `close_status(ticket)`: `approved`, `declined` (isError `declined_by_human`), `expired` (10 мин без ответа, isError `expired`). `close` только забывает идентификатор.",
        output_schema = schema_for_type::<CloseOut>()
    )]
    async fn close_request(
        &self,
        Parameters(CloseRequestArgs { image }): Parameters<CloseRequestArgs>,
    ) -> Result<CallToolResult, McpError> {
        let slot = self.slot(&image)?;
        let origin = crate::caller::current().origin();
        let reply = match self
            .ws
            .tab_command("close_request", &slot, |tab| AgentCmd::CloseRequest { tab, origin })
            .await
        {
            Ok(r) => r,
            Err(e) => return action_failed(e),
        };
        let AgentReply::Ticket { ticket } = reply else {
            return Err(McpError::internal_error(
                format!("unexpected reply of the GUI to close_request: {reply:?}"),
                None,
            ));
        };
        let ctx = self.ws.gui_context().unwrap_or_default();
        match find_request(&ctx, ticket) {
            Some(r) => close_answer(r),
            None => Err(McpError::internal_error(
                format!("the GUI issued close request {ticket} but does not publish it"),
                None,
            )),
        }
    }

    #[tool(
        name = "close_status",
        description = "Решение пользователя по просьбе `close_request`: `pending` (ещё не ответил), `approved` (вкладка закрыта), `declined` (isError `declined_by_human`), `expired` (isError `expired`). `wait_ms` (до 30 000) — ждать решения, а не спрашивать в цикле.",
        output_schema = schema_for_type::<CloseOut>()
    )]
    async fn close_status(
        &self,
        Parameters(CloseStatusArgs { ticket, wait_ms }): Parameters<CloseStatusArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let Some(gui) = self.ws.gui_backend() else {
            return Err(invalid(GuiActionFailure::NotGui("close_status")));
        };
        let wait_ms = wait_ms.unwrap_or(0);
        if wait_ms > MAX_CLOSE_WAIT_MS {
            return Err(invalid(format!("wait_ms is {wait_ms}, at most {MAX_CLOSE_WAIT_MS}")));
        }
        let deadline = tokio::time::Instant::now() + Duration::from_millis(wait_ms);
        let mut snapshot = gui.context();
        loop {
            let pending = match find_request(&snapshot, ticket) {
                None => {
                    return Ok(refused(format!(
                        "expired: no close request {ticket} in the GUI (it was decided more than \
                         {} min ago, or the GUI restarted)",
                        crate::CLOSE_TTL.as_secs() / 60
                    )));
                }
                Some(r) => r.state == CloseState::Pending,
            };
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            if !pending || left.is_zero() {
                return close_answer(find_request(&snapshot, ticket).expect("found above"));
            }
            let wait = gui.wait_context(snapshot.version, ContextWatch::Any, left);
            snapshot = tokio::select! {
                biased;
                () = ctx.ct.cancelled() => return Err(read_failed(ReadError::Cancelled)),
                () = self.shutdown.cancelled() => {
                    return Err(McpError::internal_error("VectRE GUI is closing", None));
                }
                got = wait => got.map_err(|e| McpError::internal_error(e.to_string(), None))?,
            };
        }
    }

    #[tool(
        name = "analysis_control",
        description = "Пауза (`action: pause`) или продолжение (`resume`) автоанализа вкладки образа — как кнопка «Пауза» GUI; через шлюз записей агента: на паузе записей агентов — isError `writes_paused`. Ход — `analysis_status`.",
        output_schema = schema_for_type::<AnalysisControlOut>()
    )]
    async fn analysis_control(
        &self,
        Parameters(AnalysisControlArgs { image, action }): Parameters<AnalysisControlArgs>,
    ) -> Result<CallToolResult, McpError> {
        let pause = match action.as_str() {
            "pause" => true,
            "resume" => false,
            other => {
                return Err(invalid(format!("action {other:?}: expected `pause` or `resume`")));
            }
        };
        let slot = self.slot(&image)?;
        let origin = crate::caller::current().origin();
        let reply = match self
            .ws
            .tab_command("analysis_control", &slot, |tab| AgentCmd::Analysis { tab, pause, origin })
            .await
        {
            Ok(r) => r,
            Err(e) => return action_failed(e),
        };
        let AgentReply::Done { changed, .. } = reply else {
            return Err(McpError::internal_error(
                format!("unexpected reply of the GUI to analysis_control: {reply:?}"),
                None,
            ));
        };
        let image = slot.id().to_owned();
        let text = format!(
            "{image}: autoanalysis {}{}\n",
            if pause { "paused" } else { "resumed" },
            if changed { "" } else { " (it already was)" }
        );
        both(text, &AnalysisControlOut { image, paused: pause, changed })
    }
}
