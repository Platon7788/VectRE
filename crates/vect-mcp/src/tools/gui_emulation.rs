//! A GUI-only proposal plus a receipt. No tools here call the guest runner.

use super::*;
use crate::caller::{Authed, BRIDGE_KEY};
use crate::emulation::outcome::ReceiptOut;
use crate::emulation::request::{Abi, Budget, CallArg, CallInput};
use crate::emulation::{Decision, Principal};
use crate::status::{State, Status, both_with, code};
use crate::workspace::{AgentCmd, AgentReply};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::sync::PoisonError;

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct OfferArgs {
    /// Numeric tab from GUI context. Paths, aliases and unopened images are not accepted.
    tab: u64,
    /// One absolute virtual address inside executable code of the already loaded PE.
    addr: u64,
    abi: Option<Abi>,
    #[serde(default)]
    args: Vec<CallArg>,
    #[serde(default)]
    budget: Budget,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct ReceiptArgs {
    /// Opaque capability returned by emulate_request. Keep it private.
    ticket: String,
}

#[derive(Serialize, JsonSchema)]
struct OfferOut {
    decision: &'static str,
    ticket: String,
}

fn principal(ctx: &RequestContext<RoleServer>) -> Option<Principal> {
    let auth = ctx.extensions.get::<axum::http::request::Parts>()?.extensions.get::<Authed>()?;
    if let Some(key) = &auth.key_generation {
        return Some(Principal::Named(key.clone()));
    }
    if auth.key.as_deref() == Some(BRIDGE_KEY) {
        return Some(Principal::Bridge);
    }
    auth.shared_token.then_some(Principal::SharedToken)
}

fn receipt(decision: Decision) -> Result<CallToolResult, McpError> {
    let label = decision.label();
    let (state, code) = match &decision {
        Decision::Pending => (State::Pending, Some(code::AWAITING_HUMAN)),
        Decision::Running => (State::Pending, None),
        Decision::Declined => (State::Refused, Some(code::DECLINED_BY_HUMAN)),
        Decision::Expired => (State::Gone, Some(code::EXPIRED)),
        Decision::Cancelled => (State::Cancelled, None),
        Decision::Returned { .. } => (State::Ok, None),
        Decision::Stopped { .. } if decision.is_budget() => {
            (State::BudgetExhausted, Some(code::BUDGET_EXHAUSTED))
        }
        Decision::Stopped { .. } => (State::Partial, None),
        Decision::Refused { .. } if decision.is_budget() => {
            (State::Refused, Some(code::BUDGET_EXHAUSTED))
        }
        Decision::Refused { .. } => (State::Refused, None),
    };
    let text = if state == State::Refused && decision.is_budget() {
        "budget_exhausted: emulation setup was refused".to_owned()
    } else {
        format!("emulation proposal: {label}\n")
    };
    let mut result = both_with(text, &ReceiptOut::new(decision), &Status::with(state, code, None))?;
    if matches!(state, State::Refused | State::Gone | State::Cancelled) {
        result.is_error = Some(true);
    }
    Ok(result)
}

#[tool_router(router = gui_emulation_tool_router, vis = "pub(crate)")]
impl VectServer {
    #[tool(
        name = "emulate_request",
        description = "Предложить один ограниченный запуск функции открытого PE пользователю GUI. Сам инструмент ничего не запускает; решение принимает оператор.",
        output_schema = schema_for_type::<OfferOut>()
    )]
    async fn emulate_request(
        &self,
        Parameters(offer): Parameters<OfferArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let Some(principal) = principal(&ctx) else {
            return Ok(refused("emulation proposals require authenticated GUI access"));
        };
        let OfferArgs { tab, addr, abi, args, budget } = offer;
        let admitted = CallInput { addr, abi, args, budget }.validate().map_err(invalid)?;
        let Some(gui) = self.ws.gui_backend() else {
            return Err(invalid("emulation proposals are only supported by the GUI host"));
        };
        // Can't express a path, cause an open, or access the original bytes
        // from disk. Resolve this exact already loaded tab in the in-memory context.
        let snapshot = gui.context();
        let Some(tab) = snapshot.tabs.iter().find(|info| info.tab.gui_id == tab) else {
            return Err(invalid("no such loaded GUI tab"));
        };
        #[cfg(windows)]
        if !vect_perf::recorded_path::is_plain_text(&tab.path) {
            return Err(invalid("emulation requires a local PE tab"));
        }
        let image =
            tab.image.as_deref().ok_or_else(|| invalid("emulation requires a loaded PE tab"))?;
        let (request, limits) = admitted.bind(image).map_err(invalid)?;
        let origin = principal.origin();
        let inserted = self
            .emulation
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .add(principal, request, limits, origin);
        let Some((ticket, proposal)) = inserted else {
            return Ok(refused("an emulation proposal is already pending or running"));
        };
        // If the request is cancelled while waiting on the UI reply, revoke
        // the unapproved proposal; a dropped future must not leave it runnable.
        let mut revoke = RevokeOnDrop(Some(proposal.clone()));
        let delivery = gui.view_command(AgentCmd::Emulate { tab: tab.tab, proposal });
        let reply = tokio::select! {
            biased;
            () = ctx.ct.cancelled() => return Err(read_failed(ReadError::Cancelled)),
            () = self.shutdown.cancelled() => return Err(McpError::internal_error("GUI is closing", None)),
            reply = delivery => reply.map_err(|_| McpError::internal_error("GUI is unavailable", None))?,
        };
        match reply {
            AgentReply::Done { changed: true, change: None } => {
                revoke.0 = None;
                let text = "emulation proposal: waiting for the local operator";
                let status = Status::pending(code::AWAITING_HUMAN, ticket.clone(), text);
                both_with(text, &OfferOut { decision: "pending", ticket }, &status)
            }
            AgentReply::Gone(_) => Err(invalid("the GUI tab changed before the proposal arrived")),
            AgentReply::Refused(_) | AgentReply::Failed(_) => {
                Ok(refused("the GUI refused the emulation proposal"))
            }
            _ => Err(McpError::internal_error("unexpected emulation proposal reply", None)),
        }
    }

    #[tool(
        name = "emulate_status",
        description = "Прочитать состояние своей просьбы об эмуляции по непрозрачному билету. Не подтверждает и не запускает выполнение.",
        output_schema = schema_for_type::<ReceiptOut>()
    )]
    async fn emulate_status(
        &self,
        Parameters(ReceiptArgs { ticket }): Parameters<ReceiptArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let Some(principal) = principal(&ctx) else {
            return Ok(refused("emulation receipts require authenticated GUI access"));
        };
        let status = if ticket.len() == 32 && ticket.bytes().all(|b| b.is_ascii_hexdigit()) {
            self.emulation.lock().unwrap_or_else(PoisonError::into_inner).get(&principal, &ticket)
        } else {
            None
        };
        match status {
            Some(status) => receipt(status),
            None => Ok(refused("expired: no matching emulation ticket")),
        }
    }
}

struct RevokeOnDrop(Option<Arc<crate::EmulationProposal>>);

impl Drop for RevokeOnDrop {
    fn drop(&mut self) {
        if let Some(proposal) = self.0.take() {
            proposal.expire();
        }
    }
}
