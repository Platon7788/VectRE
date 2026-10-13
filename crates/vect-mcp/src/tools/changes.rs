//! `changes` (MCP-1, дизайн 2026-10-05 §4.3): события кольца изменений —
//! что переименовали, прокомментировали, сделали функцией, какие вкладки
//! открыли и закрыли — с номером `seq`, кто и когда. Длинный опрос вместо
//! уведомлений: `since` + `timeout_ms`. Отстал больше кольца — `missed` и
//! `resync: true`. Тот же ответ — в `gui_context(changes_since)`.
//! Подписка (`resources/updated` ресурса `vectre://changes`) — в `lib.rs`.

use std::fmt::Write as _;
use std::time::Duration;

use rmcp::handler::server::common::schema_for_type;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::CallToolResult;
use rmcp::service::RequestContext;
use rmcp::{ErrorData as McpError, RoleServer, tool, tool_router};

use super::args::{ChangeOut, ChangesArgs, ChangesOut};
use super::{both, invalid, read_failed};
use crate::VectServer;
use crate::changes::Since;
use crate::workspace::ReadError;

/// Ждать дольше `changes` не ждёт (как `gui_context`).
pub const MAX_WAIT_MS: u64 = 30_000;
/// Событий в ответе по умолчанию.
pub const DEFAULT_LIMIT: usize = 100;
/// Событий в ответе не больше.
pub const MAX_LIMIT: usize = 1000;

impl VectServer {
    /// Ответ «события после `since`» — общий у `changes` и `gui_context`.
    pub(crate) fn changes_out(&self, since: u64, limit: usize) -> ChangesOut {
        let Since { changes, next_seq, missed, resync } = self.ws.changes().since(since, limit);
        let changes: Vec<ChangeOut> = changes
            .into_iter()
            .map(|c| {
                let (image, path) = match &c.image {
                    Some(key) => {
                        let (id, path) = self.ws.id_for_path(key, c.project.as_deref());
                        (Some(id), Some(path))
                    }
                    None => (None, None),
                };
                ChangeOut {
                    seq: c.seq,
                    kind: c.kind.key().to_owned(),
                    image,
                    path,
                    addr: c.addr,
                    old: c.old,
                    new: c.new,
                    by: vect_project::origin::label(&c.origin).to_owned(),
                    at_ms: c.at_ms,
                }
            })
            .collect();
        let mut text = format!("changes: {} after #{since}, next_seq {next_seq}", changes.len());
        if resync {
            let _ = write!(text, ", {missed} missed — resync what you hold");
        }
        text.push('\n');
        for c in &changes {
            let _ = write!(text, "  #{} {} by {}", c.seq, c.kind, c.by);
            if let Some(i) = &c.image {
                let _ = write!(text, " {i}");
            }
            if let Some(a) = c.addr {
                let _ = write!(text, " {a:#x}");
            }
            match (&c.old, &c.new) {
                (Some(o), Some(n)) => {
                    let _ = write!(text, ": {o:?} -> {n:?}");
                }
                (None, Some(n)) => {
                    let _ = write!(text, ": {n:?}");
                }
                _ => {}
            }
            text.push('\n');
        }
        ChangesOut { changes, next_seq, missed, resync, text }
    }
}

#[tool_router(router = changes_tool_router, vis = "pub(crate)")]
impl VectServer {
    #[tool(
        name = "changes",
        description = "Что изменилось в анализе: переименования, комментарии, «сделать функцией», отмены, открытые и закрытые образы (вкладки), конец анализа — кто (человек или агент) и когда, с номером `seq`. Держишь у себя имена или декомпиляции — спрашивай `changes(since=next_seq)` и перечитывай только тронутое; `timeout_ms` (до 30 000) — ждать нового события (длинный опрос). Отстал больше 4096 событий или `since` из прошлой жизни хоста (перезапуск, смена хоста за мостом `--stdio`) — `resync: true` (`missed` — сколько выпало): перечитай всё, что держишь. Ничего не меняет.",
        output_schema = schema_for_type::<ChangesOut>()
    )]
    async fn changes(
        &self,
        Parameters(ChangesArgs { since, timeout_ms, limit }): Parameters<ChangesArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let limit = limit.unwrap_or(DEFAULT_LIMIT);
        if limit == 0 || limit > MAX_LIMIT {
            return Err(invalid(format!("limit is {limit}, expected 1..={MAX_LIMIT}")));
        }
        let wait_ms = timeout_ms.unwrap_or(0);
        if wait_ms > MAX_WAIT_MS {
            return Err(invalid(format!("timeout_ms is {wait_ms}, at most {MAX_WAIT_MS}")));
        }
        let ring = self.ws.changes();
        let since = match since {
            Some(s) => s,
            // Без `since` — последние `limit` событий.
            None => ring.last_seq().saturating_sub(limit as u64),
        };
        if wait_ms > 0 && ring.last_seq() <= since {
            let wait = ring.wait_after(since, Duration::from_millis(wait_ms));
            tokio::select! {
                biased;
                () = ctx.ct.cancelled() => return Err(read_failed(ReadError::Cancelled)),
                () = self.shutdown.cancelled() => {}
                () = wait => {}
            }
        }
        let out = self.changes_out(since, limit);
        both(out.text.clone(), &out)
    }
}
