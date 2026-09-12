//! Долгие переписи как задачи MCP (SEP-2663, `io.modelcontextprotocol/tasks`).
//!
//! Клиент, объявивший расширение `tasks`, на `ssa_census` (всегда) и
//! `census` (на образах больше [`TASK_THRESHOLD`] функций) получает не
//! ответ, а задачу: `tools/call` возвращает `CreateTaskResult` сразу, дальше
//! клиент опрашивает `tasks/get` и может послать `tasks/cancel`. Клиент без
//! `tasks` получает обычный ответ тем же вычислением.
//!
//! Тело задачи — то же [`ImageSlot::with_db`], что у инструментов: снимок в
//! `spawn_blocking`, повтор после патча. Перепись идёт **по функциям**
//! (`ssa_verdict` / `function_census` каждой, потом свёртка по мемо), и
//! между функциями замыкание смотрит на токен отмены: `tasks/cancel`
//! переводит задачу в `cancelled` сразу (`select!` на `TaskContext::cancelled`),
//! а блокирующий поток отпускает снимок на ближайшей функции.
//!
//! Ход — раз в [`PROGRESS_EVERY`] функций и в конце: `statusMessage` задачи
//! (`"1200/2602 функций"`, видно в `tasks/get`) и, если запрос нёс
//! `progressToken`, `notifications/progress`. Транспорт без сессий
//! (2026-07-28, ответ JSON) уведомления после ответа доставить не может —
//! там ход виден только через `tasks/get`; сессионному клиенту (SSE) уходят
//! оба.
//!
//! Токен запроса (`RequestContext::ct`) в задачу **не** передаётся: у
//! транспорта без сессий он гасится сразу после ответа `CreateTaskResult`, и
//! привязанная к нему задача умирала бы, не начав. Задачу отменяет только
//! `tasks/cancel`.

use std::sync::Arc;

use rmcp::model::{
    CallToolRequestParams, CallToolResult, ProgressNotificationParam, ProgressToken, Task,
};
use rmcp::service::{Peer, RequestContext};
use rmcp::task_manager::{TaskContext, TaskExit, TaskOptions};
use rmcp::{ErrorData as McpError, RoleServer};
use serde::de::DeserializeOwned;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use vect_db::queries::functions;

use crate::VectServer;
use crate::tools::args::{CensusArgs, SsaCensusArgs};
use crate::tools::{
    DEFAULT_STATES, DEFAULT_TOP, both, census_out, census_walk, read_failed, ssa_census_out,
    ssa_census_walk,
};
use crate::workspace::ImageSlot;

/// `census` становится задачей на образах, где функций больше этого.
pub const TASK_THRESHOLD: usize = 1000;

/// Раз в сколько функций перепись сообщает о ходе.
pub const PROGRESS_EVERY: usize = 100;

/// Куда перепись сообщает о ходе: `(сделано, всего)` раз в
/// [`PROGRESS_EVERY`] функций и в конце. [`Progress::none`] — обычный
/// инструмент, которому ход не нужен.
#[derive(Clone, Default)]
pub struct Progress(Option<mpsc::UnboundedSender<(usize, usize)>>);

impl Progress {
    pub fn none() -> Self {
        Self(None)
    }

    /// Ещё одна функция готова.
    pub fn step(&self, done: usize, total: usize) {
        if let Some(tx) = &self.0
            && (done.is_multiple_of(PROGRESS_EVERY) || done == total)
        {
            // Получатель ушёл — задача уже отменена; сообщать некому.
            let _ = tx.send((done, total));
        }
    }
}

/// Какая перепись и с какими аргументами.
#[derive(Debug, Clone, Copy)]
pub enum CensusKind {
    Ssa { states: usize },
    Lifter { top: usize, intrinsics: bool },
}

/// Аргументы инструмента из запроса — тем же путём и с тем же текстом
/// ошибки, что `Parameters<T>` у SDK.
fn arguments<T: DeserializeOwned>(request: &CallToolRequestParams) -> Result<T, McpError> {
    let object = request.arguments.clone().unwrap_or_default();
    serde_json::from_value(serde_json::Value::Object(object)).map_err(|e| {
        McpError::invalid_params(format!("failed to deserialize parameters: {e}"), None)
    })
}

impl VectServer {
    /// Быть ли вызову задачей: `Some(task)` — задача запущена и клиенту
    /// уходит `CreateTaskResult`; `None` — обычный путь через маршрутизатор.
    /// Звать только для клиента, объявившего `tasks`.
    pub(crate) async fn task_for(
        &self,
        request: &CallToolRequestParams,
        ctx: &RequestContext<RoleServer>,
    ) -> Result<Option<Task>, McpError> {
        let (image, kind) = match request.name.as_ref() {
            "ssa_census" => {
                let SsaCensusArgs { image, states } = arguments(request)?;
                (image, CensusKind::Ssa { states: states.unwrap_or(DEFAULT_STATES) })
            }
            "census" => {
                let CensusArgs { image, top, intrinsics } = arguments(request)?;
                (image, CensusKind::Lifter { top: top.unwrap_or(DEFAULT_TOP), intrinsics })
            }
            _ => return Ok(None),
        };
        let slot = self.slot(&image)?;
        if matches!(kind, CensusKind::Lifter { .. }) {
            // Маленький образ переписывается быстрее, чем клиент успеет
            // спросить `tasks/get`; список функций всё равно нужен переписи.
            let n = slot
                .with_db(ctx.ct.clone(), |db, img| functions(db, img).len())
                .await
                .map_err(read_failed)?;
            if n <= TASK_THRESHOLD {
                return Ok(None);
            }
        }
        Ok(Some(self.spawn_census(slot, kind, ctx.meta.get_progress_token(), ctx.peer.clone())))
    }

    /// Запустить перепись как задачу.
    fn spawn_census(
        &self,
        slot: Arc<ImageSlot>,
        kind: CensusKind,
        progress_token: Option<ProgressToken>,
        peer: Peer<RoleServer>,
    ) -> Task {
        let options = TaskOptions::default().with_status_message("0 функций");
        self.tasks.spawn(options, move |tctx| {
            Box::pin(async move {
                // Токен вычисления: гасится по `tasks/cancel` — мостом из
                // `TaskContext::cancelled`, — и его видит замыкание между
                // функциями.
                let ct = CancellationToken::new();
                let bridge = tokio::spawn({
                    let tctx = tctx.clone();
                    let ct = ct.clone();
                    async move {
                        tctx.cancelled().await;
                        ct.cancel();
                    }
                });
                let (tx, rx) = mpsc::unbounded_channel();
                let reporter = tokio::spawn(report(rx, tctx, progress_token, peer));

                let path = slot.path.clone();
                let progress = Progress(Some(tx));
                let work = {
                    let ct = ct.clone();
                    slot.with_db(ct.clone(), move |db, img| {
                        let bits = img.parsed(db).bits();
                        match kind {
                            CensusKind::Ssa { states } => {
                                let c = ssa_census_walk(db, img, states, &ct, &progress)?;
                                let (text, out) = ssa_census_out(&path, bits, c);
                                Some(both(text, &out))
                            }
                            CensusKind::Lifter { top, intrinsics } => {
                                let c = census_walk(db, img, &ct, &progress)?;
                                let (text, out) = census_out(&path, bits, c, top, intrinsics);
                                Some(both(text, &out))
                            }
                        }
                    })
                };
                let out: Result<CallToolResult, TaskExit> = tokio::select! {
                    _ = ct.cancelled() => Err(TaskExit::Cancelled),
                    r = work => match r {
                        Ok(Some(answer)) => answer.map_err(TaskExit::Error),
                        Ok(None) => Err(TaskExit::Cancelled),
                        Err(e) => Err(TaskExit::Error(read_failed(e))),
                    },
                };
                bridge.abort();
                if out.is_err() {
                    // Отменено или упало: последний отчёт уже никому не нужен,
                    // а ждать его — ждать блокирующий поток.
                    reporter.abort();
                } else {
                    // Замыкание вернулось, отправитель закрыт: последний
                    // отчёт («всего/всего») ляжет в задачу до её завершения.
                    let _ = reporter.await;
                }
                out
            })
        })
    }
}

/// Доносить ход до клиента: `statusMessage` задачи всегда, уведомление
/// `notifications/progress` — если запрос нёс `progressToken` и транспорт
/// ещё открыт (без сессий он закрыт с момента ответа; ошибка — не событие).
async fn report(
    mut rx: mpsc::UnboundedReceiver<(usize, usize)>,
    tctx: TaskContext,
    token: Option<ProgressToken>,
    peer: Peer<RoleServer>,
) {
    while let Some((done, total)) = rx.recv().await {
        let message = format!("{done}/{total} функций");
        tctx.set_status_message(&message);
        if let Some(token) = &token {
            let param = ProgressNotificationParam::new(token.clone(), done as f64)
                .with_total(total as f64)
                .with_message(message);
            let _ = peer.notify_progress(param).await;
        }
    }
}
