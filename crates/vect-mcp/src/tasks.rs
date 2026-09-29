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
//! привязанная к нему задача умирала бы, не начав. Задачу отменяет
//! `tasks/cancel` — или `TaskManager`, роняя её будущее (TTL истёк,
//! `shutdown`): на токене вычисления висит `DropGuard`, так что любая
//! смерть будущего гасит токен, и обход останавливается на ближайшей
//! функции, а мост и репортёр уходят вместе с ним.
//!
//! Патч посреди обхода отменяет снимок salsa; `with_db` повторяет
//! замыкание на новой ревизии, и счётчик хода начинается с нуля (вердикты
//! уже в мемо — второй проход быстрый). Повторов не больше
//! [`crate::MAX_ATTEMPTS`], дальше `ReadError::Starved` → `TaskExit::Error`
//! (задача `failed`).

use std::sync::Arc;

use rmcp::model::{
    CallToolRequestParams, CallToolResult, ProgressNotificationParam, ProgressToken, Task,
};
use rmcp::service::{Peer, RequestContext};
use rmcp::task_manager::{DEFAULT_TASK_TTL_MS, TaskContext, TaskExit, TaskOptions};
use rmcp::{ErrorData as McpError, RoleServer};
use serde::de::DeserializeOwned;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use vect_db::queries::function_bounds;

use crate::VectServer;
use crate::tools::args::{CensusArgs, SsaCensusArgs};
use crate::tools::{
    DEFAULT_TOP, Stop, both, census_out, census_walk, read_failed, ssa_census_out, ssa_census_walk,
    states_arg, with_perf,
};
use crate::workspace::{ImageSlot, ReadError};

/// Сколько задача живёт без ответа, прежде чем `TaskManager` уронит её как
/// `failed`, и сколько её итог хранится после: час.
///
/// TTL у `rmcp` 3.3 отсчитывается от **создания** задачи и ходом не
/// продлевается, а `ssa_census` большого образа идёт минутами (дамп — и
/// дольше): 5 минут SDK ([`DEFAULT_TASK_TTL_MS`]) убивали живую перепись
/// на полпути. Итог задачи — текст в килобайты, час хранения ничего не
/// стоит. Меньший TTL задаётся явно ([`crate::VectServer::with_task_ttl_ms`]).
pub const DEFAULT_TTL_MS: u64 = 60 * 60 * 1000;

const _: () = assert!(DEFAULT_TTL_MS >= DEFAULT_TASK_TTL_MS);

/// `census` становится задачей на образах, где функций больше этого.
pub const TASK_THRESHOLD: usize = 1000;

/// Раз в сколько функций перепись сообщает о ходе.
pub const PROGRESS_EVERY: usize = 100;

/// Куда перепись сообщает о ходе: `(сделано, всего)` раз в
/// [`PROGRESS_EVERY`] функций и в конце. [`Progress::none`] — обычный
/// инструмент, которому ход не нужен.
///
/// С фичей `test-hooks` несёт ещё засов обхода
/// ([`crate::test_hooks::WalkGate`]); без неё поля нет вовсе.
#[derive(Clone, Default)]
pub struct Progress {
    tx: Option<mpsc::UnboundedSender<(usize, usize)>>,
    #[cfg(feature = "test-hooks")]
    gate: Option<Arc<crate::test_hooks::WalkGate>>,
}

impl Progress {
    pub fn none() -> Self {
        Self::default()
    }

    /// Ход обхода сервера `server`: никуда (обычный инструмент; задача
    /// добавляет отправителя — [`Self::reporting_to`]); с `test-hooks` — и
    /// через засов сервера.
    pub(crate) fn of_walk(
        #[cfg_attr(not(feature = "test-hooks"), expect(unused_variables))] server: &VectServer,
    ) -> Self {
        Self {
            tx: None,
            #[cfg(feature = "test-hooks")]
            gate: server.walk_gate.clone(),
        }
    }

    /// Тот же ход, но с отчётом в `tx`.
    pub(crate) fn reporting_to(mut self, tx: mpsc::UnboundedSender<(usize, usize)>) -> Self {
        self.tx = Some(tx);
        self
    }

    /// Ещё одна функция готова.
    pub fn step(&self, done: usize, total: usize) {
        if let Some(tx) = &self.tx
            && (done.is_multiple_of(PROGRESS_EVERY) || done == total)
        {
            // Получатель ушёл — задача уже отменена; сообщать некому.
            let _ = tx.send((done, total));
        }
        #[cfg(feature = "test-hooks")]
        if let Some(gate) = &self.gate {
            gate.pass(done);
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
                (image, CensusKind::Ssa { states: states_arg(states)? })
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
            // спросить `tasks/get`. Решение — по дешёвой оценке, а не по
            // `functions`: discovery большого образа — те самые минуты,
            // которые задача и должна вынести из ответа `tools/call`.
            let n = slot.with_db(ctx.ct.clone(), estimated_functions).await.map_err(read_failed)?;
            if n <= TASK_THRESHOLD {
                return Ok(None);
            }
        }
        // Журнал: запись задачи — по её завершении, время — от создания.
        let pending = self.journal_begin(
            crate::journal::CallKind::Task,
            &request.name,
            request.arguments.as_ref(),
        );
        Ok(Some(self.spawn_census(
            slot,
            kind,
            ctx.meta.get_progress_token(),
            ctx.peer.clone(),
            pending,
        )))
    }

    /// Запустить перепись как задачу.
    fn spawn_census(
        &self,
        slot: Arc<ImageSlot>,
        kind: CensusKind,
        progress_token: Option<ProgressToken>,
        peer: Peer<RoleServer>,
        mut pending: Option<crate::journal::Pending>,
    ) -> Task {
        let options =
            TaskOptions::default().with_ttl_ms(self.task_ttl_ms).with_status_message("0 функций");
        let walk = Progress::of_walk(self);
        self.tasks.spawn(options, move |tctx| {
            Box::pin(async move {
                // Токен вычисления: его видит замыкание между функциями.
                // Гасится по `tasks/cancel` — мостом из
                // `TaskContext::cancelled` — и при любой смерти этого
                // будущего (`TaskManager` роняет его по TTL или на
                // `shutdown`): без стража обход дожил бы до конца со снимком
                // в руках, а репортёр писал бы ход в задачу, уже `failed`.
                let ct = CancellationToken::new();
                let _stop = ct.clone().drop_guard();
                let bridge = tokio::spawn({
                    let tctx = tctx.clone();
                    let ct = ct.clone();
                    async move {
                        tokio::select! {
                            _ = tctx.cancelled() => ct.cancel(),
                            _ = ct.cancelled() => {}
                        }
                    }
                });
                let (tx, rx) = mpsc::unbounded_channel();
                let reporter = tokio::spawn(report(rx, tctx, progress_token, peer, ct.clone()));

                let path = slot.path.clone();
                let progress = walk.reporting_to(tx);
                let work = {
                    let stop = Stop::any_of([ct.clone()]);
                    crate::journal::measure_queued(slot.with_db_bulk(ct.clone(), move |db, img| {
                        let bits = img.parsed(db).bits();
                        match kind {
                            // LOG-1: отчёты о поиске и обходе — в `_meta` итога.
                            CensusKind::Ssa { states } => {
                                let w = ssa_census_walk(db, img, &path, states, &stop, &progress);
                                let (text, out) = ssa_census_out(&path, bits, w.out?);
                                Some(both(text, &out).map(|r| with_perf(r, &w.reports)))
                            }
                            CensusKind::Lifter { top, intrinsics } => {
                                let w = census_walk(db, img, &path, &stop, &progress);
                                let (text, out) = census_out(&path, bits, w.out?, top, intrinsics);
                                Some(both(text, &out).map(|r| with_perf(r, &w.reports)))
                            }
                        }
                    }))
                };
                // `biased`: отмена, пришедшая в тот же опрос, что и ответ
                // `with_db`, — отмена, а не итог; и `Cancelled` от самого
                // `with_db` (токен погас между попытками) — тоже.
                let out: Result<CallToolResult, TaskExit> = tokio::select! {
                    biased;
                    _ = ct.cancelled() => Err(TaskExit::Cancelled),
                    (r, queued) = work => {
                        if let Some(p) = pending.as_mut() {
                            p.add_queued(queued);
                        }
                        match r {
                            Ok(Some(answer)) => answer.map_err(TaskExit::Error),
                            Ok(None) | Err(ReadError::Cancelled) => Err(TaskExit::Cancelled),
                            Err(e) => Err(TaskExit::Error(read_failed(e))),
                        }
                    }
                };
                if let Some(p) = pending {
                    match &out {
                        Ok(r) => p.finish_call(&Ok(r.clone()), false),
                        Err(TaskExit::Cancelled) => p.cancelled(),
                        Err(TaskExit::Error(e)) => p.finish_call(&Err(e.clone()), false),
                    }
                }
                if out.is_ok() {
                    // Замыкание вернулось, отправитель закрыт: последний
                    // отчёт («всего/всего») ляжет в задачу до её завершения.
                    let _ = reporter.await;
                }
                // Отмена или ошибка: страж гасит токен на выходе, и мост с
                // репортёром уходят сами — ждать их значило бы ждать
                // блокирующий поток.
                drop(bridge);
                out
            })
        })
    }
}

/// Оценка числа функций без discovery: записи `.pdata` (x64) или байты
/// кода из расчёта функция на [`BYTES_PER_FUNCTION`] — что больше.
fn estimated_functions(db: &vect_db::Database, img: vect_db::ImageInput) -> usize {
    let code: u64 = img
        .parsed(db)
        .sections()
        .iter()
        .filter(|s| s.executable)
        .map(|s| s.end.saturating_sub(s.start))
        .sum();
    let by_size = usize::try_from(code / BYTES_PER_FUNCTION).unwrap_or(usize::MAX);
    function_bounds(db, img).len().max(by_size)
}

/// Средний размер функции для [`estimated_functions`]: у MSVC-образов
/// корпуса и системных DLL — от 150 до 400 байт; берётся верх, чтобы
/// маленький образ не стал задачей зря.
const BYTES_PER_FUNCTION: u64 = 400;

/// Доносить ход до клиента: `statusMessage` задачи всегда, уведомление
/// `notifications/progress` — если запрос нёс `progressToken` и транспорт
/// ещё открыт (без сессий он закрыт с момента ответа; ошибка — не событие).
/// Кончается с отправителем — или с токеном: погашенный токен значит, что
/// задача уже в конечном состоянии, и ход ей больше не пишется.
async fn report(
    mut rx: mpsc::UnboundedReceiver<(usize, usize)>,
    tctx: TaskContext,
    token: Option<ProgressToken>,
    peer: Peer<RoleServer>,
    ct: CancellationToken,
) {
    loop {
        let (done, total) = tokio::select! {
            biased;
            _ = ct.cancelled() => return,
            next = rx.recv() => match next {
                Some(step) => step,
                None => return,
            },
        };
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
