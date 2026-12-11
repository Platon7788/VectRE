//! `emulate`: агент сам выполняет одну функцию открытого PE в эмуляторе
//! (решение владельца 2026-12-10: агента не ограничиваем подтверждением на
//! каждый запуск). Гость идёт только в эмуляторе rdex: ни сети, ни записи на
//! диск хоста, ни нативного исполнения; бюджет выбирает агент в пределах
//! потолков хоста, выход за потолок — отказ, не урезание.

use std::sync::Arc;

use rdex::facts::CancelProbe;
use rmcp::handler::server::common::schema_for_type;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::CallToolResult;
use rmcp::service::RequestContext;
use rmcp::{ErrorData as McpError, RoleServer, tool, tool_router};
use schemars::JsonSchema;
use serde::Deserialize;
use vect_image::HeapWalk;
use vect_image::emulate::{DumpRun, run_dump_with_limits, run_image_with_limits};

use vect_db::queries::{Function, stack_purge};

use super::read_failed;
use crate::VectServer;
use crate::emulation::outcome::{self, Decision, ReceiptOut};
use crate::emulation::request::{Abi, Budget, CallArg, CallInput};
use crate::status::{State, Status, both_with, code};

/// Аргументы `emulate`.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct EmulateArgs {
    /// Идентификатор образа из `open`: PE — функция идёт одна; дамп
    /// (минидамп, папка дампа) — в процессе дампа: его модули, память, кучи
    /// и TEB нити. Сырой регион — отказ.
    image: String,
    /// Абсолютный VA начала функции (исполняемый код образа).
    addr: u64,
    /// Соглашение вызова; нет — `win64` у PE32+, `cdecl` у PE32.
    abi: Option<Abi>,
    /// Аргументы в порядке объявления.
    #[serde(default)]
    args: Vec<CallArg>,
    /// Бюджет прогона; поля, которых нет, — значения хоста по умолчанию.
    #[serde(default)]
    budget: Budget,
    /// Только дамп: нить, чей TEB видит гость (`threads`); нет — первая
    /// нить с доказанным TEB.
    thread: Option<u32>,
    /// Только дамп: остановиться на импорте, которого не отвечает ни одна
    /// модель, как у PE. По умолчанию `false`: вызов идёт в собственный код
    /// дампа — туда, куда указывал слот импорта при снятии (вызов
    /// `captured` в `calls`).
    #[serde(default)]
    stop_at_unmodelled: bool,
}

fn receipt(
    image: &str,
    addr: u64,
    abi_note: &str,
    decision: Decision,
) -> Result<CallToolResult, McpError> {
    let (state, status_code) = match &decision {
        Decision::Returned { .. } => (State::Ok, None),
        Decision::Stopped { .. } if decision.is_budget() => {
            (State::BudgetExhausted, Some(code::BUDGET_EXHAUSTED))
        }
        Decision::Stopped { .. } => (State::Partial, None),
        Decision::Refused { .. } => (State::Refused, None),
        Decision::Cancelled => (State::Cancelled, Some(code::CANCELLED)),
        _ => return Err(McpError::internal_error("unexpected emulation state", None)),
    };
    let text = format!("{image} {addr:#x}{abi_note}: {}\n", decision.label());
    let mut result =
        both_with(text, &ReceiptOut::new(decision), &Status::with(state, status_code, None))?;
    if matches!(state, State::Refused | State::Cancelled) {
        result.is_error = Some(true);
    }
    Ok(result)
}

#[tool_router(router = emulate_tool_router, vis = "pub(crate)")]
impl VectServer {
    #[tool(
        name = "emulate",
        description = "Выполнить функцию открытого PE (x86/x64) или дампа (в процессе дампа: его модули, память, кучи, TEB нити `thread`; импорт без модели исполняет код дампа, если не задан `stop_at_unmodelled`) в эмуляторе rdex сразу, без подтверждения человека: регистр возврата, превью буферов-аргументов и отчёт о прогоне (`outcome.diagnostics`: остановка, лимиты, вызовы API, записи, исключения). Хост не трогается: ни сети, ни файлов, ни нативного исполнения. Бюджет выбирай сам: начни с умолчаний; `budget_exhausted` — повтори с кончившимся лимитом в 4–10 раз больше. У PE32 без `abi` функция с `ret N` идёт как `stdcall`. Потолки и советы — `vectre://help/emulate`.",
        output_schema = schema_for_type::<ReceiptOut>()
    )]
    async fn emulate(
        &self,
        Parameters(input): Parameters<EmulateArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let slot = self.slot(&input.image)?;
        let mut abi = input.abi;
        let mut abi_note = "";
        // PE32 без явного соглашения: функция, что снимает аргументы сама
        // (`ret N`), — `stdcall`; иначе `cdecl`. Так же решает декомпилятор.
        if abi.is_none() && slot.image().bits() == 32 {
            let addr = input.addr;
            let purge = slot
                .with_db(ctx.ct.clone(), move |db, img| {
                    stack_purge(db, img, Function::new(db, addr))
                })
                .await
                .map_err(read_failed)?;
            if purge.is_some_and(|n| n > 0) {
                abi = Some(Abi::Stdcall);
                abi_note = " (stdcall: the function pops its arguments, ret N)";
            }
        }
        let (request, limits) =
            CallInput { addr: input.addr, abi, args: input.args, budget: input.budget }
                .validate()
                .and_then(|admitted| admitted.bind(slot.image()))
                .map_err(|e| McpError::invalid_params(e.to_string(), None))?;
        let stop = ctx.ct.clone();
        // Брошенный RPC не прерывает уже идущий поток: свой флаг на drop.
        let dropped = tokio_util::sync::CancellationToken::new();
        let _cancel_on_drop = dropped.clone().drop_guard();
        let cancel: CancelProbe = Arc::new(move || stop.is_cancelled() || dropped.is_cancelled());
        // Кучи дампа — один обход на образ (кэш salsa), не на прогон.
        let heaps = if slot.image().is_dump() {
            slot.with_db(ctx.ct.clone(), |db, img| match vect_db::dump_heaps(db, img) {
                HeapWalk::Walked(heaps) => Some(Arc::clone(heaps)),
                HeapWalk::NotADump | HeapWalk::Unavailable(_) => None,
            })
            .await
            .map_err(read_failed)?
        } else {
            None
        };
        let thread = input.thread;
        let stop_at_unmodelled = input.stop_at_unmodelled;
        let run_slot = Arc::clone(&slot);
        let result = tokio::task::spawn_blocking(move || {
            let image = run_slot.image();
            if image.is_dump() {
                let dump = DumpRun { thread, heaps, stop_at_unmodelled };
                run_dump_with_limits(image, dump, request, limits, Some(cancel))
            } else {
                run_image_with_limits(image, request, limits, Some(cancel))
            }
        })
        .await
        .map_err(|_| McpError::internal_error("emulation worker failed", None))?;
        receipt(&input.image, input.addr, abi_note, outcome::project(result, limits))
    }
}
