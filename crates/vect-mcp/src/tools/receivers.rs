//! `receivers`: живые объекты дампа, на которых можно звать виртуальный
//! метод, с `this` для `emulate` (`abi: thiscall`, первый аргумент) — то же,
//! что `vectre receivers`. Вид и текст — [`vect_db::receivers`]. Идёт по
//! переписи объектов (`objects`): дорого, не кэшируется, в очереди долгих
//! чтений. PE — отказ, как у `objects`.

use rmcp::handler::server::common::schema_for_type;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::CallToolResult;
use rmcp::service::RequestContext;
use rmcp::{ErrorData as McpError, RoleServer, tool, tool_router};
use schemars::JsonSchema;
use serde::Serialize;
use vect_db::{Evidence, Receiver, Receivers, receivers, receivers_text};

use super::args::AddrArgs;
use super::{both, read_failed, refused};
use crate::VectServer;

/// Ответ `receivers`.
#[derive(Serialize, JsonSchema)]
pub struct ReceiversOut {
    /// Метод, о котором спросили.
    pub method: u64,
    /// Объекты, лучшие первыми: живые и полные — первыми, затем по ступени
    /// доказательства.
    pub receivers: Vec<ReceiverOut>,
}

#[derive(Serialize, JsonSchema)]
pub struct ReceiverOut {
    /// `this` для вызова: `object + this_adjust`.
    pub this: u64,
    /// Начало объекта.
    pub object: u64,
    /// `this` минус начало объекта (вторичная база — не ноль).
    pub this_adjust: i64,
    /// vftable объекта, которую называет довод.
    pub vftable: u64,
    /// Довод: `vtable_slot` (метод в слоте vftable) или `stores_vptr` (тело
    /// метода в начале пишет vftable в объект: конструктор, деструктор).
    pub evidence: &'static str,
    /// `vtable_slot`: слот метода, число слотов и откуда оно (`rtti`,
    /// `code_run`); иначе `null`.
    pub slot: Option<usize>,
    pub slots: Option<usize>,
    pub slots_from: Option<&'static str>,
    /// `stores_vptr`: инструкция записи и смещение vptr от `this`; иначе
    /// `null`.
    pub store_at: Option<u64>,
    pub store_offset: Option<i64>,
    /// Класс по RTTI модуля; `null` — типы модуля его не назвали.
    pub class: Option<String>,
    /// `live`, `stale`, `embedded`, `array_element`, `unowned`.
    pub state: &'static str,
    /// `heap`, `stack`, `global`, `private` (пулы своего аллокатора), …
    pub location: &'static str,
    /// `proven`, `observed`, `candidate`.
    pub tier: &'static str,
    /// `live`, `in_construction`, `in_destruction`, `unknown`, `undecided`.
    pub lifecycle: &'static str,
}

fn out(r: &Receiver) -> ReceiverOut {
    let (slot, slots, slots_from) = match r.evidence {
        Evidence::VtableSlot { slot, slots_from, slots } => {
            (Some(slot), Some(slots), Some(slots_from))
        }
        _ => (None, None, None),
    };
    let (store_at, store_offset) = match r.evidence {
        Evidence::StoresVptr { at, offset } => (Some(at), Some(offset)),
        _ => (None, None),
    };
    ReceiverOut {
        this: r.this,
        object: r.object,
        this_adjust: r.this_adjust,
        vftable: r.vftable,
        evidence: r.evidence.name(),
        slot,
        slots,
        slots_from,
        store_at,
        store_offset,
        class: r.class.as_ref().map(|c| c.display()),
        state: r.state,
        location: r.location,
        tier: r.tier,
        lifecycle: r.lifecycle,
    }
}

#[tool_router(router = receivers_tool_router, vis = "pub(crate)")]
impl VectServer {
    #[tool(
        name = "receivers",
        description = "Живые объекты C++ дампа, на которых можно звать виртуальный метод `addr` (только minidump; rdex `receivers_of`): объекты, чья vftable держит метод в слоте или чью vftable тело метода пишет в объект в начале (конструктор, деструктор), лучшие первыми, с `this` для `emulate` (`abi: thiscall`, `thread` — нить дампа). Метод без такого довода — отказ `not_virtual_in_census`. Идёт по переписи `objects`: дорого, не кэшируется. Тот же вид, что `vectre receivers`. PE — отказ",
        output_schema = schema_for_type::<ReceiversOut>()
    )]
    async fn receivers(
        &self,
        Parameters(AddrArgs { image, addr }): Parameters<AddrArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let slot = self.slot(&image)?;
        let path = slot.path.clone();
        let got = slot
            .with_db_bulk(ctx.ct, move |db, img| receivers(db, img, addr))
            .await
            .map_err(read_failed)?;
        let found = match got {
            Receivers::Found(found) => found,
            Receivers::NotADump => {
                return Ok(refused(format!(
                    "{path} is not a minidump: objects belong to a captured process, and a PE \
                     file has none (open a .dmp)"
                )));
            }
            Receivers::Unavailable(why) => return Ok(refused(format!("{path}: {why}"))),
            Receivers::Refused { code, text } => {
                return Ok(refused(format!("{path}: {addr:#x}: {code}: {text}")));
            }
        };
        let body = ReceiversOut { method: addr, receivers: found.iter().map(out).collect() };
        both(format!("{path}: {}", receivers_text(addr, &found)), &body)
    }
}
