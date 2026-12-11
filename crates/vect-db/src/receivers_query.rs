//! Живые объекты дампа, на которых можно звать метод (rdex `receivers_of`):
//! ответ на вопрос «какой `this` дать», прежде чем выполнить метод в
//! процессе дампа (`emulate` с `thread`). Один вид для MCP (`receivers`),
//! CLI (`vectre receivers`) и GUI.
//!
//! Перепись объектов дорогая и не кэшируется ([`crate::object_census`]):
//! её зовут явно, как и этот запрос. Число слотов vftable — по RTTI модуля
//! ([`crate::types_near`]), где модуль её знает; иначе rdex читает слоты,
//! пока они указывают в исполняемую память.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use rdex::facts::{Census, ReceiversRefusal, SlotProof};
use vect_image::GuestText;

use crate::{Db, ImageInput, ObjectCensus};

/// Сколько объектов показывает текст (в данных — все).
pub const RECEIVERS_SHOWN: usize = 32;

/// Ответ [`receivers`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Receivers {
    /// PE: объектов процесса у файла нет.
    NotADump,
    /// Снимок, у которого кучи не обойти (папка дампа): почему.
    Unavailable(&'static str),
    /// Перепись есть, объектов для метода нет: код и фраза rdex.
    Refused { code: &'static str, text: String },
    /// Объекты, лучшие первыми (живые и полные — первыми, затем по ступени).
    Found(Vec<Receiver>),
}

/// Один объект, на котором можно звать метод.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Receiver {
    /// `this` для вызова: начало объекта плюс `this_adjust`.
    pub this: u64,
    /// Начало объекта.
    pub object: u64,
    /// Смещение vptr, чья vftable держит метод (вторичная база — не ноль).
    pub this_adjust: i64,
    /// vftable, которая держит метод, и номер слота в ней.
    pub vftable: u64,
    pub slot: usize,
    /// Откуда число слотов: `rtti` или `code_run` (слоты читались, пока
    /// указывали в код), и сколько их.
    pub slots_from: &'static str,
    pub slots: usize,
    /// Класс по RTTI модуля vftable; `None` — типы модуля его не назвали.
    pub class: Option<GuestText>,
    /// Состояние, ступень доказательства и время жизни объекта (слова rdex).
    pub state: &'static str,
    pub tier: &'static str,
    pub lifecycle: &'static str,
}

/// Объекты дампа `img`, на которых можно звать виртуальный метод `method`.
/// Отмена — отмена запроса (`crate::cancel`), как у переписи.
pub fn receivers(db: &dyn Db, img: ImageInput, method: u64) -> Receivers {
    let _prof = prof_core::profile_scope!("db::receivers");
    let census = match crate::object_census(db, img) {
        ObjectCensus::NotADump => return Receivers::NotADump,
        ObjectCensus::Unavailable(why) => return Receivers::Unavailable(why),
        ObjectCensus::Done(census, _) => census,
    };
    let rtti = rtti_slots(db, img, &census);
    let image = img.parsed(db);
    match image.method_receivers(&census, method, &rtti) {
        None => Receivers::NotADump,
        Some(Err(refusal)) => {
            Receivers::Refused { code: code(&refusal), text: refusal.to_string() }
        }
        Some(Ok(found)) => Receivers::Found(
            found
                .iter()
                .map(|r| {
                    let o = &census.objects[r.object];
                    let (slots_from, slots) = match r.how {
                        SlotProof::Rtti(n) => ("rtti", n),
                        SlotProof::CodeRun(n) => ("code_run", n),
                        _ => ("unrecognised", 0),
                    };
                    Receiver {
                        this: r.this(&census),
                        object: o.start,
                        this_adjust: r.this_adjust,
                        vftable: r.vftable,
                        slot: r.slot,
                        slots_from,
                        slots,
                        class: class_of(db, img, o.class_vftable),
                        state: o.state.name(),
                        tier: o.tier.name(),
                        lifecycle: o.lifecycle.as_ref().map_or("undecided", |l| l.state.name()),
                    }
                })
                .collect(),
        ),
    }
}

/// Число слотов каждой vftable переписи, которую знает RTTI её модуля.
fn rtti_slots(db: &dyn Db, img: ImageInput, census: &Census) -> Vec<(u64, usize)> {
    let tables: BTreeSet<u64> = census.words.iter().map(|&(_, _, vftable)| vftable).collect();
    tables
        .into_iter()
        .filter_map(|v| {
            let types = crate::types_near(db, img, v)?;
            Some((v, types.vtable_at(v)?.slots.len()))
        })
        .collect()
}

fn class_of(db: &dyn Db, img: ImageInput, vftable: u64) -> Option<GuestText> {
    let types = crate::types_near(db, img, vftable)?;
    let id = types.vtable_at(vftable)?.class?;
    Some(GuestText::line(&types.class(id).name))
}

fn code(refusal: &ReceiversRefusal) -> &'static str {
    match refusal {
        ReceiversRefusal::NoObjects => "no_objects",
        ReceiversRefusal::NotVirtualInCensus { .. } => "not_virtual_in_census",
        _ => "unrecognised",
    }
}

/// Текст ответа для CLI и MCP: строка на объект, первые
/// [`RECEIVERS_SHOWN`].
pub fn receivers_text(method: u64, found: &[Receiver]) -> String {
    let mut t = format!("{} receiver(s) of {method:#x}\n", found.len());
    for r in found.iter().take(RECEIVERS_SHOWN) {
        let _ = write!(t, "  this={:#x} object={:#x}", r.this, r.object);
        if r.this_adjust != 0 {
            let _ = write!(t, "{:+#x}", r.this_adjust);
        }
        let _ = write!(
            t,
            " vftable={:#x}[{}] of {} ({}) {} {} {}",
            r.vftable, r.slot, r.slots, r.slots_from, r.state, r.tier, r.lifecycle
        );
        if let Some(class) = &r.class {
            let _ = write!(t, " {}", class.display());
        }
        t.push('\n');
    }
    if found.len() > RECEIVERS_SHOWN {
        let _ = writeln!(t, "  … {} more", found.len() - RECEIVERS_SHOWN);
    }
    t
}
