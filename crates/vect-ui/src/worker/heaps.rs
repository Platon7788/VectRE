//! UI-5: задания окна «Кучи» — обход куч дампа, перепись объектов, объект
//! блока по RTTI.
//!
//! **Обход** — запрос `vect_db::dump_heaps` (раз на образ, общий с баннером
//! листинга и MCP `heaps`): на дампе L2Reborn 1,6 ГБ — 2,0 с release (замер
//! UI-5), поэтому задание пула, а не кадр, и остановка пользователем
//! ([`vect_db::QueryStop`]): её флаг видит проба rdex, частичного ответа
//! нет (memo не пишется).
//!
//! **Объект блока** — вердикт UI-5: первое слово пользовательских данных
//! занятого блока, и если есть перепись (rdex K2, `Census::object_at`) —
//! её объект на этом адресе; иначе слово сверяется с vftable'ами RTTI
//! модуля, куда оно указывает (`vect_db::types_near` → `vtable_at`). Имя
//! класса в обоих случаях — из тех же типов модуля. Своих правил нет.

use std::sync::Arc;
use std::time::Instant;

use rdex::facts::{Census, DumpHeaps};
use vect_image::HeapWalk;

use super::Opened;
use super::protocol::Msg;
use crate::heaps_window::{HeapObject, HeapsReply, ObjectAnswer, ObjectTier};

/// Обход куч образа слота под остановкой `stop`.
pub(super) fn walk(slot: &Opened, image_id: u64, stop: &vect_db::QueryStop) -> Msg {
    let t0 = Instant::now();
    let got = vect_db::catch_cancelled(|| {
        stop.run(&slot.db, || vect_db::dump_heaps(&slot.db, slot.img).clone())
    });
    let walk = match got {
        Some(HeapWalk::NotADump) => HeapsReply::NotADump,
        Some(HeapWalk::Unavailable(why)) => HeapsReply::Failed(why.to_owned()),
        Some(HeapWalk::Walked(heaps)) => HeapsReply::Walked(heaps, t0.elapsed()),
        None => match stop.refusal() {
            Some(refusal) => HeapsReply::Failed(refusal.to_string()),
            None => HeapsReply::Cancelled,
        },
    };
    Msg::Heaps { image_id, walk }
}

/// Перепись объектов дампа над кучами `heaps` под остановкой `stop`.
pub(super) fn census(
    slot: &Opened,
    image_id: u64,
    heaps: &DumpHeaps,
    stop: &vect_db::QueryStop,
) -> Msg {
    let t0 = Instant::now();
    let image = slot.img.parsed(&slot.db);
    let got = vect_db::catch_cancelled(|| {
        stop.run(&slot.db, || image.dump_census(heaps, &vect_db::job_cancel()))
    });
    let census = match got {
        Some(Ok(Some(c))) => Ok((Arc::new(c), t0.elapsed())),
        Some(Ok(None)) => Err("not a minidump".to_owned()),
        Some(Err(_)) | None => match stop.refusal() {
            Some(refusal) => Err(refusal.to_string()),
            None => Err(String::new()),
        },
    };
    Msg::HeapCensus { image_id, census }
}

/// Объект блока с пользовательскими данными на `addr` (ширина указателя
/// кучи `width` байт): перепись, если есть, иначе слово vptr.
pub(super) fn object(
    slot: &Opened,
    image_id: u64,
    addr: u64,
    width: u64,
    census: Option<&Census>,
) -> Msg {
    let object = vect_db::catch_cancelled(|| object_of(slot, addr, width, census))
        .unwrap_or(HeapObject { word: None, answer: ObjectAnswer::NoWord });
    Msg::HeapObject { image_id, addr, object }
}

fn object_of(slot: &Opened, addr: u64, width: u64, census: Option<&Census>) -> HeapObject {
    let image = slot.img.parsed(&slot.db);
    let n = usize::try_from(width).unwrap_or(8);
    let word = image.bytes_at(addr, n).filter(|b| b.len() == n).map(|b| {
        let mut w = [0u8; 8];
        w[..n].copy_from_slice(&b);
        u64::from_le_bytes(w)
    });
    if let Some(census) = census {
        let Some(o) = census.object_at(addr) else {
            return HeapObject { word, answer: ObjectAnswer::CensusNone };
        };
        let tier = ObjectTier::Census {
            start: o.start,
            tier: o.tier.name(),
            exactness: o.exactness.name(),
            state: o.state.name(),
            proofs: o.proofs.iter().map(|p| p.name()).collect(),
            lifecycle: o.lifecycle.as_ref().map(|l| l.state.name()),
        };
        let answer = class_at(slot, o.class_vftable, Some(tier));
        return HeapObject { word, answer };
    }
    let Some(w) = word else {
        return HeapObject { word, answer: ObjectAnswer::NoWord };
    };
    HeapObject { word, answer: class_at(slot, w, None) }
}

/// Класс vftable `vtable` по типам его модуля. `tier` — ответ переписи
/// (иначе — слово vptr).
fn class_at(slot: &Opened, vtable: u64, tier: Option<ObjectTier>) -> ObjectAnswer {
    let image = slot.img.parsed(&slot.db);
    let Some(module) = image.module_at(vtable) else {
        return ObjectAnswer::NotInModule;
    };
    let module = short_name(&module.name);
    let Some(types) = vect_db::types_near(&slot.db, slot.img, vtable) else {
        return ObjectAnswer::NoTypes { module };
    };
    let Some(v) = types.vtable_at(vtable) else {
        return ObjectAnswer::NotAVtable { module };
    };
    let Some(class) = v.class.map(|id| types.class(id).name.clone()) else {
        return ObjectAnswer::NotAVtable { module };
    };
    let tier = tier.unwrap_or(ObjectTier::Vptr { complete: v.subobject_offset == 0 });
    ObjectAnswer::Class { module, class, vtable, tier }
}

/// Имя модуля без пути (`C:\…\Engine.dll` → `Engine.dll`).
fn short_name(path: &str) -> String {
    path.rsplit(['\\', '/']).next().unwrap_or(path).to_owned()
}
