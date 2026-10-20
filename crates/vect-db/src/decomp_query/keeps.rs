//! Что вызовы функции не портят (CS-3, дизайн CS §4.1–4.2) — таблица, с
//! которой строится SSA декомпиляции (`vir_ssa_raw`, слой L2).

use vect_decomp::signature::Proof;
use vect_ir::{CallKeeps, ImageHashMap, OpCode, Space, Varnode};
use vect_vir_interp::clobber;

use super::summary_query::{Verdict, callee_verdict};
use super::summary;
use crate::queries::Function;
use crate::{Db, ImageInput};

/// [`CallKeeps`] функции `f`: по каждой точке прямого вызова (`Call` Low с
/// константной целью; хвост — выход, SSA за ним не продолжается) на
/// известного вызываемого — правило [`summary`] — волатильные слоты ABI,
/// которые его полная сводка **доказанно** сохраняет
/// ([`Proof::Proven`]). Вызываемый со сводкой не целиком (`done = false`:
/// кадр с диагностиками, бюджет) — порча по ABI: его «сохранён» опирается
/// на кадр. Флаги — всегда по ABI: сводка о них не говорит.
///
/// Неволатильные в порчу **не добавляются**, даже если сводка относит их к
/// `may_write`: неточная `may_write` дала бы ложное «испорчено вызовом» там,
/// где код ABI соблюдает (дизайн CS-3 в плане).
///
/// Точки вызова — из Low самой функции (`vir_low`, тот же слой L2, что
/// читающая таблицу SSA): локальная сводка своей функции ради них не нужна,
/// а у функции у предела SSA (`SSA_OPS_MAX`) она стоила бы второй SSA.
/// Сводки вызываемых — L1: L2 читает L1, не наоборот — MEM-1a цел. Таблица
/// маленькая и сравнима: изменилась сводка вызываемого, а таблица та же —
/// SSA не перестраивается.
#[salsa::tracked(returns(ref))]
pub fn call_keeps<'db>(db: &'db dyn Db, img: ImageInput, f: Function<'db>) -> CallKeeps {
    let _prof = prof_core::profile_scope!("db::call_keeps", "{:#x}", f.entry(db));
    let entry = f.entry(db);
    let bits = img.parsed(db).bits();
    let volatile: Vec<Varnode> = clobber::volatile_slots(bits);
    let low = crate::queries::vir_low(db, img, f);
    let calls = low.ir.ops().filter_map(|(id, op)| {
        let target = op.inputs.first().filter(|v| v.space == Space::Const)?.offset;
        (op.code == OpCode::Call).then(|| (low.ir.addr_of(id), target))
    });
    let mut known: ImageHashMap<u64, bool> = ImageHashMap::default();
    CallKeeps::new(calls.filter_map(|(at, target)| {
        let is_known = *known
            .entry(target)
            .or_insert_with(|| callee_verdict(db, img, entry, target) == Verdict::Known);
        if !is_known {
            return None;
        }
        let s = summary(db, img, Function::new(db, target));
        if !s.done {
            return None;
        }
        let kept: Vec<Varnode> = volatile
            .iter()
            .copied()
            .filter(|v| {
                s.value.keeps(*v).is_some_and(|k| k.proof == Proof::Proven) && !s.value.writes(*v)
            })
            .collect();
        Some((at, kept))
    }))
}
