//! Что вызовы функции не портят (CS-3, дизайн CS §4.1–4.2) — таблица, с
//! которой строится SSA декомпиляции (`vir_ssa_raw`, слой L2).

use vect_decomp::signature::Proof;
use vect_ir::{CallKeeps, Varnode};
use vect_vir_interp::clobber;

use super::local::local_summary;
use super::summary_query::{Verdict, callee_verdict};
use super::summary;
use crate::queries::Function;
use crate::{Db, ImageInput};

/// [`CallKeeps`] функции `f`: по каждой точке прямого вызова (не хвоста) на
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
/// Читает L1 (`local_facts`, `summary`) и только их: SSA декомпиляции (L2)
/// читает это, а не наоборот — MEM-1a цел. Таблица маленькая и сравнима:
/// изменилась сводка вызываемого, а таблица та же — SSA не перестраивается.
#[salsa::tracked(returns(ref))]
pub fn call_keeps<'db>(db: &'db dyn Db, img: ImageInput, f: Function<'db>) -> CallKeeps {
    let _prof = prof_core::profile_scope!("db::call_keeps", "{:#x}", f.entry(db));
    let entry = f.entry(db);
    let bits = img.parsed(db).bits();
    let volatile: Vec<Varnode> = clobber::volatile_slots(bits);
    let local = local_summary(db, img, f);
    CallKeeps::new(local.value.calls.iter().filter(|c| !c.tail).filter_map(|c| {
        let target = c.target?;
        if callee_verdict(db, img, entry, target) != Verdict::Known {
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
        Some((c.at, kept))
    }))
}
