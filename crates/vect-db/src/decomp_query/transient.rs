//! Транзитный конвейер (MEM-1a, дизайн 2026-10-05 §2.7 a): Low → SSA →
//! кадр функции теми же ядрами и тем же кодом, что мемо L2 (`vir_low`,
//! `vir_ssa_raw`, `vir_ssa`, `frame`), но **без мемо**.
//!
//! Принцип «L1 никогда не читает L2»: межпроцедурные запросы L1
//! ([`super::signature`], [`super::call_facts`], `stack_purge`, локальные
//! итоги функции) читают SSA и кадр отсюда и не оставляют мемо L2 — пик
//! памяти обхода по графу вызовов = Σ L1 плюс SSA одной функции, а не Σ L2
//! замыкания (L2Reborn `L2.exe`: до 117 ГБ). Зависимости (CFG, страницы,
//! `stack_purge` вызываемых, `noreturn_calls`) пишутся на читающий запрос,
//! как писались через мемо, — инкрементальность та же.
//!
//! Тождество с мемо — по построению (тела запросов L2 зовут те же
//! `lift_of` / `call_purges` / `ssa_raw_of` / `frame_of`) и проверкой:
//! `transient_matches_memo` в `signature_gate` сверяет по всему корпусу.
//! Цена — функцию, которую потом откроет пользователь, SSA строится ещё раз
//! для мемо L2 (дизайн §11).

use vect_analysis::{LiftedFunc, SsaBuildError, run_passes};
use vect_decomp::Partial;
use vect_decomp::frame::Frame;
use vect_ir::{CallKeeps, SsaFunc};

use super::frame_of;
use crate::queries::{Function, call_purges, lift_of, ssa_raw_of};
use crate::{Db, ImageInput};

/// Low и SSA (после проходов) одной функции, построенные без мемо.
pub(crate) struct Transient {
    pub(crate) low: LiftedFunc,
    pub(crate) ssa: Result<SsaFunc, SsaBuildError>,
}

impl Transient {
    /// Кадр — то, что ответил бы `frame(f)`.
    pub(crate) fn frame<'db>(
        &self,
        db: &'db dyn Db,
        img: ImageInput,
        f: Function<'db>,
    ) -> Partial<Frame> {
        frame_of(db, img, f, &self.low, &self.ssa)
    }
}

/// Low, SSA до проходов и таблица снятий — то, что `vir_low`,
/// `vir_ssa_raw` и `call_purges` ответили бы для `f`, но SSA — с порчей
/// вызовов по ABI (CS-3: L1 сводок вызываемых не читает, иначе локальная
/// сводка зависела бы от сводок своей же компоненты).
pub(crate) fn transient_raw<'db>(
    db: &'db dyn Db,
    img: ImageInput,
    f: Function<'db>,
) -> (LiftedFunc, Result<SsaFunc, SsaBuildError>, vect_ir::ImageHashMap<u64, u32>) {
    transient_raw_with(db, img, f, &CallKeeps::default())
}

/// [`transient_raw`] с таблицей сохранённых слотов `keeps`.
fn transient_raw_with<'db>(
    db: &'db dyn Db,
    img: ImageInput,
    f: Function<'db>,
    keeps: &CallKeeps,
) -> (LiftedFunc, Result<SsaFunc, SsaBuildError>, vect_ir::ImageHashMap<u64, u32>) {
    let low = lift_of(db, img, f);
    // Таблица — через мемо `call_purges` (заслон от `functions`, см. его док).
    let purges = call_purges(db, img, f).clone();
    let raw = ssa_raw_of(db, img, f, &low, &purges, keeps);
    (low, raw, purges)
}

/// Low и SSA после проходов — то, что `vir_low` и `vir_ssa` ответили бы
/// для `f` (`vir_ssa` — копия `vir_ssa_raw` с [`run_passes`]), с порчей
/// вызовов по ABI (см. [`transient_raw`]).
pub(crate) fn transient<'db>(db: &'db dyn Db, img: ImageInput, f: Function<'db>) -> Transient {
    transient_with(db, img, f, &CallKeeps::default())
}

/// [`transient`] с таблицей сохранённых слотов `keeps`.
fn transient_with<'db>(
    db: &'db dyn Db,
    img: ImageInput,
    f: Function<'db>,
    keeps: &CallKeeps,
) -> Transient {
    let _prof = prof_core::profile_scope!("db::transient", "{:#x}", f.entry(db));
    let (low, raw, _) = transient_raw_with(db, img, f, keeps);
    let ssa = raw.map(|mut ssa| {
        run_passes(&mut ssa);
        ssa
    });
    Transient { low, ssa }
}

/// Сверка транзитного конвейера с мемо (`transient_matches_memo` в
/// `signature_gate`): Low, SSA и кадр функции `f`, построенные без мемо,
/// против `vir_low`, `vir_ssa` и `frame`. Транзитный конвейер строится
/// с той же таблицей [`crate::call_keeps`], что SSA декомпиляции (CS-3):
/// сверяется общий путь, а не таблица. `None` — всё равно; иначе — что
/// разошлось.
pub fn transient_divergence<'db>(
    db: &'db dyn Db,
    img: ImageInput,
    f: Function<'db>,
) -> Option<String> {
    let t = transient_with(db, img, f, crate::call_keeps(db, img, f));
    if &t.low != crate::queries::vir_low(db, img, f) {
        return Some("Low".into());
    }
    if &t.ssa != crate::queries::vir_ssa(db, img, f) {
        return Some("SSA".into());
    }
    if &t.frame(db, img, f) != super::frame(db, img, f) {
        return Some("frame".into());
    }
    None
}
