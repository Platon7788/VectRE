//! Локальные итоги функции — L1 без вызываемых и вызывающих (MEM-1a, дизайн
//! §2.7 c): итог кадра для заголовка листинга ([`frame_facts`]) и локальная
//! сигнатура ([`local_signature`]) — то, что листинг показывает, не дожидаясь
//! межпроцедурного анализа, и что [`super::signature`] берёт за вызываемых
//! сверх бюджета.

use vect_decomp::signature::{
    Demand, LocalSummary, ReturnHints, Signature, infer_signature_with,
    local_summary as summarize_local,
};
use vect_decomp::{Budget, Partial, Profile};

use super::abi_of;
use super::signature_query::with_frame_diagnostics;
use super::transient::transient;
use crate::queries::Function;
use crate::{Db, ImageInput};

/// Итог кадра, который показывает заголовок функции в листинге: сошёлся ли
/// кадр целиком, сколько выходов `ret` и хвостовых переходов.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct FrameFacts {
    /// Кадр посчитан целиком, без диагностик (`Partial::done`).
    pub balanced: bool,
    pub returns: u32,
    pub tails: u32,
    /// `Frame::balanced`: SP на всех выходах сходится — бывает и у кадра с
    /// диагностиками. Имена кадра вызывающего ([`crate::frame_refs`]) по нему
    /// судят, доказана ли очистка стека вызываемым.
    pub sp_balanced: bool,
}

/// Локальные итоги функции: [`FrameFacts`] и сигнатура без вызываемых и
/// вызывающих.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct LocalFacts {
    pub frame: FrameFacts,
    pub signature: Partial<Signature>,
    /// Локальная сводка (CS-1): входы, `may_write`, сохранённые регистры,
    /// точки вызова, мелкий отпечаток тела — из той же SSA и кадра.
    pub summary: Partial<LocalSummary>,
}

/// [`LocalFacts`] функции `f` — L1: десяток байт и сигнатура вместо кадра
/// размером с SSA. SSA и кадр строятся транзитно и мемо L2 не оставляют
/// (MEM-1a): заголовки чанка листинга читают его, и чанк с заголовками
/// больше рабочего набора ([`crate::INTERACTIVE_WORKING_SET`]) не вытесняет
/// кадры своих же функций. Читает только свою функцию — ни вызываемых, ни
/// вызывающих, поэтому не цикличен и не ждёт межпроцедурного анализа.
#[salsa::tracked(returns(ref))]
pub fn local_facts<'db>(db: &'db dyn Db, img: ImageInput, f: Function<'db>) -> LocalFacts {
    let _prof = prof_core::profile_scope!("db::local_facts", "{:#x}", f.entry(db));
    crate::cache::serve::<crate::cache::products::Local>(db, img, f.entry(db), || {
        local_facts_compute(db, img, f)
    })
}

/// Тело [`local_facts`] — без кэша.
fn local_facts_compute<'db>(db: &'db dyn Db, img: ImageInput, f: Function<'db>) -> LocalFacts {
    let entry = f.entry(db);
    let abi = abi_of(db, img);
    let t = transient(db, img, f);
    let fr = t.frame(db, img, f);
    let frame = FrameFacts {
        balanced: fr.done,
        returns: u32::try_from(fr.value.returns.len()).unwrap_or(u32::MAX),
        tails: u32::try_from(fr.value.tails.len()).unwrap_or(u32::MAX),
        sp_balanced: fr.value.balanced,
    };
    let fingerprint = crate::fingerprint_query::shallow_of(db, img, f).hash;
    let summary = match &t.ssa {
        Ok(ssa) => with_frame_done(
            summarize_local(
                ssa,
                &fr.value,
                &abi,
                fingerprint,
                Budget::deterministic(Profile::Default),
            ),
            &fr,
        ),
        Err(e) => super::ssa_refused(LocalSummary::bottom(fingerprint), entry, &t.low, e),
    };
    let thunk = t.ssa.as_ref().ok().and_then(|ssa| {
        super::signature_query::thunk_signature(db, img, ssa).map(Partial::complete)
    });
    let signature = match (&t.ssa, thunk) {
        (_, Some(sig)) => sig,
        (Ok(ssa), None) => {
            // N3: a neighbour's declaration is a static table too.
            let outside = super::outside_calls::outside_calls(db, img, f, ssa, &fr.value);
            let callees: Vec<(u64, &Signature)> =
                outside.iter().filter_map(|c| Some((c.at, c.signature.as_ref()?))).collect();
            // Import declarations are no neighbours' signatures (static
            // tables by the IAT name, L1): the local signature reads them as
            // the full one does — a member read locally (a component over
            // `SCC_MAX`, another depth band) of `return strlen(s);` keeps
            // the declared width, not a register's guess.
            let (void_grounded, declared) = super::signature_query::declared_leaves(
                db,
                img,
                ssa,
                &fr.value,
                &abi,
                &Default::default(),
                &outside,
            );
            let hints = ReturnHints {
                demand: Demand::from_sites(&[]),
                void_grounded,
                declared,
                imports: super::outside_calls::with_outside_regs(
                    super::import_slots::import_calls(db, img, ssa),
                    &outside,
                    abi.bits,
                ),
                ..Default::default()
            };
            with_frame_diagnostics(
                infer_signature_with(
                    ssa,
                    &fr.value,
                    &abi,
                    &callees,
                    &[],
                    &hints,
                    Budget::deterministic(Profile::Default),
                ),
                &fr,
                entry,
            )
        }
        (Err(e), None) => super::ssa_refused(Signature::bottom(&abi), entry, &t.low, e),
    };
    LocalFacts { frame, signature, summary }
}

/// Сводка по кадру с диагностиками — не целиком: смещения слотов и
/// восстановления опираются на кадр. Причины кадра — к своим, без повторов
/// одного рода.
fn with_frame_done(
    mut p: Partial<LocalSummary>,
    fr: &Partial<vect_decomp::Frame>,
) -> Partial<LocalSummary> {
    if !fr.done {
        p.done = false;
        for d in &fr.diagnostics {
            if !p.diagnostics.iter().any(|x| x.kind == d.kind) {
                p.diagnostics.push(d.clone());
            }
        }
    }
    p
}

/// Локальная сводка функции `f` (CS-1) — из [`local_facts`].
pub fn local_summary<'db>(
    db: &'db dyn Db,
    img: ImageInput,
    f: Function<'db>,
) -> &'db Partial<LocalSummary> {
    &local_facts(db, img, f).summary
}

/// [`FrameFacts`] функции `f` — из [`local_facts`].
pub fn frame_facts<'db>(db: &'db dyn Db, img: ImageInput, f: Function<'db>) -> FrameFacts {
    local_facts(db, img, f).frame
}

/// Локальная сигнатура функции `f` (MEM-1a): [`infer_signature_with`] по её
/// SSA и кадру **без** вызываемых и вызывающих (объявления импортов — не
/// соседи, их она читает) — то, что листинг показывает до прогрева (с
/// пометкой `local`), и то, что [`super::signature`] берёт за вызываемого
/// сверх бюджета. Не циклична.
pub fn local_signature<'db>(
    db: &'db dyn Db,
    img: ImageInput,
    f: Function<'db>,
) -> &'db Partial<Signature> {
    &local_facts(db, img, f).signature
}
