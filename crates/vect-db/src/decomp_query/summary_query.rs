//! Полная сводка функции (CS-2, дизайн CS §3.2) — цикличный запрос по графу
//! вызовов над локальными сводками.

use vect_decomp::signature::{Callee, Summary, compose};
use vect_decomp::{Diagnostic, DiagnosticKind, Partial};
use vect_ir::ImageHashMap;

use super::abi_of;
use super::cycle_cap::{cap_cycle, cycle_capped, mark_capped};
use super::local::local_summary;
use crate::call_budget::{DEPTH_BAND, SCC_MAX, call_sccs, depth_band};
use crate::plausibility::excluded_region;
use crate::queries::{Function, functions};
use crate::{Db, ImageInput};

/// Полная сводка функции `f`: её [`LocalSummary`](vect_decomp::signature::LocalSummary) ⊕ полные сводки
/// вызываемых ([`compose()`]) — что функция читает, портит и сохраняет вместе
/// со всем, что вызывает.
///
/// **Цикл.** Рекурсия графа вызовов — неподвижная точка salsa по компоненте
/// сильной связности. Голова цикла оптимистична ([`summary_initial`]:
/// вызываемый «ничего не пишет»), шаг монотонен (`may_write`/`inputs`
/// растут, `preserved`/`outputs` убывают), потолок итераций — [`cap_cycle`],
/// как у [`super::signature`]. Крутится по сводкам — десятки байт на
/// функцию, — а не по SSA: SSA во время неподвижной точки не строится,
/// локальные сводки — L1 из [`crate::LocalFacts`] (кэш CAS-1), и мемо L2
/// не остаётся (MEM-1a).
///
/// **Вызываемые.** Точка вызова или хвоста с константной целью на найденную
/// функцию — её сводка. Неизвестны (ABI — классификация CS-1): косвенный
/// вызов или переход, цель вне [`functions`], цель в исключённой области,
/// вызываемый той же компоненты больше [`SCC_MAX`] и из другой полосы
/// глубины конденсации ([`DEPTH_BAND`]) — бюджеты те же, что у сигнатуры, с
/// `BudgetExhausted` и числами. Функция в исключённой области — сборка со
/// всеми неизвестными и `ExcludedRegion`.
///
/// Не продукт кэша CAS-1: сборка по готовым локальным сводкам дешевле
/// чтения сегмента. `done` — как у локальной сводки плюс сработавшие бюджеты.
#[salsa::tracked(returns(ref), cycle_fn = summary_cycle, cycle_initial = summary_initial)]
pub fn summary<'db>(db: &'db dyn Db, img: ImageInput, f: Function<'db>) -> Partial<Summary> {
    let _prof = prof_core::profile_scope!("db::summary", "{:#x}", f.entry(db));
    let entry = f.entry(db);
    let abi = abi_of(db, img);
    let local = local_summary(db, img, f);
    let mut p = Partial {
        value: Summary::unknown(&local.value, &abi),
        done: local.done,
        diagnostics: local.diagnostics.clone(),
    };
    if let Some(region) = excluded_region(db, img, entry) {
        p.done = false;
        p.push(Diagnostic {
            kind: DiagnosticKind::ExcludedRegion,
            addr: entry,
            message: format!(
                "сводка: функция в исключённой области — без вызываемых; {}",
                region.proof()
            ),
        });
        return p;
    }
    if local.value.calls.is_empty() {
        return p;
    }

    let me = call_sccs(db, img).scc_of(entry);
    let (mut in_big_scc, mut other_band, mut excluded) = (0usize, 0usize, 0usize);
    let mut known: ImageHashMap<u64, &'db Summary> = ImageHashMap::default();
    let mut capped = false;
    for call in &local.value.calls {
        let Some(target) = call.target else { continue };
        match callee_verdict(db, img, entry, target) {
            Verdict::Known => {
                let s = summary(db, img, Function::new(db, target));
                capped |= cycle_capped(s);
                known.insert(call.at, &s.value);
            }
            Verdict::NotFound => {}
            Verdict::Excluded => excluded += 1,
            Verdict::InBigScc => in_big_scc += 1,
            Verdict::OtherBand => other_band += 1,
        }
    }
    p.value = compose(&local.value, &abi, |at| match known.get(&at) {
        Some(s) => Callee::Known(s),
        None => Callee::Unknown,
    });
    let mut budget = |message: String| {
        p.done = false;
        p.push(Diagnostic { kind: DiagnosticKind::BudgetExhausted, addr: entry, message });
    };
    if let Some(m) = me.filter(|_| in_big_scc > 0) {
        budget(format!(
            "сводка: компонента графа вызовов из {} функций > {SCC_MAX} — без неподвижной \
             точки, {in_big_scc} вызовов внутри неё — по ABI",
            m.size
        ));
    }
    if let Some(m) = me.filter(|_| other_band > 0) {
        budget(format!(
            "сводка: глубина конденсации {} — {other_band} вызовов в другую полосу глубины \
             (по {DEPTH_BAND}) — по ABI",
            m.depth
        ));
    }
    // Composed from a callee the iteration cap left optimistic: so is this.
    if capped {
        mark_capped(&mut p, entry);
    }
    if excluded > 0 {
        p.done = false;
        p.push(Diagnostic {
            kind: DiagnosticKind::ExcludedRegion,
            addr: entry,
            message: format!("сводка: {excluded} вызовов в исключённую область — по ABI"),
        });
    }
    p
}

/// Чем вызываемый `target` вызывающего `caller` служит сводке: известен
/// (его полная сводка) или неизвестен — и почему.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Verdict {
    Known,
    /// Цели нет среди найденных функций.
    NotFound,
    /// Цель в исключённой области.
    Excluded,
    /// Та же компонента графа вызовов больше [`SCC_MAX`].
    InBigScc,
    /// Другая полоса глубины конденсации ([`DEPTH_BAND`]).
    OtherBand,
}

/// Правило «известного вызываемого» полной сводки — одно для [`summary`] и
/// таблицы сохранённых слотов SSA декомпиляции (`keeps::ssa_with_keeps`).
pub(crate) fn callee_verdict(db: &dyn Db, img: ImageInput, caller: u64, target: u64) -> Verdict {
    if functions(db, img).binary_search(&target).is_err() {
        return Verdict::NotFound;
    }
    if excluded_region(db, img, target).is_some() {
        return Verdict::Excluded;
    }
    let sccs = call_sccs(db, img);
    match (sccs.scc_of(caller), sccs.scc_of(target)) {
        (Some(m), Some(t)) if t.id == m.id && m.size > SCC_MAX => Verdict::InBigScc,
        (Some(m), Some(t)) if t.id != m.id && depth_band(t.depth) != depth_band(m.depth) => {
            Verdict::OtherBand
        }
        _ => Verdict::Known,
    }
}

/// Голова цикла: локальная сводка при вызываемых «ничего не пишут,
/// определяют все выходы» — верх решётки, от которого шаг только спускается.
/// Прошлое предварительное значение (salsa 0.28.6: `Some`, когда участник
/// большего цикла становится новой головой) не берётся — старт всегда с верха.
fn summary_initial<'db>(
    db: &'db dyn Db,
    _id: salsa::Id,
    _previous: Option<&Partial<Summary>>,
    img: ImageInput,
    f: Function<'db>,
) -> Partial<Summary> {
    let local = local_summary(db, img, f);
    Partial::complete(compose(&local.value, &abi_of(db, img), |_| Callee::Optimistic))
}

/// Шаг неподвижной точки: [`cap_cycle`] с потолком базы ([`Db::fixpoint_cap`]).
fn summary_cycle<'db>(
    db: &'db dyn Db,
    cycle: &salsa::Cycle,
    last: &Partial<Summary>,
    value: Partial<Summary>,
    _img: ImageInput,
    f: Function<'db>,
) -> Partial<Summary> {
    cap_cycle(last, value, cycle.iteration(), db.fixpoint_cap(), f.entry(db))
}
