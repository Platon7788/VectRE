//! Что вызовы функции не портят (CS-3, дизайн CS §4.1–4.2) — SSA
//! декомпиляции (`vir_ssa_raw`, слой L2), построенная с таблицей
//! [`CallKeeps`].

use rustc_hash::FxHashSet;
use vect_analysis::{LiftedFunc, SsaBuildError};
use vect_decomp::signature::Proof;
use vect_ir::{CallKeeps, ImageHashMap, Location, OpCode, Operand, SsaFunc, ValueId, Varnode};

use super::summary;
use super::summary_query::{Verdict, callee_verdict};
use crate::queries::{Function, ssa_raw_of};
use crate::{Db, ImageInput};

/// SSA функции `f` до проходов для декомпиляции: вызов не портит то, что
/// вызываемый доказанно сохраняет.
///
/// Два шага. Сначала SSA с порчей по ABI; в ней — вызовы, чьё значение
/// какого-то волатильного слота кто-то читает (операция, φ, выход функции):
/// только там сохранение меняет SSA — значение, которое никто не читает,
/// одинаково и испорченным, и сохранённым. Для таких точек с константной
/// целью — [`keeps_for`]; таблица пуста — ответ первая SSA, иначе SSA
/// строится заново с таблицей. Так сводки спрашиваются только у
/// вызываемых, от которых что-то зависит: у входа-веера в десятки тысяч
/// вызовов без живых значений сквозь них (h3 `hostile_gate`) — ни одной.
/// Решать по точкам порознь можно: порча по ABI верна всегда, и вызов,
/// оставленный по ABI, только консервативнее.
///
/// Сводки — L1: L2 читает L1, не наоборот, — MEM-1a цел.
pub(crate) fn ssa_with_keeps<'db>(
    db: &'db dyn Db,
    img: ImageInput,
    f: Function<'db>,
    low: &LiftedFunc,
    purges: &ImageHashMap<u64, u32>,
) -> Result<SsaFunc, SsaBuildError> {
    let abi = ssa_raw_of(db, img, f, low, purges, &CallKeeps::default())?;
    let sites = live_call_sites(&abi);
    if sites.is_empty() {
        return Ok(abi);
    }
    let keeps = keeps_for(db, img, f.entry(db), &sites);
    if keeps.is_empty() {
        return Ok(abi);
    }
    drop(abi);
    ssa_raw_of(db, img, f, low, purges, &keeps)
}

/// Точки прямых вызовов (`Call` с константной целью) SSA, у которых версию
/// вызова какого-то слота читают: адрес, цель и эти слоты.
fn live_call_sites(ssa: &SsaFunc) -> Vec<(u64, u64, Vec<Varnode>)> {
    let mut used: FxHashSet<ValueId> = FxHashSet::default();
    for b in &ssa.blocks {
        for op in &b.ops {
            used.extend(op.inputs.iter().filter_map(|o| match o {
                Operand::Value(v) => Some(*v),
                Operand::Const { .. } => None,
            }));
        }
        for phi in &b.phis {
            used.extend(phi.args.iter().map(|&(_, v)| v));
        }
        let exit = b.succs.is_empty()
            || b.ops.iter().any(|op| matches!(op.code, OpCode::Return | OpCode::BranchInd));
        if exit {
            used.extend(b.live_out_candidates.iter().map(|&(_, v)| v));
        }
    }
    let results = ssa.call_results();
    let mut out = Vec::new();
    for op in ssa.blocks.iter().flat_map(|b| &b.ops) {
        if op.code != OpCode::Call {
            continue;
        }
        let Some(Operand::Const { value: target, .. }) = op.inputs.first() else { continue };
        let slots: Vec<Varnode> = results
            .get(&op.addr)
            .into_iter()
            .flatten()
            .filter(|v| used.contains(v))
            .filter_map(|v| match ssa.values[v.index()].location {
                Location::Slot(s) => Some(s),
                Location::Scratch => None,
            })
            .collect();
        if !slots.is_empty() {
            out.push((op.addr, *target, slots));
        }
    }
    out
}

/// x64: direct calls and tails `calls` (address, target) of `caller` whose
/// callee provably never reads `slot` at its entry (`xmm0`): known to the
/// summary (`callee_verdict`), its full summary complete, and `slot` none of
/// its inputs, its own or its callees' (an unknown callee among them reads
/// every argument register by ABI). A `xmm0` left before such a call is no
/// first float argument of it (`CallerSite::ret_xmm`): `mainCRTStartup`
/// "passed" `__security_init_cookie`'s leftover `xmm0` into its tail
/// `jmp __scrt_common_main_seh`, and the cookie setup came out `double`.
/// Ascending.
pub(crate) fn calls_not_reading(
    db: &dyn Db,
    img: ImageInput,
    caller: u64,
    calls: &[(u64, u64)],
    slot: Varnode,
) -> Vec<u64> {
    let mut out: Vec<u64> = calls
        .iter()
        .filter(|&&(_, target)| {
            callee_verdict(db, img, caller, target) == Verdict::Known && {
                let s = summary(db, img, Function::new(db, target));
                s.done && !s.value.inputs.iter().any(|r| r.overlaps(&slot))
            }
        })
        .map(|&(at, _)| at)
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

/// What the base proves about calls keeping one slot ([`calls_keeping`]):
/// addresses by ascending order in both lists.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct KeptCalls {
    /// The callee provably keeps the slot — the rule of [`keeps_for`].
    pub(crate) kept: Vec<u64>,
    /// Nothing is proven either way: the callee is not known to the
    /// summary (`callee_verdict`), its summary is incomplete (frame
    /// diagnostics, budget), or it keeps the slot only if its own callees
    /// do (`Proof::AssumedCallee`). The rest — a complete summary that may
    /// write the slot or does not keep it — clobber it.
    pub(crate) unproven: Vec<u64>,
}

/// Прямые вызовы `calls` (адрес, цель) функции `caller`: чей вызываемый
/// доказанно сохраняет `slot` — правило [`keeps_for`], — и о чьём не
/// доказано ни то ни другое ([`KeptCalls`]; `ReturnHints::kept` и
/// `unproven`: `eax` за проверкой куки /GS).
pub(crate) fn calls_keeping(
    db: &dyn Db,
    img: ImageInput,
    caller: u64,
    calls: &[(u64, u64)],
    slot: Varnode,
) -> KeptCalls {
    let mut out = KeptCalls::default();
    for &(at, target) in calls {
        if callee_verdict(db, img, caller, target) != Verdict::Known {
            out.unproven.push(at);
            continue;
        }
        let s = summary(db, img, Function::new(db, target));
        if !s.done {
            out.unproven.push(at);
            continue;
        }
        match s.value.keeps(slot) {
            _ if s.value.writes(slot) => {}
            Some(k) if k.proof == Proof::Proven => out.kept.push(at),
            Some(_) => out.unproven.push(at),
            None => {}
        }
    }
    for list in [&mut out.kept, &mut out.unproven] {
        list.sort_unstable();
        list.dedup();
    }
    out
}

/// Of the jumps or calls `list` (address, target) of `caller`, those whose
/// target provably leaves no trace of the `slot` it receives: known to the
/// summary (`callee_verdict`), its full summary complete and `slot` among
/// its `outputs` — neither the target nor anything it reaches reads the
/// incoming value, and every exit hands back a value that is not it
/// (`vect_decomp::signature::Summary::outputs`, proven per exit path) — and,
/// a second barrier beside that proof, `slot` none of its `inputs` (its own
/// or its callees'): a target reading the value in any way is no clobber,
/// whatever route of it the output walk missed (review 850a2460 #1). x64
/// tails into such a target leave `rax` to no one
/// (`SiteHints::clobbering_tails`); at any other tail the target may read
/// it, or keep it on some path, handing it to the caller's own callers.
/// Ascending.
pub(crate) fn calls_clobbering(
    db: &dyn Db,
    img: ImageInput,
    caller: u64,
    list: &[(u64, u64)],
    slot: Varnode,
) -> Vec<u64> {
    let mut out: Vec<u64> = list
        .iter()
        .filter(|&&(_, target)| {
            callee_verdict(db, img, caller, target) == Verdict::Known && {
                let s = summary(db, img, Function::new(db, target));
                s.done
                    && s.value.outputs.contains(&slot)
                    && !s.value.inputs.iter().any(|r| r.overlaps(&slot))
                    && s.value.keeps(slot).is_none()
            }
        })
        .map(|&(at, _)| at)
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

/// Таблица для точек `sites` (адрес, цель, слоты): по точке на известного
/// вызываемого — правило [`summary`] (`callee_verdict`), — из её слотов те
/// волатильные, что его полная сводка **доказанно** сохраняет
/// ([`Proof::Proven`]) и не пишет. Сводка не целиком (`done = false`: кадр с
/// диагностиками, бюджет) — порча по ABI: её «сохранён» опирается на кадр.
/// Флаги — по ABI: сводка о них не говорит.
///
/// Неволатильные в порчу **не добавляются**, даже если сводка относит их к
/// `may_write`: неточная `may_write` дала бы ложное «испорчено вызовом» там,
/// где код ABI соблюдает (дизайн CS-3 в плане).
fn keeps_for(
    db: &dyn Db,
    img: ImageInput,
    caller: u64,
    sites: &[(u64, u64, Vec<Varnode>)],
) -> CallKeeps {
    let _prof = prof_core::profile_scope!("db::call_keeps", "{caller:#x}");
    let mut known: ImageHashMap<u64, bool> = ImageHashMap::default();
    CallKeeps::new(sites.iter().filter_map(|(at, target, slots)| {
        let is_known = *known
            .entry(*target)
            .or_insert_with(|| callee_verdict(db, img, caller, *target) == Verdict::Known);
        if !is_known {
            return None;
        }
        let s = summary(db, img, Function::new(db, *target));
        if !s.done {
            return None;
        }
        let kept: Vec<Varnode> = slots
            .iter()
            .copied()
            .filter(|v| {
                s.value.keeps(*v).is_some_and(|k| k.proof == Proof::Proven) && !s.value.writes(*v)
            })
            .collect();
        Some((*at, kept))
    }))
}
