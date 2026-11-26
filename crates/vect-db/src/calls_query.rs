//! Кто кого зовёт — прямыми `call`, запросами.
//!
//! [`direct_calls`] — запрос по функции: цели прямых вызовов из её `cfg`,
//! из общего запроса [`call_sites`] — с теми же правилами, что у
//! `discover_functions`. Байты — через [`PageSource`], так что после патча
//! он исполняется заново только у функций, чьи страницы тронуты. Граф —
//! свёртка по `functions` (рулинг R5, как `census`): дешёвый обход мемо.

use std::collections::BTreeMap;

use vect_analysis::CodeSource;
use vect_disasm::Flow;

use crate::queries::{Function, cfg, disassembler, functions};
use crate::{Db, ImageInput, PageSource};

/// Граф прямых вызовов между найденными функциями.
///
/// `callees[f]` — кого зовёт `f`, `callers[g]` — кто зовёт `g`; вторая
/// карта — инверсия первой, векторы отсортированы и без дублей. Ключи —
/// только адреса из `functions`: у функции без вызовов нет записи в
/// `callees`, у той, которую никто не зовёт, — в `callers`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CallGraph {
    pub callees: BTreeMap<u64, Vec<u64>>,
    pub callers: BTreeMap<u64, Vec<u64>>,
}

/// Цели прямых `call` функции `f` — по возрастанию, без дублей.
///
/// Это все цели, какие есть в её CFG, включая те, что не попали в
/// `functions` (цель вне исполняемых секций); [`call_graph`] такие
/// отбрасывает.
#[salsa::tracked(returns(ref))]
pub fn direct_calls<'db>(db: &'db dyn Db, img: ImageInput, f: Function<'db>) -> Vec<u64> {
    // Both function-level xrefs and listing call-site xrefs share this scan.
    // Sites are ordered by target, so deriving unique targets needs no sort.
    let mut targets: Vec<_> = call_sites(db, img, f).iter().map(|&(_, target)| target).collect();
    targets.dedup();
    targets
}

/// Граф прямых вызовов образа `img`: свёртка [`direct_calls`] по
/// `functions`.
///
/// Цель, которой нет среди `functions`, в граф не входит: иначе `callers`
/// ссылался бы на адрес, который не функция, и потребитель, идущий по графу,
/// упёрся бы в пустой CFG. Таких целей на пяти образах нет вовсе — у
/// `discover_functions` те же цели и та же проверка `is_executable`, а
/// неисполняемая цель прямого `call` в этих образах не встречается; правило
/// здесь на случай, когда встретится.
#[salsa::tracked(returns(ref))]
pub fn call_graph(db: &dyn Db, img: ImageInput) -> CallGraph {
    let found = functions(db, img);
    let mut g = CallGraph::default();
    for &caller in found {
        // MEM-1b: как у `data_refs` — отмена на функцию, мемо `cfg` её не видит.
        crate::cancel::poll(db);
        let callees: Vec<u64> = direct_calls(db, img, Function::new(db, caller))
            .iter()
            .copied()
            .filter(|t| found.binary_search(t).is_ok())
            .collect();
        if callees.is_empty() {
            continue;
        }
        for &callee in &callees {
            // `found` по возрастанию, значит и `callers[callee]` — тоже.
            g.callers.entry(callee).or_default().push(caller);
        }
        g.callees.insert(caller, callees);
    }
    g
}

/// Места прямых `call` функции `f`: `(адрес вызова, цель)` по возрастанию
/// цели, затем места (LST-2: `CODE XREF: f+1A↑p` у начала вызываемой — с
/// местом, а не только с функцией из [`call_graph`]). Правило вызова — как
/// у [`direct_calls`]: цель есть и это не следующая инструкция.
#[salsa::tracked(returns(ref))]
pub fn call_sites<'db>(db: &'db dyn Db, img: ImageInput, f: Function<'db>) -> Vec<(u64, u64)> {
    // `call $+5` pushes its own address (PIC `get_pc`): no callee.
    flow_sites(db, img, f, |flow| flow == Flow::Call, false)
}

/// Места прямых переходов функции `f` (`jmp`/`jcc`) на вход другой
/// найденной функции: `(адрес перехода, цель)` по возрастанию цели. Это
/// хвостовой вызов или его кандидат — переходящий отдаёт результат цели как
/// есть (спрос на возврат, `ret_demand`).
///
/// A jump to the next instruction counts too (`EB 00`, `E9 00000000`, an
/// x64 `jcc` onto the next `.pdata` start: a forwarder laid out right before
/// its target): the CFG stops at the found entry and the frame takes the
/// jump for a tail, so `signature` follows it. Without its edge the jumper
/// sat outside its target's component and was no jumper onto it
/// ([`jump_callers`]): the target's callers looked complete, and its result
/// was narrowed (`Int:4 Confirmed`) or erased (`void`) by its direct callers
/// alone while the jumper's callers read it.
#[salsa::tracked(returns(ref))]
pub fn jump_sites<'db>(db: &'db dyn Db, img: ImageInput, f: Function<'db>) -> Vec<(u64, u64)> {
    let found = functions(db, img);
    let entry = f.entry(db);
    let mut out = flow_sites(db, img, f, |flow| matches!(flow, Flow::Jump | Flow::CondJump), true);
    out.retain(|&(_, target)| target != entry && found.binary_search(&target).is_ok());
    out
}

/// Кто переходит на вход функции прямым `jmp`/`jcc` ([`jump_sites`]) —
/// по цели, переходящие по возрастанию, без дублей; свёртка по
/// `functions`, как [`call_graph`].
#[salsa::tracked(returns(ref))]
pub fn jump_callers(db: &dyn Db, img: ImageInput) -> BTreeMap<u64, Vec<u64>> {
    let mut out: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
    for &from in functions(db, img) {
        crate::cancel::poll(db);
        let mut targets: Vec<u64> =
            jump_sites(db, img, Function::new(db, from)).iter().map(|&(_, t)| t).collect();
        targets.dedup();
        for t in targets {
            out.entry(t).or_default().push(from);
        }
    }
    out
}

/// Места переходов функции `f`, чей род `keep` принимает: `(адрес, цель)`
/// по возрастанию цели, затем места; цель — следующая инструкция, только
/// если `next`.
fn flow_sites<'db>(
    db: &'db dyn Db,
    img: ImageInput,
    f: Function<'db>,
    keep: impl Fn(Flow) -> bool,
    next: bool,
) -> Vec<(u64, u64)> {
    let dis = disassembler(img.parsed(db).bits());
    let src = PageSource::new(db, img);
    let mut out = Vec::new();
    let mut scanned = 0usize;
    for (_, block) in cfg(db, img, f).blocks() {
        crate::cancel::poll(db);
        let mut at = block.start;
        while at < block.end {
            if scanned.is_multiple_of(4096) {
                crate::cancel::poll(db);
            }
            scanned += 1;
            let want = dis.max_insn_len().min((block.end - at) as usize);
            let Some(bytes) = (1..=want).rev().find_map(|n| src.bytes_at(at, n)) else { break };
            let d = dis.decode_insn(&bytes, at);
            if keep(d.flow)
                && let Some(target) = d.target
                && (next || target != d.next_addr())
            {
                out.push((at, target));
            }
            if d.next_addr() <= at {
                break;
            }
            at = d.next_addr();
        }
    }
    out.sort_unstable_by_key(|&(site, target)| (target, site));
    out.dedup();
    out
}
