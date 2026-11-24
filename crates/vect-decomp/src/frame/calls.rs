//! Шаг 5 кадра: точки вызова — SP на вызове, снятие стека вызываемым и вызывающим.

use vect_ir::{OpCode, Operand, SsaFunc, SsaOp, ValueId};

use super::*;

// ── Шаг 5: точки вызова ──────────────────────────────────────────────────

pub(super) fn call_sites(
    ssa: &SsaFunc,
    abi: &Abi,
    rel: &[Rel],
    defs: &[Option<(usize, usize)>],
) -> Vec<CallSite> {
    let ptr = i64::from(abi.ptr);
    let mut calls = Vec::new();
    for b in &ssa.blocks {
        // Один раз на блок, не на вызов: блок функции-веера (100 000 вызовов,
        // MEM-1a `hostile_gate`) делал из поиска `ret` квадрат.
        let ret_addr = b.ops.iter().find(|o| o.code == OpCode::Return).map(|o| o.addr);
        for (i, op) in b.ops.iter().enumerate() {
            let target = match op.code {
                OpCode::Call => match op.inputs.first() {
                    Some(Operand::Const { value, .. }) => Some(*value),
                    _ => None,
                },
                OpCode::CallInd => None,
                _ => continue,
            };
            // Адрес возврата кладёт сам вызов: ближайший `Store` с его адресом —
            // среди операций той же инструкции (они подряд; дальше не искать).
            let sp = b.ops[..i]
                .iter()
                .rev()
                .take_while(|o| o.addr == op.addr)
                .find(|o| o.code == OpCode::Store && o.addr == op.addr)
                .and_then(|o| value_in(o, 0))
                .and_then(|a| rel_of(rel, a).known())
                .and_then(|x| x.checked_add(ptr));
            let pop = pop_after(ssa, abi, &b.ops, i);
            let purge = pop
                .and_then(|p| pop_constant(ssa, defs, &b.ops[p]))
                .map_or(0, |c| c.checked_sub(ptr).and_then(|d| u32::try_from(d).ok()).unwrap_or(0));
            let cleanup = match (abi.bits, pop) {
                (32, Some(p)) => cleanup_after(ssa, abi, rel, defs, &b.ops, p, ret_addr),
                _ => 0,
            };
            calls.push(CallSite {
                at: op.addr,
                sp,
                target,
                stack_args: Vec::new(),
                cleanup,
                purge,
            });
        }
    }
    calls
}

/// x86: the calls (`at`, ascending) whose cleanup ([`CallSite::cleanup`])
/// may free more than their arguments: the `add esp, N` is the last
/// instruction of its block, or the next one is the `ret`. The frame's
/// teardown may be merged into it (`push 3; push 2; push 1; …; push eax;
/// call f; add esp, 10h; ret` frees the pushed locals too), so it proves no
/// argument bytes (`stack_slots` `roles`).
pub(super) fn teardown_cleanups(ssa: &SsaFunc, abi: &Abi) -> Vec<u64> {
    let mut out = Vec::new();
    if abi.bits != 32 {
        return out;
    }
    for b in &ssa.blocks {
        let ret_addr = b.ops.iter().find(|o| o.code == OpCode::Return).map(|o| o.addr);
        for (i, op) in b.ops.iter().enumerate() {
            if !matches!(op.code, OpCode::Call | OpCode::CallInd) {
                continue;
            }
            let Some(p) = pop_after(ssa, abi, &b.ops, i) else { continue };
            let at = b.ops[p].addr;
            // The same first SP write after the pop as `cleanup_after`.
            let Some(n) =
                b.ops[p + 1..].iter().position(|o| o.addr != at && writes_sp(ssa, abi, o))
            else {
                continue;
            };
            let cleanup = b.ops[p + 1 + n].addr;
            let next = b.ops[p + 2 + n..].iter().find(|o| o.addr != cleanup).map(|o| o.addr);
            if next.is_none() || next == ret_addr {
                out.push(op.addr);
            }
        }
    }
    out.sort_unstable();
    out
}

/// Операция построителя за вызовом `ops[call]`: первая после него с выходом
/// в слот SP и адресом вызова (`sp += ptr + purge`); `None`, если версия SP
/// после вызова мертва и DCE её снял.
///
/// Операции одной инструкции идут в блоке подряд, поэтому поиск кончается на
/// первой операции с другим адресом — без этого вызов с мёртвой версией SP
/// просматривал весь остаток блока (квадрат на блоке-веере, MEM-1a).
fn pop_after(ssa: &SsaFunc, abi: &Abi, ops: &[SsaOp], call: usize) -> Option<usize> {
    let at = ops[call].addr;
    ops.iter()
        .enumerate()
        .skip(call + 1)
        .take_while(|(_, o)| o.addr == at)
        .find_map(|(i, o)| (o.addr == at && writes_sp(ssa, abi, o)).then_some(i))
}

/// Константа операции построителя за вызовом: у `IntAdd(sp, c)` — `c`; на
/// x86 слот собирает `Piece(hi, lo)`, и константа — у `IntAdd`, что
/// определяет `lo`.
fn pop_constant(ssa: &SsaFunc, defs: &[Option<(usize, usize)>], pop: &SsaOp) -> Option<i64> {
    let add = match pop.code {
        OpCode::IntAdd => pop,
        OpCode::Piece => value_in(pop, 1).and_then(|lo| def_op(ssa, defs, lo))?,
        _ => return None,
    };
    if add.code != OpCode::IntAdd {
        return None;
    }
    const_in(add, 1)
}

/// x86: `add esp, N` за операцией построителя `ops[pop_at]` — см. шаг 5.
fn cleanup_after(
    ssa: &SsaFunc,
    abi: &Abi,
    rel: &[Rel],
    defs: &[Option<(usize, usize)>],
    ops: &[SsaOp],
    pop_at: usize,
    ret_addr: Option<u64>,
) -> u32 {
    let at = ops[pop_at].addr;
    let Some(next) = ops[pop_at + 1..].iter().find(|o| o.addr != at && writes_sp(ssa, abi, o))
    else {
        return 0;
    };
    let (Some(pop_v), Some(next_v)) = (ops[pop_at].output, next.output) else { return 0 };
    if Some(next.addr) == ret_addr || !derives_from(ssa, defs, next_v, pop_v) {
        return 0;
    }
    match (rel_of(rel, next_v), rel_of(rel, pop_v)) {
        (Rel::Known(n), Rel::Known(p)) if n > p => u32::try_from(n - p).unwrap_or(0),
        _ => 0,
    }
}

/// Считается ли `v` из `root` одной лишь арифметикой SP: `Copy`, расширения,
/// `SubPiece`/`Piece` и сложение с константой. `mov esp, ebp` — нет: его
/// корень `ebp`.
fn derives_from(
    ssa: &SsaFunc,
    defs: &[Option<(usize, usize)>],
    mut v: ValueId,
    root: ValueId,
) -> bool {
    loop {
        if v == root {
            return true;
        }
        let Some(op) = def_op(ssa, defs, v) else { return false };
        let next = match op.code {
            OpCode::Copy | OpCode::IntZExt | OpCode::IntSExt | OpCode::SubPiece => value_in(op, 0),
            OpCode::Piece => value_in(op, 1),
            OpCode::IntAdd | OpCode::IntSub => match (value_in(op, 0), value_in(op, 1)) {
                (Some(a), None) => Some(a),
                (None, Some(b)) if op.code == OpCode::IntAdd => Some(b),
                _ => None,
            },
            _ => None,
        };
        match next {
            Some(n) => v = n,
            None => return false,
        }
    }
}
