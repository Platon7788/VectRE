//! Шаг 5 кадра: точки вызова — SP на вызове, снятие стека вызываемым и вызывающим.

use vect_ir::{Location, OpCode, Operand, Space, SsaFunc, SsaOp, ValueId, Varnode};

use super::*;

// ── Шаг 5: точки вызова ──────────────────────────────────────────────────

/// The call sites, and (x86) the instructions of the `pop`s that clean up
/// after a call ([`cleanup_after`]), ascending: what they load is the
/// call's argument coming back, no read of the caller's (`stack_slots`
/// `roles`).
pub(super) fn call_sites(
    ssa: &SsaFunc,
    abi: &Abi,
    rel: &[Rel],
    defs: &[Option<(usize, usize)>],
) -> (Vec<CallSite>, Vec<u64>) {
    let ptr = i64::from(abi.ptr);
    let mut calls = Vec::new();
    let mut pops = Vec::new();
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
            let (cleanup, cleanup_args) = match (abi.bits, pop) {
                (32, Some(p)) => cleanup_after(ssa, abi, rel, defs, &b.ops, p, ret_addr, &mut pops),
                _ => (0, 0),
            };
            calls.push(CallSite {
                at: op.addr,
                sp,
                target,
                stack_args: Vec::new(),
                cleanup,
                cleanup_args,
                purge,
            });
        }
    }
    pops.sort_unstable();
    pops.dedup();
    (calls, pops)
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

/// x86: the caller's cleanup after the builder op `ops[pop_at]` — step 5:
/// the bytes the consecutive SP raises after the call free: the first SP
/// write after it (other instructions may come between, `mov ebx, eax; add
/// esp, 8`), and each right after the one before. Each is the first SP
/// write of its instruction and derives from the one before: `add esp, N`,
/// `lea esp, [esp+N]`, or a `pop` into a volatile register or one whose
/// value is dead (`pop ecx; pop ecx` frees 8 bytes; its instructions go to
/// `pops`). The run ends at the `ret`, at an SP write that does not raise
/// it (`push`, `call`, `mov esp, ebp`), at a `pop` that restores a
/// callee-saved register (`pop esi`: the epilogue) and at an instruction
/// between two raises. It may free more than the call's arguments (a
/// teardown merged into it), never less, unless the compiler splits one
/// call's cleanup.
///
/// With it, the bytes of the run that may be the call's own arguments
/// ([`CallSite::cleanup_args`]): the first raise if it is an `add`/`lea esp`
/// (no load), else the leading run of `pop`s — one call's arguments are
/// freed by one instruction of either kind, never by an `add` and a `pop`
/// (`add esp, 4; pop ecx` frees an argument and a `push ecx` reservation).
#[allow(clippy::too_many_arguments)]
fn cleanup_after(
    ssa: &SsaFunc,
    abi: &Abi,
    rel: &[Rel],
    defs: &[Option<(usize, usize)>],
    ops: &[SsaOp],
    pop_at: usize,
    ret_addr: Option<u64>,
    pops: &mut Vec<u64>,
) -> (u32, u32) {
    let Some(mut cur) = ops[pop_at].output else { return (0, 0) };
    let Rel::Known(start) = rel_of(rel, cur) else { return (0, 0) };
    let (mut sp, mut at) = (start, ops[pop_at].addr);
    // The SP where the call's own arguments may end, and whether the run of
    // `pop`s from the first raise still goes on.
    let (mut args, mut popping) = (start, true);
    // An instruction after `at` that wrote no SP (yet).
    let mut other: Option<u64> = None;
    for (i, o) in ops.iter().enumerate().skip(pop_at + 1) {
        if o.addr == at {
            continue;
        }
        if !writes_sp(ssa, abi, o) {
            match other {
                Some(x) if x != o.addr && sp > start => break,
                None => other = Some(o.addr),
                _ => {}
            }
            continue;
        }
        if sp > start && other.is_some_and(|x| x != o.addr) {
            break;
        }
        other = None;
        let Some(v) = o.output else { break };
        if Some(o.addr) == ret_addr || !derives_from(ssa, defs, v, cur) {
            break;
        }
        let Rel::Known(n) = rel_of(rel, v) else { break };
        if n <= sp {
            break;
        }
        match popped(ssa, abi, rel, ops, i, sp) {
            Pop::None => {
                if sp == start {
                    args = n;
                }
                popping = false;
            }
            Pop::Freed => {
                pops.push(o.addr);
                if popping {
                    args = n;
                }
            }
            Pop::Kept => break,
        }
        (sp, cur, at) = (n, v, o.addr);
    }
    let bytes = |to: i64| u32::try_from(to - start).unwrap_or(0);
    (bytes(sp), bytes(args))
}

/// What the instruction of the SP write `ops[w]` loads from the old SP
/// `sp`: nothing (`add esp, N`), a value it drops (`pop` into a volatile
/// register or one nothing reads), or one it keeps (`pop esi`, `pop [m]`).
enum Pop {
    None,
    Freed,
    Kept,
}

fn popped(ssa: &SsaFunc, abi: &Abi, rel: &[Rel], ops: &[SsaOp], w: usize, sp: i64) -> Pop {
    let at = ops[w].addr;
    let lo = ops[..w].iter().rposition(|o| o.addr != at).map_or(0, |i| i + 1);
    let hi = ops[w..].iter().position(|o| o.addr != at).map_or(ops.len(), |i| w + i);
    let insn = &ops[lo..hi];
    let Some(t) = insn
        .iter()
        .find(|o| {
            o.code == OpCode::Load
                && value_in(o, 0).is_some_and(|a| rel_of(rel, a) == Rel::Known(sp))
        })
        .and_then(|o| o.output)
    else {
        return Pop::None;
    };
    let register = |v: ValueId| match ssa.values.get(v.index()).map(|d| d.location) {
        Some(Location::Slot(r)) if r.space == Space::Register && r.offset != abi.sp.offset => {
            Some(r)
        }
        _ => None,
    };
    let kept = |r: Varnode| abi.nonvolatile.iter().any(|n| n.offset == r.offset);
    if let Some(r) = register(t) {
        return if kept(r) { Pop::Kept } else { Pop::Freed };
    }
    for o in insn {
        if !o.inputs.iter().any(|i| matches!(i, Operand::Value(x) if *x == t)) {
            continue;
        }
        if o.code == OpCode::Store || o.output.and_then(register).is_some_and(kept) {
            return Pop::Kept;
        }
    }
    Pop::Freed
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
