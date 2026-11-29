//! Выходы функции, сохранённые регистры и noreturn — по форме её выходов.

use super::exit_paths::is_entry_of;
use super::exit_values::as_value;
use super::*;

pub(super) fn exits(ssa: &SsaFunc, frame: &Frame, meter: &mut Meter) -> Result<Exits, Exhausted> {
    let tails: ImageHashSet<u64> = frame.tails.iter().map(|&(at, _)| at).collect();
    let mut returns = Vec::new();
    let mut tail_points = Vec::new();
    for (bi, b) in ssa.blocks.iter().enumerate() {
        for (oi, op) in b.ops.iter().enumerate() {
            meter.spend_ops(1)?;
            match op.code {
                OpCode::Return => returns.push((bi, oi)),
                // An indirect tail too (`jmp [__imp_X]`, `jmp [rax+18h]`: the
                // frame takes one only from a block without successors and
                // with the SP at entry): an exit whose result is the
                // target's — an import's declaration, or a guess.
                OpCode::Branch | OpCode::CBranch | OpCode::BranchInd
                    if tails.contains(&op.addr) =>
                {
                    tail_points.push((bi, oi));
                }
                _ => {}
            }
        }
    }
    // «Выход предположен» — только там, где выход правда есть, но не
    // `Return`: у функции без единого выхода (`noreturn`) предполагать
    // нечего, и ограничивать её уверенность не за что.
    let mut balanced_tails: Vec<u64> =
        frame.tails.iter().filter(|&&(_, sp)| sp == Rel::Known(0)).map(|&(at, _)| at).collect();
    balanced_tails.sort_unstable();
    Ok(match (returns.is_empty(), tail_points.is_empty()) {
        (true, false) => {
            Exits { points: tail_points, side: Vec::new(), assumed: true, balanced_tails }
        }
        (true, true) => {
            Exits { points: Vec::new(), side: Vec::new(), assumed: false, balanced_tails }
        }
        _ => Exits { points: returns, side: tail_points, assumed: false, balanced_tails },
    })
}

/// Неволатильные регистры, доходящие до каждого `Return` входным значением
/// — прямо или восстановленные из своего слота `Saved`.
#[allow(clippy::too_many_arguments)]
pub(super) fn preserved(
    ssa: &SsaFunc,
    frame: &Frame,
    abi: &Abi,
    defs: &[Option<(usize, usize)>],
    calls: &ImageHashMap<u64, Vec<ValueId>>,
    entries: &ImageHashMap<Varnode, ValueId>,
    points: &[(usize, usize)],
    meter: &mut Meter,
) -> Result<Vec<Varnode>, Exhausted> {
    if points.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for &r in abi.nonvolatile {
        meter.spend_ops(1)?;
        let kept = points.iter().all(|&(block, index)| {
            reaching(ssa, calls, entries, block, index, r)
                .iter()
                .all(|&v| is_entry_of(ssa, v, r) || restores(ssa, frame, defs, v, r))
        });
        if kept {
            out.push(r);
        }
    }
    Ok(out)
}

/// Восстановлено ли значение `v` из слота `Saved { reg }`: `Load` по адресу
/// `Known(k)` — возможно, через `Copy`, который оставляет после себя
/// протяжка копий на `pop reg`.
pub(super) fn restores(
    ssa: &SsaFunc,
    frame: &Frame,
    defs: &[Option<(usize, usize)>],
    v: ValueId,
    reg: Varnode,
) -> bool {
    let mut cur = v;
    for _ in 0..ssa.values.len() {
        let Some(op) = def_op(ssa, defs, cur) else { return false };
        match op.code {
            OpCode::Copy => match op.inputs.first().and_then(as_value) {
                Some(next) => cur = next,
                None => return false,
            },
            OpCode::Load => {
                let Some(addr) = op.inputs.first().and_then(as_value) else { return false };
                let Some(Rel::Known(k)) = frame.rel.get(addr.index()).copied() else {
                    return false;
                };
                return slot_at(frame, k).is_some_and(|s| s.kind == SlotKind::Saved { reg });
            }
            _ => return false,
        }
    }
    false
}

/// x86: whether `v` (a version of the 32-bit register `reg`) is the value
/// restored from its slot `Saved { reg }` ([`restores`]) behind the slot's
/// rebuild — a write of the 32-bit name assembles the 8-byte slot as
/// `Piece(SubPiece(old, 4), new)` (R15), whose architectural value is the
/// low half, as the summary follows it (`KeptHow::Restored`): `pop edx` is
/// such a `Piece` of the load.
pub(super) fn restores_low(
    ssa: &SsaFunc,
    frame: &Frame,
    defs: &[Option<(usize, usize)>],
    v: ValueId,
    reg: Varnode,
    ptr: u16,
) -> bool {
    let mut cur = v;
    for _ in 0..ssa.values.len() {
        if restores(ssa, frame, defs, cur, reg) || reloads_entry(ssa, frame, defs, cur, reg, ptr) {
            return true;
        }
        let Some(op) = def_op(ssa, defs, cur) else { return false };
        let at = |i: usize| op.inputs.get(i).and_then(as_value);
        let next = match op.code {
            OpCode::Copy => at(0),
            OpCode::Piece => at(1),
            OpCode::SubPiece
                if ssa.values[cur.index()].size == ptr
                    && matches!(op.inputs.get(1), Some(Operand::Const { value: 0, .. })) =>
            {
                at(0)
            }
            _ => None,
        };
        match next {
            Some(n) => cur = n,
            None => return false,
        }
    }
    false
}

/// Whether `v` loads back a frame slot every store into which is the entry
/// value of `reg` (its low `ptr` bytes): `push edx; ..; pop edx` of a
/// volatile register, which the frame names no `Saved` slot (that is a
/// callee-saved register's) — the value is the entry value all the same.
fn reloads_entry(
    ssa: &SsaFunc,
    frame: &Frame,
    defs: &[Option<(usize, usize)>],
    v: ValueId,
    reg: Varnode,
    ptr: u16,
) -> bool {
    let Some(op) = def_op(ssa, defs, v).filter(|op| op.code == OpCode::Load) else {
        return false;
    };
    let known = |a: Option<ValueId>| match a.and_then(|a| frame.rel.get(a.index()).copied()) {
        Some(Rel::Known(k)) => Some(k),
        _ => None,
    };
    let Some(k) = known(op.inputs.first().and_then(as_value)) else { return false };
    if ssa.values[v.index()].size != ptr || slot_at(frame, k).is_none() {
        return false;
    }
    // The entry value of `reg`: itself, or (x86) its low `ptr` bytes.
    let entry = |x: ValueId| {
        is_entry_of(ssa, x, reg)
            || def_op(ssa, defs, x).is_some_and(|d| {
                d.code == OpCode::SubPiece
                    && matches!(d.inputs.get(1), Some(Operand::Const { value: 0, .. }))
                    && d.inputs.first().and_then(as_value).is_some_and(|i| is_entry_of(ssa, i, reg))
            })
    };
    let span = i64::from(ptr);
    let mut stores = 0usize;
    for st in ssa.blocks.iter().flat_map(|b| &b.ops).filter(|o| o.code == OpCode::Store) {
        let Some(at) = known(st.inputs.first().and_then(as_value)) else { continue };
        let val = st.inputs.get(1).and_then(as_value);
        let width = val.map_or(span, |x| i64::from(ssa.values[x.index()].size));
        if at < k + span && k < at + width {
            if at != k || !val.is_some_and(entry) {
                return false;
            }
            stores += 1;
        }
    }
    stores > 0
}

/// Не возвращает ли функция управление — по форме её выходов.
pub(super) fn noreturn(ssa: &SsaFunc, frame: &Frame, meter: &mut Meter) -> Result<bool, Exhausted> {
    if !frame.tails.is_empty() {
        return Ok(false);
    }
    for b in &ssa.blocks {
        for op in &b.ops {
            meter.spend_ops(1)?;
            if matches!(op.code, OpCode::Return | OpCode::BranchInd) {
                return Ok(false);
            }
        }
    }
    for b in &ssa.blocks {
        if !b.succs.is_empty() {
            continue;
        }
        // Последняя инструкция блока, а не последняя операция: за `Call`
        // построитель кладёт ещё сдвиг SP с тем же адресом.
        let Some(last) = b.ops.last().map(|op| op.addr) else { return Ok(false) };
        let ends_in_call = b
            .ops
            .iter()
            .rev()
            .take_while(|op| op.addr == last)
            .any(|op| matches!(op.code, OpCode::Call | OpCode::CallInd | OpCode::Intrinsic(_)));
        if !ends_in_call {
            return Ok(false);
        }
    }
    Ok(true)
}
