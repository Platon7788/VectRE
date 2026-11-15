//! Pointer parameters the function writes through before every return.
//!
//! `lua_tointegerx(L, idx, &isnum)` ends in `if (pisnum) *pisnum = isnum;`:
//! a caller handing it the address of its own local learns that the local is
//! written by the call. MSVC x86 reserves such a local with `push ecx`, and
//! without this fact the reservation's `ecx` looked read after the call (the
//! callee might have left the slot alone) — a false `thiscall`.
//!
//! [`OutParam`] `{ index, size }` holds when, for a non-null pointer `p` in
//! parameter `index`:
//!
//! - every return is reached only after a store of at least `size` bytes at
//!   `*p` (offset 0) on each path — the edge a null test of `p` takes when
//!   `p` is null is no path for a non-null `p`;
//! - no load reads those bytes at `*p` before they are written;
//! - `p` goes nowhere else: it is used only as the address of loads and
//!   stores at offset 0, compared with zero, and moved through copies,
//!   register assembly and φ. A pointer stored, passed to a call, offset or
//!   returned may reach the caller's object in ways this function does not
//!   see, so it gets no fact.
use super::*;
use rustc_hash::FxHashMap;

/// See the module documentation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct OutParam {
    pub index: usize,
    /// Bytes from `*p` written on every return.
    pub size: u16,
}

/// Where a pointer parameter comes from.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Root {
    /// The entry value of an argument register.
    Reg(Varnode),
    /// A load of an argument slot the function never writes.
    Stack(i64),
}

pub(super) fn out_params(
    ssa: &SsaFunc,
    frame: &Frame,
    abi: &Abi,
    convention: Convention,
    meter: &mut Meter,
) -> Result<Vec<OutParam>, Exhausted> {
    if !frame.balanced || frame.rel.is_empty() {
        return Ok(Vec::new());
    }
    let defs = super::definitions(ssa, meter)?;
    let mut exact: FxHashMap<Root, Vec<bool>> = FxHashMap::default();
    for v in 0..ssa.values.len() {
        meter.spend_ops(1)?;
        if let Some(root) = root_of(ssa, frame, abi, &defs, v) {
            exact.entry(root).or_insert_with(|| vec![false; ssa.values.len()])[v] = true;
        }
    }
    let uses = uses_of(ssa, meter)?;
    let mut out = Vec::new();
    let mut roots: Vec<_> = exact.into_iter().collect();
    roots.sort_by_key(|(r, _)| match *r {
        Root::Reg(s) => (0, s.offset as i64),
        Root::Stack(k) => (1, k),
    });
    for (root, exact) in roots {
        let index = match root {
            Root::Reg(slot) => {
                abi.reg_args(convention).iter().position(|r| r.offset == slot.offset)
            }
            Root::Stack(k) => abi.stack_arg_index(convention, k),
        };
        let Some(index) = index else { continue };
        if !confined(ssa, abi, &uses, &exact, meter)? {
            continue;
        }
        if let Some(size) = written_on_return(ssa, &defs, &exact, meter)? {
            out.push(OutParam { index, size });
        }
    }
    out.sort_by_key(|o| o.index);
    Ok(out)
}

/// The pointer parameter `v` is, seen through copies and the low part of a
/// register assembly.
fn root_of(
    ssa: &SsaFunc,
    frame: &Frame,
    abi: &Abi,
    defs: &[Option<(usize, usize)>],
    mut v: usize,
) -> Option<Root> {
    let size = ssa.values.get(v)?.size;
    if size != abi.ptr {
        return None;
    }
    for _ in 0..16 {
        let d = ssa.values.get(v)?;
        if d.origin == Origin::Entry {
            return match d.location {
                Location::Slot(s) if s.space == vect_ir::Space::Register => Some(Root::Reg(s)),
                _ => None,
            };
        }
        let (bi, oi) = (*defs.get(v)?)?;
        let op = &ssa.blocks[bi].ops[oi];
        match (op.code, op.inputs.as_slice()) {
            (OpCode::Copy, [Operand::Value(a)]) => v = a.index(),
            (OpCode::SubPiece, [Operand::Value(x), Operand::Const { value: 0, .. }]) => {
                let xd = ssa.values.get(x.index())?;
                if xd.origin == Origin::Entry {
                    return match xd.location {
                        Location::Slot(s) if s.space == vect_ir::Space::Register => {
                            Some(Root::Reg(s))
                        }
                        _ => None,
                    };
                }
                let (xb, xo) = (*defs.get(x.index())?)?;
                let piece = &ssa.blocks[xb].ops[xo];
                match (piece.code, piece.inputs.as_slice()) {
                    (OpCode::Piece, [_, Operand::Value(lo)])
                        if ssa.values.get(lo.index())?.size == size =>
                    {
                        v = lo.index()
                    }
                    _ => return None,
                }
            }
            (OpCode::Load, [Operand::Value(addr)]) => {
                let Rel::Known(k) = *frame.rel.get(addr.index())? else { return None };
                let slot = slot_at(frame, k)?;
                return (slot.offset == k
                    && matches!(slot.kind, SlotKind::Arg { .. })
                    && slot.writes == 0
                    && !slot.indexed)
                    .then_some(Root::Stack(k));
            }
            _ => return None,
        }
    }
    None
}

/// A read of a value: `(block, op, input)`, `(block, usize::MAX, phi)` for a
/// φ argument.
type Use = (usize, usize, usize);

/// Who reads each value: `(block, op, input)` for ops, `(block, usize::MAX,
/// phi)` for φ arguments.
fn uses_of(ssa: &SsaFunc, meter: &mut Meter) -> Result<Vec<Vec<Use>>, Exhausted> {
    let mut uses = vec![Vec::new(); ssa.values.len()];
    for (bi, b) in ssa.blocks.iter().enumerate() {
        for (pi, phi) in b.phis.iter().enumerate() {
            meter.spend_ops(1)?;
            for &(_, a) in &phi.args {
                if let Some(u) = uses.get_mut(a.index()) {
                    u.push((bi, usize::MAX, pi));
                }
            }
        }
        for (oi, op) in b.ops.iter().enumerate() {
            meter.spend_ops(1)?;
            for (i, input) in op.inputs.iter().enumerate() {
                if let Operand::Value(a) = input
                    && let Some(u) = uses.get_mut(a.index())
                {
                    u.push((bi, oi, i));
                }
            }
        }
    }
    Ok(uses)
}

/// Whether the pointer stays in this function: every value carrying it (the
/// exact copies, register assemblies holding it in their low bytes, φ of
/// those) is only an access address at offset 0, a null test, or moved on.
fn confined(
    ssa: &SsaFunc,
    abi: &Abi,
    uses: &[Vec<Use>],
    exact: &[bool],
    meter: &mut Meter,
) -> Result<bool, Exhausted> {
    let mut carrier = exact.to_vec();
    let mut work: Vec<usize> = (0..exact.len()).filter(|&v| exact[v]).collect();
    let returned = |slot: Varnode| {
        slot.offset == abi.ret_int.offset || abi.ret_hi.is_some_and(|r| r.offset == slot.offset)
    };
    while let Some(v) = work.pop() {
        meter.spend_ops(1)?;
        let mut carry = |o: ValueId, work: &mut Vec<usize>| {
            if let Some(c) = carrier.get_mut(o.index())
                && !*c
            {
                *c = true;
                work.push(o.index());
            }
        };
        for &(bi, oi, i) in &uses[v] {
            let block = &ssa.blocks[bi];
            if oi == usize::MAX {
                carry(block.phis[i].output, &mut work);
                continue;
            }
            let op = &block.ops[oi];
            match op.code {
                OpCode::Load | OpCode::Store if i == 0 && exact[v] => {}
                OpCode::Copy => carry(op.output.expect("copy has an output"), &mut work),
                // The pointer in the low bytes of a register assembly.
                OpCode::Piece if i == 1 => {
                    if let Some(o) = op.output {
                        carry(o, &mut work);
                    }
                }
                OpCode::SubPiece if i == 0 => match op.inputs.get(1) {
                    // The bytes above the pointer — the register's other part.
                    Some(Operand::Const { value, .. }) if *value >= u64::from(abi.ptr) => {}
                    Some(Operand::Const { value: 0, .. }) => {
                        if let Some(o) = op.output {
                            carry(o, &mut work);
                        }
                    }
                    _ => return Ok(false),
                },
                // `test p, p` (each side its own slice of the register holding `p`): its
                // result is compared with zero only.
                OpCode::IntAnd
                    if op.inputs.iter().all(|x| {
                        matches!(x, Operand::Value(a) if exact.get(a.index()).copied().unwrap_or(false))
                    }) =>
                {
                    let Some(o) = op.output else { return Ok(false) };
                    if !uses[o.index()].iter().all(|&(b, o2, _)| {
                        o2 != usize::MAX && zero_test(&ssa.blocks[b].ops[o2]).is_some()
                    }) {
                        return Ok(false);
                    }
                }
                OpCode::IntEqual | OpCode::IntNotEqual if zero_test(op).is_some() => {}
                _ => return Ok(false),
            }
        }
    }
    // Returned to the caller in a result register.
    for b in &ssa.blocks {
        if b.ops.last().is_some_and(|o| o.code == OpCode::Return) {
            for &(slot, v) in &b.live_out_candidates {
                if returned(slot) && carrier.get(v.index()).copied().unwrap_or(false) {
                    return Ok(false);
                }
            }
        }
    }
    Ok(true)
}

/// `x == 0` / `x != 0`: the compared value and whether the op is true when
/// it is zero.
fn zero_test(op: &SsaOp) -> Option<(ValueId, bool)> {
    let zero_when_true = match op.code {
        OpCode::IntEqual => true,
        OpCode::IntNotEqual => false,
        _ => return None,
    };
    match op.inputs.as_slice() {
        [Operand::Value(x), Operand::Const { value: 0, .. }]
        | [Operand::Const { value: 0, .. }, Operand::Value(x)] => Some((*x, zero_when_true)),
        _ => None,
    }
}

/// Whether the branch condition `cond` holds exactly when the pointer is
/// null: `Some(true)` — true when null, `Some(false)` — false when null.
fn null_when(
    ssa: &SsaFunc,
    defs: &[Option<(usize, usize)>],
    exact: &[bool],
    cond: ValueId,
) -> Option<bool> {
    let mut v = cond;
    let mut flip = false;
    for _ in 0..8 {
        let (bi, oi) = (*defs.get(v.index())?)?;
        let op = &ssa.blocks[bi].ops[oi];
        if op.code == OpCode::BoolNot {
            let Some(Operand::Value(a)) = op.inputs.first() else { return None };
            v = *a;
            flip = !flip;
            continue;
        }
        let (x, zero_when_true) = zero_test(op)?;
        let pointer = exact.get(x.index()).copied().unwrap_or(false) || {
            let (xb, xo) = (*defs.get(x.index())?)?;
            let and = &ssa.blocks[xb].ops[xo];
            and.code == OpCode::IntAnd
                && and.inputs.iter().all(|i| {
                    matches!(i, Operand::Value(a) if exact.get(a.index()).copied().unwrap_or(false))
                })
        };
        return pointer.then_some(zero_when_true != flip);
    }
    None
}

/// Bytes at `*p` written on every path to every return, read by no load
/// before: the length of the written prefix, `None` if there is none.
fn written_on_return(
    ssa: &SsaFunc,
    defs: &[Option<(usize, usize)>],
    exact: &[bool],
    meter: &mut Meter,
) -> Result<Option<u16>, Exhausted> {
    const TOP: u64 = u64::MAX;
    let n = ssa.blocks.len();
    let index: FxHashMap<vect_ir::BlockId, usize> =
        ssa.blocks.iter().enumerate().map(|(i, b)| (b.id, i)).collect();
    let is_exact = |o: &Operand| matches!(o, Operand::Value(v) if exact.get(v.index()).copied().unwrap_or(false));
    let width = |op: &SsaOp| -> u16 {
        if op.code == OpCode::Store {
            match op.inputs.get(1) {
                Some(Operand::Value(v)) => ssa.values.get(v.index()).map_or(0, |d| d.size),
                Some(Operand::Const { size, .. }) => *size,
                None => 0,
            }
        } else {
            op.output.and_then(|o| ssa.values.get(o.index())).map_or(0, |d| d.size)
        }
    };
    let mask = |w: u16| if w >= 64 { u64::MAX } else { (1u64 << w) - 1 };
    // Successors of each block that a non-null pointer may take.
    let mut feasible: Vec<Vec<usize>> = Vec::with_capacity(n);
    for b in &ssa.blocks {
        let mut succs: Vec<usize> = b.succs.iter().filter_map(|s| index.get(s).copied()).collect();
        if let Some(last) = b.ops.last()
            && last.code == OpCode::CBranch
            && let [Operand::Const { value: target, .. }, Operand::Value(cond)] =
                last.inputs.as_slice()
            && let Some(true_when_null) = null_when(ssa, defs, exact, *cond)
            && succs.len() == 2
            && succs[0] != succs[1]
        {
            succs.retain(|&s| (ssa.blocks[s].start == *target) != true_when_null);
        }
        feasible.push(succs);
    }
    let mut preds: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (b, ss) in feasible.iter().enumerate() {
        for &s in ss {
            preds[s].push(b);
        }
    }
    let Some(entry) = index.get(&ssa.entry).copied() else { return Ok(None) };
    let transfer = |bi: usize, mut m: u64| {
        for op in &ssa.blocks[bi].ops {
            if op.code == OpCode::Store && op.inputs.first().is_some_and(is_exact) {
                m |= mask(width(op));
            }
        }
        m
    };
    let mut inp = vec![TOP; n];
    let mut out = vec![TOP; n];
    inp[entry] = 0;
    let mut changed = true;
    while changed {
        changed = false;
        for bi in 0..n {
            meter.spend_ops(1)?;
            let m = if bi == entry { 0 } else { preds[bi].iter().fold(TOP, |m, &p| m & out[p]) };
            let o = transfer(bi, m);
            if m != inp[bi] || o != out[bi] {
                inp[bi] = m;
                out[bi] = o;
                changed = true;
            }
        }
    }
    // Reads before the write, on the fixed point (reachable blocks only).
    let mut reached = vec![false; n];
    let mut stack = vec![entry];
    reached[entry] = true;
    while let Some(b) = stack.pop() {
        for &s in &feasible[b] {
            if !reached[s] {
                reached[s] = true;
                stack.push(s);
            }
        }
    }
    let mut written = TOP;
    let mut returns = 0usize;
    for bi in (0..n).filter(|&b| reached[b]) {
        meter.spend_ops(1)?;
        let mut m = inp[bi];
        for op in &ssa.blocks[bi].ops {
            match op.code {
                OpCode::Load if op.inputs.first().is_some_and(is_exact) => {
                    if mask(width(op)) & !m != 0 {
                        return Ok(None);
                    }
                }
                OpCode::Store if op.inputs.first().is_some_and(is_exact) => m |= mask(width(op)),
                _ => {}
            }
        }
        let b = &ssa.blocks[bi];
        match b.ops.last().map(|o| o.code) {
            Some(OpCode::Return) => {
                returns += 1;
                written &= m;
            }
            // Leaving the function another way (a tail jump) — no proof.
            Some(OpCode::Branch | OpCode::BranchInd) if b.succs.is_empty() => return Ok(None),
            _ => {}
        }
    }
    if returns == 0 {
        return Ok(None);
    }
    let size = written.trailing_ones();
    Ok((size > 0).then(|| u16::try_from(size).unwrap_or(u16::MAX)))
}
