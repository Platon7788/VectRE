//! A private local written by a call through its address
//! ([`crate::signature::OutParam`]): the store before the call is dead when
//! nothing reads the local in between.
//!
//! MSVC x86 reserves a local with `push ecx` and passes its address to a
//! callee that fills it (`lua_tointegerx(L, i, &isnum)`); the pushed `ecx`
//! is never read: the callee writes the local before any return, and the
//! local's address goes nowhere else. Without this, the reservation made
//! `ecx` an input of the function — a false `thiscall`.
use super::memory_range;
use crate::frame::{Frame, Rel, SlotKind};
use crate::{Exhausted, Meter};
use vect_ir::{OpCode, Operand, SsaFunc, SsaOp, ValueId};

mod loan;
mod loan_words;
mod status_path;

#[derive(Default)]
pub(crate) struct CallEffects {
    pub(crate) written: Vec<(i64, u16)>,
    pub(crate) loans: Vec<(i64, Option<Vec<u32>>)>,
    pub(crate) eax_not_input: bool,
}

impl CallEffects {
    pub(crate) fn is_empty(&self) -> bool {
        self.written.is_empty() && self.loans.is_empty()
    }
}

/// The stack bytes a call writes through a pointer argument: for the call
/// op, each `(entry offset of the argument, bytes written)` — the entry
/// offset as the callee sees it (`[esp+4]` is the first stack argument).
pub(crate) type OutArgs<'a> = &'a dyn Fn(&SsaOp) -> CallEffects;

/// No call writes through a pointer argument (a lookup without callees).
pub(crate) fn no_out_args(_: &SsaOp) -> CallEffects {
    CallEffects::default()
}

/// Whether the store `ops[oi]` of block `bi` is overwritten before any read
/// on every path from it: x86 only, an entry register's value (the `push
/// ecx` reservation) into a balanced private local, whose address is only
/// ever handed to calls that write it ([`OutArgs`]).
pub(crate) fn dead_before_read(
    ssa: &SsaFunc,
    frame: &Frame,
    abi: &crate::Abi,
    out_args: OutArgs<'_>,
    bi: usize,
    oi: usize,
    meter: &mut Meter,
) -> Result<bool, Exhausted> {
    let op = &ssa.blocks[bi].ops[oi];
    if abi.bits != 32 || !frame.balanced || op.code != OpCode::Store {
        return Ok(false);
    }
    let Some(Operand::Value(stored)) = op.inputs.get(1) else { return Ok(false) };
    if !entry_value(ssa, &ssa.blocks[bi].ops[..oi], op.addr, *stored) {
        return Ok(false);
    }
    let Some((lo, hi)) = memory_range(ssa, frame, op) else { return Ok(false) };
    let local = frame.slots.iter().any(|s| {
        s.kind == SlotKind::Local
            && !s.opaque()
            && s.offset <= lo
            && s.offset.checked_add(i64::from(s.size)).is_some_and(|end| hi <= end)
    });
    if !local {
        return Ok(false);
    }
    // Calls writing the whole local through the address pushed for them,
    // and the pushes that hand the address over.
    let mut writing_calls = Vec::new();
    let mut pushes = Vec::new();
    for (b, block) in ssa.blocks.iter().enumerate() {
        for (ci, call) in block.ops.iter().enumerate() {
            meter.spend_ops(1)?;
            if !matches!(call.code, OpCode::Call | OpCode::CallInd) {
                continue;
            }
            let args = out_args(call).written;
            if args.is_empty() {
                continue;
            }
            let Some(sp) = frame.calls.iter().find(|c| c.at == call.addr).and_then(|c| c.sp) else {
                continue;
            };
            for (entry_offset, size) in args {
                if i64::from(size) < hi - lo {
                    continue;
                }
                let at = sp + entry_offset - i64::from(abi.ptr);
                if let Some(si) = pushed_at(ssa, frame, &block.ops[..ci], at, lo) {
                    writing_calls.push((b, ci));
                    pushes.push((b, si));
                }
            }
        }
    }
    if !writing_calls.is_empty() && confined(ssa, frame, abi, hi, &pushes, meter)? {
        let used = used_loads(ssa, abi, meter)?;
        let kills = |b: usize, i: usize| writing_calls.contains(&(b, i));
        if !read_later(ssa, frame, bi, oi, (lo, hi), &kills, &used, meter)? {
            return Ok(true);
        }
    }
    loan::unobserved(ssa, frame, abi, out_args, (bi, oi), (lo, hi), meter)
}

/// Whether, on some path from `ops[oi]` of block `bi`, a load of the frame
/// bytes `lo..hi` yields a demanded value (`used`) before a store covering
/// them, or an op `kills` says writes them (a call filling the local). Loads
/// through a lost frame address are not seen: callers rule those out.
#[allow(clippy::too_many_arguments)]
pub(super) fn read_later(
    ssa: &SsaFunc,
    frame: &Frame,
    bi: usize,
    oi: usize,
    (lo, hi): (i64, i64),
    kills: &dyn Fn(usize, usize) -> bool,
    used: &[bool],
    meter: &mut Meter,
) -> Result<bool, Exhausted> {
    let event = |b: usize, i: usize, o: &SsaOp, live: bool| -> bool {
        if kills(b, i) {
            return false;
        }
        let addr = match o.inputs.first() {
            Some(Operand::Value(a)) => frame.rel.get(a.index()).copied(),
            _ => None,
        };
        match (o.code, addr) {
            (OpCode::Store, Some(Rel::Known(_))) => match memory_range(ssa, frame, o) {
                Some((a, e)) if a <= lo && hi <= e => false,
                _ => live,
            },
            (OpCode::Load, Some(Rel::Known(_))) => match memory_range(ssa, frame, o) {
                Some((a, e)) if a < hi && lo < e => {
                    live || o.output.is_some_and(|v| used[v.index()])
                }
                _ => live,
            },
            (OpCode::Load, Some(Rel::Indexed(k))) if k < hi => {
                live || o.output.is_some_and(|v| used[v.index()])
            }
            _ => live,
        }
    };
    let n = ssa.blocks.len();
    let index = |id: vect_ir::BlockId| ssa.blocks.iter().position(|b| b.id == id);
    let succs: Vec<Vec<usize>> =
        ssa.blocks.iter().map(|b| b.succs.iter().filter_map(|&s| index(s)).collect()).collect();
    let mut live_in = vec![false; n];
    let mut changed = true;
    while changed {
        changed = false;
        for b in (0..n).rev() {
            meter.spend_ops(1)?;
            let mut live = succs[b].iter().any(|&s| live_in[s]);
            for (i, o) in ssa.blocks[b].ops.iter().enumerate().rev() {
                live = event(b, i, o, live);
            }
            if live && !live_in[b] {
                live_in[b] = true;
                changed = true;
            }
        }
    }
    let mut live = succs[bi].iter().any(|&s| live_in[s]);
    for (i, o) in ssa.blocks[bi].ops.iter().enumerate().skip(oi + 1).rev() {
        live = event(bi, i, o, live);
    }
    Ok(live)
}

/// An entry register's value, or its low bytes taken by the storing
/// instruction itself (`push ecx` stores the low half of the 64-bit register
/// slot): `before` are the ops preceding the store in its block.
pub(super) fn entry_value(ssa: &SsaFunc, before: &[SsaOp], at: u64, v: ValueId) -> bool {
    let Some(d) = ssa.values.get(v.index()) else { return false };
    if d.origin == vect_ir::Origin::Entry {
        return true;
    }
    before.iter().rev().take_while(|o| o.addr == at).any(|o| {
        o.output == Some(v)
            && o.code == OpCode::SubPiece
            && matches!(o.inputs.as_slice(), [Operand::Value(x), Operand::Const { value: 0, .. }]
                if ssa.values.get(x.index()).is_some_and(|d| d.origin == vect_ir::Origin::Entry))
    })
}

/// The store among `ops` (before a call, after the previous one) putting the
/// frame address `lo` into the outgoing slot `at`.
fn pushed_at(ssa: &SsaFunc, frame: &Frame, ops: &[SsaOp], at: i64, lo: i64) -> Option<usize> {
    for (i, o) in ops.iter().enumerate().rev() {
        if matches!(o.code, OpCode::Call | OpCode::CallInd) {
            return None;
        }
        if o.code != OpCode::Store {
            continue;
        }
        let Some((a, _)) = memory_range(ssa, frame, o) else { continue };
        if a != at {
            continue;
        }
        return match o.inputs.get(1) {
            Some(Operand::Value(v)) if frame.rel.get(v.index()) == Some(&Rel::Known(lo)) => Some(i),
            _ => None,
        };
    }
    None
}

/// Whether no frame address that may reach below `hi` goes anywhere but
/// loads, stores, frame arithmetic and the `pushes` to writing calls. An
/// address in an argument register (`ecx`, `edx`) may be read by a callee;
/// an address whose offset is lost may point at the local.
fn confined(
    ssa: &SsaFunc,
    frame: &Frame,
    abi: &crate::Abi,
    hi: i64,
    pushes: &[(usize, usize)],
    meter: &mut Meter,
) -> Result<bool, Exhausted> {
    let framed = |v: usize| match frame.rel.get(v) {
        Some(Rel::Known(k) | Rel::Indexed(k)) => Some(*k < hi),
        Some(Rel::Lost) => Some(true),
        _ => None,
    };
    for (v, d) in ssa.values.iter().enumerate() {
        if framed(v) == Some(true)
            && let vect_ir::Location::Slot(s) = d.location
            && abi.fastcall_args.iter().any(|r| r.offset == s.offset)
        {
            return Ok(false);
        }
    }
    for (b, block) in ssa.blocks.iter().enumerate() {
        for phi in &block.phis {
            meter.spend_ops(1)?;
            if phi.args.iter().any(|&(_, a)| framed(a.index()) == Some(true))
                && framed(phi.output.index()).is_none()
            {
                return Ok(false);
            }
        }
        for (i, o) in block.ops.iter().enumerate() {
            meter.spend_ops(1)?;
            for (k, input) in o.inputs.iter().enumerate() {
                let Operand::Value(v) = input else { continue };
                // The upper half of a 64-bit register slot holding SP goes
                // back into the slot (`Piece` high part), never to memory.
                if frame.rel.get(v.index()) == Some(&Rel::Lost) {
                    if o.code == OpCode::Piece && k == 0 {
                        continue;
                    }
                    return Ok(false);
                }
                if framed(v.index()) != Some(true) {
                    continue;
                }
                let ok = match o.code {
                    OpCode::Load => k == 0,
                    OpCode::Store => k == 0 || pushes.contains(&(b, i)),
                    // Frame arithmetic: the result is itself a frame address.
                    OpCode::Copy | OpCode::IntAdd | OpCode::IntSub | OpCode::Piece => {
                        o.output.is_some_and(|out| framed(out.index()).is_some())
                    }
                    OpCode::SubPiece => {
                        o.output.is_some_and(|out| framed(out.index()).is_some())
                            || matches!(o.inputs.get(1),
                                Some(Operand::Const { value, .. }) if *value >= u64::from(abi.ptr))
                    }
                    _ => false,
                };
                if !ok {
                    return Ok(false);
                }
            }
        }
    }
    Ok(true)
}

/// Values something demands: a real operation reads them, or the caller
/// does — the result and callee-saved registers at a `Return`, any register
/// at another exit (a tail jump hands registers to its target). Register
/// assembly, slices, copies and φ only move a value: their inputs are
/// demanded when their output is. The epilogue's `pop ecx` that discards a
/// reservation loads it into `ecx`, where nothing reads it.
pub(super) fn used_loads(
    ssa: &SsaFunc,
    abi: &crate::Abi,
    meter: &mut Meter,
) -> Result<Vec<bool>, Exhausted> {
    used_loads_with_calls(ssa, abi, false, meter)
}

fn used_loads_with_calls(
    ssa: &SsaFunc,
    abi: &crate::Abi,
    strict: bool,
    meter: &mut Meter,
) -> Result<Vec<bool>, Exhausted> {
    let n = ssa.values.len();
    let mut used = vec![false; n];
    let mut work = Vec::new();
    let mut mark = |v: ValueId, work: &mut Vec<usize>| {
        if let Some(u) = used.get_mut(v.index())
            && !*u
        {
            *u = true;
            work.push(v.index());
        }
    };
    let moves = |code: OpCode| matches!(code, OpCode::Copy | OpCode::Piece | OpCode::SubPiece);
    // How each moved value was made: its op's inputs, or its φ's arguments.
    let mut made_of: Vec<Vec<ValueId>> = vec![Vec::new(); n];
    let sites = strict.then(|| crate::signature::SiteCtx::new(ssa));
    for b in &ssa.blocks {
        for phi in &b.phis {
            meter.spend_ops(1)?;
            if let Some(m) = made_of.get_mut(phi.output.index()) {
                m.extend(phi.args.iter().map(|&(_, a)| a));
            }
        }
        for (oi, o) in b.ops.iter().enumerate() {
            meter.spend_ops(1)?;
            if let Some(sites) = &sites
                && matches!(o.code, OpCode::Call | OpCode::CallInd)
            {
                for reg in abi.fastcall_args.iter().copied().chain([abi.ret_int]) {
                    for v in crate::signature::reaching_in(sites, ssa, b.id, oi, reg) {
                        mark(v, &mut work);
                    }
                }
            }
            let inputs = o.inputs.iter().filter_map(|i| match i {
                Operand::Value(v) => Some(*v),
                Operand::Const { .. } => None,
            });
            match o.output {
                Some(out) if moves(o.code) => {
                    if let Some(m) = made_of.get_mut(out.index()) {
                        m.extend(inputs);
                    }
                }
                _ => inputs.for_each(|v| mark(v, &mut work)),
            }
        }
        let returns = b.ops.last().is_some_and(|o| o.code == OpCode::Return);
        if returns || b.succs.is_empty() {
            for &(slot, v) in &b.live_out_candidates {
                let kept = !returns
                    || slot.offset == abi.ret_int.offset
                    || abi.ret_hi.is_some_and(|r| r.offset == slot.offset)
                    || abi.ret_float.is_some_and(|r| r.offset == slot.offset)
                    || abi.nonvolatile.iter().any(|r| r.offset == slot.offset);
                if kept {
                    mark(v, &mut work);
                }
            }
        }
    }
    while let Some(v) = work.pop() {
        meter.spend_ops(1)?;
        for &a in &std::mem::take(&mut made_of[v]) {
            mark(a, &mut work);
        }
    }
    Ok(used)
}
