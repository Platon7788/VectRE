//! Whether a caller can read the original bytes of its x86 reservation
//! after a call whose result constrains which bytes it filled.

use rustc_hash::FxHashMap;
use vect_ir::{BlockId, ImageHashMap, ImageHashSet, Location, OpCode, Operand, Origin};
use vect_ir::{SsaBlock, SsaFunc, SsaOp, ValueId};

use crate::abi::RAX;
use crate::frame::{Frame, Rel};
use crate::{Exhausted, Meter};

use super::memory_range;

const MAX_EXCLUSIONS: usize = 16;
const MAX_STATES: usize = 32_768;
const MAX_EXPRESSION: usize = 12;

/// The reservation may still contain the original value. An exact witness
/// records one possible full EAX result of the call that last constrained it.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Witness {
    Unknown,
    Status { at: u64, value: u32 },
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct State {
    bi: usize,
    oi: usize,
    witness: Witness,
}

#[derive(Default)]
struct Work {
    pending: Vec<State>,
    seen: ImageHashSet<State>,
}

impl Work {
    fn push(&mut self, state: State) -> bool {
        if self.seen.contains(&state) {
            return true;
        }
        if self.seen.len() >= MAX_STATES {
            return false;
        }
        self.seen.insert(state);
        self.pending.push(state);
        true
    }
}

struct Facts<'a> {
    ssa: &'a SsaFunc,
    defs: Vec<Option<&'a SsaOp>>,
    index: FxHashMap<BlockId, usize>,
    writes: FxHashMap<(usize, usize), &'a [u32]>,
}

impl<'a> Facts<'a> {
    fn collect(
        ssa: &'a SsaFunc,
        writes: &'a [(usize, usize, Vec<u32>)],
        meter: &mut Meter,
    ) -> Result<Option<Self>, Exhausted> {
        meter.spend_ops(u64::try_from(ssa.values.len()).unwrap_or(u64::MAX))?;
        let mut defs = vec![None; ssa.values.len()];
        let mut index = FxHashMap::default();
        let mut calls = ImageHashMap::<u64, u8>::default();
        for (bi, b) in ssa.blocks.iter().enumerate() {
            meter.spend_ops(1)?;
            if index.insert(b.id, bi).is_some() {
                return Ok(None);
            }
            for op in &b.ops {
                meter.spend_ops(1)?;
                if let Some(out) = op.output {
                    let Some(slot) = defs.get_mut(out.index()) else { return Ok(None) };
                    if slot.replace(op).is_some() {
                        return Ok(None);
                    }
                }
                if is_call(op.code) {
                    let count = calls.entry(op.addr).or_default();
                    *count = count.saturating_add(1);
                }
            }
        }
        let mut mapped = FxHashMap::default();
        for (bi, oi, exceptions) in writes {
            meter.spend_ops(1)?;
            let Some(op) = ssa.blocks.get(*bi).and_then(|b| b.ops.get(*oi)) else {
                return Ok(None);
            };
            if !is_call(op.code)
                || exceptions.len() > MAX_EXCLUSIONS
                || (!exceptions.is_empty() && calls.get(&op.addr) != Some(&1))
                || mapped.insert((*bi, *oi), exceptions.as_slice()).is_some()
            {
                return Ok(None);
            }
        }
        Ok(Some(Self { ssa, defs, index, writes: mapped }))
    }

    fn width(&self, v: ValueId) -> Option<u16> {
        self.ssa.values.get(v.index()).map(|d| d.size)
    }

    fn def(&self, v: ValueId) -> Option<&SsaOp> {
        self.defs.get(v.index()).copied().flatten()
    }

    /// The comparison operand must have exactly the low four bytes written
    /// by this call, not the current EAX name, a merged value, or a narrower
    /// result test. Identity copies and the low half of the 64-bit slot
    /// preserve those bytes; TEST reg,reg may have left an identity AND.
    fn eax(&self, v: ValueId, at: u64, meter: &mut Meter) -> Result<bool, Exhausted> {
        if self.width(v) != Some(4) {
            return Ok(false);
        }
        let mut work = vec![v];
        for _ in 0..MAX_EXPRESSION {
            meter.spend_ops(1)?;
            let Some(v) = work.pop() else { return Ok(true) };
            let Some(def) = self.ssa.values.get(v.index()) else { return Ok(false) };
            match def.origin {
                Origin::Call { at: source } => {
                    if source != at || def.location != Location::Slot(RAX) {
                        return Ok(false);
                    }
                    continue;
                }
                Origin::Op => {}
                Origin::Entry | Origin::Phi => return Ok(false),
            }
            let Some(op) = self.def(v) else { return Ok(false) };
            match (op.code, op.inputs.as_slice()) {
                (OpCode::Copy, [Operand::Value(x)]) if self.width(*x) == Some(def.size) => {
                    work.push(*x)
                }
                (OpCode::SubPiece, [Operand::Value(x), Operand::Const { value: 0, .. }])
                    if def.size == 4 && self.width(*x) == Some(8) =>
                {
                    work.push(*x);
                }
                (OpCode::IntAnd, [Operand::Value(x), Operand::Value(y)])
                    if def.size == 4 && self.width(*x) == Some(4) && self.width(*y) == Some(4) =>
                {
                    work.push(*x);
                    if x != y {
                        work.push(*y);
                    }
                }
                _ => return Ok(false),
            }
        }
        Ok(work.is_empty())
    }

    fn condition(
        &self,
        mut cond: ValueId,
        witness: Witness,
        meter: &mut Meter,
    ) -> Result<Option<bool>, Exhausted> {
        let Witness::Status { at, value } = witness else { return Ok(None) };
        let mut negate = false;
        for _ in 0..MAX_EXPRESSION {
            meter.spend_ops(1)?;
            if self.width(cond) != Some(1) {
                return Ok(None);
            }
            let Some(op) = self.def(cond) else { return Ok(None) };
            match (op.code, op.inputs.as_slice()) {
                (OpCode::Copy | OpCode::BoolNot, [Operand::Value(x)]) => {
                    negate ^= op.code == OpCode::BoolNot;
                    cond = *x;
                }
                (
                    code @ (OpCode::IntEqual | OpCode::IntNotEqual),
                    [Operand::Value(x), Operand::Const { value: k, size: 4 }]
                    | [Operand::Const { value: k, size: 4 }, Operand::Value(x)],
                ) if self.eax(*x, at, meter)? => {
                    let Ok(k) = u32::try_from(*k) else { return Ok(None) };
                    return Ok(Some((value == k) ^ (code == OpCode::IntNotEqual) ^ negate));
                }
                _ => return Ok(None),
            }
        }
        Ok(None)
    }

    /// Only filter a normal branch with one identifiable taken edge and one
    /// identifiable fallthrough. Two continuations can share an address.
    /// No assumptions about successor vector order.
    fn edge(
        &self,
        block: &SsaBlock,
        witness: Witness,
        meter: &mut Meter,
    ) -> Result<Option<usize>, Exhausted> {
        let Some(last) = block.ops.last() else { return Ok(None) };
        let (OpCode::CBranch, [Operand::Const { value: dest, .. }, Operand::Value(cond)]) =
            (last.code, last.inputs.as_slice())
        else {
            return Ok(None);
        };
        let [a, b] = block.succs.as_slice() else { return Ok(None) };
        let (Some(&a), Some(&b)) = (self.index.get(a), self.index.get(b)) else { return Ok(None) };
        let a_at = self.ssa.blocks[a].start;
        let b_at = self.ssa.blocks[b].start;
        let (yes, no) = match (a_at == *dest, b_at == *dest) {
            (true, false) if b_at == block.end => (a, b),
            (false, true) if a_at == block.end => (b, a),
            _ => return Ok(None),
        };
        Ok(self.condition(*cond, witness, meter)?.map(|taken| if taken { yes } else { no }))
    }

    fn exit_known(&self, b: &SsaBlock) -> bool {
        match b.ops.last().map(|op| (op.code, op.inputs.first())) {
            Some((OpCode::Return, _)) => b.succs.is_empty(),
            Some((OpCode::Branch, Some(Operand::Const { value, .. }))) => {
                let [next] = b.succs.as_slice() else { return false };
                self.index.get(next).is_some_and(|&n| self.ssa.blocks[n].start == *value)
            }
            Some((OpCode::CBranch, Some(Operand::Const { value, .. }))) => {
                let [a, z] = b.succs.as_slice() else { return false };
                let (Some(&a), Some(&z)) = (self.index.get(a), self.index.get(z)) else {
                    return false;
                };
                a != z && [a, z].iter().any(|&i| self.ssa.blocks[i].start == *value)
            }
            Some((OpCode::Branch | OpCode::CBranch | OpCode::BranchInd, _)) => false,
            _ => b.succs.len() == 1,
        }
    }
}

fn is_call(code: OpCode) -> bool {
    matches!(code, OpCode::Call | OpCode::CallInd)
}

fn demanded_load(
    ssa: &SsaFunc,
    frame: &Frame,
    op: &SsaOp,
    range: (i64, i64),
    used: &[bool],
) -> bool {
    if op.output.and_then(|v| used.get(v.index())) == Some(&false) {
        return false;
    }
    match op.inputs.first() {
        Some(Operand::Value(addr)) => match frame.rel.get(addr.index()) {
            Some(Rel::Known(_)) => {
                memory_range(ssa, frame, op).is_none_or(|(lo, hi)| lo < range.1 && range.0 < hi)
            }
            // Non-frame addresses cannot name a confined private local.
            Some(Rel::Top) => false,
            _ => true,
        },
        Some(Operand::Const { .. }) => false,
        None => true,
    }
}

/// Caller-side read of a private x86 DWORD. The caller has already proved
/// confinement, that each listed call is safe for the original bytes before
/// the write, and that its exact argument denotes the slot. A listed call
/// writes the whole slot on every result except the finite listed statuses;
/// empty exclusions mean an unconditional full write. Unknown results that
/// might preserve any byte cannot be represented as a finite exclusion.
///
/// An unknown read/transfer, malformed graph, or work cap means no proof
/// (true). The traversal omits paths where old bytes have been killed.
#[allow(clippy::too_many_arguments)]
pub(super) fn read_later(
    ssa: &SsaFunc,
    frame: &Frame,
    bi: usize,
    oi: usize,
    range: (i64, i64),
    writes: &[(usize, usize, Vec<u32>)],
    used: &[bool],
    meter: &mut Meter,
) -> Result<bool, Exhausted> {
    let Some(origin) = ssa.blocks.get(bi).and_then(|b| b.ops.get(oi)) else { return Ok(true) };
    if !frame.balanced
        || range.1.checked_sub(range.0) != Some(4)
        || origin.code != OpCode::Store
        || memory_range(ssa, frame, origin) != Some(range)
        || used.len() != ssa.values.len()
    {
        return Ok(true);
    }
    let Some(facts) = Facts::collect(ssa, writes, meter)? else { return Ok(true) };
    let mut work = Work::default();
    work.push(State { bi, oi: oi + 1, witness: Witness::Unknown });
    'next: while let Some(state) = work.pending.pop() {
        meter.spend_ops(1)?;
        let Some(block) = ssa.blocks.get(state.bi) else { return Ok(true) };
        let Some(ops) = block.ops.get(state.oi..) else { return Ok(true) };
        let mut witness = state.witness;
        for (i, op) in ops.iter().enumerate() {
            meter.spend_ops(1)?;
            let pos = state.oi + i;
            if let Some(excluded) = facts.writes.get(&(state.bi, pos)) {
                // A reexecuted call has a fresh result, not a refinement of
                // the same static call site's result from another iteration.
                for &value in *excluded {
                    meter.spend_ops(1)?;
                    if !work.push(State {
                        bi: state.bi,
                        oi: pos + 1,
                        witness: Witness::Status { at: op.addr, value },
                    }) {
                        return Ok(true);
                    }
                }
                continue 'next;
            }
            match op.code {
                OpCode::Load if demanded_load(ssa, frame, op, range, used) => return Ok(true),
                OpCode::Store if (state.bi, pos) == (bi, oi) => witness = Witness::Unknown,
                OpCode::Store
                    if memory_range(ssa, frame, op)
                        .is_some_and(|(lo, hi)| lo <= range.0 && range.1 <= hi) =>
                {
                    continue 'next;
                }
                OpCode::Call | OpCode::CallInd => witness = Witness::Unknown,
                OpCode::Branch | OpCode::CBranch | OpCode::BranchInd | OpCode::Return
                    if pos + 1 != block.ops.len() =>
                {
                    return Ok(true);
                }
                OpCode::Intrinsic(_) if !crate::precision::computes_float(op.code) => {
                    return Ok(true);
                }
                _ => {}
            }
        }
        if !facts.exit_known(block) {
            return Ok(true);
        }
        let edge = facts.edge(block, witness, meter)?;
        for successor in &block.succs {
            meter.spend_ops(1)?;
            let Some(&next) = facts.index.get(successor) else { return Ok(true) };
            if edge.is_none_or(|e| e == next) && !work.push(State { bi: next, oi: 0, witness }) {
                return Ok(true);
            }
        }
    }
    Ok(false)
}
