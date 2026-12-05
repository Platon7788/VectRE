//! Floating parameters on an x86 stack.
//!
//! Nothing in the convention tells a `double` from two words: what the function
//! does with it does. A parameter is one when every read of its slot takes the
//! whole of it and goes only where a floating value goes: into floating
//! operations, through copies, to memory, to a callee that takes a floating
//! value there. One integer use, or a callee nobody knows, and it stays an
//! integer. The confidence of the parameter speaks of its place, not its kind.

use super::*;
use crate::frame_dead::escape_floor;
use vect_ir::IntrinsicId;
use vect_lift::x86::scalar_fp::{FpOp, scalar_fp};

/// Set the kind of each such parameter of `params`.
pub(super) fn find(
    ssa: &SsaFunc,
    frame: &Frame,
    abi: &Abi,
    callee_at: &ImageHashMap<u64, &Signature>,
    params: &mut [Param],
    meter: &mut Meter,
) -> Result<(), Exhausted> {
    let mut on_stack: Vec<(usize, i64, u16)> = Vec::new();
    for (i, p) in params.iter_mut().enumerate() {
        let ParamLoc::Stack { offset } = p.loc else { continue };
        // What a neighbour takes there is no use of this function.
        p.kind = ValueKind::Int;
        if matches!(p.size, 4 | 8) {
            on_stack.push((i, offset, p.size));
        }
    }
    let computes = |op: &SsaOp| matches!(op.code, OpCode::Intrinsic(id) if scalar_fp(id).is_some());
    let passes = |sig: &&Signature| {
        let floating =
            |p: &Param| p.kind == ValueKind::Float && matches!(p.loc, ParamLoc::Stack { .. });
        sig.params.iter().any(floating)
    };
    let any =
        ssa.blocks.iter().flat_map(|b| &b.ops).any(computes) || callee_at.values().any(passes);
    if on_stack.is_empty() || !any {
        return Ok(());
    }
    let Some(floor) = escape_floor(ssa, frame, abi) else { return Ok(()) };
    let uses = Uses::new(ssa, meter)?;
    let reader = Reader { ssa, frame, abi, callee_at, uses };
    for (i, offset, size) in on_stack {
        let end = offset + i64::from(size);
        if end <= floor && reader.floating(offset, size, meter)? {
            params[i].kind = ValueKind::Float;
        }
    }
    Ok(())
}

/// Where each value is read: the block and the operation, or a φ's result.
struct Uses {
    ops: Vec<SmallVec<[(u32, u32); 2]>>,
    phis: ImageHashMap<ValueId, Vec<ValueId>>,
}

impl Uses {
    fn new(ssa: &SsaFunc, meter: &mut Meter) -> Result<Uses, Exhausted> {
        let mut ops = vec![SmallVec::new(); ssa.values.len()];
        let mut phis: ImageHashMap<ValueId, Vec<ValueId>> = ImageHashMap::default();
        for (bi, b) in ssa.blocks.iter().enumerate() {
            meter.spend_ops(b.ops.len() as u64)?;
            for phi in &b.phis {
                for &(_, v) in &phi.args {
                    phis.entry(v).or_default().push(phi.output);
                }
            }
            for (oi, op) in b.ops.iter().enumerate() {
                for input in &op.inputs {
                    if let Operand::Value(v) = input {
                        ops[v.index()].push((bi as u32, oi as u32));
                    }
                }
            }
        }
        Ok(Uses { ops, phis })
    }
}

struct Reader<'a> {
    ssa: &'a SsaFunc,
    frame: &'a Frame,
    abi: &'a Abi,
    callee_at: &'a ImageHashMap<u64, &'a Signature>,
    uses: Uses,
}

/// What a use says about the value.
enum Says {
    Floating,
    Nothing,
    Integer,
    /// The same value under another name.
    Same(ValueId),
}

impl Reader<'_> {
    fn rel(&self, op: &SsaOp) -> Option<Rel> {
        match op.inputs.first()? {
            Operand::Value(v) => self.frame.rel.get(v.index()).copied(),
            Operand::Const { .. } => None,
        }
    }

    fn size(&self, v: ValueId) -> u16 {
        self.ssa.values[v.index()].size
    }

    fn floating(&self, offset: i64, size: u16, meter: &mut Meter) -> Result<bool, Exhausted> {
        let end = offset + i64::from(size);
        let mut work = Vec::new();
        for op in self.ssa.blocks.iter().flat_map(|b| &b.ops) {
            if !matches!(op.code, OpCode::Load | OpCode::Store) {
                continue;
            }
            let width = match (op.code, op.output, op.inputs.get(1)) {
                (OpCode::Load, Some(out), _) => self.size(out),
                (_, _, Some(Operand::Value(v))) => self.size(*v),
                (_, _, Some(Operand::Const { size, .. })) => *size,
                _ => 0,
            };
            match self.rel(op) {
                Some(Rel::Known(at)) if at < end && offset < at + i64::from(width) => {
                    match (op.code, op.output) {
                        (OpCode::Load, Some(out)) if (at, width) == (offset, size) => {
                            work.push(out)
                        }
                        // A spill nothing reads back ([`SsaFunc::spills`]).
                        (OpCode::Store, _) if self.ssa.spills.binary_search(&op.addr).is_ok() => {}
                        _ => return Ok(false),
                    }
                }
                Some(Rel::Indexed(from)) if from < end => return Ok(false),
                Some(Rel::Lost) => return Ok(false),
                _ => {}
            }
        }
        // A tail call's target may read the slot.
        for &(at, sp) in &self.frame.tails {
            let takes = self.callee_at.get(&at).is_some_and(|sig| {
                sig.params.iter().any(|p| {
                    p.kind == ValueKind::Float
                        && p.size == size
                        && p.loc == ParamLoc::Stack { offset }
                })
            });
            if sp != Rel::Known(0) || !takes {
                return Ok(false);
            }
        }
        let mut seen = ImageHashSet::default();
        let mut found = !self.frame.tails.is_empty();
        while let Some(v) = work.pop() {
            if !seen.insert(v) {
                continue;
            }
            meter.spend_ops(1)?;
            if self.returned(v) {
                return Ok(false);
            }
            work.extend(self.uses.phis.get(&v).into_iter().flatten());
            for &(bi, oi) in &self.uses.ops[v.index()] {
                match self.says(bi as usize, oi as usize, v, size) {
                    Says::Floating => found = true,
                    Says::Nothing => {}
                    Says::Integer => return Ok(false),
                    Says::Same(out) => work.push(out),
                }
            }
        }
        Ok(found)
    }

    /// The function leaves `v` in the register of an integer result.
    fn returned(&self, v: ValueId) -> bool {
        self.ssa.blocks.iter().any(|b| {
            b.ops.last().is_some_and(|op| op.code == OpCode::Return)
                && b.live_out_candidates.contains(&(self.abi.ret_int, v))
        })
    }

    fn says(&self, bi: usize, oi: usize, v: ValueId, size: u16) -> Says {
        let ops = &self.ssa.blocks[bi].ops;
        let op = &ops[oi];
        let same = op.output.map_or(Says::Integer, Says::Same);
        let sign = 1u64 << (self.size(v).clamp(1, 8) * 8 - 1);
        match (op.code, &op.inputs[..]) {
            // `fld`: what follows tells whether it is more than a copy.
            (OpCode::Intrinsic(id), _) if scalar_fp(id) == Some(FpOp::Quiet) => same,
            (OpCode::Intrinsic(id), _) if takes_floating(id) => Says::Floating,
            (OpCode::Copy | OpCode::IntZExt, _) => same,
            // `fchs`, `fabs`, `xorps` with the sign: `-x` and `fabs(x)`.
            (OpCode::IntXor, [_, Operand::Const { value, .. }]) if *value == sign => same,
            (OpCode::IntAnd, [_, Operand::Const { value, .. }]) if *value == sign - 1 => same,
            (OpCode::Piece, [upper, _]) if *upper != Operand::Value(v) => same,
            (OpCode::SubPiece, [_, Operand::Const { value, .. }]) => {
                match op.output.map(|o| self.size(o)) {
                    Some(width) if *value == 0 && width >= size => same,
                    // Above a scalar in a vector register.
                    _ if *value >= u64::from(size) => Says::Nothing,
                    _ => Says::Integer,
                }
            }
            (OpCode::Store, [_, value]) if *value == Operand::Value(v) => match self.rel(op) {
                Some(Rel::Known(to)) if self.outgoing(to) => {
                    match self.passed_as_floating(&ops[oi + 1..], to, size) {
                        true => Says::Floating,
                        false => Says::Integer,
                    }
                }
                _ => Says::Nothing,
            },
            _ => Says::Integer,
        }
    }

    fn outgoing(&self, at: i64) -> bool {
        self.frame.slots.iter().any(|s| {
            s.kind == SlotKind::Outgoing && s.offset <= at && at < s.offset + i64::from(s.size)
        })
    }

    /// The next call takes a floating value of `size` bytes at `to`.
    fn passed_as_floating(&self, after: &[SsaOp], to: i64, size: u16) -> bool {
        let Some(call) = after.iter().find(|o| matches!(o.code, OpCode::Call | OpCode::CallInd))
        else {
            return false;
        };
        let sp = self.frame.calls.iter().find(|c| c.at == call.addr).and_then(|c| c.sp);
        let (Some(sp), Some(sig)) = (sp, self.callee_at.get(&call.addr)) else { return false };
        let offset = to - sp + i64::from(self.abi.ptr);
        sig.params.iter().any(|p| {
            p.kind == ValueKind::Float && p.size == size && p.loc == ParamLoc::Stack { offset }
        })
    }
}

/// The node computes with floating operands.
fn takes_floating(id: IntrinsicId) -> bool {
    scalar_fp(id).is_some_and(|op| !matches!(op, FpOp::FromInt { .. }))
}
