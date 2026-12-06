//! Exact x86 status evidence for conditional reservation writes.
//!
//! This observes the low dword of the physical integer return slot, not a
//! guessed return type or one convenient predecessor. A constant is a fact
//! about a normal return, never evidence that a call or loop must terminate.

use super::{
    Abi, BlockId, Exhausted, ImageHashMap, ImageHashSet, Location, Meter, OpCode, Operand,
};
use super::{Origin, SsaFunc, ValueId, Varnode, def_op};
use vect_ir::SsaBlock;

const WORD: u16 = 4;

type Defs<'a> = &'a [Option<(usize, usize)>];
type PhiArgs<'a> = &'a [(BlockId, ValueId)];

#[derive(Clone, Copy)]
enum Memo {
    Fresh,
    Active,
    Done(Option<u32>),
}

#[derive(Clone, Copy)]
enum Expr<'a> {
    Value(Operand),
    Phi(PhiArgs<'a>),
}

enum Work<'a> {
    Enter(ValueId),
    Finish(ValueId, Expr<'a>),
}

struct Statuses<'a> {
    ssa: &'a SsaFunc,
    eax: Varnode,
    defs: Defs<'a>,
    phis: Vec<Option<PhiArgs<'a>>>,
    direct_calls: ImageHashSet<u64>,
    call_status: &'a dyn Fn(u64) -> Option<u32>,
    memo: Vec<Memo>,
}

impl<'a> Statuses<'a> {
    fn width(&self, value: Operand) -> Option<u16> {
        match value {
            Operand::Const { size, .. } => Some(size),
            Operand::Value(v) => Some(self.ssa.values.get(v.index())?.size),
        }
    }

    fn word(&self, value: Operand) -> Option<u32> {
        if self.width(value)? < WORD {
            return None;
        }
        match value {
            Operand::Const { value, .. } => Some(value as u32),
            Operand::Value(v) => match self.memo.get(v.index())? {
                Memo::Done(n) => *n,
                Memo::Fresh | Memo::Active => None,
            },
        }
    }

    /// Transfer the low dword only across byte-exact projections. In x86 a
    /// complete EAX write can be the low dword of a `Piece` rebuilding RAX.
    /// A partial write such as `mov al, 2` is not that shape.
    fn expression(&self, v: ValueId) -> Option<Expr<'a>> {
        let def = self.ssa.values.get(v.index())?;
        if def.size < WORD {
            return None;
        }
        match def.origin {
            Origin::Phi => Some(Expr::Phi(self.phis[v.index()]?)),
            Origin::Op => {
                let op = def_op(self.ssa, self.defs, v)?;
                if op.output != Some(v) {
                    return None;
                }
                match (op.code, op.inputs.as_slice()) {
                    (OpCode::Copy, &[src]) if self.width(src)? == def.size => {
                        Some(Expr::Value(src))
                    }
                    (OpCode::SubPiece, &[src, Operand::Const { value: 0, .. }])
                        if self.width(src)? >= def.size =>
                    {
                        Some(Expr::Value(src))
                    }
                    (OpCode::Piece, &[hi, lo])
                        if self.width(lo)? >= WORD
                            && self.width(lo)?.checked_add(self.width(hi)?)? == def.size =>
                    {
                        Some(Expr::Value(lo))
                    }
                    _ => None,
                }
            }
            Origin::Entry | Origin::Call { .. } => None,
        }
    }

    fn evaluate(&mut self, root: ValueId, meter: &mut Meter) -> Result<Option<u32>, Exhausted> {
        let mut work = vec![Work::Enter(root)];
        while let Some(task) = work.pop() {
            meter.spend_ops(1)?;
            match task {
                Work::Enter(v) => match self.memo.get(v.index()).copied() {
                    Some(Memo::Fresh) => {
                        let def = self.ssa.values[v.index()];
                        if let Origin::Call { at } = def.origin {
                            let n = (def.location == Location::Slot(self.eax)
                                && def.size >= WORD
                                && self.direct_calls.contains(&at))
                            .then(|| (self.call_status)(at))
                            .flatten();
                            self.memo[v.index()] = Memo::Done(n);
                            continue;
                        }
                        let Some(expr) = self.expression(v) else {
                            self.memo[v.index()] = Memo::Done(None);
                            continue;
                        };
                        self.memo[v.index()] = Memo::Active;
                        work.push(Work::Finish(v, expr));
                        match expr {
                            Expr::Value(Operand::Value(src)) => work.push(Work::Enter(src)),
                            Expr::Value(Operand::Const { .. }) => {}
                            Expr::Phi(args) => {
                                for &(_, arg) in args {
                                    meter.spend_ops(1)?;
                                    work.push(Work::Enter(arg));
                                }
                            }
                        }
                    }
                    // There is no independent witness on the active edge.
                    // Keep the entire cycle unproved, even if another edge
                    // supplies a constant.
                    Some(Memo::Active) => self.memo[v.index()] = Memo::Done(None),
                    Some(Memo::Done(_)) | None => {}
                },
                Work::Finish(v, expr) if matches!(self.memo[v.index()], Memo::Active) => {
                    let n = match expr {
                        Expr::Value(src) => self.word(src),
                        Expr::Phi(args) => {
                            let mut result = None;
                            for &(_, arg) in args {
                                meter.spend_ops(1)?;
                                let n = self.word(Operand::Value(arg));
                                if n.is_none() || result.is_some_and(|seen| Some(seen) != n) {
                                    result = None;
                                    break;
                                }
                                result = n;
                            }
                            result
                        }
                    };
                    self.memo[v.index()] = Memo::Done(n);
                }
                Work::Finish(..) => {}
            }
        }
        Ok(self.word(Operand::Value(root)))
    }
}

/// One status per real block's own `Return`, not a whole-function claim.
/// `call_status` is indexed by the exact *site* of a proved direct call.
pub(super) fn exit_statuses(
    ssa: &SsaFunc,
    abi: &Abi,
    defs: &[Option<(usize, usize)>],
    call_status: &dyn Fn(u64) -> Option<u32>,
    meter: &mut Meter,
) -> Result<Vec<Option<u32>>, Exhausted> {
    meter.spend_ops(ssa.blocks.len() as u64)?;
    let mut out = vec![None; ssa.blocks.len()];
    if abi.bits != 32 {
        return Ok(out);
    }
    meter.spend_ops(ssa.values.len() as u64)?;
    let mut proof = Statuses {
        ssa,
        eax: abi.ret_int,
        defs,
        phis: vec![None; ssa.values.len()],
        direct_calls: ImageHashSet::default(),
        call_status,
        memo: vec![Memo::Fresh; ssa.values.len()],
    };
    for b in &ssa.blocks {
        for phi in &b.phis {
            meter.spend_ops(1)?;
            if phi.args.len() == b.preds.len()
                && !phi.args.is_empty()
                && let Some(place) = proof.phis.get_mut(phi.output.index())
            {
                // The built SSA validates each phi's predecessor identity.
                *place = Some(&phi.args);
            }
        }
        for op in &b.ops {
            meter.spend_ops(1)?;
            if op.code == OpCode::Call && matches!(op.inputs.as_slice(), [Operand::Const { .. }]) {
                proof.direct_calls.insert(op.addr);
            }
        }
    }
    for (bi, b) in ssa.blocks.iter().enumerate() {
        if !is_return(b) {
            continue;
        }
        // `finish` reads each block's exact outgoing slot version. DCE may
        // remove an entry, but it never replaces absence by another path.
        let mut eax = None;
        for &(slot, v) in &b.live_out_candidates {
            meter.spend_ops(1)?;
            if slot == abi.ret_int && eax.replace(v).is_some() {
                eax = None;
                break;
            }
        }
        if let Some(v) = eax {
            out[bi] = proof.evaluate(v, meter)?;
        }
    }
    Ok(out)
}

fn is_return(block: &SsaBlock) -> bool {
    // The x86 lifter also emits `Return` with a constant zero for its far
    // jump marker. A native near return reads its machine target instead.
    block.succs.is_empty()
        && block.ops.last().is_some_and(|op| {
            op.code == OpCode::Return && matches!(op.inputs.as_slice(), [Operand::Value(_)])
        })
}

/// Prove every represented transfer: an unknown or omitted arm of `CBranch`
/// is not made safe by its other arm being present in `succs`.
fn is_internal(ssa: &SsaFunc, starts: &ImageHashMap<u64, BlockId>, block: &SsaBlock) -> bool {
    let direct = |addr| (addr != ssa.end).then(|| starts.get(&addr).copied()).flatten();
    let fall = (block.end != ssa.end)
        .then(|| {
            block
                .succs
                .iter()
                .rev()
                .copied()
                .find(|id| ssa.blocks.get(id.index()).is_some_and(|b| b.start == block.end))
        })
        .flatten();
    let tail = block.ops.last();
    match tail.map(|op| op.code) {
        Some(OpCode::Branch) => match (tail.map(|op| op.inputs.as_slice()), block.succs.as_slice())
        {
            (Some([Operand::Const { value: target, .. }]), [only]) => {
                direct(*target) == Some(*only)
            }
            _ => false,
        },
        Some(OpCode::CBranch) => {
            let Some([Operand::Const { value: target, .. }, _]) =
                tail.map(|op| op.inputs.as_slice())
            else {
                return false;
            };
            let (Some(taken), Some(fall)) = (direct(*target), fall) else { return false };
            match block.succs.as_slice() {
                [only] => taken == fall && taken == *only,
                [a, b] if a != b => (taken == *a && fall == *b) || (taken == *b && fall == *a),
                _ => false,
            }
        }
        Some(OpCode::Return | OpCode::BranchInd) => false,
        _ => matches!(block.succs.as_slice(), [only] if fall == Some(*only)),
    }
}

/// All effective entry-reachable terminal exits must be real returns with
/// one known value. A reachable closed loop without a return witness also
/// refuses the whole-function fact; a loop with a way to return is not a
/// promise of termination.
pub(super) fn checked_returns(
    ssa: &SsaFunc,
    meter: &mut Meter,
) -> Result<Option<Vec<usize>>, Exhausted> {
    if ssa.entry.index() >= ssa.blocks.len() {
        return Ok(None);
    }
    let synthetic = ssa.synthetic_entry.then_some(ssa.entry);
    let mut starts = ImageHashMap::default();
    for block in &ssa.blocks {
        meter.spend_ops(1)?;
        if Some(block.id) != synthetic {
            starts.entry(block.start).or_insert(block.id);
        }
    }
    // 0: unseen; 1: reached from entry; 2: can reach an agreeing real RET.
    let mut state = vec![0u8; ssa.blocks.len()];
    let mut todo = vec![ssa.entry];
    let mut returning = Vec::new();
    let mut returns = Vec::new();
    while let Some(id) = todo.pop() {
        meter.spend_ops(1)?;
        let bi = id.index();
        if state[bi] != 0 {
            continue;
        }
        state[bi] = 1;
        let b = &ssa.blocks[bi];
        if is_return(b) {
            returns.push(bi);
            returning.push(id);
        } else if (Some(id) == synthetic
            && b.ops.is_empty()
            && b.phis.is_empty()
            && matches!(b.succs.as_slice(), [next] if starts.get(&ssa.entry_addr) == Some(next)))
            || is_internal(ssa, &starts, b)
        {
            for &next in &b.succs {
                meter.spend_ops(1)?;
                if next.index() >= state.len() {
                    return Ok(None);
                }
                todo.push(next);
            }
        } else {
            return Ok(None);
        }
    }
    while let Some(id) = returning.pop() {
        meter.spend_ops(1)?;
        let bi = id.index();
        if state[bi] != 1 {
            continue;
        }
        state[bi] = 2;
        for &pred in &ssa.blocks[bi].preds {
            meter.spend_ops(1)?;
            if state.get(pred.index()) == Some(&1) {
                returning.push(pred);
            }
        }
    }
    Ok((!returns.is_empty() && !state.contains(&1)).then_some(returns))
}

pub(super) fn fixed_status(returns: &[usize], statuses: &[Option<u32>]) -> Option<u32> {
    let status = statuses.get(*returns.first()?).copied().flatten()?;
    returns.iter().all(|&b| statuses.get(b) == Some(&Some(status))).then_some(status)
}
