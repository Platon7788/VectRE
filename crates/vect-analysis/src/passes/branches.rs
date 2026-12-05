//! Two branches over one floating-point compare.
//!
//! `x != y` takes two jumps after `ucomisd`, for a NaN and for a difference:
//! `jp L; jne L`. The first then asks for both, and the second is gone.

use rustc_hash::FxHashMap;
use vect_ir::{BlockId, Location, OpCode, Operand, Origin, SsaBlock, SsaFunc, SsaOp, ValueId};
use vect_lift::x86::scalar_fp::{FpOp, Outcomes, relation, scalar_fp};

/// A relation of two operands.
#[derive(Clone, Copy, PartialEq)]
struct Relation {
    width: u16,
    a: Operand,
    b: Operand,
    outcomes: Outcomes,
}

/// Where a conditional jump goes: for these outcomes to `taken`.
struct Fork {
    on: Relation,
    taken: BlockId,
    other: BlockId,
}

/// Join the branches of adjacent blocks that go to the same place.
pub fn join_branches(f: &mut SsaFunc) {
    let mut known: FxHashMap<ValueId, Relation> = FxHashMap::default();
    for op in f.blocks.iter().flat_map(|b| &b.ops) {
        if let (OpCode::Intrinsic(id), Some(out), &[a, b]) = (op.code, op.output, &op.inputs[..])
            && let Some(FpOp::Relation { width, outcomes }) = scalar_fp(id)
        {
            known.insert(out, Relation { width, a, b, outcomes });
        }
    }
    if known.is_empty() {
        return;
    }
    let at: FxHashMap<BlockId, usize> =
        f.blocks.iter().enumerate().map(|(i, b)| (b.id, i)).collect();
    for second in 0..f.blocks.len() {
        join(f, &known, &at, second);
    }
}

fn join(
    f: &mut SsaFunc,
    known: &FxHashMap<ValueId, Relation>,
    at: &FxHashMap<BlockId, usize>,
    second: usize,
) -> Option<()> {
    let block = &f.blocks[second];
    let &[pred] = &block.preds[..] else { return None };
    let first = *at.get(&pred)?;
    if first == second || !block.phis.is_empty() {
        return None;
    }
    // Nothing happens between the two jumps.
    let (jump, before) = block.ops.split_last()?;
    if before.iter().any(|op| !matches!(op.code, OpCode::Copy | OpCode::Intrinsic(_)))
        || before.iter().any(|op| op.output.is_none_or(|o| !known.contains_key(&o)))
    {
        return None;
    }
    let one = fork(f, known, &f.blocks[first])?;
    let two = fork(f, known, block)?;
    if (one.on.width, one.on.a, one.on.b) != (two.on.width, two.on.a, two.on.b) {
        return None;
    }
    let target = if one.other == block.id { one.taken } else { one.other };
    let ours = if target == one.taken { one.on.outcomes } else { one.on.outcomes.others() };
    let (theirs, rest) = match target {
        t if t == two.taken => (two.on.outcomes, two.other),
        t if t == two.other => (two.on.outcomes.others(), two.taken),
        _ => return None,
    };
    let all = ours.or(theirs);
    let empty = all == Outcomes::NONE || all.others() == Outcomes::NONE;
    let joined = &f.blocks[*at.get(&target)?];
    let same = joined.phis.iter().all(|phi| {
        let from = |id| phi.args.iter().find(|(p, _)| *p == id).map(|(_, v)| *v);
        from(pred) == from(block.id)
    });
    if empty || !same || rest == target {
        return None;
    }

    let (block_id, falls) = (block.id, rest == two.other);
    let jump = SsaOp {
        code: OpCode::Branch,
        output: None,
        inputs: jump.inputs[..1].iter().copied().collect(),
        addr: jump.addr,
    };
    let ops = &mut f.blocks[second].ops;
    ops.pop();
    if !falls {
        ops.push(jump);
    }
    f.blocks[second].succs = vec![rest];
    let joined = &mut f.blocks[*at.get(&target)?];
    joined.preds.retain(|p| *p != block_id);
    for phi in &mut joined.phis {
        phi.args.retain(|(p, _)| *p != block_id);
    }
    let cond = f.new_value(Location::Scratch, 1, Origin::Op);
    let outcomes = if target == one.taken { all } else { all.others() };
    let Relation { width, a, b, .. } = one.on;
    let ops = &mut f.blocks[first].ops;
    let jump = ops.len() - 1;
    ops[jump].inputs[1] = Operand::Value(cond);
    let addr = ops[jump].addr;
    ops.insert(
        jump,
        SsaOp {
            code: OpCode::Intrinsic(relation(width, outcomes)),
            output: Some(cond),
            inputs: [a, b].into_iter().collect(),
            addr,
        },
    );
    Some(())
}

fn fork(f: &SsaFunc, known: &FxHashMap<ValueId, Relation>, block: &SsaBlock) -> Option<Fork> {
    let jump = block.ops.last()?;
    let (OpCode::CBranch, &[Operand::Const { value, .. }, Operand::Value(cond)]) =
        (jump.code, &jump.inputs[..])
    else {
        return None;
    };
    let &[x, y] = &block.succs[..] else { return None };
    let start = |id| f.block(id).start;
    let (taken, other) = match (start(x) == value, start(y) == value) {
        (true, false) => (x, y),
        (false, true) => (y, x),
        _ => return None,
    };
    Some(Fork { on: *known.get(&cond)?, taken, other })
}
