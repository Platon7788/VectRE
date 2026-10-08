//! Split early conditional exits before renaming register definitions.
//!
//! Original CFG ids remain first. Continuations have their own ids, but keep
//! instruction addresses (including equal starts within one instruction).
//! Address transfers enter the original block; fallthrough follows an edge.
use super::*;

pub(super) fn normalize(
    ssa: &mut SsaFunc,
    func: &LiftedFunc,
    cfg: &Cfg,
    ops: &[(u64, &Op)],
) -> Result<(Vec<BlockIr>, Vec<Option<BlockId>>), SsaBuildError> {
    let starts: ImageHashMap<u64, BlockId> = cfg.blocks().map(|(id, b)| (b.start, id)).collect();
    let mut plan = Vec::new();
    let mut continuation = vec![None; cfg.len()];
    for bi in func.ir.blocks() {
        let cuts: Vec<usize> = bi
            .ops
            .clone()
            .filter(|&i| ops[i].1.code == OpCode::CBranch && i + 1 < bi.ops.end)
            .map(|i| i + 1)
            .collect();
        if cuts.is_empty() {
            plan.push(bi.clone());
            continue;
        }
        let mut ids = vec![bi.id];
        for &cut in &cuts {
            let id = ssa.blocks.last().expect("CFG has an entry").id.next();
            let previous = *ids.last().expect("original block");
            ssa.add_block(SsaBlock {
                id,
                start: ops[cut].0,
                end: cfg.block(bi.id).end,
                phis: Vec::new(),
                ops: Vec::new(),
                succs: Vec::new(),
                preds: Vec::new(),
                live_out_candidates: Vec::new(),
            });
            ids.push(id);
            continuation.push(Some(previous));
        }
        let bounds: Vec<usize> =
            std::iter::once(bi.ops.start).chain(cuts).chain(std::iter::once(bi.ops.end)).collect();
        for (n, &id) in ids.iter().enumerate() {
            let range = bounds[n]..bounds[n + 1];
            let next = ids.get(n + 1).copied();
            if let Some(next) = next {
                ssa.block_mut(id).end = ssa.block(next).start;
            }
            let op = ops[range.end - 1].1;
            let mut succs = Vec::new();
            match op.code {
                OpCode::CBranch | OpCode::Branch => {
                    let target =
                        op.inputs.first().filter(|v| v.space == Space::Const).ok_or_else(|| {
                            SsaBuildError::Internal(
                                "direct branch without a constant target".into(),
                            )
                        })?;
                    succs.extend(starts.get(&target.offset).copied());
                    if op.code == OpCode::CBranch {
                        let fall = next.or_else(|| starts.get(&cfg.block(bi.id).end).copied());
                        if let Some(fall) = fall
                            && !succs.contains(&fall)
                        {
                            succs.push(fall);
                        }
                    }
                }
                _ => succs.extend(cfg.block(bi.id).succs.iter().copied()),
            }
            ssa.block_mut(id).succs = succs;
            let b = ssa.block(id);
            plan.push(BlockIr {
                id,
                start: b.start,
                end: b.end,
                succs: b.succs.to_vec(),
                ops: range,
            });
        }
    }
    Ok((plan, continuation))
}
