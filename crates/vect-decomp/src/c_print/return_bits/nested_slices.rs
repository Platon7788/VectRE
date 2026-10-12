//! Nested narrow byte demands, retaining expression IDs used by structure.
use super::*;

pub(super) fn project(high: &mut HighFunc, budget: &mut u32) {
    let count = high.exprs.len();
    let mut state = vec![0u8; count];
    for index in 0..count {
        if *budget == 0 {
            break;
        }
        visit(high, ExprId(index as u32), &mut state, 0, budget);
    }
}

fn visit(high: &mut HighFunc, id: ExprId, state: &mut [u8], depth: u16, budget: &mut u32) -> bool {
    if id.index() >= state.len() {
        return true;
    }
    if state[id.index()] == 2 {
        return true;
    }
    if state[id.index()] == 1 || depth >= 128 || *budget == 0 {
        return false;
    }
    *budget -= 1;
    state[id.index()] = 1;
    let children: Vec<_> = match high.expr(id) {
        ExprKind::Op { args, .. } => args.iter().copied().collect(),
        ExprKind::Load { addr, .. } => vec![*addr],
        _ => vec![],
    };
    let complete = children.into_iter().all(|e| visit(high, e, state, depth + 1, budget));
    state[id.index()] = 2;
    if !complete {
        return false;
    }
    let ExprKind::Op { code: OpCode::SubPiece, args, size } = high.expr(id).clone() else {
        return true;
    };
    if !matches!(size, 1 | 2 | 4)
        || semantic::needs_boundary(high, OpCode::SubPiece, &args, size)
        || !matches!(high.expr(args[1]), ExprKind::Const { size: 1 | 2 | 4 | 8, .. })
        || semantic::subpiece_offset(high, &args).is_none_or(|offset| offset + u64::from(size) > 4)
    {
        return true;
    }
    let Some(low) = byte_slice(high, id, 0, size, 0, budget) else { return true };
    if low == id {
        return true;
    }
    // A slice around unmodelled arithmetic has no structural progress.
    if let ExprKind::Op { code: OpCode::SubPiece, args: other, size: same_size } = high.expr(low)
        && *same_size == size
        && other[0] == args[0]
        && semantic::subpiece_offset(high, other) == semantic::subpiece_offset(high, &args)
    {
        return true;
    }
    // GPR hints still describe eight-byte lifter slots here. Preserve the
    // slice's explicit width until the later physical-register normalization.
    let replacement = if expr_size(high, low) == size {
        high.expr(low).clone()
    } else {
        ExprKind::Op { code: OpCode::Copy, args: [low].into_iter().collect(), size }
    };
    high.exprs[id.index()] = replacement;
    true
}
