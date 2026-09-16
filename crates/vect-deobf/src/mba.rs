//! Именной пакет MBA (спек G §4). Правила B2 (`mba`, `mul-pow2`) не дублируются.
//!
//! - `mba-add-andor`: `(x & y) + (x | y) → x + y` и коммутации
//! - `mba-xor-orand`: `(x | y) - (x & y) → x ^ y` и коммутации And/Or
//! - `mba-neg`: `~x + 1 → -x` и `1 + ~x → -x`

use rustc_hash::{FxHashMap, FxHashSet};
use smallvec::SmallVec;
use vect_decomp::high::{ExprId, ExprKind, HighFunc, Stmt, VarId};
use vect_decomp::{Exhausted, Meter};
use vect_ir::OpCode;

/// Применить пакет MBA. Узлы переписываются на месте; [`Meter::spend_egraph`]
/// считает размер арены после прохода.
pub(crate) fn apply(high: &mut HighFunc, meter: &mut Meter) -> Result<(), Exhausted> {
    apply_with(high, meter, Mode::Named)
}

/// `(x&y)+(x|y) → x` — саботаж оракула.
pub(crate) fn apply_wrong(high: &mut HighFunc, meter: &mut Meter) -> Result<(), Exhausted> {
    apply_with(high, meter, Mode::WrongAndorToX)
}

#[derive(Clone, Copy)]
enum Mode {
    Named,
    WrongAndorToX,
}

fn apply_with(high: &mut HighFunc, meter: &mut Meter, mode: Mode) -> Result<(), Exhausted> {
    if meter.budget().egraph_nodes == 0 {
        return Ok(());
    }
    let assigns = unique_assigns(high);
    for i in 0..high.exprs.len() {
        if let Some(kind) = rewrite_at(high, i, &assigns, mode) {
            high.exprs[i] = kind;
        }
    }
    let n = u32::try_from(high.exprs.len()).unwrap_or(u32::MAX);
    meter.spend_egraph(n)
}

fn unique_assigns(high: &HighFunc) -> FxHashMap<VarId, ExprId> {
    let mut map = FxHashMap::default();
    let mut dup = FxHashSet::default();
    for b in &high.blocks {
        for s in &b.stmts {
            if let Stmt::Assign { dst, src, .. } = s {
                if high.phi[dst.index()] {
                    continue;
                }
                if map.insert(*dst, *src).is_some() {
                    dup.insert(*dst);
                }
            }
        }
    }
    for d in dup {
        map.remove(&d);
    }
    map
}

fn rewrite_at(
    high: &HighFunc,
    i: usize,
    assigns: &FxHashMap<VarId, ExprId>,
    mode: Mode,
) -> Option<ExprKind> {
    let ExprKind::Op { code, args, size } = &high.exprs[i] else {
        return None;
    };
    if args.len() != 2 {
        return None;
    }
    let size = *size;
    let a = args[0];
    let b = args[1];
    match (*code, mode) {
        (OpCode::IntAdd, Mode::Named) => {
            if let Some((x, y)) = pair_and_or(high, a, b, assigns) {
                return Some(binop(OpCode::IntAdd, x, y, size));
            }
            mba_neg(high, a, b, assigns, size)
        }
        (OpCode::IntAdd, Mode::WrongAndorToX) => {
            let (x, _) = pair_and_or(high, a, b, assigns)?;
            Some(high.expr(x).clone())
        }
        (OpCode::IntSub, Mode::Named) => {
            let (x, y) = pair_or_and(high, a, b, assigns)?;
            Some(binop(OpCode::IntXor, x, y, size))
        }
        _ => None,
    }
}

fn mba_neg(
    high: &HighFunc,
    a: ExprId,
    b: ExprId,
    assigns: &FxHashMap<VarId, ExprId>,
    size: u16,
) -> Option<ExprKind> {
    if let Some(x) = as_unop(high, a, OpCode::IntNot, assigns)
        && is_one(high, b, assigns)
    {
        return Some(unop(OpCode::IntNegate, x, size));
    }
    if is_one(high, a, assigns)
        && let Some(x) = as_unop(high, b, OpCode::IntNot, assigns)
    {
        return Some(unop(OpCode::IntNegate, x, size));
    }
    None
}

fn pair_and_or(
    high: &HighFunc,
    a: ExprId,
    b: ExprId,
    assigns: &FxHashMap<VarId, ExprId>,
) -> Option<(ExprId, ExprId)> {
    if let (Some(and), Some(or)) =
        (as_binop(high, a, OpCode::IntAnd, assigns), as_binop(high, b, OpCode::IntOr, assigns))
        && same_pair(high, and, or)
    {
        return Some(and);
    }
    if let (Some(or), Some(and)) =
        (as_binop(high, a, OpCode::IntOr, assigns), as_binop(high, b, OpCode::IntAnd, assigns))
        && same_pair(high, or, and)
    {
        return Some(or);
    }
    None
}

fn pair_or_and(
    high: &HighFunc,
    a: ExprId,
    b: ExprId,
    assigns: &FxHashMap<VarId, ExprId>,
) -> Option<(ExprId, ExprId)> {
    let or = as_binop(high, a, OpCode::IntOr, assigns)?;
    let and = as_binop(high, b, OpCode::IntAnd, assigns)?;
    same_pair(high, or, and).then_some(or)
}

fn as_binop(
    high: &HighFunc,
    id: ExprId,
    code: OpCode,
    assigns: &FxHashMap<VarId, ExprId>,
) -> Option<(ExprId, ExprId)> {
    match high.expr(peek(high, id, assigns)) {
        ExprKind::Op { code: c, args, .. } if *c == code && args.len() == 2 => {
            Some((args[0], args[1]))
        }
        _ => None,
    }
}

fn as_unop(
    high: &HighFunc,
    id: ExprId,
    code: OpCode,
    assigns: &FxHashMap<VarId, ExprId>,
) -> Option<ExprId> {
    match high.expr(peek(high, id, assigns)) {
        ExprKind::Op { code: c, args, .. } if *c == code && args.len() == 1 => Some(args[0]),
        _ => None,
    }
}

fn is_one(high: &HighFunc, id: ExprId, assigns: &FxHashMap<VarId, ExprId>) -> bool {
    matches!(high.expr(peek(high, id, assigns)), ExprKind::Const { value: 1, .. })
}

fn peek(high: &HighFunc, id: ExprId, assigns: &FxHashMap<VarId, ExprId>) -> ExprId {
    let mut cur = id;
    let mut seen = FxHashSet::default();
    loop {
        match high.expr(cur) {
            ExprKind::Var(v) if !high.phi[v.index()] => {
                if !seen.insert(*v) {
                    return cur;
                }
                match assigns.get(v) {
                    Some(&src) => cur = src,
                    None => return cur,
                }
            }
            _ => return cur,
        }
    }
}

fn same_pair(high: &HighFunc, a: (ExprId, ExprId), b: (ExprId, ExprId)) -> bool {
    (expr_eq(high, a.0, b.0) && expr_eq(high, a.1, b.1))
        || (expr_eq(high, a.0, b.1) && expr_eq(high, a.1, b.0))
}

fn expr_eq(high: &HighFunc, a: ExprId, b: ExprId) -> bool {
    if a == b {
        return true;
    }
    match (high.expr(a), high.expr(b)) {
        (ExprKind::Const { value: va, size: sa }, ExprKind::Const { value: vb, size: sb }) => {
            va == vb && sa == sb
        }
        (ExprKind::Var(x), ExprKind::Var(y)) => x == y,
        (
            ExprKind::Op { code: ca, args: aa, size: sa },
            ExprKind::Op { code: cb, args: ab, size: sb },
        ) => {
            ca == cb
                && sa == sb
                && aa.len() == ab.len()
                && aa.iter().zip(ab.iter()).all(|(&x, &y)| expr_eq(high, x, y))
        }
        (
            ExprKind::Load { addr: aa, size: sa, class: ca },
            ExprKind::Load { addr: ab, size: sb, class: cb },
        ) => sa == sb && ca == cb && expr_eq(high, *aa, *ab),
        _ => false,
    }
}

fn binop(code: OpCode, x: ExprId, y: ExprId, size: u16) -> ExprKind {
    ExprKind::Op { code, args: SmallVec::from_buf([x, y]), size }
}

fn unop(code: OpCode, x: ExprId, size: u16) -> ExprKind {
    let mut args = SmallVec::new();
    args.push(x);
    ExprKind::Op { code, args, size }
}
