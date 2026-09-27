//! Именной пакет MBA (спек G §4). Правила B2 (`mba`, `mul-pow2`) не дублируются.
//!
//! - `mba-add-andor`: `(x & y) + (x | y) → x + y` и коммутации
//! - `mba-xor-orand`: `(x | y) - (x & y) → x ^ y` и коммутации And/Or
//! - `mba-neg`: `~x + 1 → -x` и `1 + ~x → -x`
//!
//! Операнды ищутся и сквозь переменные ([`high_util::peek_at`]). Перепись
//! переносит `x`/`y` из определения переменной на место использования —
//! поэтому она разрешена, только если перенос не меняет значения
//! ([`Defs::relocatable`]: без `Load` и без переменных с несколькими
//! `Assign`), а равенство пар сравнивает `Load` с учётом эпохи памяти
//! (DEOBF-6).

use smallvec::SmallVec;
use vect_decomp::high::{ExprKind, HighFunc};
use vect_decomp::{Exhausted, Meter};
use vect_ir::OpCode;

use crate::high_util::{self, At, Defs, Work};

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
    let defs = Defs::new(high);
    let mut w = Work::default();
    for i in 0..high.exprs.len() {
        w.add(1);
        if let Some(kind) = rewrite_at(high, i, &defs, mode, &mut w) {
            high.exprs[i] = kind;
        }
        if i % 1024 == 0 {
            w.settle(meter)?;
        }
    }
    w.settle(meter)?;
    let n = u32::try_from(high.exprs.len()).unwrap_or(u32::MAX);
    meter.spend_egraph(n)
}

fn rewrite_at(
    high: &HighFunc,
    i: usize,
    defs: &Defs,
    mode: Mode,
    w: &mut Work,
) -> Option<ExprKind> {
    let ExprKind::Op { code, args, size } = &high.exprs[i] else {
        return None;
    };
    if args.len() != 2 {
        return None;
    }
    let size = *size;
    let a = At { e: args[0], def: None };
    let b = At { e: args[1], def: None };
    match (*code, mode) {
        (OpCode::IntAdd, Mode::Named) => {
            if let Some((x, y)) = pair_and_or(high, a, b, defs, w)
                && movable(high, defs, &[x, y], size)
            {
                return Some(binop(OpCode::IntAdd, x, y, size));
            }
            mba_neg(high, a, b, defs, size)
        }
        (OpCode::IntAdd, Mode::WrongAndorToX) => {
            let (x, y) = pair_and_or(high, a, b, defs, w)?;
            movable(high, defs, &[x, y], size).then(|| high.expr(x.e).clone())
        }
        (OpCode::IntSub, Mode::Named) => {
            let (x, y) = pair_or_and(high, a, b, defs, w)?;
            movable(high, defs, &[x, y], size).then(|| binop(OpCode::IntXor, x, y, size))
        }
        _ => None,
    }
}

/// Операнды, взятые из определений переменных, можно перенести сюда, и
/// ширина каждого — ширина переписываемого узла. Переменная шире своего
/// источника (`v:8 = x & y` в 4 байтах) несёт расширенное значение, и
/// `IntAdd:8(x:4, y:4)` — узел со входами другой ширины.
fn movable(high: &HighFunc, defs: &Defs, xs: &[At], size: u16) -> bool {
    xs.iter().all(|x| {
        high_util::size_of(high, x.e) == size && (x.def.is_none() || defs.relocatable(high, x.e))
    })
}

fn mba_neg(high: &HighFunc, a: At, b: At, defs: &Defs, size: u16) -> Option<ExprKind> {
    if let Some(x) = as_unop(high, a, OpCode::IntNot, defs)
        && high_util::is_const(high, b.e, defs, 1)
        && movable(high, defs, &[x], size)
    {
        return Some(unop(OpCode::IntNegate, x, size));
    }
    if high_util::is_const(high, a.e, defs, 1)
        && let Some(x) = as_unop(high, b, OpCode::IntNot, defs)
        && movable(high, defs, &[x], size)
    {
        return Some(unop(OpCode::IntNegate, x, size));
    }
    None
}

fn pair_and_or(high: &HighFunc, a: At, b: At, defs: &Defs, w: &mut Work) -> Option<(At, At)> {
    if let (Some(and), Some(or)) =
        (as_binop(high, a, OpCode::IntAnd, defs), as_binop(high, b, OpCode::IntOr, defs))
        && same_pair(high, and, or, defs, w)
    {
        return Some(and);
    }
    if let (Some(or), Some(and)) =
        (as_binop(high, a, OpCode::IntOr, defs), as_binop(high, b, OpCode::IntAnd, defs))
        && same_pair(high, or, and, defs, w)
    {
        return Some(or);
    }
    None
}

fn pair_or_and(high: &HighFunc, a: At, b: At, defs: &Defs, w: &mut Work) -> Option<(At, At)> {
    let or = as_binop(high, a, OpCode::IntOr, defs)?;
    let and = as_binop(high, b, OpCode::IntAnd, defs)?;
    same_pair(high, or, and, defs, w).then_some(or)
}

fn as_binop(high: &HighFunc, at: At, code: OpCode, defs: &Defs) -> Option<(At, At)> {
    let p = high_util::peek_at(high, at, defs);
    match high.expr(p.e) {
        ExprKind::Op { code: c, args, .. } if *c == code && args.len() == 2 => {
            Some((At { e: args[0], def: p.def }, At { e: args[1], def: p.def }))
        }
        _ => None,
    }
}

fn as_unop(high: &HighFunc, at: At, code: OpCode, defs: &Defs) -> Option<At> {
    let p = high_util::peek_at(high, at, defs);
    match high.expr(p.e) {
        ExprKind::Op { code: c, args, .. } if *c == code && args.len() == 1 => {
            Some(At { e: args[0], def: p.def })
        }
        _ => None,
    }
}

fn same_pair(high: &HighFunc, a: (At, At), b: (At, At), defs: &Defs, w: &mut Work) -> bool {
    let eq = |x: At, y: At, w: &mut Work| high_util::expr_eq_at(high, x, y, defs, None, w);
    (eq(a.0, b.0, w) && eq(a.1, b.1, w)) || (eq(a.0, b.1, w) && eq(a.1, b.0, w))
}

fn binop(code: OpCode, x: At, y: At, size: u16) -> ExprKind {
    ExprKind::Op { code, args: SmallVec::from_buf([x.e, y.e]), size }
}

fn unop(code: OpCode, x: At, size: u16) -> ExprKind {
    let mut args = SmallVec::new();
    args.push(x.e);
    ExprKind::Op { code, args, size }
}
