//! E-graph rules that drop an operand (`x * 0 → 0`, `(x + y) - y → x`,
//! the low part of `Piece(hi, lo)`) fire only over one that reads no
//! memory: a `Load` may fault on its page, so it stays in the expression.
//! A division (`#DE`) the rule drops is evaluated again, before the
//! statement. Over variables the rules fire.
mod common;
use common::budget;
use vect_decomp::high::{AliasClass, ExprId, ExprKind, HighBlock, Stmt, TypeHint, VarOrigin};
use vect_decomp::{HighFunc, Meter, simplify};
use vect_ir::{CfgBuilder, OpCode};

/// A block once simplified, and its root.
struct Simplified {
    high: HighFunc,
    root: ExprId,
}

/// One block `eax = make(t0, t1, load)`, simplified.
fn simplified(make: impl FnOnce(&mut HighFunc, ExprId, ExprId, ExprId) -> ExprId) -> Simplified {
    simplified_by(simplify, make)
}

/// [`simplified`] by the simplifier `run` (the real one, or one with a
/// rule that drops an operand regardless of what it reads).
fn simplified_by(
    run: fn(&mut HighFunc, &mut Meter) -> Result<(), vect_decomp::Exhausted>,
    make: impl FnOnce(&mut HighFunc, ExprId, ExprId, ExprId) -> ExprId,
) -> Simplified {
    let mut high = HighFunc::empty();
    let t: Vec<ExprId> = (0..2)
        .map(|i| {
            let v =
                high.intern_var(format!("t{i}"), TypeHint::Unknown { size: 4 }, VarOrigin::Scratch);
            high.intern(ExprKind::Var(v))
        })
        .collect();
    let slot = high.intern_var(
        "eax".into(),
        TypeHint::Unknown { size: 4 },
        VarOrigin::LiveOut { slot: 0 },
    );
    let addr = high.intern(ExprKind::Const { value: 0x500000, size: 4 });
    let load = high.intern(ExprKind::Load { addr, size: 4, class: AliasClass::Unknown });
    let src = make(&mut high, t[0], t[1], load);
    let block = CfgBuilder::new(0x401000).add_block(0x401000, 0x401010);
    high.entry = Some(block);
    high.blocks.push(HighBlock {
        id: block,
        start: 0x401000,
        end: 0x401010,
        preds: vec![],
        succs: vec![],
        stmts: vec![
            Stmt::Assign { dst: slot, src, addr: 0x401000 },
            Stmt::Return { val: None, addr: 0x40100f },
        ],
    });
    run(&mut high, &mut Meter::new(budget())).unwrap();
    let root = high.blocks[0]
        .stmts
        .iter()
        .find_map(|s| match s {
            Stmt::Assign { dst, src, .. } if *dst == slot => Some(*src),
            _ => None,
        })
        .unwrap();
    Simplified { high, root }
}

fn op(high: &mut HighFunc, code: OpCode, args: &[ExprId], size: u16) -> ExprId {
    high.intern(ExprKind::Op { code, args: args.iter().copied().collect(), size })
}

fn konst(high: &mut HighFunc, value: u64, size: u16) -> ExprId {
    high.intern(ExprKind::Const { value, size })
}

/// `e` holds a node `pick` accepts.
fn holds(high: &HighFunc, e: ExprId, pick: &dyn Fn(&ExprKind) -> bool) -> bool {
    let k = high.expr(e);
    pick(k)
        || match k {
            ExprKind::Op { args, .. } => args.iter().any(|&a| holds(high, a, pick)),
            ExprKind::Load { addr, .. } => holds(high, *addr, pick),
            _ => false,
        }
}

fn loads(s: &Simplified) -> bool {
    holds(&s.high, s.root, &|k| matches!(k, ExprKind::Load { .. }))
}

/// The block still evaluates a division: in the root, or in a statement
/// the simplifier put before it.
fn divides(s: &Simplified) -> bool {
    let div = |k: &ExprKind| matches!(k, ExprKind::Op { code: OpCode::IntDiv, .. });
    s.high.blocks[0].stmts.iter().any(|st| match st {
        Stmt::Assign { src, .. } => holds(&s.high, *src, &div),
        _ => false,
    })
}

fn is_var(s: &Simplified) -> bool {
    matches!(s.high.expr(s.root), ExprKind::Var(_))
}

#[test]
fn times_zero_keeps_a_load_and_a_division() {
    let read = simplified(|h, _, _, load| {
        let zero = konst(h, 0, 4);
        op(h, OpCode::IntMult, &[load, zero], 4)
    });
    assert!(loads(&read), "the load is gone");
    let div = simplified(|h, t0, t1, _| {
        let zero = konst(h, 0, 4);
        let q = op(h, OpCode::IntDiv, &[t0, t1], 4);
        op(h, OpCode::IntMult, &[zero, q], 4)
    });
    assert!(divides(&div), "the division is no longer evaluated");
    let var = simplified(|h, t0, _, _| {
        let zero = konst(h, 0, 4);
        op(h, OpCode::IntMult, &[t0, zero], 4)
    });
    assert!(matches!(var.high.expr(var.root), ExprKind::Const { value: 0, .. }));
}

#[test]
fn add_then_sub_keeps_a_loaded_operand() {
    let read = simplified(|h, t0, _, load| {
        let sum = op(h, OpCode::IntAdd, &[t0, load], 4);
        op(h, OpCode::IntSub, &[sum, load], 4)
    });
    assert!(loads(&read), "the load is gone");
    let var = simplified(|h, t0, t1, _| {
        let sum = op(h, OpCode::IntAdd, &[t0, t1], 4);
        op(h, OpCode::IntSub, &[sum, t1], 4)
    });
    assert!(is_var(&var));
}

#[test]
fn the_low_part_of_a_piece_keeps_a_loaded_upper_part() {
    let piece_low = |h: &mut HighFunc, hi: ExprId, lo: ExprId| {
        let lanes = op(h, OpCode::Piece, &[hi, lo], 8);
        let zero = konst(h, 0, 1);
        op(h, OpCode::SubPiece, &[lanes, zero], 4)
    };
    let read = simplified(|h, t0, _, load| piece_low(h, load, t0));
    assert!(loads(&read), "the load is gone");
    let div = simplified(|h, t0, t1, _| {
        let q = op(h, OpCode::IntDiv, &[t0, t1], 4);
        piece_low(h, q, t0)
    });
    assert!(divides(&div), "the division is no longer evaluated");
    let var = simplified(|h, t0, t1, _| piece_low(h, t1, t0));
    assert!(is_var(&var));
}

/// Assignments the simplifier put before the root (`vN_div = x / y`).
fn repairs(s: &Simplified) -> usize {
    s.high.blocks[0]
        .stmts
        .iter()
        .filter(|st| {
            matches!(st, Stmt::Assign { dst, .. } if s.high.vars[dst.index()].name.ends_with("_div"))
        })
        .count()
}

/// `p[t0 / t1]`: a load whose address divides.
fn indexed(h: &mut HighFunc, t0: ExprId, t1: ExprId) -> ExprId {
    let q = op(h, OpCode::IntDiv, &[t0, t1], 4);
    h.intern(ExprKind::Load { addr: q, size: 4, class: AliasClass::Unknown })
}

/// A load the simplified root keeps keeps the division of its address:
/// no division goes before the statement, and under `&&` the root still
/// simplifies (`x * 1 → x`).
#[test]
fn a_kept_load_keeps_the_division_of_its_address() {
    let plain = simplified(|h, t0, t1, _| {
        let l = indexed(h, t0, t1);
        let one = konst(h, 1, 4);
        op(h, OpCode::IntMult, &[l, one], 4)
    });
    assert!(loads(&plain) && divides(&plain));
    assert_eq!(repairs(&plain), 0, "a redundant division before the load");
    let guarded = simplified(|h, t0, t1, _| {
        let l = indexed(h, t0, t1);
        let one = konst(h, 1, 4);
        let read = op(h, OpCode::IntMult, &[l, one], 4);
        op(h, OpCode::BoolAnd, &[t0, read], 1)
    });
    let mult = |k: &ExprKind| matches!(k, ExprKind::Op { code: OpCode::IntMult, .. });
    assert!(!holds(&guarded.high, guarded.root, &mult), "the root under `&&` is not simplified");
    assert!(loads(&guarded) && divides(&guarded));
    assert_eq!(repairs(&guarded), 0);
}

/// A load the term really drops (a rule that drops an operand whatever it
/// reads) drops its address's division too: it goes before the statement,
/// and under `&&` the root stays as it was.
#[test]
fn a_dropped_load_loses_the_division_of_its_address() {
    let wrong = vect_decomp::simplify_wrong_add0_to_zero;
    let plain = simplified_by(wrong, |h, t0, t1, _| {
        let l = indexed(h, t0, t1);
        let zero = konst(h, 0, 4);
        op(h, OpCode::IntAdd, &[l, zero], 4)
    });
    assert!(!loads(&plain), "the rule did not drop the load");
    assert_eq!(repairs(&plain), 1, "the division of a dropped load is no longer evaluated");
    let guarded = simplified_by(wrong, |h, t0, t1, _| {
        let l = indexed(h, t0, t1);
        let zero = konst(h, 0, 4);
        let read = op(h, OpCode::IntAdd, &[l, zero], 4);
        op(h, OpCode::BoolAnd, &[t0, read], 1)
    });
    assert!(loads(&guarded), "a conditional division was dropped");
    assert_eq!(repairs(&guarded), 0);
}

/// `0 * (sext(t0) / c)` (signed, eight bytes): over the sign-extended
/// dividend a constant 7 cannot trap, so the dropped division is gone; `-1`
/// traps on `INT_MIN / -1`, so it is evaluated again before the statement.
#[test]
fn a_dropped_signed_division_by_minus_one_is_evaluated_again() {
    for (divisor, trap) in [(7u64, false), (u64::MAX, true)] {
        let s = simplified(|h, t0, _, _| {
            let wide = op(h, OpCode::IntSExt, &[t0], 8);
            let c = konst(h, divisor, 8);
            let q = op(h, OpCode::IntSDiv, &[wide, c], 8);
            let zero = konst(h, 0, 8);
            op(h, OpCode::IntMult, &[zero, q], 8)
        });
        assert!(matches!(s.high.expr(s.root), ExprKind::Const { value: 0, .. }));
        assert_eq!(repairs(&s), usize::from(trap), "divisor {divisor:#x}");
    }
}

#[test]
fn all_ones_or_and_zero_and_read_no_variable() {
    // `or eax, -1` (MSVC's short `mov eax, -1`) and `and eax, 0`: the
    // constant, the register not read — after a `void` call it was a read
    // of the callee's clobber (`call lua_xmove; or eax, -1`). Over a load
    // they keep it; `or eax, 1` reads the register.
    for code in [OpCode::IntOr, OpCode::IntAnd] {
        let c = if code == OpCode::IntOr { 0xFFFF_FFFF } else { 0 };
        for flip in [false, true] {
            let var = simplified(|h, t0, _, _| {
                let k = konst(h, c, 4);
                let args = if flip { [k, t0] } else { [t0, k] };
                op(h, code, &args, 4)
            });
            assert!(
                matches!(var.high.expr(var.root), ExprKind::Const { value, .. } if *value == c),
                "{code:?} {flip}"
            );
        }
        let read = simplified(|h, _, _, load| {
            let k = konst(h, c, 4);
            op(h, code, &[load, k], 4)
        });
        assert!(loads(&read), "{code:?}: the load is gone");
    }
    let one = simplified(|h, t0, _, _| {
        let k = konst(h, 1, 4);
        op(h, OpCode::IntOr, &[t0, k], 4)
    });
    assert!(!matches!(one.high.expr(one.root), ExprKind::Const { .. }));
}
