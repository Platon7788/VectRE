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
    simplify(&mut high, &mut Meter::new(budget())).unwrap();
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
