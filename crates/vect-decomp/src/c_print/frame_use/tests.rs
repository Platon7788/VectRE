use super::*;
use smallvec::smallvec;

/// x86 High by hand: `sp` (SP at entry), `&local` = `sp - 16`, a foreign
/// pointer `q` (a parameter) and the predicate mask `-(zext(c == 0))`.
struct Shape {
    high: HighFunc,
    local: ExprId,
    q: ExprId,
    mask: ExprId,
}

fn shape() -> Shape {
    let mut h = HighFunc::empty();
    let sp = h.intern_var("sp".into(), TypeHint::Pointer { size: 4 }, VarOrigin::Scratch);
    h.stack = vec![(sp, Some(0))];
    let q = h.intern_var("a0".into(), TypeHint::Pointer { size: 4 }, VarOrigin::Param { index: 0 });
    let c =
        h.intern_var("a1".into(), TypeHint::Unsigned { size: 4 }, VarOrigin::Param { index: 1 });
    let sp = h.intern(ExprKind::Var(sp));
    let minus16 = h.intern(ExprKind::Const { value: 0xFFFF_FFF0, size: 4 });
    let local =
        h.intern(ExprKind::Op { code: OpCode::IntAdd, args: smallvec![sp, minus16], size: 4 });
    let q = h.intern(ExprKind::Var(q));
    let c = h.intern(ExprKind::Var(c));
    let zero = h.intern(ExprKind::Const { value: 0, size: 4 });
    let eq = h.intern(ExprKind::Op { code: OpCode::IntEqual, args: smallvec![c, zero], size: 1 });
    let z = h.intern(ExprKind::Op { code: OpCode::IntZExt, args: smallvec![eq], size: 4 });
    let mask = h.intern(ExprKind::Op { code: OpCode::IntNegate, args: smallvec![z], size: 4 });
    Shape { high: h, local, q, mask }
}

/// `q ^ ((&local ^ q) & m)`, every node inline.
fn xor_select(s: &mut Shape) -> ExprId {
    let h = &mut s.high;
    let d = h.intern(ExprKind::Op { code: OpCode::IntXor, args: smallvec![s.local, s.q], size: 4 });
    let and = h.intern(ExprKind::Op { code: OpCode::IntAnd, args: smallvec![d, s.mask], size: 4 });
    h.intern(ExprKind::Op { code: OpCode::IntXor, args: smallvec![s.q, and], size: 4 })
}

/// The xor select is recognized at its outer `^` — which alone carries no
/// address — even with the `and` inline under it: `&local` escapes, at its
/// exact offset (the mask is a predicate).
#[test]
fn an_inline_xor_select_escapes_its_stack_arm_exactly() {
    let mut s = shape();
    let e = xor_select(&mut s);
    let abi = Abi::for_bits(32);
    let mut fu = FrameUse::default();
    fu.walk(&s.high, &abi, e, true);
    assert!(fu.escapes.contains(&-16), "{:?}", fu.escapes);
    assert!(!fu.wild);
    // A store through it may write any slot.
    assert!(may_point_into_frame(&s.high, &abi, &HashMap::new(), e));
}

/// The same select by a mask computed at run time (no predicate): the
/// stack arm still escapes, but its offset is no longer exact.
#[test]
fn a_xor_select_by_a_run_time_mask_is_wild() {
    let mut s = shape();
    let m = s.high.intern_var("m".into(), TypeHint::Unsigned { size: 4 }, VarOrigin::Scratch);
    s.mask = s.high.intern(ExprKind::Var(m));
    let e = xor_select(&mut s);
    let abi = Abi::for_bits(32);
    let mut fu = FrameUse::default();
    fu.walk(&s.high, &abi, e, true);
    assert!(fu.escapes.contains(&-16), "{:?}", fu.escapes);
    assert!(fu.wild);
}

/// A variable with an implicit definition is no single definition: a
/// parameter or an entry value assigned once later holds another value
/// before it.
#[test]
fn an_implicitly_defined_variable_has_no_single_definition() {
    let mut s = shape();
    let h = &mut s.high;
    let p =
        h.intern_var("a2".into(), TypeHint::Unsigned { size: 4 }, VarOrigin::Param { index: 2 });
    let r = h.intern_var("v9".into(), TypeHint::Unsigned { size: 4 }, VarOrigin::Scratch);
    let t = h.intern_var("v10".into(), TypeHint::Unsigned { size: 4 }, VarOrigin::Scratch);
    h.entry_values.push((r, 8));
    let stmts = [p, r, t].map(|dst| Stmt::Assign { dst, src: s.mask, addr: 0 });
    let id = vect_ir::CfgBuilder::new(0).add_block(0, 8);
    h.entry = Some(id);
    h.blocks.push(crate::high::HighBlock {
        id,
        start: 0,
        end: 8,
        succs: vec![],
        preds: vec![],
        stmts: stmts[..2].to_vec(),
    });
    let defs = single_defs(h, &stmts[2..]);
    assert_eq!(defs.keys().copied().collect::<Vec<_>>(), vec![t]);
}
