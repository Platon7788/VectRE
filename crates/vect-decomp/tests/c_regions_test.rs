use vect_decomp::high::{ExprKind, HighFunc, TypeHint, VarOrigin};
use vect_decomp::{
    Abi, Confidence, Label, Param, ParamLoc, Region, Signature, Structured, SwitchArm, ValueKind,
    emit_c,
};

fn example(labelled: bool) -> vect_decomp::Decompiled {
    let abi = Abi::for_bits(64);
    let mut h = HighFunc::empty();
    let v = h.intern_var(
        "condition".into(),
        TypeHint::Unsigned { size: 1 },
        VarOrigin::Param { index: 0 },
    );
    let cond = h.intern(ExprKind::Var(v));
    let mut tree = Structured::empty();
    let empty = tree.intern(Region::Seq(vec![]));
    let body = tree.intern(Region::Return { val: None });
    tree.root = Some(tree.intern(Region::If { cond, then: empty, els: Some(body) }));
    if labelled {
        tree.labels.insert(Label(7), empty);
        let jump = tree.intern(Region::Goto(Label(7)));
        let branch = tree.root.unwrap();
        tree.root = Some(tree.intern(Region::Seq(vec![branch, jump])));
    }
    let mut sig = Signature::bottom(&abi);
    sig.params.push(Param {
        index: 0,
        loc: ParamLoc::Reg(abi.int_args[0]),
        size: 1,
        kind: ValueKind::Int,
        confidence: Confidence::Confirmed,
    });
    emit_c(&h, &tree, &sig, 0x140001000, 64, None)
}

#[test]
fn empty_then_becomes_a_single_negated_condition_with_a_valid_span() {
    let c = example(false);
    assert!(c.text.contains("if (!(a0)) {\n        return;"), "{}", c.text);
    assert!(!c.text.contains("else"), "{}", c.text);
    assert_eq!(c.text.matches("a0").count(), 2, "declaration and one evaluation");
    let span = c.spans.iter().find(|s| s.expr.is_some()).unwrap();
    let line = c.text.lines().nth(span.line as usize - 1).unwrap();
    assert_eq!(&line[span.col_start as usize - 1..span.col_end as usize - 1], "if (!(a0))");
}

#[test]
fn a_labelled_empty_then_keeps_its_jump_destination() {
    let c = example(true);
    assert!(c.text.contains("L_7:"), "{}", c.text);
    assert!(c.text.contains("if (a0)"), "{}", c.text);
    assert!(c.text.contains("else"), "{}", c.text);
}

#[test]
fn switch_fallthrough_compaction_preserves_a_label_on_the_arm_sequence() {
    let mut high = HighFunc::empty();
    let value = high.intern(ExprKind::Const { value: 0, size: 4 });
    let mut tree = Structured::empty();
    let prefix = tree.intern(Region::Seq(vec![]));
    let ret = tree.intern(Region::Return { val: None });
    let first = tree.intern(Region::Seq(vec![prefix, ret]));
    tree.labels.insert(Label(7), first);
    let jump = tree.intern(Region::Goto(Label(7)));
    tree.root = Some(tree.intern(Region::Switch {
        val: value,
        cases: vec![(SwitchArm::Dense(0), first), (SwitchArm::Dense(1), ret)],
        default: Some(jump),
        dispatch: None,
    }));
    let c = emit_c(&high, &tree, &Signature::bottom(&Abi::for_bits(64)), 0x140001000, 64, None);
    assert_eq!(c.text.matches("L_7:").count(), 1, "{}", c.text);
    assert!(c.text.contains("goto L_7;"), "{}", c.text);
}
