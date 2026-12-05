//! `emit_c` (B4): золотой `if` и спаны по значению, собранному руками.
//!
//! Печать проверяется здесь, а не на образе: дерево можно собрать таким,
//! чтобы в нём встретился золотой `If` спека, и тест не зависит от корпуса.
//! Это компилируемый C, не слова дерева `then:` из B3. Задача 2 — циклы,
//! `switch` без авто-`break`, `goto L_n`, `__opaque_` и касты размера.

use std::path::PathBuf;

use vect_decomp::high::{AliasClass, ExprId, ExprKind, HighBlock, HighFunc, TypeHint, VarOrigin};
use vect_decomp::{
    Abi, Confidence, Decompiled, DiagnosticKind, Label, Param, ParamLoc, Region, Return, Signature,
    Span, Structured, SwitchArm, ValueKind, emit_c, infer, types_for_func,
};
use vect_ir::{CfgBuilder, OpCode};
use vect_types::{Field, Prototype, Type, TypeStore};

const GOLD: &str = "\
#include <stdint.h>
uint8_t sub_140001000(uint8_t a0) {
    uint8_t v1;
    uint8_t v2;
    if (a0) {
        return v1;
    } else {
        return v2;
    }
}
";

fn gold_sig() -> Signature {
    let mut sig = Signature::bottom(&Abi::for_bits(64));
    sig.params.push(Param {
        index: 0,
        loc: ParamLoc::Stack { offset: 8 },
        kind: ValueKind::Int,
        size: 1,
        confidence: Confidence::Confirmed,
    });
    sig.ret = Some(Return { kind: ValueKind::Int, size: 1, confidence: Confidence::Confirmed });
    sig.confidence = Confidence::Confirmed;
    sig
}

fn a_if() -> (HighFunc, Structured, Signature) {
    let mut h = HighFunc::empty();
    let v0 = h.intern_var(
        "v0".to_owned(),
        TypeHint::Unsigned { size: 1 },
        VarOrigin::Param { index: 0 },
    );
    let v1 = h.intern_var("v1".to_owned(), TypeHint::Unsigned { size: 1 }, VarOrigin::Scratch);
    let v2 = h.intern_var("v2".to_owned(), TypeHint::Unsigned { size: 1 }, VarOrigin::Scratch);
    let e0 = h.intern(ExprKind::Var(v0));
    let e1 = h.intern(ExprKind::Var(v1));
    let e2 = h.intern(ExprKind::Var(v2));
    let mut st = Structured::empty();
    let then = st.intern(Region::Return { val: Some(e1) });
    let els = st.intern(Region::Return { val: Some(e2) });
    let root = st.intern(Region::If { cond: e0, then, els: Some(els) });
    st.root = Some(root);
    (h, st, gold_sig())
}

fn span_text(text: &str, span: &Span) -> String {
    let line = text.lines().nth((span.line as usize).saturating_sub(1)).unwrap_or("");
    let start = (span.col_start as usize).saturating_sub(1);
    let end = (span.col_end as usize).saturating_sub(1).min(line.len());
    if start >= line.len() || start >= end { String::new() } else { line[start..end].to_owned() }
}

fn spans_containing<'a>(d: &'a Decompiled, needle: &str) -> Vec<&'a Span> {
    d.spans.iter().filter(|s| span_text(&d.text, s).contains(needle)).collect()
}

#[test]
fn an_if_emits_the_spec_gold_c() {
    let (h, st, sig) = a_if();
    let d = emit_c(&h, &st, &sig, 0x1_4000_1000, 64, None);
    assert_eq!(d.text, GOLD);
    assert!(!d.text.contains("then:"), "{}", d.text);
    let braces = d.text.matches('{').count();
    assert_eq!(braces, 3, "{}", d.text);
    assert!(d.text.contains("if (a0) {"), "{}", d.text);
}

#[test]
fn an_if_has_spans_for_if_and_returns() {
    let (h, st, sig) = a_if();
    let d = emit_c(&h, &st, &sig, 0x1_4000_1000, 64, None);
    let ifs = spans_containing(&d, "if");
    assert_eq!(ifs.len(), 1, "{:?}", d.spans);
    assert!(ifs[0].line >= 1, "{:?}", ifs[0]);
    let returns = spans_containing(&d, "return");
    assert_eq!(returns.len(), 2, "{:?}", d.spans);
    assert!(returns.iter().all(|s| s.line >= 1), "{returns:?}");
}

fn a_param() -> (HighFunc, ExprId, Signature) {
    let mut h = HighFunc::empty();
    let v0 = h.intern_var(
        "v0".to_owned(),
        TypeHint::Unsigned { size: 1 },
        VarOrigin::Param { index: 0 },
    );
    let e0 = h.intern(ExprKind::Var(v0));
    (h, e0, gold_sig())
}

#[test]
fn a_while_emits_while() {
    let (mut h, e0, sig) = a_param();
    let v1 = h.intern_var("v1".to_owned(), TypeHint::Unsigned { size: 1 }, VarOrigin::Scratch);
    let e1 = h.intern(ExprKind::Var(v1));
    let mut st = Structured::empty();
    let body = st.intern(Region::Return { val: Some(e1) });
    st.root = Some(st.intern(Region::While { cond: e0, body }));
    let d = emit_c(&h, &st, &sig, 0x1_4000_1000, 64, None);
    assert!(d.text.contains("while (a0) {"), "{}", d.text);
    assert!(d.text.contains("return v1;"), "{}", d.text);
    assert!(!d.text.contains("then:"), "{}", d.text);
}

#[test]
fn a_do_while_emits_do() {
    let (mut h, e0, sig) = a_param();
    let v1 = h.intern_var("v1".to_owned(), TypeHint::Unsigned { size: 1 }, VarOrigin::Scratch);
    let e1 = h.intern(ExprKind::Var(v1));
    let mut st = Structured::empty();
    let body = st.intern(Region::Return { val: Some(e1) });
    st.root = Some(st.intern(Region::DoWhile { cond: e0, body }));
    let d = emit_c(&h, &st, &sig, 0x1_4000_1000, 64, None);
    assert!(d.text.contains("do {"), "{}", d.text);
    assert!(d.text.contains("} while (a0);"), "{}", d.text);
    assert!(d.text.contains("return v1;"), "{}", d.text);
}

#[test]
fn a_switch_fall_has_no_break() {
    let (mut h, e0, sig) = a_param();
    let v1 = h.intern_var("v1".to_owned(), TypeHint::Unsigned { size: 1 }, VarOrigin::Scratch);
    let e1 = h.intern(ExprKind::Var(v1));
    let mut st = Structured::empty();
    let body = st.intern(Region::Return { val: Some(e1) });
    let root = st.intern(Region::Switch {
        val: e0,
        cases: vec![(SwitchArm::Dense(0), body), (SwitchArm::Dense(1), body)],
        default: None,
        dispatch: None,
    });
    st.root = Some(root);
    let d = emit_c(&h, &st, &sig, 0x1_4000_1000, 64, None);
    assert!(d.text.contains("switch (a0) {"), "{}", d.text);
    assert!(d.text.contains("case 0:"), "{}", d.text);
    assert!(d.text.contains("case 1:"), "{}", d.text);
    assert!(d.text.contains("return v1;"), "{}", d.text);
    assert!(!d.text.contains("break"), "{}", d.text);
}

/// A label right before `}` is an error in C11 (lua `luaV_concat`).
#[test]
fn an_empty_last_switch_arm_is_a_statement() {
    let (h, e0, sig) = a_param();
    let mut st = Structured::empty();
    let leave = st.intern(Region::Return { val: None });
    let nothing = st.intern(Region::Seq(Vec::new()));
    st.root = Some(st.intern(Region::Switch {
        val: e0,
        cases: vec![(SwitchArm::Dense(0), leave)],
        default: Some(nothing),
        dispatch: None,
    }));
    let text = emit_c(&h, &st, &sig, 0x1_4000_1000, 64, None).text;
    assert!(text.contains("default:\n            break;\n    }"), "{text}");
}

#[test]
fn a_goto_emits_goto_and_label() {
    let (mut h, _, sig) = a_param();
    let v1 = h.intern_var("v1".to_owned(), TypeHint::Unsigned { size: 1 }, VarOrigin::Scratch);
    let e1 = h.intern(ExprKind::Var(v1));
    let mut st = Structured::empty();
    let target = st.intern(Region::Return { val: Some(e1) });
    let label = Label(0);
    st.labels.insert(label, target);
    let g = st.intern(Region::Goto(label));
    st.root = Some(st.intern(Region::Seq(vec![g, target])));
    let d = emit_c(&h, &st, &sig, 0x1_4000_1000, 64, None);
    assert!(d.text.contains("goto L_0;"), "{}", d.text);
    assert!(d.text.contains("L_0:"), "{}", d.text);
    assert!(d.text.contains("return v1;"), "{}", d.text);
}

#[test]
fn an_opaque_emits_prototype_and_call() {
    let mut h = HighFunc::empty();
    let mut cfg = CfgBuilder::new(0x1_4000_1000);
    let id = cfg.add_block(0x1_4000_1000, 0x1_4000_1004);
    h.entry = Some(id);
    h.blocks.push(HighBlock {
        id,
        start: 0x1_4000_1000,
        end: 0x1_4000_1004,
        succs: Vec::new(),
        preds: Vec::new(),
        stmts: Vec::new(),
    });
    let mut st = Structured::empty();
    st.root =
        Some(st.intern(Region::Opaque {
            blocks: vec![id],
            reason: DiagnosticKind::IndirectUnresolved,
        }));
    let mut sig = Signature::bottom(&Abi::for_bits(64));
    sig.confidence = Confidence::Confirmed;
    let d = emit_c(&h, &st, &sig, 0x1_4000_1000, 64, None);
    assert!(d.text.contains("void __opaque_0x140001000(void);"), "{}", d.text);
    assert!(d.text.contains("__opaque_0x140001000();"), "{}", d.text);
}

#[test]
fn a_uint8_add_emits_size_casts() {
    let (mut h, e0, sig) = a_param();
    let one = h.intern(ExprKind::Const { value: 1, size: 1 });
    let add = h.intern(ExprKind::Op {
        code: OpCode::IntAdd,
        args: [e0, one].into_iter().collect(),
        size: 1,
    });
    let mut st = Structured::empty();
    st.root = Some(st.intern(Region::Return { val: Some(add) }));
    let d = emit_c(&h, &st, &sig, 0x1_4000_1000, 64, None);
    assert!(d.text.contains("(uint8_t)((uint32_t)a0 + 1)"), "{}", d.text);
    assert!(!d.text.contains("uint8_t a0 + 1"), "{}", d.text);
}

#[test]
fn a_signed_less_equal_casts_operands_signed() {
    let (mut h, e0, sig) = a_param();
    let zero = h.intern(ExprKind::Const { value: 0, size: 1 });
    let cmp = h.intern(ExprKind::Op {
        code: OpCode::IntSLessEqual,
        args: [zero, e0].into_iter().collect(),
        size: 1,
    });
    let mut st = Structured::empty();
    let then = st.intern(Region::Return { val: Some(e0) });
    st.root = Some(st.intern(Region::If { cond: cmp, then, els: None }));
    let d = emit_c(&h, &st, &sig, 0x1_4000_1000, 64, None);
    assert!(d.text.contains("if ((int8_t)0 <= (int8_t)a0)"), "{}", d.text);
}

#[test]
fn sp_liveout_used_in_expr_is_declared() {
    let abi = Abi::for_bits(64);
    let mut h = HighFunc::empty();
    let v0 = h.intern_var(
        "v0".to_owned(),
        TypeHint::Unsigned { size: 8 },
        VarOrigin::Param { index: 0 },
    );
    let vsp = h.intern_var(
        "v50".to_owned(),
        TypeHint::Unsigned { size: 8 },
        VarOrigin::LiveOut { slot: abi.sp.offset },
    );
    let e0 = h.intern(ExprKind::Var(v0));
    let esp = h.intern(ExprKind::Var(vsp));
    let eq = h.intern(ExprKind::Op {
        code: OpCode::IntEqual,
        args: [e0, esp].into_iter().collect(),
        size: 1,
    });
    let mut st = Structured::empty();
    let then = st.intern(Region::Return { val: Some(e0) });
    st.root = Some(st.intern(Region::If { cond: eq, then, els: None }));
    let mut sig = Signature::bottom(&abi);
    sig.params.push(Param {
        index: 0,
        loc: ParamLoc::Stack { offset: 8 },
        kind: ValueKind::Int,
        size: 8,
        confidence: Confidence::Confirmed,
    });
    let d = emit_c(&h, &st, &sig, 0x1_4000_1000, 64, None);
    // Объявлена (иначе cl C2065), но не `= 0`: нуль маскировал чтение
    // неопределённого значения (DQ-1).
    assert!(d.text.contains("uint64_t v50;"), "{}", d.text);
    assert!(!d.text.contains("= 0;"), "{}", d.text);
}

#[test]
fn a_piece_emits_shift_or_of_halves() {
    let (mut h, e0, mut sig) = a_param();
    // Piece's result width is the sum of its two input widths. The shared
    // parameter fixture is one byte, so extend it to the high four-byte half.
    let high_half =
        h.intern(ExprKind::Op { code: OpCode::IntZExt, args: [e0].into_iter().collect(), size: 4 });
    sig.ret.as_mut().unwrap().size = 8;
    let one = h.intern(ExprKind::Const { value: 1, size: 4 });
    let piece = h.intern(ExprKind::Op {
        code: OpCode::Piece,
        args: [high_half, one].into_iter().collect(),
        size: 8,
    });
    let mut st = Structured::empty();
    st.root = Some(st.intern(Region::Return { val: Some(piece) }));
    let d = emit_c(&h, &st, &sig, 0x1_4000_1000, 64, None);
    assert!(d.diagnostics.is_empty(), "{d:?}");
    assert!(d.text.contains("(uint64_t)("), "{}", d.text);
    assert!(d.text.contains("1"), "{}", d.text);
    assert!(d.text.contains("<< 32"), "{}", d.text);
}

const GOLD_POINT: &str = "\
struct point {
    int32_t x;
    int32_t y;
};
";

fn corpus_pdb(name: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("corpus")
        .join("build")
        .join(name);
    std::fs::read(&path)
        .unwrap_or_else(|e| panic!("{}: {e} — run `cargo xtask corpus`", path.display()))
}

fn point_params_sig() -> Signature {
    let mut sig = Signature::bottom(&Abi::for_bits(64));
    for index in 0..2 {
        sig.params.push(Param {
            index,
            loc: ParamLoc::Stack { offset: 8 + index as i64 * 8 },
            kind: ValueKind::Int,
            size: 8,
            confidence: Confidence::Confirmed,
        });
    }
    sig.ret = Some(Return { kind: ValueKind::Int, size: 4, confidence: Confidence::Confirmed });
    sig.confidence = Confidence::Confirmed;
    sig
}

/// `a0->x` at 0, `a1->y` at 4 — золотой фрагмент спека §4.
fn a_point_x_minus_y() -> (HighFunc, Structured, Signature) {
    let mut h = HighFunc::empty();
    let v0 =
        h.intern_var("v0".to_owned(), TypeHint::Pointer { size: 8 }, VarOrigin::Param { index: 0 });
    let v1 =
        h.intern_var("v1".to_owned(), TypeHint::Pointer { size: 8 }, VarOrigin::Param { index: 1 });
    let e0 = h.intern(ExprKind::Var(v0));
    let e1 = h.intern(ExprKind::Var(v1));
    let four = h.intern(ExprKind::Const { value: 4, size: 8 });
    let a1y = h.intern(ExprKind::Op {
        code: OpCode::IntAdd,
        args: [e1, four].into_iter().collect(),
        size: 8,
    });
    let lx = h.intern(ExprKind::Load { addr: e0, size: 4, class: AliasClass::Unknown });
    let ly = h.intern(ExprKind::Load { addr: a1y, size: 4, class: AliasClass::Unknown });
    let sub = h.intern(ExprKind::Op {
        code: OpCode::IntSub,
        args: [lx, ly].into_iter().collect(),
        size: 4,
    });
    let mut st = Structured::empty();
    st.root = Some(st.intern(Region::Return { val: Some(sub) }));
    (h, st, point_params_sig())
}

fn intern_inferred(store: &mut TypeStore, name: &str, fields: &[(u32, &str, u16)]) {
    let mut layout = Vec::new();
    let mut end = 0u32;
    for &(offset, fname, size) in fields {
        let ty = store.intern(Type::Int { signed: true, size });
        layout.push(Field { name: fname.to_owned(), offset, ty });
        end = end.max(offset.saturating_add(u32::from(size)));
    }
    store.intern(Type::Struct { name: name.to_owned(), size: end, fields: layout });
}

/// The PDB prototype whose parameters point to exactly these aggregates
/// (`manhattan(const struct point *, const struct point *)`).
fn prototype_of(store: &TypeStore, pointees: &[&str]) -> Prototype {
    let matches = |proto: &Prototype| {
        proto.params.len() == pointees.len()
            && proto.params.iter().zip(pointees).all(|(&id, name)| match store.get(id) {
                Type::Ptr { pointee, .. } => {
                    store.get(*pointee).aggregate().is_some_and(|a| a.name == *name)
                }
                _ => false,
            })
    };
    let found: Vec<_> = store.prototypes().filter(|(_, p)| matches(p)).collect();
    assert_eq!(found.len(), 1, "{pointees:?}: {found:?}");
    found[0].1.clone()
}

#[test]
fn point_from_structs_pdb_prints_struct_and_field_access() {
    let store = TypeStore::from_pdb(&corpus_pdb("structs-x64-Od.pdb")).unwrap();
    let (h, st, sig) = a_point_x_minus_y();
    let proto = prototype_of(&store, &["point", "point"]);
    let sliced = types_for_func(&h, &store, Some(&proto));
    let d = emit_c(&h, &st, &sig, 0x1_4000_1000, 64, Some(&sliced));
    assert!(d.text.contains(GOLD_POINT), "{}", d.text);
    assert!(d.text.contains("struct point *"), "{}", d.text);
    assert!(d.text.contains("a0->x"), "{}", d.text);
    assert!(d.text.contains("a1->y"), "{}", d.text);
    assert!(!d.text.contains("*(int32_t *)((uint8_t *)a0 + 0)"), "{}", d.text);
    assert!(!d.text.contains("*(uint32_t *)((uint8_t *)a0 + 0)"), "{}", d.text);
}

#[test]
fn without_pdb_inferred_f0_still_prints_and_is_c() {
    let (h, st, sig) = a_point_x_minus_y();
    let store = infer(&h);
    let d = emit_c(&h, &st, &sig, 0x1_4000_1000, 64, Some(&store));
    assert!(d.text.contains("struct T_0"), "{}", d.text);
    assert!(d.text.contains("a0->f0"), "{}", d.text);
    assert!(d.text.contains("a1->f4"), "{}", d.text);
    assert!(d.text.contains("#include <stdint.h>"), "{}", d.text);
    assert!(d.text.contains("sub_140001000"), "{}", d.text);
}

#[test]
fn pdb_struct_wins_over_inferred_t_n_on_conflict() {
    let mut store = TypeStore::from_pdb(&corpus_pdb("structs-x64-Od.pdb")).unwrap();
    intern_inferred(&mut store, "T_0", &[(0, "f0", 4)]);
    intern_inferred(&mut store, "T_1", &[(4, "f4", 4)]);
    let (h, st, sig) = a_point_x_minus_y();
    let proto = prototype_of(&store, &["point", "point"]);
    let sliced = types_for_func(&h, &store, Some(&proto));
    let d = emit_c(&h, &st, &sig, 0x1_4000_1000, 64, Some(&sliced));
    assert!(d.text.contains(GOLD_POINT), "{}", d.text);
    assert!(d.text.contains("a0->x"), "{}", d.text);
    assert!(d.text.contains("a1->y"), "{}", d.text);
    assert!(!d.text.contains("a0->f0"), "{}", d.text);
    assert!(!d.text.contains("a1->f4"), "{}", d.text);
    assert!(!d.text.contains("struct T_0"), "{}", d.text);
}

fn one_ptr_param_sig() -> Signature {
    let mut sig = Signature::bottom(&Abi::for_bits(64));
    sig.params.push(Param {
        index: 0,
        loc: ParamLoc::Stack { offset: 8 },
        kind: ValueKind::Int,
        size: 8,
        confidence: Confidence::Confirmed,
    });
    sig.ret = Some(Return { kind: ValueKind::Int, size: 4, confidence: Confidence::Confirmed });
    sig.confidence = Confidence::Confirmed;
    sig
}

/// `a0->value` at 0, `a0->next` at 8 — цикл `node → Ptr(node)`.
fn a_node_value_and_next() -> (HighFunc, Structured, Signature) {
    let mut h = HighFunc::empty();
    let v0 =
        h.intern_var("v0".to_owned(), TypeHint::Pointer { size: 8 }, VarOrigin::Param { index: 0 });
    let e0 = h.intern(ExprKind::Var(v0));
    let eight = h.intern(ExprKind::Const { value: 8, size: 8 });
    let next_addr = h.intern(ExprKind::Op {
        code: OpCode::IntAdd,
        args: [e0, eight].into_iter().collect(),
        size: 8,
    });
    let value = h.intern(ExprKind::Load { addr: e0, size: 4, class: AliasClass::Unknown });
    let _next = h.intern(ExprKind::Load { addr: next_addr, size: 8, class: AliasClass::Unknown });
    let mut st = Structured::empty();
    st.root = Some(st.intern(Region::Return { val: Some(value) }));
    (h, st, one_ptr_param_sig())
}

#[test]
fn types_for_func_keeps_recursive_node_and_prints_fields() {
    let store = TypeStore::from_pdb(&corpus_pdb("structs-x64-Od.pdb")).unwrap();
    let (h, st, sig) = a_node_value_and_next();
    let proto = prototype_of(&store, &["node"]);
    let sliced = types_for_func(&h, &store, Some(&proto));
    let id = sliced.struct_named("node").expect("node dropped by slice_store");
    let Type::Struct { fields, size, .. } = sliced.get(id) else {
        panic!("{:?}", sliced.get(id));
    };
    assert_eq!(*size, 16, "{:?}", sliced.get(id));
    let next = fields.iter().find(|f| f.name == "next").expect("next");
    assert_eq!(sliced.get(next.ty), &Type::Ptr { pointee: id, size: 8 });
    let d = emit_c(&h, &st, &sig, 0x1_4000_1000, 64, Some(&sliced));
    assert!(d.text.contains("struct node"), "{}", d.text);
    assert!(d.text.contains("struct node *"), "{}", d.text);
    assert!(d.text.contains("a0->value"), "{}", d.text);
}

/// Константа печатается в своей ширине: `Const { value: u64::MAX, size: 1 }`
/// — это 255. Прежде печаталось сырое 18446744073709551615, и `a0 == …` у
/// `uint8_t` в C не выполнялось никогда (lua x86-Od `skipcomment`: `c == EOF`
/// при `uint32_t c`).
#[test]
fn a_constant_prints_in_its_width() {
    let (mut h, e0, sig) = a_param();
    let k = h.intern(ExprKind::Const { value: u64::MAX, size: 1 });
    let eq = h.intern(ExprKind::Op {
        code: OpCode::IntEqual,
        args: [e0, k].into_iter().collect(),
        size: 1,
    });
    let add = h.intern(ExprKind::Op {
        code: OpCode::IntAdd,
        args: [e0, k].into_iter().collect(),
        size: 1,
    });
    let mut st = Structured::empty();
    let then = st.intern(Region::Return { val: Some(add) });
    st.root = Some(st.intern(Region::If { cond: eq, then, els: None }));
    let d = emit_c(&h, &st, &sig, 0x1_4000_1000, 64, None);
    assert!(d.text.contains("if (a0 == 255)"), "{}", d.text);
    assert!(d.text.contains("(uint8_t)((uint32_t)a0 + 255)"), "{}", d.text);
    assert!(!d.text.contains("18446744073709551615"), "{}", d.text);
}
