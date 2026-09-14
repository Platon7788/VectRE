//! Формат `high` — по значению, собранному руками.
//!
//! Печать проверяется здесь, а не на образе: значение можно собрать таким,
//! чтобы в нём встретился каждый случай (присваивание с деревом, возврат,
//! запись, вызов, переход, отказ), и тест не зависит от корпуса. Что CLI
//! и MCP печатают эти же байты на настоящем образе, проверяет `mirror_test`
//! в `vect-mcp`.

use vect_decomp::high::{CallTarget, ExprKind, HighBlock, HighFunc, Stmt, TypeHint, VarOrigin};
use vect_decomp::{Diagnostic, DiagnosticKind, Partial};
use vect_ir::{CfgBuilder, OpCode};

fn a_high() -> HighFunc {
    let mut h = HighFunc::empty();
    let a0 = h.intern_var(
        "a0".to_owned(),
        TypeHint::Unsigned { size: 8 },
        VarOrigin::Param { index: 0 },
    );
    let v0 = h.intern_var(
        "v0".to_owned(),
        TypeHint::Unsigned { size: 8 },
        VarOrigin::LiveOut { slot: 0 },
    );
    let e_a0 = h.intern(ExprKind::Var(a0));
    let e_one = h.intern(ExprKind::Const { value: 1, size: 8 });
    let e_add = h.intern(ExprKind::Op {
        code: OpCode::IntAdd,
        args: [e_a0, e_one].into_iter().collect(),
        size: 8,
    });
    let e_v0 = h.intern(ExprKind::Var(v0));
    let mut cfg = CfgBuilder::new(0x1_4000_1000);
    let id = cfg.add_block(0x1_4000_1000, 0x1_4000_100a);
    h.entry = Some(id);
    h.blocks.push(HighBlock {
        id,
        start: 0x1_4000_1000,
        end: 0x1_4000_100a,
        succs: Vec::new(),
        preds: Vec::new(),
        stmts: vec![
            Stmt::Assign { dst: v0, src: e_add, addr: 0x1_4000_1000 },
            Stmt::Return { val: Some(e_v0), addr: 0x1_4000_1006 },
        ],
    });
    h
}

#[test]
fn a_high_prints_vars_then_the_add_tree_and_the_return() {
    let text = vect_print::high("a.exe", 64, 0x1_4000_1000, &Partial::complete(a_high()));
    assert_eq!(
        text,
        "a.exe: 64-bit, high of 0x140001000 (complete)\n\
         \x20 vars: 2\n\
         \x20   a0 param 0 uint:8\n\
         \x20   v0 live rax uint:8\n\
         \x20 0x140001000:\n\
         \x20   v0 = a0 + 1:8\n\
         \x20   return v0\n\
         \x20 diagnostics: none\n"
    );
}

#[test]
fn a_refusal_is_partial_and_names_the_reason() {
    let s = Partial::partial(
        HighFunc::empty(),
        Diagnostic {
            kind: DiagnosticKind::Refusal,
            addr: 0x1_4000_1000,
            message: "функция поднята не целиком".to_owned(),
        },
    );
    let text = vect_print::high("a.exe", 64, 0x1_4000_1000, &s);
    assert!(text.starts_with("a.exe: 64-bit, high of 0x140001000 (partial)\n"), "{text}");
    assert!(text.contains("  vars: 0\n"), "{text}");
    assert!(text.contains("  diagnostics: 1\n"), "{text}");
    assert!(text.contains("    Refusal @0x140001000: функция поднята не целиком\n"), "{text}");
    assert!(!text.contains("  0x"), "{text}");
}

#[test]
fn store_call_and_cbranch_are_readable_and_not_c() {
    let mut h = HighFunc::empty();
    let a0 = h.intern_var(
        "a0".to_owned(),
        TypeHint::Unsigned { size: 8 },
        VarOrigin::Param { index: 0 },
    );
    let e_a0 = h.intern(ExprKind::Var(a0));
    let e_one = h.intern(ExprKind::Const { value: 1, size: 8 });
    let mut cfg = CfgBuilder::new(0x1_4000_1000);
    let b0 = cfg.add_block(0x1_4000_1000, 0x1_4000_1020);
    let b1 = cfg.add_block(0x1_4000_1020, 0x1_4000_1030);
    h.entry = Some(b0);
    h.blocks.push(HighBlock {
        id: b0,
        start: 0x1_4000_1000,
        end: 0x1_4000_1020,
        succs: vec![b1],
        preds: Vec::new(),
        stmts: vec![
            Stmt::Store {
                addr: e_a0,
                val: e_one,
                size: 8,
                class: vect_decomp::high::AliasClass::Unknown,
                addr_insn: 0x1_4000_1000,
            },
            Stmt::Call {
                target: CallTarget::Direct(0x1_4000_1100),
                args: vec![e_a0],
                ret: None,
                addr: 0x1_4000_1008,
            },
            Stmt::Branch {
                cond: Some(e_a0),
                taken: b1,
                fall: None,
                leave: None,
                addr: 0x1_4000_1010,
            },
        ],
    });
    h.blocks.push(HighBlock {
        id: b1,
        start: 0x1_4000_1020,
        end: 0x1_4000_1030,
        succs: Vec::new(),
        preds: vec![b0],
        stmts: vec![Stmt::Return { val: None, addr: 0x1_4000_1020 }],
    });
    let text = vect_print::high("a.exe", 64, 0x1_4000_1000, &Partial::complete(h));
    assert!(text.contains("    [a0] = 1:8\n"), "{text}");
    assert!(text.contains("    call 0x140001100(a0)\n"), "{text}");
    assert!(text.contains("    cbranch a0 0x140001020\n"), "{text}");
    assert!(text.contains("    return\n"), "{text}");
    assert!(!text.contains("if "), "{text}");
    assert!(!text.contains("while "), "{text}");
}
