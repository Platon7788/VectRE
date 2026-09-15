//! Формат `structure` — по значению, собранному руками.
//!
//! Печать проверяется здесь, а не на образе: значение можно собрать таким,
//! чтобы в нём встретился золотой `If` спека, и тест не зависит от корпуса.
//! Что CLI и MCP печатают эти же байты на настоящем образе, проверяет
//! `mirror_test` в `vect-mcp`. Слова `if`/`while`/`switch` — узлы дерева,
//! не компилируемый C.

use vect_decomp::high::{ExprKind, HighFunc, TypeHint, VarOrigin};
use vect_decomp::{Diagnostic, DiagnosticKind, Partial, Region, Structured};

fn a_if() -> (HighFunc, Structured) {
    let mut h = HighFunc::empty();
    let v0 = h.intern_var("v0".to_owned(), TypeHint::Unsigned { size: 8 }, VarOrigin::Scratch);
    let v1 = h.intern_var("v1".to_owned(), TypeHint::Unsigned { size: 8 }, VarOrigin::Scratch);
    let v2 = h.intern_var("v2".to_owned(), TypeHint::Unsigned { size: 8 }, VarOrigin::Scratch);
    let e0 = h.intern(ExprKind::Var(v0));
    let e1 = h.intern(ExprKind::Var(v1));
    let e2 = h.intern(ExprKind::Var(v2));
    let mut st = Structured::empty();
    let then = st.intern(Region::Return { val: Some(e1) });
    let els = st.intern(Region::Return { val: Some(e2) });
    let root = st.intern(Region::If { cond: e0, then, els: Some(els) });
    st.root = Some(root);
    (h, st)
}

#[test]
fn an_if_prints_the_spec_gold_tree_not_c() {
    let (h, st) = a_if();
    let text = vect_print::structure("a.exe", 64, 0x1_4000_1000, &Partial::complete(st), &h);
    assert_eq!(
        text,
        "a.exe: 64-bit, structure of 0x140001000 (complete)\n\
         \x20 if v0\n\
         \x20   then: return v1\n\
         \x20   else: return v2\n\
         \x20 diagnostics: none\n"
    );
    assert!(!text.contains('{'), "{text}");
    assert!(!text.contains('}'), "{text}");
    assert!(!text.contains("int "), "{text}");
}

#[test]
fn a_refusal_is_partial_and_names_the_reason() {
    let s = Partial::partial(
        Structured::empty(),
        Diagnostic {
            kind: DiagnosticKind::Refusal,
            addr: 0x1_4000_1000,
            message: "функция поднята не целиком".to_owned(),
        },
    );
    let text = vect_print::structure("a.exe", 64, 0x1_4000_1000, &s, &HighFunc::empty());
    assert!(text.starts_with("a.exe: 64-bit, structure of 0x140001000 (partial)\n"), "{text}");
    assert!(text.contains("  diagnostics: 1\n"), "{text}");
    assert!(text.contains("    Refusal @0x140001000: функция поднята не целиком\n"), "{text}");
    assert!(!text.contains("  if "), "{text}");
}
