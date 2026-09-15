//! `emit_c` (B4): золотой `if` и спаны по значению, собранному руками.
//!
//! Печать проверяется здесь, а не на образе: дерево можно собрать таким,
//! чтобы в нём встретился золотой `If` спека, и тест не зависит от корпуса.
//! Это компилируемый C, не слова дерева `then:` из B3.

use vect_decomp::high::{ExprKind, HighFunc, TypeHint, VarOrigin};
use vect_decomp::{
    Abi, Confidence, Decompiled, Param, ParamLoc, Region, Return, Signature, Span, Structured,
    ValueKind, emit_c,
};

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
    let d = emit_c(&h, &st, &sig, 0x1_4000_1000, 64);
    assert_eq!(d.text, GOLD);
    assert!(!d.text.contains("then:"), "{}", d.text);
    let braces = d.text.matches('{').count();
    assert_eq!(braces, 3, "{}", d.text);
    assert!(d.text.contains("if (a0) {"), "{}", d.text);
}

#[test]
fn an_if_has_spans_for_if_and_returns() {
    let (h, st, sig) = a_if();
    let d = emit_c(&h, &st, &sig, 0x1_4000_1000, 64);
    let ifs = spans_containing(&d, "if");
    assert_eq!(ifs.len(), 1, "{:?}", d.spans);
    assert!(ifs[0].line >= 1, "{:?}", ifs[0]);
    let returns = spans_containing(&d, "return");
    assert_eq!(returns.len(), 2, "{:?}", d.spans);
    assert!(returns.iter().all(|s| s.line >= 1), "{returns:?}");
}
