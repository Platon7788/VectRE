//! Prototypes of the called functions: one fits every call of the text, in
//! C11 and in C23 (where `T f();` takes no arguments).
use vect_decomp::high::{CallTarget, ExprKind, HighBlock, HighFunc, Stmt, TypeHint, VarOrigin};
use vect_decomp::{Abi, Region, Signature, Structured, emit_c};
use vect_ir::CfgBuilder;

const ENTRY: u64 = 0x1000;
const CALLEE: u64 = 0x2000;

/// C of a function that calls [`CALLEE`] once with each number of arguments.
fn calls(counts: &[usize]) -> String {
    let mut high = HighFunc::empty();
    let var = high.intern_var("v".into(), TypeHint::Unsigned { size: 8 }, VarOrigin::Scratch);
    let var = high.intern(ExprKind::Var(var));
    let id = CfgBuilder::new(ENTRY).add_block(ENTRY, ENTRY + 0x100);
    let call = |(i, &count): (usize, &usize)| Stmt::Call {
        target: CallTarget::Direct(CALLEE),
        args: vec![var; count],
        ret: None,
        addr: ENTRY + i as u64,
    };
    let stmts = counts.iter().enumerate().map(call).collect();
    let end = ENTRY + 0x100;
    high.blocks.push(HighBlock { id, start: ENTRY, end, stmts, succs: vec![], preds: vec![] });
    high.entry = Some(id);
    let mut st = Structured::empty();
    let body = st.intern(Region::Leaf(id));
    st.root = Some(body);
    emit_c(&high, &st, &Signature::bottom(&Abi::for_bits(64)), ENTRY, 64, None).text
}

#[test]
fn a_callee_is_declared_with_what_its_calls_pass() {
    let text = calls(&[2, 2]);
    assert!(text.contains("\nvoid sub_2000(uint64_t, uint64_t);\n"), "{text}");
    assert_eq!(text.matches("    sub_2000(v, v);").count(), 2, "{text}");
    assert!(calls(&[0]).contains("\nvoid sub_2000(void);\n"));
}

#[test]
fn calls_of_different_lengths_make_the_callee_variadic() {
    let text = calls(&[2, 3]);
    assert!(text.contains("\nvoid sub_2000(uint64_t, uint64_t, ...);\n"), "{text}");
    assert!(text.contains("    sub_2000(v, v, v);"), "{text}");
}

#[test]
fn a_call_no_prototype_covers_goes_through_a_pointer() {
    let text = calls(&[0, 1]);
    assert!(text.contains("\nvoid sub_2000(uint64_t);\n"), "{text}");
    assert!(text.contains("    ((void (*)(void))sub_2000)();"), "{text}");
}

/// x86, C1: a call whose machine passing C cannot write (an argument in
/// `eax`) goes through the `__vect_call_` function only when the callee's
/// declaration is that machine shape. Here another call fixes the
/// declaration as an ordinary one: no wrapper is declared, so the call
/// cannot be printed through one — the function is marked, not given an
/// undeclared name.
#[test]
fn a_machine_call_against_an_ordinary_declaration_is_refused() {
    use vect_decomp::high::{CallResult, CallType, Passing};
    let mut high = HighFunc::empty();
    let var = high.intern_var("v".into(), TypeHint::Unsigned { size: 4 }, VarOrigin::Scratch);
    let var = high.intern(ExprKind::Var(var));
    let id = CfgBuilder::new(ENTRY).add_block(ENTRY, ENTRY + 0x100);
    let call = |addr: u64| Stmt::Call {
        target: CallTarget::Direct(CALLEE),
        args: vec![var],
        ret: None,
        addr,
    };
    let stmts = vec![call(ENTRY), call(ENTRY + 1)];
    let end = ENTRY + 0x100;
    high.blocks.push(HighBlock { id, start: ENTRY, end, stmts, succs: vec![], preds: vec![] });
    high.entry = Some(id);
    let plain = Passing { purge: 4, ..Passing::default() };
    let in_eax = Passing { eax: true, ..Passing::default() };
    high.call_types = vec![
        CallType { addr: ENTRY, ret: CallResult::Void, doubles: 0, passing: plain },
        CallType { addr: ENTRY + 1, ret: CallResult::Void, doubles: 0, passing: in_eax },
    ];
    let mut st = Structured::empty();
    let body = st.intern(Region::Leaf(id));
    st.root = Some(body);
    let c = emit_c(&high, &st, &Signature::bottom(&Abi::for_bits(32)), ENTRY, 32, None);
    let wrapper_used = c.text.contains("__vect_call_sub_2000");
    let wrapper_declared = c.text.contains("__vect_call_sub_2000(uint32_t");
    assert!(!wrapper_used || wrapper_declared, "{}", c.text);
    assert!(
        c.diagnostics.iter().any(|d| d.message.contains("disagree")),
        "{}\n{:?}",
        c.text,
        c.diagnostics
    );
}
