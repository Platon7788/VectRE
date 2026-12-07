//! A declaration changes the fixed prefix, not the proof of written words.
mod common;

use common::{ORIGIN32, budget, build};
use iced_x86::code_asm::{dword_ptr, eax, esp};
use vect_decomp::high::{
    CallTarget, CalleeDeclarations, ExprKind, HighFunc, Stmt, build_high_with_prototypes,
};
use vect_decomp::{
    Abi, Confidence, Convention, DiagnosticKind, Param, ParamLoc, Partial, Signature, ValueKind,
    analyze_frame,
};
use vect_ir::SsaFunc;

const CALLEE: u64 = ORIGIN32 + 0x1000;

fn lifted(ssa: &SsaFunc, variadic: bool) -> Partial<HighFunc> {
    let abi = Abi::for_bits(32);
    let frame = analyze_frame(ssa, &abi, budget());
    assert!(frame.done, "{:?}", frame.diagnostics);
    let mut callee = Signature::bottom(&abi);
    callee.convention = Convention::Cdecl;
    callee.convention_confidence = Confidence::Confirmed;
    callee.confidence = Confidence::Confirmed;
    // Machine reads suggest four words. Only the variadic prototype
    // marks words beyond the two-word fixed prefix as optional.
    for (index, offset) in [4, 8, 12, 16].into_iter().enumerate() {
        callee.params.push(Param {
            index,
            loc: ParamLoc::Stack { offset },
            size: 4,
            kind: ValueKind::Int,
            confidence: Confidence::Confirmed,
        });
    }
    let declarations = [(CALLEE, callee)];
    let prefixes = [(CALLEE, 2)];
    build_high_with_prototypes(
        ssa,
        &frame.value,
        &abi,
        &Signature::bottom(&abi),
        CalleeDeclarations { direct: &declarations, imports: &[] },
        if variadic { &prefixes } else { &[] },
        budget(),
    )
}

fn call(high: &HighFunc) -> (u64, Vec<&ExprKind>) {
    let (at, args) = high
        .blocks
        .iter()
        .flat_map(|b| &b.stmts)
        .find_map(|s| match s {
            Stmt::Call { target: CallTarget::Direct(CALLEE), addr, args, .. } => {
                Some((*addr, args))
            }
            _ => None,
        })
        .expect("typed cdecl call");
    (at, args.iter().map(|&a| high.expr(a)).collect())
}

fn undefined_at(high: &Partial<HighFunc>, at: u64) -> bool {
    high.diagnostics.iter().any(|d| d.addr == at && d.kind == DiagnosticKind::UndefinedRead)
}

#[test]
fn an_absent_fixed_parameter_is_not_optional() {
    let ssa = build(32, |a| {
        a.push(11)?;
        a.call(CALLEE)?;
        a.add(esp, 4)?;
        a.xor(eax, eax)?;
        a.ret()
    });
    for (variadic, count) in [(true, 2), (false, 4)] {
        let high = lifted(&ssa, variadic);
        let (at, args) = call(&high.value);
        assert_eq!(args.len(), count);
        assert!(matches!(args[0], ExprKind::Const { value: 11, .. }));
        assert!(args[1..].iter().all(|arg| matches!(arg, ExprKind::Var(_))));
        assert!(undefined_at(&high, at), "missing arguments for variadic={variadic}");
    }
}

#[test]
fn an_optional_hole_is_not_filled_with_zero_or_shifted_left() {
    let ssa = build(32, |a| {
        a.sub(esp, 16)?;
        a.mov(dword_ptr(esp), 11)?;
        a.mov(dword_ptr(esp + 4), 22)?;
        a.mov(dword_ptr(esp + 12), 44)?;
        a.call(CALLEE)?;
        a.add(esp, 16)?;
        a.xor(eax, eax)?;
        a.ret()
    });
    let high = lifted(&ssa, true);
    let (at, args) = call(&high.value);
    let [first, second, hole] = args.as_slice() else {
        panic!("keep the fixed words and report ambiguous trailing layout: {args:?}");
    };
    assert!(matches!(first, ExprKind::Const { value: 11, .. }));
    assert!(matches!(second, ExprKind::Const { value: 22, .. }));
    assert!(matches!(hole, ExprKind::Var(_)));
    assert!(undefined_at(&high, at), "{:?}", high.diagnostics);
}

/// F2: `foo(printf("%d", a), b)` at /O2 — `push b` for the next call stands
/// above this call's words, and `add esp, 8` right after this call frees
/// only its own two. A word at or beyond the cleanup is no optional argument.
#[test]
fn a_word_beyond_the_cleanup_belongs_to_the_next_call() {
    const OTHER: u64 = ORIGIN32 + 0x2000;
    let ssa = build(32, |a| {
        a.push(33)?;
        a.push(22)?;
        a.push(11)?;
        a.call(CALLEE)?;
        a.add(esp, 8)?;
        a.push(eax)?;
        a.call(OTHER)?;
        a.add(esp, 8)?;
        a.xor(eax, eax)?;
        a.ret()
    });
    let high = lifted(&ssa, true);
    let (_, args) = call(&high.value);
    let [first, second] = args.as_slice() else {
        panic!("the next call's word was taken as an optional argument: {args:?}");
    };
    assert!(matches!(first, ExprKind::Const { value: 11, .. }));
    assert!(matches!(second, ExprKind::Const { value: 22, .. }));
}
