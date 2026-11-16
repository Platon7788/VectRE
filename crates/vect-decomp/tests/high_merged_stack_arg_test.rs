//! x86: an outgoing stack argument pushed differently on two paths that join
//! before one `call` (`f(c ? 1 : 2)` as `push 1` / `push 2`) has no single
//! store reaching the call. High merges it as it merges a register argument:
//! a variable written at the end of each predecessor, so the call takes the
//! value of the path that ran — not `unresolved_arg`, not one path's value.
mod common;
use common::{ORIGIN32, budget, build};
use iced_x86::IcedError;
use iced_x86::code_asm::*;
use vect_analysis::oracle2::seed_machine;
use vect_decomp::high::{CallTarget, ExprKind, HighFunc, Stmt};
use vect_decomp::{
    Abi, Confidence, Convention, DiagnosticKind, Param, ParamLoc, Signature, ValueKind,
    analyze_frame, build_high, build_structure, emit_c, eval_high_traced, infer_signature,
    undefined_reads,
};
use vect_ir::{SsaFunc, Varnode};
use vect_vir_interp::states::states;

const F32: u64 = ORIGIN32 + 0x1000;
/// The lifter's register slot `g` (eight bytes each, `eax` first).
fn gpr(g: u64) -> Varnode {
    Varnode::reg(g * 8, 8)
}
const ECX: u64 = 1;
const ESI: u64 = 6;
const EDI: u64 = 7;

/// `void f(int)`, cdecl.
fn f_sig() -> Signature {
    let abi = Abi::for_bits(32);
    let mut s = Signature::bottom(&abi);
    s.params.push(Param {
        index: 0,
        loc: ParamLoc::Stack { offset: 4 },
        kind: ValueKind::Int,
        size: 4,
        confidence: Confidence::Confirmed,
    });
    s.convention = Convention::Cdecl;
    s.convention_confidence = Confidence::Confirmed;
    s.confidence = Confidence::Confirmed;
    s
}

/// `f(ecx == 0 ? <other> : <taken>); return 0;`, each argument pushed on its
/// branch.
fn caller(
    taken: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>,
    other_push: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>,
) -> SsaFunc {
    build(32, |a| {
        let (mut other, mut join) = (a.create_label(), a.create_label());
        a.test(ecx, ecx)?;
        a.je(other)?;
        taken(a)?;
        a.jmp(join)?;
        a.set_label(&mut other)?;
        other_push(a)?;
        a.set_label(&mut join)?;
        a.call(F32)?;
        a.add(esp, 4)?;
        a.xor(eax, eax)?;
        a.ret()
    })
}

fn high_of(ssa: &SsaFunc) -> (HighFunc, Signature) {
    let abi = Abi::for_bits(32);
    let frame = analyze_frame(ssa, &abi, budget()).value;
    let sig = infer_signature(ssa, &frame, &abi, &[], &[], budget()).value;
    let high = build_high(ssa, &frame, &abi, &sig, &[(F32, f_sig())], budget());
    assert!(high.done, "{:?}", high.diagnostics);
    assert!(
        !high.diagnostics.iter().any(|d| d.kind == DiagnosticKind::UndefinedRead),
        "{:?}\n{:#?}",
        high.diagnostics,
        high.value.blocks
    );
    (high.value, sig)
}

/// The argument is a variable written on both paths, and the C reads
/// nothing undefined.
fn check_merged(ssa: &SsaFunc, high: &HighFunc, sig: &Signature) {
    let arg = high
        .blocks
        .iter()
        .flat_map(|b| &b.stmts)
        .find_map(|s| match s {
            Stmt::Call { target: CallTarget::Direct(t), args, .. } if *t == F32 => {
                args.first().copied()
            }
            _ => None,
        })
        .expect("the call of f with its argument");
    let ExprKind::Var(v) = *high.expr(arg) else {
        panic!("the merged argument is no variable: {:#?}", high.blocks)
    };
    let writers = high
        .blocks
        .iter()
        .filter(|b| b.stmts.iter().any(|s| matches!(s, Stmt::Assign { dst, .. } if *dst == v)))
        .count();
    assert_eq!(writers, 2, "{v:?} is not written on both paths: {:#?}", high.blocks);
    let st = build_structure(high, Some(ssa), None, budget());
    let c = emit_c(high, &st.value, sig, ssa.entry_addr, 32, None);
    assert!(!c.text.contains("unresolved_arg"), "{}", c.text);
    assert!(undefined_reads(&c.text).unwrap().is_empty(), "{}", c.text);
}

/// High passes `f` what the path that ran pushed, on the corpus states.
fn check_values(ssa: &SsaFunc, high: &HighFunc, want: impl Fn(&dyn Fn(u64) -> u64) -> u64) {
    let mut compared = 0;
    for (i, st) in states().iter().take(16).enumerate() {
        let mut m = seed_machine(st, 32, None);
        let expected = want(&|g| m.read(&gpr(g)).unwrap() as u64 & 0xFFFF_FFFF);
        let (stop, trace) = eval_high_traced(&mut m, high, ssa.entry_addr, ssa.end, &|_| None);
        if stop.is_err() {
            continue;
        }
        compared += 1;
        let [(target, args)] = &trace.calls[..] else { panic!("state #{i}: {:?}", trace.calls) };
        assert_eq!(*target, F32, "state #{i}");
        assert_eq!(args.first().map(|a| *a as u64 & 0xFFFF_FFFF), Some(expected), "state #{i}");
    }
    assert!(compared > 0, "no state ran to the end");
}

#[test]
fn constants_pushed_on_two_paths_are_one_merged_argument() {
    let ssa = caller(|a| a.push(1), |a| a.push(2));
    let (high, sig) = high_of(&ssa);
    check_merged(&ssa, &high, &sig);
    check_values(&ssa, &high, |r| if r(ECX) == 0 { 2 } else { 1 });
}

#[test]
fn registers_pushed_on_two_paths_are_one_merged_argument() {
    let ssa = caller(|a| a.push(esi), |a| a.push(edi));
    let (high, sig) = high_of(&ssa);
    check_merged(&ssa, &high, &sig);
    check_values(&ssa, &high, |r| if r(ECX) == 0 { r(EDI) } else { r(ESI) });
}

#[test]
fn a_call_between_the_push_and_the_join_keeps_it_unresolved() {
    // `push 1; call g` on one path: g may overwrite its own argument slot
    // — the same slot — so that path provides no store, and High does not
    // invent one.
    let ssa = caller(
        |a| {
            a.push(1)?;
            a.call(F32 + 0x100)
        },
        |a| a.push(2),
    );
    let abi = Abi::for_bits(32);
    let frame = analyze_frame(&ssa, &abi, budget()).value;
    let sig = infer_signature(&ssa, &frame, &abi, &[], &[], budget()).value;
    let high = build_high(&ssa, &frame, &abi, &sig, &[(F32, f_sig())], budget()).value;
    let merged = high.vars.iter().any(|v| v.name.starts_with("merged_arg_"));
    assert!(!merged, "{:#?}", high.blocks);
}
