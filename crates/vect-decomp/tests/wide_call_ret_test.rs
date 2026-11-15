//! x86: a call returning an eight-byte integer (`long long`) leaves it in
//! EDX:EAX. High gives the call one eight-byte result and assigns each
//! register its half, so `edx` read after the call is defined in C and
//! evaluates as the machine left it.
mod common;
use common::{ORIGIN32, budget, build};
use iced_x86::code_asm::*;
use vect_analysis::oracle2::{self, seed_machine};
use vect_decomp::high::{HighFunc, Stmt, TypeHint};
use vect_decomp::{
    Abi, Confidence, Convention, DiagnosticKind, Return, Signature, ValueKind, analyze_frame,
    build_high, build_structure, emit_c, eval_high, infer_signature, undefined_reads,
};
use vect_ir::{OpCode, SsaFunc, Varnode};
use vect_vir_interp::states::states;

const F32: u64 = ORIGIN32 + 0x1000;
const OUT: u64 = 0x40_5000;

/// `f()`, cdecl, returning an integer of `size` bytes.
fn callee(abi: &Abi, size: u16) -> Signature {
    let mut s = Signature::bottom(abi);
    s.convention = Convention::Cdecl;
    s.convention_confidence = Confidence::Confirmed;
    s.ret = Some(Return { kind: ValueKind::Int, size, confidence: Confidence::Confirmed });
    s.confidence = Confidence::Confirmed;
    s
}

/// `long long r = f(); g = (int)(r >> 32); return (int)r + 1;`
fn caller() -> SsaFunc {
    build(32, |a| {
        a.call(F32)?;
        a.mov(dword_ptr(OUT), edx)?;
        a.add(eax, 1)?;
        a.ret()
    })
}

fn call_at(ssa: &SsaFunc) -> u64 {
    ssa.blocks.iter().flat_map(|b| &b.ops).find(|o| o.code == OpCode::Call).expect("a call").addr
}

fn high_of(ssa: &SsaFunc, size: u16) -> (HighFunc, Signature) {
    let abi = Abi::for_bits(32);
    let frame = analyze_frame(ssa, &abi, budget()).value;
    let f = callee(&abi, size);
    let sig = infer_signature(ssa, &frame, &abi, &[(call_at(ssa), &f)], &[], budget()).value;
    let high = build_high(ssa, &frame, &abi, &sig, &[(F32, f)], budget());
    assert!(high.done, "{:?}", high.diagnostics);
    assert!(
        !high.diagnostics.iter().any(|d| d.kind == DiagnosticKind::UndefinedRead),
        "{:?}",
        high.diagnostics
    );
    (high.value, sig)
}

/// The size of the variable the call returns into.
fn call_ret_size(high: &HighFunc) -> Option<u16> {
    let ret = high.blocks.iter().flat_map(|b| &b.stmts).find_map(|s| match s {
        Stmt::Call { ret, .. } => *ret,
        _ => None,
    })?;
    Some(match high.vars[ret.index()].hint {
        TypeHint::Unsigned { size }
        | TypeHint::Signed { size }
        | TypeHint::Pointer { size }
        | TypeHint::Unknown { size } => size,
    })
}

#[test]
fn a_long_long_result_is_one_variable_and_edx_its_high_half() {
    let ssa = caller();
    let (high, sig) = high_of(&ssa, 8);
    assert_eq!(call_ret_size(&high), Some(8));
    let st = build_structure(&high, Some(&ssa), None, budget());
    let c = emit_c(&high, &st.value, &sig, ssa.entry_addr, 32, None);
    let t = &c.text;
    assert!(t.contains("ret64_"), "{t}");
    assert!(undefined_reads(t).unwrap().is_empty(), "{t}");
    assert!(
        !c.diagnostics.iter().any(|d| d.kind == DiagnosticKind::UndefinedRead),
        "{:?}\n{t}",
        c.diagnostics
    );
}

#[test]
fn an_int_result_stays_a_register_word() {
    let (high, _) = high_of(&caller_without_edx(), 4);
    assert_eq!(call_ret_size(&high), Some(8), "the eax slot variable, as before");
    assert!(!high.vars.iter().any(|v| v.name.starts_with("ret64_")));
}

fn caller_without_edx() -> SsaFunc {
    build(32, |a| {
        a.call(F32)?;
        a.add(eax, 1)?;
        a.ret()
    })
}

/// High and SSA agree on the low words of every register and on the
/// stored high half, on the corpus states.
#[test]
fn high_and_ssa_agree_on_both_halves() {
    let ssa = caller();
    let (high, _) = high_of(&ssa, 8);
    let mut compared = 0;
    for (i, st) in states().iter().take(8).enumerate() {
        let mut m_ssa = seed_machine(st, 32, None);
        let mut m_high = seed_machine(st, 32, None);
        let a = m_ssa.run_ssa(&ssa, ssa.entry_addr, ssa.end, oracle2::FUEL);
        let b = eval_high(&mut m_high, &high, ssa.entry_addr, ssa.end);
        assert_eq!(a, b, "state #{i}");
        if a.is_err() {
            continue;
        }
        compared += 1;
        for g in 0..8u64 {
            let vn = Varnode::reg(g * 8, 8);
            let (x, y) = (m_ssa.read(&vn).unwrap(), m_high.read(&vn).unwrap());
            assert_eq!(x & 0xFFFF_FFFF, y & 0xFFFF_FFFF, "state #{i}: reg {g}");
        }
        let out = Varnode::ram(OUT, 4);
        assert_eq!(m_ssa.read(&out).unwrap(), m_high.read(&out).unwrap(), "state #{i}: [OUT]");
    }
    assert!(compared > 0, "no state ran to the end");
}
