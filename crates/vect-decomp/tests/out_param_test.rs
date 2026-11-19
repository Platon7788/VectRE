//! Out-parameters: a pointer parameter the function writes through before
//! every return (`if (p) *p = v;`), and the caller side — MSVC x86 reserves
//! the local with `push ecx` and hands its address to such a callee; the
//! pushed `ecx` is never read, so it is no input of the caller.
mod common;
use common::{Slice, budget, build, origin};
use iced_x86::code_asm::*;
use vect_analysis::{build_ssa, lift_function, recover_cfg, run_passes};
use vect_decomp::abi::RCX;
use vect_decomp::{
    Abi, Confidence, Convention, DiagnosticKind, OutParam, Param, ParamLoc, Signature, ValueKind,
    analyze_frame, build_high, build_structure, emit_c, infer_signature, undefined_reads,
};
use vect_disasm::Disassembler;
use vect_ir::{OpCode, SsaFunc};
use vect_lift::x86::X86Lifter;

const F32: u64 = common::ORIGIN32 + 0x1000;

fn out_params_of(f: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> Vec<OutParam> {
    let abi = Abi::for_bits(32);
    let ssa = build(32, f);
    let frame = analyze_frame(&ssa, &abi, budget()).value;
    let p = infer_signature(&ssa, &frame, &abi, &[], &[], budget());
    assert!(p.done, "{:?}", p.diagnostics);
    p.value.out_params
}

#[test]
fn a_pointer_written_when_not_null_is_an_out_parameter() {
    // `if (p) *p = 1; return 0;`
    let out = out_params_of(|a| {
        let mut skip = a.create_label();
        a.mov(ecx, dword_ptr(esp + 4))?;
        a.test(ecx, ecx)?;
        a.je(skip)?;
        a.mov(dword_ptr(ecx), 1)?;
        a.set_label(&mut skip)?;
        a.xor(eax, eax)?;
        a.ret()
    });
    assert_eq!(out, vec![OutParam { index: 0, size: 4 }]);
    // The same, returning the pointer (`strcpy` gives `dst` back): it
    // leaves after the write — the fact stands.
    let returned = out_params_of(|a| {
        let mut skip = a.create_label();
        a.mov(eax, dword_ptr(esp + 4))?;
        a.test(eax, eax)?;
        a.je(skip)?;
        a.mov(dword_ptr(eax), 1)?;
        a.set_label(&mut skip)?;
        a.ret()
    });
    assert_eq!(returned, vec![OutParam { index: 0, size: 4 }]);
}

#[test]
fn a_pointer_read_first_leaked_first_or_written_on_one_path_is_not() {
    // `*p` read before the write: the caller's value is observed.
    let read = out_params_of(|a| {
        a.mov(eax, dword_ptr(esp + 4))?;
        a.mov(ecx, dword_ptr(eax))?;
        a.mov(dword_ptr(eax), 1)?;
        a.mov(eax, ecx)?;
        a.ret()
    });
    assert_eq!(read, vec![]);
    // The pointer is stored to a global before the write: someone else may
    // read the caller's value through it.
    let escaped = out_params_of(|a| {
        a.mov(eax, dword_ptr(esp + 4))?;
        a.mov(dword_ptr(0x40_5000), eax)?;
        a.mov(dword_ptr(eax), 1)?;
        a.ret()
    });
    assert_eq!(escaped, vec![]);
    // Stored there after the write: whoever reads through it sees the
    // written bytes.
    let after = out_params_of(|a| {
        a.mov(eax, dword_ptr(esp + 4))?;
        a.mov(dword_ptr(eax), 1)?;
        a.mov(dword_ptr(0x40_5000), eax)?;
        a.ret()
    });
    assert_eq!(after, vec![OutParam { index: 0, size: 4 }]);
    // Written only when the second parameter is non-zero.
    let maybe = out_params_of(|a| {
        let mut skip = a.create_label();
        a.cmp(dword_ptr(esp + 8), 0)?;
        a.je(skip)?;
        a.mov(eax, dword_ptr(esp + 4))?;
        a.mov(dword_ptr(eax), 1)?;
        a.set_label(&mut skip)?;
        a.ret()
    });
    assert_eq!(maybe, vec![]);
}

/// `f(int *p)`, cdecl, writes four bytes through `p` — or not (`out`).
fn callee(abi: &Abi, out: bool) -> Signature {
    let mut s = Signature::bottom(abi);
    s.convention = Convention::Cdecl;
    s.convention_confidence = Confidence::Confirmed;
    s.params.push(Param {
        index: 0,
        loc: ParamLoc::Stack { offset: 4 },
        kind: ValueKind::Int,
        size: 4,
        confidence: Confidence::Confirmed,
    });
    if out {
        s.out_params.push(OutParam { index: 0, size: 4 });
    }
    s.confidence = Confidence::Confirmed;
    s
}

fn ssa_of(f: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> SsaFunc {
    let mut a = CodeAssembler::new(32).unwrap();
    f(&mut a).unwrap();
    let bytes = a.assemble(origin(32)).unwrap();
    let code = Slice { base: origin(32), bytes };
    let dis = Disassembler::new(32).unwrap();
    let cfg = recover_cfg(&code, &dis, code.base, None);
    let lifter = X86Lifter::new(32);
    let low = lift_function(&code, &dis, &cfg, &lifter);
    let mut ssa = build_ssa(&low, &cfg, &lifter.layout()).unwrap();
    run_passes(&mut ssa);
    ssa
}

fn call_at(ssa: &SsaFunc) -> u64 {
    ssa.blocks.iter().flat_map(|b| &b.ops).find(|o| o.code == OpCode::Call).expect("a call").addr
}

/// Whether the signature takes `ecx`, and whether High reads it undefined.
fn reads_ecx(ssa: &SsaFunc, out: bool) -> (bool, bool) {
    let abi = Abi::for_bits(32);
    let frame = analyze_frame(ssa, &abi, budget()).value;
    let f = callee(&abi, out);
    let sig = infer_signature(ssa, &frame, &abi, &[(call_at(ssa), &f)], &[], budget()).value;
    let takes =
        sig.params.iter().any(|p| matches!(p.loc, ParamLoc::Reg(r) if r.offset == RCX.offset));
    let high = build_high(ssa, &frame, &abi, &sig, &[(F32, f)], budget());
    let undefined = high.diagnostics.iter().any(|d| d.kind == DiagnosticKind::UndefinedRead);
    (takes, undefined)
}

#[test]
fn a_reservation_filled_by_the_callee_is_no_ecx_parameter() {
    // `int v; f(&v); return v;` — MSVC /O2.
    let ssa = ssa_of(|a| {
        a.push(ecx)?;
        a.lea(eax, dword_ptr(esp))?;
        a.push(eax)?;
        a.call(F32)?;
        a.add(esp, 4)?;
        a.mov(eax, dword_ptr(esp))?;
        a.pop(ecx)?;
        a.ret()
    });
    assert_eq!(reads_ecx(&ssa, true), (false, false));
    // Without the callee's fact the slot may keep `ecx` across the call.
    assert!(reads_ecx(&ssa, false).0);
}

#[test]
fn a_reservation_read_before_the_call_keeps_ecx() {
    let ssa = ssa_of(|a| {
        a.push(ecx)?;
        a.mov(eax, dword_ptr(esp))?;
        a.mov(dword_ptr(0x40_5000), eax)?;
        a.lea(eax, dword_ptr(esp))?;
        a.push(eax)?;
        a.call(F32)?;
        a.add(esp, 4)?;
        a.pop(ecx)?;
        a.ret()
    });
    assert!(reads_ecx(&ssa, true).0);
}

/// The printed C: the local's address goes to the callee marked as written,
/// and reading the local after the call is defined.
#[test]
fn the_filled_local_is_defined_after_the_call_in_c() {
    let ssa = ssa_of(|a| {
        a.push(ecx)?;
        a.lea(eax, dword_ptr(esp))?;
        a.push(eax)?;
        a.call(F32)?;
        a.add(esp, 4)?;
        a.mov(eax, dword_ptr(esp))?;
        a.pop(ecx)?;
        a.ret()
    });
    let abi = Abi::for_bits(32);
    let frame = analyze_frame(&ssa, &abi, budget()).value;
    let f = callee(&abi, true);
    let sig = infer_signature(&ssa, &frame, &abi, &[(call_at(&ssa), &f)], &[], budget()).value;
    let high = build_high(&ssa, &frame, &abi, &sig, &[(F32, f)], budget());
    assert!(high.done, "{:?}", high.diagnostics);
    let st = build_structure(&high.value, Some(&ssa), None, budget());
    let c = emit_c(&high.value, &st.value, &sig, ssa.entry_addr, 32, None);
    let t = &c.text;
    assert!(t.contains("/* written by callee: 4 bytes */"), "{t}");
    assert!(undefined_reads(t).unwrap().is_empty(), "{t}");
    assert!(
        !c.diagnostics.iter().any(|d| d.kind == DiagnosticKind::UndefinedRead),
        "{:?}\n{t}",
        c.diagnostics
    );
}

/// The printed C: a callee filling a whole structure (`luaL_buffinit`, 16
/// bytes) defines every byte of it, not only a scalar's width.
#[test]
fn a_structure_filled_by_the_callee_is_defined_after_the_call_in_c() {
    // `luaL_Buffer b; luaL_buffinit(&b); return b.n;`
    let ssa = ssa_of(|a| {
        a.sub(esp, 16)?;
        a.lea(eax, dword_ptr(esp))?;
        a.push(eax)?;
        a.call(F32)?;
        a.add(esp, 4)?;
        a.mov(eax, dword_ptr(esp + 8))?;
        a.add(esp, 16)?;
        a.ret()
    });
    let abi = Abi::for_bits(32);
    let frame = analyze_frame(&ssa, &abi, budget()).value;
    let mut f = callee(&abi, true);
    f.out_params = vec![OutParam { index: 0, size: 16 }];
    let sig = infer_signature(&ssa, &frame, &abi, &[(call_at(&ssa), &f)], &[], budget()).value;
    let high = build_high(&ssa, &frame, &abi, &sig, &[(F32, f)], budget());
    assert!(high.done, "{:?}", high.diagnostics);
    let st = build_structure(&high.value, Some(&ssa), None, budget());
    let c = emit_c(&high.value, &st.value, &sig, ssa.entry_addr, 32, None);
    let t = &c.text;
    assert!(t.contains("/* written by callee: 16 bytes */"), "{t}");
    // `b.n` is read from the storage the call fills, not a separate scalar.
    assert!(t.contains("__vect_frame_load4(__vect_frame_s_m16, 8)"), "{t}");
    assert!(undefined_reads(t).unwrap().is_empty(), "{t}");
}

/// A callee summarised as writing 4 bytes through `&local` while the local's
/// C object reaches the frame top: the declaration names the top, the
/// argument keeps its `written by callee: 4 bytes` note, the array spans
/// both (4 written bytes ≤ 16 up to the top), and a read past the summarised
/// 4 bytes but under the top is defined after the call.
#[test]
fn a_callee_written_note_and_the_frame_top_agree() {
    let ssa = ssa_of(|a| {
        a.sub(esp, 16)?;
        a.lea(eax, dword_ptr(esp))?;
        a.push(eax)?;
        a.call(F32)?;
        a.add(esp, 4)?;
        a.mov(eax, dword_ptr(esp + 12))?;
        a.add(esp, 16)?;
        a.ret()
    });
    let abi = Abi::for_bits(32);
    let frame = analyze_frame(&ssa, &abi, budget()).value;
    let f = callee(&abi, true);
    let sig = infer_signature(&ssa, &frame, &abi, &[(call_at(&ssa), &f)], &[], budget()).value;
    let high = build_high(&ssa, &frame, &abi, &sig, &[(F32, f)], budget());
    assert!(high.done, "{:?}", high.diagnostics);
    let st = build_structure(&high.value, Some(&ssa), None, budget());
    let c = emit_c(&high.value, &st.value, &sig, ssa.entry_addr, 32, None);
    let t = &c.text;
    assert!(t.contains("&__vect_frame_s_m16[0] /* written by callee: 4 bytes */"), "{t}");
    assert!(t.contains("uint8_t __vect_frame_s_m16[16]; /* frame top: 0 */"), "{t}");
    assert!(t.contains("__vect_frame_load4(__vect_frame_s_m16, 12)"), "{t}");
    assert!(undefined_reads(t).unwrap().is_empty(), "{t}");
    assert!(
        !c.diagnostics.iter().any(|d| d.kind == DiagnosticKind::UndefinedRead),
        "{:?}\n{t}",
        c.diagnostics
    );
}
