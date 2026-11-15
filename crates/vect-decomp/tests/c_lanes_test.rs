//! A vector register carrying one scalar prints as that scalar on Win64:
//! passed to a call, returned from one, merged by a φ nobody reads, or built
//! by an instruction that replaces only the low lane (`movlpd`).
mod common;
use common::{Slice, budget, origin};
use iced_x86::code_asm::*;
use vect_analysis::{build_ssa, lift_function, recover_cfg, run_passes};
use vect_decomp::{
    Abi, Confidence, Meter, Return, Signature, ValueKind, analyze_frame, build_high,
    build_structure, emit_c, infer_signature, simplify,
};
use vect_disasm::Disassembler;
use vect_lift::x86::X86Lifter;

fn ssa_of(f: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> (vect_ir::SsaFunc, u64) {
    let mut a = CodeAssembler::new(64).unwrap();
    f(&mut a).unwrap();
    let bytes = a.assemble(origin(64)).unwrap();
    let code = Slice { base: origin(64), bytes };
    let dis = Disassembler::new(64).unwrap();
    let cfg = recover_cfg(&code, &dis, code.base, None);
    let lifter = X86Lifter::new(64);
    let low = lift_function(&code, &dis, &cfg, &lifter);
    let mut ssa = build_ssa(&low, &cfg, &lifter.layout()).unwrap();
    run_passes(&mut ssa);
    (ssa, code.base)
}

fn sig_of(f: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> Signature {
    let (ssa, _) = ssa_of(f);
    let abi = Abi::for_bits(64);
    let frame = analyze_frame(&ssa, &abi, budget()).value;
    infer_signature(&ssa, &frame, &abi, &[], &[], budget()).value
}

/// `(call address, target)` of the first direct call.
fn first_call(ssa: &vect_ir::SsaFunc) -> (u64, u64) {
    ssa.blocks
        .iter()
        .flat_map(|b| &b.ops)
        .find(|o| matches!(o.code, vect_ir::OpCode::Call))
        .and_then(|o| match o.inputs.first() {
            Some(&vect_ir::Operand::Const { value, .. }) => Some((o.addr, value)),
            _ => None,
        })
        .unwrap()
}

/// C of a function whose single call goes to a callee with signature `callee`.
fn c_with_callee(
    callee: &Signature,
    f: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>,
) -> (String, Vec<String>) {
    let (ssa, base) = ssa_of(f);
    let abi = Abi::for_bits(64);
    let frame = analyze_frame(&ssa, &abi, budget()).value;
    // The signature keys callees by call address, High by target address.
    let (at, target) = first_call(&ssa);
    let sig = infer_signature(&ssa, &frame, &abi, &[(at, callee)], &[], budget()).value;
    let callees = [(target, callee.clone())];
    let mut high = build_high(&ssa, &frame, &abi, &sig, &callees, budget()).value;
    simplify(&mut high, &mut Meter::new(budget())).unwrap();
    let st = build_structure(&high, Some(&ssa), None, budget()).value;
    let c = emit_c(&high, &st, &sig, base, 64, None);
    (c.text, c.diagnostics.iter().map(|d| d.message.clone()).collect())
}

/// `f(void *p, double x)` reads `x` as its 8-byte pattern.
fn takes_double_in_xmm1() -> Signature {
    sig_of(|a| {
        a.movq(rax, xmm1)?;
        a.mov(qword_ptr(rcx), rax)?;
        a.ret()
    })
}

#[test]
fn a_double_passed_in_xmm1_is_the_scalar() {
    let callee = takes_double_in_xmm1();
    let (text, diags) = c_with_callee(&callee, |a| {
        let mut f = a.create_label();
        a.sub(rsp, 0x28)?;
        a.movsd_2(xmm1, qword_ptr(rdx))?;
        a.call(f)?;
        a.xor(eax, eax)?;
        a.add(rsp, 0x28)?;
        a.ret()?;
        a.set_label(&mut f)?;
        a.ret()
    });
    assert!(
        diags.is_empty(),
        "{diags:?}
{text}"
    );
    assert!(!text.contains("__vect_unknown"), "{text}");
}

#[test]
fn a_low_lane_replaced_by_movlpd_and_passed_on_is_the_scalar() {
    let callee = takes_double_in_xmm1();
    let (text, diags) = c_with_callee(&callee, |a| {
        let mut f = a.create_label();
        a.sub(rsp, 0x28)?;
        a.movlpd(xmm1, qword_ptr(rdx))?;
        a.call(f)?;
        a.xor(eax, eax)?;
        a.add(rsp, 0x28)?;
        a.ret()?;
        a.set_label(&mut f)?;
        a.ret()
    });
    assert!(
        diags.is_empty(),
        "{diags:?}
{text}"
    );
    assert!(!text.contains("__vect_unknown"), "{text}");
}

#[test]
fn a_double_returned_in_xmm0_and_stored_is_the_scalar() {
    // `double g(double *p)`: returns `*p` in `xmm0`.
    let mut callee = sig_of(|a| {
        a.movsd_2(xmm0, qword_ptr(rcx))?;
        a.ret()
    });
    callee.ret =
        Some(Return { kind: ValueKind::Float, size: 8, confidence: Confidence::Confirmed });
    let (text, diags) = c_with_callee(&callee, |a| {
        let mut g = a.create_label();
        a.push(rbx)?;
        a.sub(rsp, 0x20)?;
        a.mov(rbx, rdx)?;
        a.call(g)?;
        a.movsd_2(qword_ptr(rbx), xmm0)?;
        a.xor(eax, eax)?;
        a.add(rsp, 0x20)?;
        a.pop(rbx)?;
        a.ret()?;
        a.set_label(&mut g)?;
        a.ret()
    });
    assert!(
        diags.is_empty(),
        "{diags:?}
{text}"
    );
    assert!(!text.contains("__vect_unknown"), "{text}");
}

/// `xorps xmm0, xmm0; movsd [rcx], xmm0`: the low eight bytes of a 16-byte
/// zero are the constant zero, not an unresolved slice.
#[test]
fn the_low_lane_of_a_zeroed_vector_register_is_zero() {
    let (ssa, base) = ssa_of(|a| {
        a.xorps(xmm0, xmm0)?;
        a.movsd_2(qword_ptr(rcx), xmm0)?;
        a.xor(eax, eax)?;
        a.ret()
    });
    let abi = Abi::for_bits(64);
    let frame = analyze_frame(&ssa, &abi, budget()).value;
    let sig = infer_signature(&ssa, &frame, &abi, &[], &[], budget()).value;
    let mut high = build_high(&ssa, &frame, &abi, &sig, &[], budget()).value;
    simplify(&mut high, &mut Meter::new(budget())).unwrap();
    let st = build_structure(&high, Some(&ssa), None, budget()).value;
    let c = emit_c(&high, &st, &sig, base, 64, None);
    assert!(c.diagnostics.is_empty(), "{:?}\n{}", c.diagnostics, c.text);
    assert!(!c.text.contains("__vect_unknown"), "{}", c.text);
}

/// x86 `lua_tointegerx`: `xorps xmm0, xmm0; movlpd [ecx], xmm0` where the
/// zeroed `xmm0` also reaches a join (a call on one branch clobbers it):
/// the variable keeps its one constant definition, and its low lane is zero.
#[test]
fn the_low_lane_of_a_zeroed_vector_variable_is_zero_on_x86() {
    let ssa = common::build(32, |a| {
        let mut skip = a.create_label();
        a.mov(ecx, dword_ptr(esp + 4))?;
        a.xorps(xmm0, xmm0)?;
        a.movlpd(qword_ptr(ecx), xmm0)?;
        a.test(ecx, ecx)?;
        a.je(skip)?;
        a.call(0x50_0000u64)?;
        a.set_label(&mut skip)?;
        a.xor(eax, eax)?;
        a.ret()
    });
    let abi = Abi::for_bits(32);
    let frame = analyze_frame(&ssa, &abi, budget()).value;
    let sig = infer_signature(&ssa, &frame, &abi, &[], &[], budget()).value;
    let mut high = build_high(&ssa, &frame, &abi, &sig, &[], budget()).value;
    simplify(&mut high, &mut Meter::new(budget())).unwrap();
    let st = build_structure(&high, Some(&ssa), None, budget()).value;
    let c = emit_c(&high, &st, &sig, ssa.entry_addr, 32, None);
    assert!(!c.text.contains("__vect_unknown"), "{}", c.text);
    assert!(c.diagnostics.is_empty(), "{:?}\n{}", c.diagnostics, c.text);
}
