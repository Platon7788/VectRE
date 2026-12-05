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
    assert!(text.contains("v4 = *(double *)a1;"), "{text}");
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
    assert!(text.contains("v6 = *(double *)a1;"), "{text}");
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
    assert!(text.contains("double v13;") && text.contains("*(double *)a1 = v13;"), "{text}");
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

/// C of a function without calls (`bits` 64 or 32).
fn c_of(
    bits: u32,
    f: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>,
) -> (String, Vec<String>) {
    let (ssa, base) = if bits == 64 {
        ssa_of(f)
    } else {
        let ssa = common::build(32, f);
        let base = ssa.entry_addr;
        (ssa, base)
    };
    let abi = Abi::for_bits(bits);
    let frame = analyze_frame(&ssa, &abi, budget()).value;
    let sig = infer_signature(&ssa, &frame, &abi, &[], &[], budget()).value;
    let mut high = build_high(&ssa, &frame, &abi, &sig, &[], budget()).value;
    simplify(&mut high, &mut Meter::new(budget())).unwrap();
    let st = build_structure(&high, Some(&ssa), None, budget()).value;
    let c = emit_c(&high, &st, &sig, base, bits, None);
    (c.text, c.diagnostics.iter().map(|d| d.message.clone()).collect())
}

/// `fabs` (`math_abs`): `movsd xmm0, [rcx]; andps xmm0, [rdx]; movsd [rcx],
/// xmm0` — the 16-byte `and` is read only through its low eight bytes, so
/// it is an 8-byte `and` of the scalar and the mask's low half.
#[test]
fn a_low_lane_of_a_vector_and_is_a_scalar_and() {
    let (text, diags) = c_of(64, |a| {
        a.movsd_2(xmm0, qword_ptr(rcx))?;
        a.andps(xmm0, xmmword_ptr(rdx))?;
        a.movsd_2(qword_ptr(rcx), xmm0)?;
        a.xor(eax, eax)?;
        a.ret()
    });
    assert!(diags.is_empty(), "{diags:?}\n{text}");
    assert!(!text.contains("__vect_unknown") && text.contains('&'), "{text}");
}

/// x86 negation through a sign mask at a constant address, then `orps` with
/// a zeroed register: nested bitwise operations narrow together.
#[test]
fn nested_vector_bitwise_ops_on_x86_narrow_to_the_low_lane() {
    let (text, diags) = c_of(32, |a| {
        a.mov(ecx, dword_ptr(esp + 4))?;
        a.movsd_2(xmm0, qword_ptr(ecx))?;
        a.xorps(xmm1, xmm1)?;
        a.xorps(xmm0, xmmword_ptr(0x0050_0000u64))?;
        a.orps(xmm0, xmm1)?;
        a.movsd_2(qword_ptr(ecx), xmm0)?;
        a.xor(eax, eax)?;
        a.ret()
    });
    assert!(diags.is_empty(), "{diags:?}\n{text}");
    assert!(!text.contains("__vect_unknown") && text.contains('^'), "{text}");
}

/// The `and` defines a variable read twice through its low lane: the
/// variable takes the width of its reads, and the definition is the 8-byte
/// `and`.
#[test]
fn a_vector_and_kept_in_a_variable_narrows_by_its_reads() {
    let (text, diags) = c_of(64, |a| {
        a.movsd_2(xmm0, qword_ptr(rcx))?;
        a.andps(xmm0, xmmword_ptr(rdx))?;
        a.movsd_2(qword_ptr(rcx), xmm0)?;
        a.movsd_2(qword_ptr(rcx + 8), xmm0)?;
        a.xor(eax, eax)?;
        a.ret()
    });
    assert!(diags.is_empty(), "{diags:?}\n{text}");
    assert!(!text.contains("__vect_unknown") && text.contains('&'), "{text}");
}

/// A double parameter in `xmm1` (Win64: the second slot is `xmm1`, not
/// `rdx`) negated by a sign mask at `r8` and passed on: the parameter
/// narrows in the round after the `xor` does.
#[test]
fn a_negated_double_parameter_passed_on_is_the_scalar() {
    let callee = takes_double_in_xmm1();
    let (text, diags) = c_with_callee(&callee, |a| {
        let mut f = a.create_label();
        a.sub(rsp, 0x28)?;
        a.xorps(xmm1, xmmword_ptr(r8))?;
        a.call(f)?;
        a.xor(eax, eax)?;
        a.add(rsp, 0x28)?;
        a.ret()?;
        a.set_label(&mut f)?;
        a.ret()
    });
    assert!(diags.is_empty(), "{diags:?}\n{text}");
    assert!(!text.contains("__vect_unknown") && text.contains('^'), "{text}");
}

/// `double f(double *p, mask *m, float *out)`: the `and` is read for four
/// bytes by the store and returned whole — the return keeps eight.
#[test]
fn a_returned_vector_and_keeps_the_whole_scalar() {
    let (ssa, base) = ssa_of(|a| {
        a.movsd_2(xmm0, qword_ptr(rcx))?;
        a.andps(xmm0, xmmword_ptr(rdx))?;
        a.movd(dword_ptr(r8), xmm0)?;
        a.ret()
    });
    let abi = Abi::for_bits(64);
    let frame = analyze_frame(&ssa, &abi, budget()).value;
    let mut sig = infer_signature(&ssa, &frame, &abi, &[], &[], budget()).value;
    sig.ret = Some(Return { kind: ValueKind::Float, size: 8, confidence: Confidence::Confirmed });
    let mut high = build_high(&ssa, &frame, &abi, &sig, &[], budget()).value;
    simplify(&mut high, &mut Meter::new(budget())).unwrap();
    let st = build_structure(&high, Some(&ssa), None, budget()).value;
    let c = emit_c(&high, &st, &sig, base, 64, None);
    assert!(c.diagnostics.is_empty(), "{:?}\n{}", c.diagnostics, c.text);
    assert!(!c.text.contains("uint32_t v"), "{}", c.text);
}

/// `double f(double *p, __m128d b) { return (_mm_load_sd(p) + b)[0]; }`:
/// `addpd` over a scalar lane returned as a `double` — the low lane is the
/// scalar sum (`addsd`), not a 16-byte intrinsic.
#[test]
fn a_returned_packed_sum_over_a_scalar_lane_is_the_scalar_sum() {
    let (ssa, base) = ssa_of(|a| {
        a.movsd_2(xmm0, qword_ptr(rcx))?;
        a.addpd(xmm0, xmm1)?;
        a.ret()
    });
    let abi = Abi::for_bits(64);
    let frame = analyze_frame(&ssa, &abi, budget()).value;
    let sig = infer_signature(&ssa, &frame, &abi, &[], &[], budget()).value;
    assert_eq!(sig.ret.map(|r| (r.kind, r.size)), Some((ValueKind::Float, 8)));
    let mut high = build_high(&ssa, &frame, &abi, &sig, &[], budget()).value;
    simplify(&mut high, &mut Meter::new(budget())).unwrap();
    let st = build_structure(&high, Some(&ssa), None, budget()).value;
    let c = emit_c(&high, &st, &sig, base, 64, None);
    assert!(c.diagnostics.is_empty(), "{:?}\n{}", c.diagnostics, c.text);
    assert!(
        !c.text.contains("__vect_unknown") && c.text.contains("*(double *)a0 + a1"),
        "{}",
        c.text
    );
}

/// `luaV_mod`: `cqo; idiv r9` divides the sign-extended `rdx:rax` — the
/// 8-byte `%` of the arguments, not a 16-byte helper.
#[test]
fn a_signed_128_by_64_remainder_is_the_8_byte_remainder() {
    let (text, diags) = c_of(64, |a| {
        a.mov(rax, rcx)?;
        a.mov(r9, rdx)?;
        a.cqo()?;
        a.idiv(r9)?;
        a.mov(rax, rdx)?;
        a.ret()
    });
    assert!(diags.is_empty(), "{diags:?}\n{text}");
    assert!(!text.contains("__vect_unknown") && text.contains('%'), "{text}");
}

/// `xor edx, edx; div r9`, quotient and remainder both stored: the
/// zero-extended dividend divides as eight bytes.
#[test]
fn an_unsigned_128_by_64_division_is_the_8_byte_division() {
    let (text, diags) = c_of(64, |a| {
        a.mov(rax, rcx)?;
        a.mov(r9, rdx)?;
        a.xor(edx, edx)?;
        a.div(r9)?;
        a.mov(qword_ptr(r8), rax)?;
        a.mov(qword_ptr(r8 + 8), rdx)?;
        a.xor(eax, eax)?;
        a.ret()
    });
    assert!(diags.is_empty(), "{diags:?}\n{text}");
    assert!(!text.contains("__vect_unknown"), "{text}");
    assert!(text.contains('/') && text.contains('%'), "{text}");
}

/// `luaV_idiv`'s floor: `q + (-1) + (r < 1)` summed as 16 bytes and read
/// low — addition carries only upward, so it is the 8-byte sum.
#[test]
fn a_signed_division_with_a_carry_chain_is_8_byte_arithmetic() {
    let (text, diags) = c_of(64, |a| {
        a.mov(rax, rcx)?;
        a.mov(r9, rdx)?;
        a.cqo()?;
        a.idiv(r9)?;
        a.cmp(rdx, 1)?;
        a.adc(rax, -1)?;
        a.ret()
    });
    assert!(diags.is_empty(), "{diags:?}\n{text}");
    assert!(!text.contains("__vect_unknown"), "{text}");
}

/// `double s = 0; do s += *p++; while (--n); *out = s;` on x86: `xmm0` is
/// a φ of `xorps` zero and `addsd` (which carries the upper lane along).
/// Nobody reads the upper lane, so the φ group is the scalar.
#[test]
fn a_loop_carried_double_on_x86_is_the_scalar() {
    let (text, diags) = c_of(32, |a| {
        let mut top = a.create_label();
        a.mov(ecx, dword_ptr(esp + 4))?;
        a.mov(edx, dword_ptr(esp + 8))?;
        a.xorps(xmm0, xmm0)?;
        a.set_label(&mut top)?;
        a.addsd(xmm0, qword_ptr(ecx))?;
        a.add(ecx, 8)?;
        a.dec(edx)?;
        a.jnz(top)?;
        a.mov(eax, dword_ptr(esp + 12))?;
        a.movsd_2(qword_ptr(eax), xmm0)?;
        a.xor(eax, eax)?;
        a.ret()
    });
    assert!(diags.is_empty(), "{diags:?}\n{text}");
    assert!(!text.contains("__vect_unknown") && text.contains(" + *(double *)v6"), "{text}");
}

/// A join of a loaded double and its product (`movsd`, then `mulsd` on one
/// path): the φ and both definitions narrow together on x64.
#[test]
fn a_double_merged_at_a_join_is_the_scalar() {
    let (text, diags) = c_of(64, |a| {
        let mut skip = a.create_label();
        a.movsd_2(xmm0, qword_ptr(rcx))?;
        a.test(r8, r8)?;
        a.je(skip)?;
        a.mulsd(xmm0, qword_ptr(rdx))?;
        a.set_label(&mut skip)?;
        a.movsd_2(qword_ptr(rcx), xmm0)?;
        a.xor(eax, eax)?;
        a.ret()
    });
    assert!(diags.is_empty(), "{diags:?}\n{text}");
    assert!(!text.contains("__vect_unknown") && text.contains(" * *(double *)a1"), "{text}");
}

/// The same group stored whole (`movups`): the upper lane is observed, so
/// nothing narrows; the group is only moved (a load, a `Piece` keeping the
/// upper lane, a φ, a store), so it splits into two 8-byte halves.
#[test]
fn a_double_group_stored_whole_keeps_its_upper_lane() {
    let (text, diags) = c_of(64, |a| {
        let mut skip = a.create_label();
        a.movsd_2(xmm0, qword_ptr(rcx))?;
        a.test(r8, r8)?;
        a.je(skip)?;
        a.mulsd(xmm0, qword_ptr(rdx))?;
        a.set_label(&mut skip)?;
        a.movups(xmmword_ptr(rcx), xmm0)?;
        a.xor(eax, eax)?;
        a.ret()
    });
    assert!(diags.is_empty(), "{diags:?}\n{text}");
    assert!(!text.contains("__vect_unknown") && text.contains("_hi"), "{text}");
    // `movsd` zero-extends: the upper half is zero, stored eight bytes on.
    assert!(text.contains("v2_hi = 0;"), "{text}");
    assert!(text.contains("*(uint64_t *)(a0 + 8) = v2_hi;"), "{text}");
}

/// `cvtdq2pd` of an `int` (MSVC's `(double)i` in `os_clock`): the low lane
/// is `cvtsi2sd` of the integer, on x86 and x64.
#[test]
fn a_packed_int_convert_read_low_is_the_scalar_convert() {
    let (text, diags) = c_of(64, |a| {
        a.movd(xmm1, edx)?;
        a.cvtdq2pd(xmm0, xmm1)?;
        a.movsd_2(qword_ptr(rcx), xmm0)?;
        a.xor(eax, eax)?;
        a.ret()
    });
    assert!(diags.is_empty(), "{diags:?}\n{text}");
    assert!(!text.contains("__vect_unknown") && text.contains("= (double)(int32_t)"), "{text}");
    let (text, diags) = c_of(32, |a| {
        a.mov(ecx, dword_ptr(esp + 4))?;
        a.movd(xmm1, dword_ptr(esp + 8))?;
        a.cvtdq2pd(xmm0, xmm1)?;
        a.mulsd(xmm0, qword_ptr(ecx))?;
        a.movsd_2(qword_ptr(ecx), xmm0)?;
        a.xor(eax, eax)?;
        a.ret()
    });
    assert!(diags.is_empty(), "{diags:?}\n{text}");
    assert!(!text.contains("__vect_unknown") && text.contains("= (double)(int32_t)"), "{text}");
}

/// `cvtps2pd` of a `float`: the low lane is `cvtss2sd`.
#[test]
fn a_packed_float_widening_read_low_is_cvtss2sd() {
    let (text, diags) = c_of(64, |a| {
        a.movss(xmm1, dword_ptr(rdx))?;
        a.cvtps2pd(xmm0, xmm1)?;
        a.movsd_2(qword_ptr(rcx), xmm0)?;
        a.xor(eax, eax)?;
        a.ret()
    });
    assert!(diags.is_empty(), "{diags:?}\n{text}");
    assert!(!text.contains("__vect_unknown") && text.contains("= (double)*(float *)a1"), "{text}");
}

/// An `int` function that copies a double on one path: at the return, the
/// φ of `xmm0` (entry value or the loaded double) is listed among the
/// registers live there, but only `eax` is returned — the copy narrows.
#[test]
fn a_vector_phi_at_the_return_of_an_int_function_is_no_read() {
    let (text, diags) = c_of(32, |a| {
        let mut skip = a.create_label();
        a.mov(ecx, dword_ptr(esp + 4))?;
        a.test(ecx, ecx)?;
        a.je(skip)?;
        a.movsd_2(xmm0, qword_ptr(ecx))?;
        a.movsd_2(qword_ptr(ecx + 8), xmm0)?;
        a.set_label(&mut skip)?;
        a.xor(eax, eax)?;
        a.ret()
    });
    assert!(diags.is_empty(), "{diags:?}\n{text}");
    assert!(!text.contains("__vect_unknown"), "{text}");
}

/// Single precision: `movss`, then `mulss` on one path, stored with
/// `movss`. `mulss` replaces only the low four bytes (`Piece(hi12, lo4)`),
/// so the group narrows to the `float`, not to eight bytes.
#[test]
fn a_float_merged_at_a_join_narrows_to_four_bytes() {
    let (text, diags) = c_of(64, |a| {
        let mut skip = a.create_label();
        a.movss(xmm0, dword_ptr(rcx))?;
        a.test(r8, r8)?;
        a.je(skip)?;
        a.mulss(xmm0, dword_ptr(rdx))?;
        a.set_label(&mut skip)?;
        a.movss(dword_ptr(rcx), xmm0)?;
        a.xor(eax, eax)?;
        a.ret()
    });
    assert!(diags.is_empty(), "{diags:?}\n{text}");
    assert!(!text.contains("__vect_unknown") && text.contains(" * *(float *)a1"), "{text}");
}
