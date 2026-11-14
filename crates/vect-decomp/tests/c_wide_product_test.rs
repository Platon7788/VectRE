//! `imul r64` on x64 lifts as the 128-bit product of operands extended to 16
//! bytes, of which the code keeps the low 8. C has no 16-byte integer, and the
//! printer refused the whole function; the low bytes of a product depend only
//! on the low bytes of its factors, so the expression is the 64-bit product.
mod common;
use common::{Slice, budget, origin};
use iced_x86::code_asm::*;
use vect_analysis::{build_ssa, lift_function, recover_cfg, run_passes};
use vect_decomp::{
    Abi, Meter, analyze_frame, build_high, build_structure, emit_c, infer_signature, simplify,
};
use vect_disasm::Disassembler;
use vect_lift::x86::X86Lifter;

fn c_of(f: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> (String, usize) {
    let bits = 64;
    let mut a = CodeAssembler::new(bits).unwrap();
    f(&mut a).unwrap();
    let bytes = a.assemble(origin(bits)).unwrap();
    let code = Slice { base: origin(bits), bytes };
    let dis = Disassembler::new(bits).unwrap();
    let cfg = recover_cfg(&code, &dis, code.base, None);
    let lifter = X86Lifter::new(bits);
    let low = lift_function(&code, &dis, &cfg, &lifter);
    let mut ssa = build_ssa(&low, &cfg, &lifter.layout()).unwrap();
    run_passes(&mut ssa);
    let abi = Abi::for_bits(bits);
    let frame = analyze_frame(&ssa, &abi, budget()).value;
    let sig = infer_signature(&ssa, &frame, &abi, &[], &[], budget()).value;
    let mut high = build_high(&ssa, &frame, &abi, &sig, &[], budget()).value;
    simplify(&mut high, &mut Meter::new(budget())).unwrap();
    let st = build_structure(&high, Some(&ssa), None, budget()).value;
    let c = emit_c(&high, &st, &sig, code.base, bits, None);
    (c.text, c.diagnostics.len())
}

#[test]
fn the_low_half_of_a_signed_128_bit_product_is_the_64_bit_product() {
    // `idx * sizeof(T)` with a non-power-of-two size: `imul rax, rdx, 24`.
    let (text, diags) = c_of(|a| {
        a.imul_3(rax, rdx, 24)?;
        a.add(rax, rcx)?;
        a.ret()
    });
    assert_eq!(diags, 0, "{text}");
    assert!(text.contains("* 24") && !text.contains("__vect_unknown"), "{text}");
}

#[test]
fn a_two_register_product_is_the_product_too() {
    let (text, diags) = c_of(|a| {
        a.mov(rax, rcx)?;
        a.imul_2(rax, rdx)?;
        a.ret()
    });
    assert_eq!(diags, 0, "{text}");
    assert!(text.contains(" * ") && !text.contains("__vect_unknown"), "{text}");
}
