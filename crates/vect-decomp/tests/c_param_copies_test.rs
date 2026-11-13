//! Parameters kept in callee-saved registers print as the parameters, not as
//! `v22 = a1; v39 = a0;` copies used everywhere after.
mod common;
use common::{Slice, budget, origin};
use iced_x86::code_asm::*;
use vect_analysis::{build_ssa, lift_function, recover_cfg, run_passes};
use vect_decomp::{Abi, analyze_frame, build_high, build_structure, emit_c, infer_signature};
use vect_disasm::Disassembler;
use vect_lift::x86::X86Lifter;

fn c_of(bits: u32, f: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> String {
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
    let high = build_high(&ssa, &frame, &abi, &sig, &[], budget()).value;
    let st = build_structure(&high, Some(&ssa), None, budget()).value;
    let c = emit_c(&high, &st, &sig, code.base, bits, None);
    assert!(c.diagnostics.is_empty(), "{:?}\n{}", c.diagnostics, c.text);
    c.text
}

#[test]
fn this_and_a_stack_argument_kept_in_esi_edi_print_as_a0_a1() {
    // `T& T::operator=(const T& other)`: this -> edi, other -> esi.
    let text = c_of(32, |a| {
        a.push(ebp)?;
        a.mov(ebp, esp)?;
        a.push(esi)?;
        a.mov(esi, dword_ptr(ebp + 8))?;
        a.push(edi)?;
        a.mov(edi, ecx)?;
        a.mov(eax, dword_ptr(esi + 0x58))?;
        a.mov(dword_ptr(edi + 0x58), eax)?;
        a.mov(eax, dword_ptr(esi + 0x5C))?;
        a.mov(dword_ptr(edi + 0x5C), eax)?;
        a.mov(eax, edi)?;
        a.pop(edi)?;
        a.pop(esi)?;
        a.pop(ebp)?;
        a.ret_1(4)
    });
    assert!(!text.contains("= a0;") && !text.contains("= a1;"), "{text}");
    assert!(!text.contains("(uint32_t)a0;") && !text.contains("(uint32_t)a1;"), "{text}");
    assert!(text.contains("return a0;"), "{text}");
    assert!(text.contains("*(uint32_t *)(a1 + 88)"), "{text}");
    assert!(text.contains("*(uint32_t *)(a0 + 88) ="), "{text}");
}

#[test]
fn a_32_bit_copy_of_a_64_bit_parameter_is_not_the_parameter() {
    // `mov ebx, ecx` keeps the low half of rcx; comparing it is not
    // comparing the 64-bit `a0`.
    let text = c_of(64, |a| {
        let mut big = a.create_label();
        a.push(rbx)?;
        a.mov(ebx, ecx)?;
        a.cmp(ebx, 5)?;
        a.ja(big)?;
        a.mov(eax, ebx)?;
        a.pop(rbx)?;
        a.ret()?;
        a.set_label(&mut big)?;
        a.lea(eax, dword_ptr(rbx + 1))?;
        a.pop(rbx)?;
        a.ret()
    });
    assert!(text.contains("(uint32_t)a0"), "{text}");
}
