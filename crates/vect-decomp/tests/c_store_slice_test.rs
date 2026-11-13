//! A byte copy through a partial register (`mov al, [src]; mov [dst], al`)
//! prints as the byte copy, not as `(eax & 0xFFFFFF00) | byte` sliced back.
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
fn a_byte_copied_through_al_is_stored_as_the_byte() {
    let text = c_of(32, |a| {
        a.mov(ecx, dword_ptr(esp + 4))?;
        a.mov(edx, dword_ptr(esp + 8))?;
        a.mov(eax, dword_ptr(ecx))?;
        a.mov(dword_ptr(edx), eax)?;
        a.mov(al, byte_ptr(ecx + 0x68))?;
        a.mov(byte_ptr(edx + 0x68), al)?;
        a.xor(eax, eax)?;
        a.ret()
    });
    assert!(!text.contains("0xFFFFFF00"), "{text}");
    let store = text.lines().find(|l| l.contains("+ 104) =")).expect(&text);
    assert!(store.contains("*(uint8_t *)") && store.matches("uint8_t").count() == 2, "{text}");
}

#[test]
fn the_same_copy_on_x64_is_the_byte_too() {
    let text = c_of(64, |a| {
        a.mov(eax, dword_ptr(rcx))?;
        a.mov(dword_ptr(rdx), eax)?;
        a.mov(al, byte_ptr(rcx + 0x68))?;
        a.mov(byte_ptr(rdx + 0x68), al)?;
        a.xor(eax, eax)?;
        a.ret()
    });
    // The dead `rax` assignment keeps its load (a load may fault); the store
    // itself is the byte.
    let store = text.lines().find(|l| l.contains("+ 104) =")).expect(&text);
    assert_eq!(store.trim(), "*(uint8_t *)(a1 + 104) = *(uint8_t *)(a0 + 104);", "{text}");
}
