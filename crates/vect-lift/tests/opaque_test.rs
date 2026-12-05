//! Instructions without a lift of their own: what they read and write is in
//! the text, what they compute is not.

use iced_x86::code_asm::*;
use vect_ir::{FuncIr, Op, OpCode, Varnode};
use vect_lift::LiftError;
use vect_lift::x86::{X86Lifter, is_trap, is_value, regfile};

fn try_lift(bits: u32, bytes: &[u8]) -> Result<FuncIr, LiftError> {
    let mut ir = FuncIr::new();
    X86Lifter::new(bits).lift_bytes(bytes, 0x1000, &mut ir).map(|_| ir)
}

fn lift(bits: u32, f: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> FuncIr {
    let mut a = CodeAssembler::new(bits).expect("assembler");
    f(&mut a).expect("assembles");
    try_lift(bits, &a.assemble(0x1000).expect("encodes")).expect("lifts")
}

fn nodes(ir: &FuncIr) -> Vec<&Op> {
    ir.ops().map(|(_, op)| op).filter(|op| matches!(op.code, OpCode::Intrinsic(_))).collect()
}

fn written(ir: &FuncIr, v: Varnode) -> bool {
    ir.ops().any(|(_, op)| op.output == Some(v))
}

#[test]
fn every_written_place_gets_a_value_that_names_what_was_read() {
    let ir = lift(32, |a| a.bsr(eax, ecx));
    assert!(written(&ir, Varnode::reg(0, 4)));
    for flag in [regfile::CF, regfile::PF, regfile::AF, regfile::ZF, regfile::SF, regfile::OF] {
        assert!(written(&ir, flag), "{flag}");
    }
    let nodes = nodes(&ir);
    assert!(nodes.iter().all(|op| op.inputs.contains(&Varnode::reg(8, 4))));
    // Part 0 is the instruction: it stays where nothing reads a value of it.
    let values = nodes.iter().filter(|op| matches!(op.code, OpCode::Intrinsic(id) if is_value(id)));
    assert_eq!(values.count(), nodes.len() - 1);
}

#[test]
fn a_vector_instruction_writes_its_register() {
    for ir in [lift(32, |a| a.palignr(xmm1, xmm2, 4)), lift(64, |a| a.psrad(xmm1, 3))] {
        assert!(written(&ir, regfile::xmm(1)));
        assert!(nodes(&ir).iter().all(|op| op.inputs.contains(&regfile::xmm(1))));
    }
}

#[test]
fn a_write_to_memory_is_a_store() {
    let ir = lift(64, |a| a.vmovntdq(ptr(rax), ymm1));
    assert!(ir.ops().any(|(_, op)| op.code == OpCode::Store));
}

#[test]
fn wait_has_no_effect_with_masked_exceptions() {
    assert!(lift(32, |a| a.wait()).is_empty());
}

#[test]
fn a_trap_is_told_from_an_unknown_instruction() {
    let trap = |ir: FuncIr| {
        nodes(&ir).iter().any(|op| matches!(op.code, OpCode::Intrinsic(id) if is_trap(id)))
    };
    assert!(trap(lift(32, |a| a.ud2())));
    assert!(trap(lift(32, |a| a.int3())));
    assert!(!trap(lift(32, |a| a.bsr(eax, ecx))));
}

#[test]
fn what_the_model_cannot_follow_is_still_refused() {
    let cases: [(&str, &[u8]); 6] = [
        ("enter changes esp", &[0xC8, 0x10, 0x00, 0x00]),
        ("pushad changes esp", &[0x60]),
        ("pxor mm0, mm1", &[0x0F, 0xEF, 0xC1]),
        ("mov cr0, eax", &[0x0F, 0x22, 0xC0]),
        ("jmp far [eax]", &[0xFF, 0x28]),
        ("xlatb reads memory no operand names", &[0xD7]),
    ];
    for (name, code) in cases {
        assert!(try_lift(32, code).is_err(), "{name}");
    }
    // `fbstp` moves the x87 stack, which the decoder does not name.
    assert!(try_lift(32, &[0xDF, 0x30]).is_err());
}
