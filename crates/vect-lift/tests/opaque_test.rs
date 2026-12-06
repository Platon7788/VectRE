//! Instructions without a lift of their own: what they read and write is in
//! the text, what they compute is not.

use iced_x86::code_asm::*;
use iced_x86::{Code, Decoder, DecoderOptions};
use vect_ir::{FuncIr, Op, OpCode, Varnode};
use vect_lift::LiftError;
use vect_lift::x86::{X86Lifter, is_trap, is_value, regfile};

fn try_lift(bits: u32, bytes: &[u8]) -> Result<FuncIr, LiftError> {
    let mut ir = FuncIr::new();
    X86Lifter::new(bits).lift_bytes(bytes, 0x1000, &mut ir).map(|_| ir)
}

fn assemble(bits: u32, f: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> Vec<u8> {
    let mut a = CodeAssembler::new(bits).expect("assembler");
    f(&mut a).expect("assembles");
    a.assemble(0x1000).expect("encodes")
}

fn lift(bits: u32, f: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> FuncIr {
    try_lift(bits, &assemble(bits, f)).expect("lifts")
}

fn check_encoding(bits: u32, bytes: &[u8], code: Code) {
    let insn = Decoder::with_ip(bits, bytes, 0x1000, DecoderOptions::NONE).decode();
    assert_eq!((insn.code(), insn.len()), (code, bytes.len()));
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

fn opaque_xmm1_result(ir: &FuncIr) -> &Op {
    let nodes = nodes(ir);
    let [node] = nodes.as_slice() else {
        panic!("one opaque result must supply XMM1, got {}", nodes.len());
    };
    let result = node.output.expect("opaque result value");
    let dst = regfile::xmm(1);
    assert_eq!(result.size, dst.size);
    let mut writes = ir.ops().map(|(_, op)| op).filter(|op| op.output == Some(dst));
    let write = writes.next().expect("opaque result reaches XMM1");
    assert_eq!(write.code, OpCode::Copy);
    assert_eq!(write.inputs.as_slice(), &[result]);
    assert!(writes.next().is_none(), "XMM1 has no second producer");
    node
}

#[test]
fn a_vector_instruction_writes_its_register() {
    let ir = lift(32, |a| a.palignr(xmm1, xmm2, 4));
    let opaque = opaque_xmm1_result(&ir);
    assert!(opaque.inputs.contains(&regfile::xmm(1)));
    assert!(opaque.inputs.contains(&regfile::xmm(2)));
}

#[test]
fn legacy_variable_xmm_psra_forms_remain_opaque() {
    for bits in [32, 64] {
        let mem = if bits == 32 { xmmword_ptr(eax + 16) } else { xmmword_ptr(rax + 16) };
        let cases = [
            (Code::Psraw_xmm_xmmm128, false, assemble(bits, |a| a.psraw(xmm1, xmm2))),
            (Code::Psrad_xmm_xmmm128, false, assemble(bits, |a| a.psrad(xmm1, xmm2))),
            (Code::Psraw_xmm_xmmm128, true, assemble(bits, |a| a.psraw(xmm1, mem))),
            (Code::Psrad_xmm_xmmm128, true, assemble(bits, |a| a.psrad(xmm1, mem))),
        ];
        for (code, reads_memory, bytes) in cases {
            check_encoding(bits, &bytes, code);
            let ir = try_lift(bits, &bytes).expect("opaque lift");
            let opaque = opaque_xmm1_result(&ir);
            assert!(opaque.inputs.contains(&regfile::xmm(1)), "{bits}-bit {code:?}");
            let count = if reads_memory {
                let mut loads = ir.ops().map(|(_, op)| op).filter(|op| op.code == OpCode::Load);
                let from = loads.next().and_then(|op| op.output).expect("read m128 count");
                assert_eq!(from.size, 16);
                assert!(loads.next().is_none());
                from
            } else {
                regfile::xmm(2)
            };
            assert!(opaque.inputs.contains(&count), "{bits}-bit {code:?}");
        }
    }
}

#[test]
fn mmx_psra_forms_remain_refused() {
    for bits in [32, 64] {
        let mem = if bits == 32 { qword_ptr(eax + 8) } else { qword_ptr(rax + 8) };
        let cases = [
            (Code::Psraw_mm_imm8, assemble(bits, |a| a.psraw(mm1, 3))),
            (Code::Psrad_mm_imm8, assemble(bits, |a| a.psrad(mm1, 3))),
            (Code::Psraw_mm_mmm64, assemble(bits, |a| a.psraw(mm1, mm2))),
            (Code::Psrad_mm_mmm64, assemble(bits, |a| a.psrad(mm1, mm2))),
            (Code::Psraw_mm_mmm64, assemble(bits, |a| a.psraw(mm1, mem))),
            (Code::Psrad_mm_mmm64, assemble(bits, |a| a.psrad(mm1, mem))),
        ];
        for (code, bytes) in cases {
            check_encoding(bits, &bytes, code);
            assert!(
                matches!(try_lift(bits, &bytes), Err(LiftError::Unsupported(_))),
                "{bits}-bit {code:?} must still refuse MMX"
            );
        }
    }
}

#[test]
fn vex_and_evex_xmm_psra_immediates_remain_opaque() {
    for bits in [32, 64] {
        let cases = [
            (Code::VEX_Vpsraw_xmm_xmm_imm8, assemble(bits, |a| a.vex().vpsraw(xmm1, xmm2, 3))),
            (Code::VEX_Vpsrad_xmm_xmm_imm8, assemble(bits, |a| a.vex().vpsrad(xmm1, xmm2, 3))),
            (
                Code::EVEX_Vpsraw_xmm_k1z_xmmm128_imm8,
                assemble(bits, |a| a.evex().vpsraw(xmm1, xmm2, 3)),
            ),
            (
                Code::EVEX_Vpsrad_xmm_k1z_xmmm128b32_imm8,
                assemble(bits, |a| a.evex().vpsrad(xmm1, xmm2, 3)),
            ),
        ];
        for (code, bytes) in cases {
            check_encoding(bits, &bytes, code);
            let ir = try_lift(bits, &bytes).expect("opaque lift");
            let opaque = opaque_xmm1_result(&ir);
            assert!(opaque.inputs.contains(&regfile::xmm(2)), "{bits}-bit {code:?}");
            assert!(opaque.inputs.contains(&Varnode::constant(3, 1)));
        }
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
