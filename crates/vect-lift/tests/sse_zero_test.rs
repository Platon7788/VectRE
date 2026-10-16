//! Register-clearing idioms must have no artificial vector live-in dependency.
mod oracle;
use iced_x86::code_asm::*;
use oracle::Oracle;
use vect_ir::{FuncIr, OpCode, Space};
use vect_lift::x86::{X86Lifter, regfile};
use vect_vir_interp::Machine;

#[test]
fn self_xor_clears_all_bits_without_reading_xmm_or_changing_flags() {
    for bits in [32, 64] {
        for bytes in [&[0x0f, 0x57, 0xc0][..], &[0x66, 0x0f, 0x57, 0xc0], &[0x66, 0x0f, 0xef, 0xc0]]
        {
            let mut ir = FuncIr::new();
            X86Lifter::new(bits).lift_bytes(bytes, 0x1000, &mut ir).unwrap();
            let ops: Vec<_> = ir.ops().map(|(_, op)| op).collect();
            assert_eq!(ops.len(), 1);
            assert_eq!(ops[0].code, OpCode::Copy);
            assert_eq!(ops[0].inputs[0].space, Space::Const);
            assert_eq!(ops[0].inputs[0].size, 16);
            let mut m = Machine::new(regfile::REG_FILE_BYTES);
            m.set_bits(bits);
            m.write_wide(&regfile::xmm(0), u128::MAX).unwrap();
            m.write_wide(&regfile::xmm(1), 0x123456789abcdef00102030405060708).unwrap();
            for (flag, _) in regfile::FLAG_BITS {
                m.write(&flag, 1).unwrap();
            }
            m.run(&ir, 0x1000, 0x1000 + bytes.len() as u64, 100).unwrap();
            assert_eq!(m.read_wide(&regfile::xmm(0)).unwrap(), 0);
            assert_eq!(m.read_wide(&regfile::xmm(1)).unwrap(), 0x123456789abcdef00102030405060708);
            for (flag, _) in regfile::FLAG_BITS {
                assert_eq!(m.read(&flag).unwrap(), 1);
            }
        }
        let mut o = Oracle::new(bits);
        o.check(|a| a.xorps(xmm0, xmm0)).unwrap();
        o.check(|a| a.xorpd(xmm0, xmm0)).unwrap();
        o.check(|a| a.pxor(xmm0, xmm0)).unwrap();
        o.check(|a| a.xorps(xmm0, xmm1)).unwrap();
    }
}

#[test]
fn a_memory_source_is_still_read_and_is_not_treated_as_a_zero_idiom() {
    for bits in [32, 64] {
        let mut a = CodeAssembler::new(bits).unwrap();
        if bits == 64 {
            a.xorps(xmm0, xmmword_ptr(rax)).unwrap();
        } else {
            a.xorps(xmm0, xmmword_ptr(eax)).unwrap();
        }
        let bytes = a.assemble(0x1000).unwrap();
        let mut ir = FuncIr::new();
        X86Lifter::new(bits).lift_bytes(&bytes, 0x1000, &mut ir).unwrap();
        assert!(ir.ops().any(|(_, op)| op.code == OpCode::Load));
        assert!(ir.ops().any(|(_, op)| op.code == OpCode::IntXor));
    }
}
