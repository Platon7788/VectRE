//! SDM count/defined-flag specification independently of the remu64 witness.
mod oracle;
use iced_x86::code_asm::*;
use oracle::{Oracle, OracleError};
use vect_ir::{FuncIr, OpCode, Varnode};
use vect_lift::x86::{X86Lifter, regfile};
use vect_vir_interp::Machine;

fn instruction(
    a: &mut CodeAssembler,
    width: u16,
    leading: bool,
    alias: bool,
) -> Result<(), IcedError> {
    match (width, leading, alias) {
        (2, false, false) => a.tzcnt(ax, cx),
        (2, false, true) => a.tzcnt(ax, ax),
        (4, false, false) => a.tzcnt(eax, ecx),
        (4, false, true) => a.tzcnt(eax, eax),
        (8, false, false) => a.tzcnt(rax, rcx),
        (8, false, true) => a.tzcnt(rax, rax),
        (2, true, false) => a.lzcnt(ax, cx),
        (2, true, true) => a.lzcnt(ax, ax),
        (4, true, false) => a.lzcnt(eax, ecx),
        (4, true, true) => a.lzcnt(eax, eax),
        (8, true, false) => a.lzcnt(rax, rcx),
        (8, true, true) => a.lzcnt(rax, rax),
        _ => unreachable!(),
    }
}

#[test]
fn counts_zero_power_boundaries_all_16_bit_values_aliases_and_defined_flags() {
    let mut checked = 0u64;
    for bits in [32, 64] {
        for width in [2u16, 4, 8].into_iter().filter(|&w| w != 8 || bits == 64) {
            let bit_width = u32::from(width) * 8;
            let mask = u64::MAX >> (64 - bit_width);
            let values: Vec<u64> = if width == 2 {
                (0..=u16::MAX as u64).collect()
            } else {
                let mut v = vec![0, mask];
                for n in 0..bit_width {
                    let p = 1u64 << n;
                    v.extend([p, p - 1, p.wrapping_add(1) & mask]);
                }
                let mut seed = 0xd4e12c77d57b923au64;
                for _ in 0..512 {
                    seed ^= seed << 13;
                    seed ^= seed >> 7;
                    seed ^= seed << 17;
                    v.push(seed & mask);
                }
                v.sort_unstable();
                v.dedup();
                v
            };
            for leading in [false, true] {
                for alias in [false, true] {
                    let mut asm = CodeAssembler::new(bits).unwrap();
                    instruction(&mut asm, width, leading, alias).unwrap();
                    let bytes = asm.assemble(0x1000).unwrap();
                    let mut ir = FuncIr::new();
                    X86Lifter::new(bits).lift_bytes(&bytes, 0x1000, &mut ir).unwrap();
                    assert!(!ir.ops().any(|(_, o)| matches!(o.code, OpCode::Intrinsic(_))));
                    assert!(ir.len() <= 64, "bounded logarithmic expansion: {}", ir.len());
                    let mut machine = Machine::new(regfile::REG_FILE_BYTES);
                    for &value in &values {
                        let input = 0xa55a1234d00d0000u64 & !mask | value;
                        let initial = if alias { input } else { 0xdeadbeef12345678 };
                        machine.write(&Varnode::reg(0, 8), initial).unwrap();
                        machine.write(&Varnode::reg(8, 8), input).unwrap();
                        machine.write(&regfile::CF, 1).unwrap();
                        machine.write(&regfile::ZF, 1).unwrap();
                        machine.run(&ir, 0x1000, 0x1000 + bytes.len() as u64, 100).unwrap();
                        let expected = if leading {
                            value.leading_zeros() - (64 - bit_width)
                        } else {
                            value.trailing_zeros().min(bit_width)
                        } as u64;
                        let full = if width == 2 { initial & !0xffff | expected } else { expected };
                        let register = Varnode::reg(0, if bits == 64 { 8 } else { 4 });
                        let actual = machine.read(&register).unwrap();
                        assert_eq!(
                            actual,
                            if bits == 64 { full } else { full & u32::MAX as u64 },
                            "bits={bits} width={width} leading={leading} alias={alias} input={value:#x}"
                        );
                        assert_eq!(machine.read(&regfile::CF).unwrap(), u64::from(value == 0));
                        assert_eq!(machine.read(&regfile::ZF).unwrap(), u64::from(expected == 0));
                        checked += 1;
                    }
                }
            }
        }
    }
    eprintln!("independent result/CF/ZF/width/alias specifications: {checked} cases");
    assert!(checked >= 524288);
}

#[test]
fn remu64_witness_compares_registers_memory_and_defined_flags_in_both_modes() {
    for bits in [32, 64] {
        let mut o = Oracle::new(bits);
        for width in [2, 4, 8].into_iter().filter(|&w| w != 8 || bits == 64) {
            for leading in [false, true] {
                for alias in [false, true] {
                    o.check(|a| instruction(a, width, leading, alias)).unwrap();
                }
            }
        }
        o.check(|a| a.tzcnt(eax, dword_ptr(oracle::state::DATA as i64))).unwrap();
        o.check(|a| a.lzcnt(eax, dword_ptr(oracle::state::DATA as i64))).unwrap();
        o.check(|a| a.tzcnt(ax, word_ptr(oracle::state::DATA as i64))).unwrap();
        o.check(|a| a.lzcnt(ax, word_ptr(oracle::state::DATA as i64))).unwrap();
        if bits == 64 {
            o.check(|a| a.tzcnt(rax, qword_ptr(oracle::state::DATA as i64))).unwrap();
            o.check(|a| a.lzcnt(rax, qword_ptr(oracle::state::DATA as i64))).unwrap();
        }
        let control = o.check_against_wrong_lift(|a| a.tzcnt(ecx, eax));
        assert!(
            matches!(control, Err(OracleError::Diverged(_))),
            "negative control must reach comparison: {control:?}"
        );
    }
}

#[test]
fn memory_zero_boundaries_address_aliases_and_missing_memory_are_checked() {
    use vect_vir_interp::InterpError;
    const DATA: u64 = 0x2000;
    for bits in [32, 64] {
        for width in [2u16, 4, 8].into_iter().filter(|&w| w != 8 || bits == 64) {
            let bit_width = u32::from(width) * 8;
            let mask = u64::MAX >> (64 - bit_width);
            for leading in [false, true] {
                let mut asm = CodeAssembler::new(bits).unwrap();
                // The destination is also the address base: EA must be read first.
                match (bits, width, leading) {
                    (32, 2, false) => asm.tzcnt(ax, word_ptr(eax)),
                    (32, 2, true) => asm.lzcnt(ax, word_ptr(eax)),
                    (32, 4, false) => asm.tzcnt(eax, dword_ptr(eax)),
                    (32, 4, true) => asm.lzcnt(eax, dword_ptr(eax)),
                    (64, 2, false) => asm.tzcnt(ax, word_ptr(rax)),
                    (64, 2, true) => asm.lzcnt(ax, word_ptr(rax)),
                    (64, 4, false) => asm.tzcnt(eax, dword_ptr(rax)),
                    (64, 4, true) => asm.lzcnt(eax, dword_ptr(rax)),
                    (64, 8, false) => asm.tzcnt(rax, qword_ptr(rax)),
                    (64, 8, true) => asm.lzcnt(rax, qword_ptr(rax)),
                    _ => unreachable!(),
                }
                .unwrap();
                let bytes = asm.assemble(0x1000).unwrap();
                let mut ir = FuncIr::new();
                X86Lifter::new(bits).lift_bytes(&bytes, 0x1000, &mut ir).unwrap();
                for value in [0, 1, 2, 1 << (bit_width - 1), mask] {
                    let mut m = Machine::new(regfile::REG_FILE_BYTES);
                    m.set_bits(bits);
                    m.map(DATA, width as usize);
                    m.write(&Varnode::ram(DATA, width), value).unwrap();
                    m.write(&Varnode::reg(0, 8), DATA).unwrap();
                    m.run(&ir, 0x1000, 0x1000 + bytes.len() as u64, 100).unwrap();
                    let expected = if leading {
                        value.leading_zeros() - (64 - bit_width)
                    } else {
                        value.trailing_zeros().min(bit_width)
                    } as u64;
                    assert_eq!(m.read(&Varnode::reg(0, width)).unwrap(), expected);
                    assert_eq!(m.read(&Varnode::ram(DATA, width)).unwrap(), value);
                    assert_eq!(m.read(&regfile::CF).unwrap(), u64::from(value == 0));
                    assert_eq!(m.read(&regfile::ZF).unwrap(), u64::from(expected == 0));
                }
                let mut absent = Machine::new(regfile::REG_FILE_BYTES);
                absent.set_bits(bits);
                absent.write(&Varnode::reg(0, 8), DATA).unwrap();
                assert_eq!(
                    absent.run(&ir, 0x1000, 0x1000 + bytes.len() as u64, 100),
                    Err(InterpError::Unmapped { addr: DATA })
                );
                assert_eq!(absent.read(&Varnode::reg(0, 8)).unwrap(), DATA);
            }
        }
    }
}
