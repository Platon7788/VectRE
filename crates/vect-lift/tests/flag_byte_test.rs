//! Independent SDM truth for AH/flags plus a differential remu64 witness.
mod oracle;

use oracle::{Oracle, OracleError};
use vect_ir::{FuncIr, OpCode, Varnode};
use vect_lift::x86::{X86Lifter, regfile};
use vect_vir_interp::Machine;

const CODE: u64 = 0x1000;

fn lift(bits: u32, bytes: &[u8]) -> FuncIr {
    let mut ir = FuncIr::new();
    X86Lifter::new(bits).lift_bytes(bytes, CODE, &mut ir).unwrap();
    assert!(!ir.ops().any(|(_, op)| matches!(op.code, OpCode::Intrinsic(_))));
    ir
}

fn flags(m: &mut Machine, bits: u8) {
    for (index, (flag, _)) in regfile::FLAG_BITS.into_iter().enumerate() {
        m.write(&flag, u64::from((bits >> index) & 1)).unwrap();
    }
}

#[test]
fn lahf_all_flags_preserves_flags_and_every_accumulator_byte_except_ah() {
    for bits in [32, 64] {
        let ir = lift(bits, &[0x9f]);
        for initial in [0, u64::MAX, 0xa1b2c3d4e5f60718] {
            for mask in 0u8..128 {
                let mut m = Machine::new(regfile::REG_FILE_BYTES);
                m.set_bits(bits);
                m.write(&Varnode::reg(0, 8), initial).unwrap();
                flags(&mut m, mask);
                m.run(&ir, CODE, CODE + 1, 100).unwrap();
                // Independent from FLAG_BITS: CF/PF/AF/ZF/SF are indices0..4;
                // reserved AH bits are 0/0/1 regardless of their previous value.
                let ah = 2
                    | (mask & 1)
                    | ((mask & 2) << 1)
                    | ((mask & 4) << 2)
                    | ((mask & 8) << 3)
                    | ((mask & 16) << 3);
                assert_eq!(
                    m.read(&Varnode::reg(0, 8)).unwrap(),
                    initial & !0xff00 | u64::from(ah) << 8
                );
                for (index, (flag, _)) in regfile::FLAG_BITS.into_iter().enumerate() {
                    assert_eq!(m.read(&flag).unwrap(), u64::from((mask >> index) & 1));
                }
            }
        }
    }
}

#[test]
fn sahf_all_ah_values_updates_only_five_flags_without_writing_any_register() {
    for bits in [32, 64] {
        let ir = lift(bits, &[0x9e]);
        for mask in 0u8..128 {
            for ah in 0u64..256 {
                let mut m = Machine::new(regfile::REG_FILE_BYTES);
                m.set_bits(bits);
                let accumulator = 0xa1b2c3d4e5f60018 | ah << 8;
                m.write(&Varnode::reg(0, 8), accumulator).unwrap();
                flags(&mut m, mask);
                m.run(&ir, CODE, CODE + 1, 100).unwrap();
                assert_eq!(m.read(&Varnode::reg(0, 8)).unwrap(), accumulator);
                for (flag, bit) in [
                    (regfile::CF, 0),
                    (regfile::PF, 2),
                    (regfile::AF, 4),
                    (regfile::ZF, 6),
                    (regfile::SF, 7),
                ] {
                    assert_eq!(m.read(&flag).unwrap(), (ah >> bit) & 1);
                }
                assert_eq!(m.read(&regfile::DF).unwrap(), u64::from((mask >> 5) & 1));
                assert_eq!(m.read(&regfile::OF).unwrap(), u64::from((mask >> 6) & 1));
            }
        }
    }
}

#[test]
fn flag_byte_transfers_match_remu64_in_both_modes_and_negative_control_diverges() {
    for bits in [32, 64] {
        let mut oracle = Oracle::new(bits);
        oracle.check(|a| a.lahf()).unwrap();
        oracle.check(|a| a.sahf()).unwrap();
        oracle
            .check(|a| {
                a.sahf()?;
                a.lahf()
            })
            .unwrap();
        let wrong = oracle.check_against_wrong_lift(|a| a.lahf());
        assert!(matches!(wrong, Err(OracleError::Diverged(_))), "{wrong:?}");
    }
}

#[test]
fn invalid_lock_and_architecturally_undefined_bswap16_stay_refused() {
    for bits in [32, 64] {
        for bytes in [&[0xf0, 0x9e][..], &[0xf0, 0x9f], &[0x66, 0x0f, 0xc8]] {
            let mut ir = FuncIr::new();
            assert!(X86Lifter::new(bits).lift_bytes(bytes, CODE, &mut ir).is_err());
        }
    }
}
