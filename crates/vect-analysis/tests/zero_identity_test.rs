//! Zero idioms preserve registers, flags and memory, including partial writes.
mod oracle2;
use iced_x86::code_asm::*;
use oracle2::{Agreement, Oracle2};
use vect_analysis::run_passes;
use vect_ir::{OpCode, Operand};

#[test]
fn self_xor_and_subtract_agree_with_low_on_all_32_states() {
    for bits in [32, 64] {
        for width in [1, 2, 4, 8] {
            if bits == 32 && width == 8 {
                continue;
            }
            for subtract in [false, true] {
                let result = Oracle2::new(bits).check(
                    |a| {
                        match (subtract, width) {
                            (false, 1) => a.xor(al, al)?,
                            (true, 1) => a.sub(al, al)?,
                            (false, 2) => a.xor(ax, ax)?,
                            (true, 2) => a.sub(ax, ax)?,
                            (false, 4) => a.xor(eax, eax)?,
                            (true, 4) => a.sub(eax, eax)?,
                            (false, 8) => a.xor(rax, rax)?,
                            (true, 8) => a.sub(rax, rax)?,
                            _ => unreachable!(),
                        }
                        let mut end = a.create_label();
                        a.jz(end)?;
                        a.mov(edx, 123)?;
                        a.set_label(&mut end)?;
                        a.ret()
                    },
                    |ssa| {
                        run_passes(ssa);
                    },
                );
                let results = result.unwrap_or_else(|d| panic!("{bits}/{width}/{subtract}: {d}"));
                assert_eq!(results.len(), 32);
                assert!(results.iter().all(|r| matches!(r, Agreement::Same(_))), "{results:?}");
            }
        }
    }
}

#[test]
fn distinct_operands_remain_live_and_a_wrong_zero_is_detected() {
    let oracle = Oracle2::new(64);
    let result = oracle
        .check(
            |a| {
                a.xor(rax, rcx)?;
                a.ret()
            },
            |ssa| {
                run_passes(ssa);
                assert!(ssa.blocks.iter().flat_map(|b| &b.ops).any(|op| op.code == OpCode::IntXor
                    && op.inputs.len() == 2
                    && op.inputs[0] != op.inputs[1]));
            },
        )
        .unwrap();
    assert!(result.iter().all(|r| matches!(r, Agreement::Same(_))));
    let corrupted = oracle.check(
        |a| {
            a.xor(rax, rax)?;
            a.ret()
        },
        |ssa| {
            run_passes(ssa);
            // `xor rax, rax` поднимается записью нуля (идиома обнуления, не
            // чтение rax): портится сама эта константа.
            let zero = ssa
                .blocks
                .iter_mut()
                .flat_map(|b| &mut b.ops)
                .flat_map(|op| op.inputs.iter_mut())
                .find(|i| matches!(i, Operand::Const { value: 0, size: 8 }))
                .unwrap();
            *zero = Operand::Const { value: 1, size: 8 };
        },
    );
    assert!(corrupted.is_err(), "oracle missed deliberately incorrect zero");
}
