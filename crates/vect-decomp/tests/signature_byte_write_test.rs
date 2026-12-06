//! A write of a register's low byte, read back as that byte, reads nothing
//! of the register's old value: `mov cl, [m]; and cl, 0Fh` makes no `ecx`
//! input when `ecx` is overwritten next (MSVC /O2 `sub_401000` of lua: the
//! SSA slice fold, `vect_analysis::fold_slices`).
mod common;
use common::{budget, build};
use iced_x86::code_asm::*;
use vect_decomp::{Abi, Convention, ParamLoc, analyze_frame, infer_signature};
use vect_ir::{Location, OpCode, Operand, SsaFunc, SsaOp, ValueId, Varnode};

#[test]
fn a_byte_written_and_read_back_is_no_register_input() {
    let ssa = build(32, |a| {
        let mut zero = a.create_label();
        a.mov(eax, dword_ptr(esp + 4))?;
        a.mov(cl, byte_ptr(eax + 8))?;
        a.and(cl, 0x0F)?;
        a.mov(ecx, eax)?;
        a.je(zero)?;
        a.mov(eax, 1)?;
        a.set_label(&mut zero)?;
        a.ret()
    });
    let abi = Abi::for_bits(32);
    let frame = analyze_frame(&ssa, &abi, budget()).value;
    let sig = infer_signature(&ssa, &frame, &abi, &[], &[], budget());
    assert!(sig.done, "{:?}", sig.diagnostics);
    assert_eq!(sig.value.convention, Convention::Cdecl, "{:?}", sig.value);
    assert!(
        sig.value.params.iter().all(|p| matches!(p.loc, ParamLoc::Stack { .. })),
        "{:?}",
        sig.value
    );
}

#[test]
fn a_byte_rewritten_in_a_loop_is_no_register_input() {
    // MSVC /O2 `sub_4102E0` of lua: `dl` is loaded, tested, masked and
    // stored on each pass. The loop's φs join whole `edx` versions, but only
    // `dl` is ever read — the entry `edx`'s other bytes reach no operation
    // (byte demand, `entry_uses::demanded_bytes`).
    let ssa = build(32, |a| {
        let mut top = a.create_label();
        let mut skip = a.create_label();
        a.mov(eax, dword_ptr(esp + 4))?;
        a.set_label(&mut top)?;
        a.mov(dl, byte_ptr(eax + 5))?;
        a.test(dl, 0x18)?;
        a.je(skip)?;
        a.and(dl, 0xFCu32 as i32)?;
        a.mov(byte_ptr(eax + 5), dl)?;
        a.set_label(&mut skip)?;
        a.mov(eax, dword_ptr(eax))?;
        a.test(eax, eax)?;
        a.jne(top)?;
        a.ret()
    });
    let abi = Abi::for_bits(32);
    let frame = analyze_frame(&ssa, &abi, budget()).value;
    let sig = infer_signature(&ssa, &frame, &abi, &[], &[], budget());
    assert_eq!(sig.value.convention, Convention::Cdecl, "{:?}", sig.value);
    assert!(
        sig.value.params.iter().all(|p| matches!(p.loc, ParamLoc::Stack { .. })),
        "{:?}",
        sig.value
    );
}

#[test]
fn a_value_taken_from_eax_is_the_last_parameter() {
    // `_aullshr`: the value in `edx:eax`, the count in `cl`.
    let ssa = build(32, |a| {
        a.shrd(eax, edx, cl)?;
        a.shr(edx, cl)?;
        a.ret()
    });
    let abi = Abi::for_bits(32);
    let frame = analyze_frame(&ssa, &abi, budget()).value;
    let sig = infer_signature(&ssa, &frame, &abi, &[], &[], budget()).value;
    let regs: Vec<_> = sig.params.iter().map(|p| p.loc).collect();
    let [count, high] = abi.fastcall_args else { panic!() };
    assert_eq!(regs, [*count, *high, abi.ret_int].map(ParamLoc::Reg), "{sig:?}");
}

#[test]
fn a_write_to_ah_takes_nothing_from_eax() {
    let ssa = build(32, |a| {
        let mut other = a.create_label();
        a.cmp(dword_ptr(esp + 4), 1)?;
        a.lahf()?;
        a.test(ah, 0x44)?;
        a.mov(eax, 1)?;
        a.jne(other)?;
        a.mov(eax, 2)?;
        a.set_label(&mut other)?;
        a.ret()
    });
    let abi = Abi::for_bits(32);
    let frame = analyze_frame(&ssa, &abi, budget()).value;
    let sig = infer_signature(&ssa, &frame, &abi, &[], &[], budget()).value;
    assert!(sig.params.iter().all(|p| matches!(p.loc, ParamLoc::Stack { .. })), "{sig:?}");
}

/// Guard against exercises whose lifter or optimized SSA already reduced the
/// whole register-name read to a byte. The addition must still name a 4-byte
/// SubPiece of the 8-byte ECX version assembled by the write to CL.
fn assert_wide_ecx_add(ssa: &SsaFunc) {
    let ops = || ssa.blocks.iter().flat_map(|b| &b.ops);
    let add = ops()
        .find(|o| {
            o.code == OpCode::IntAdd
                && o.output.is_some_and(|v| ssa.values[v.index()].size == 4)
                && matches!(o.inputs.get(1), Some(Operand::Const { value: 1, .. }))
        })
        .expect("one 32-bit add of 1 in the witness");
    let Some(Operand::Value(input)) = add.inputs.first() else {
        panic!("not a value feeding the wide add: {add:?}");
    };
    let slice = ops().find(|o| o.output == Some(*input)).expect("add input def");
    assert_eq!(slice.code, OpCode::SubPiece, "{slice:?}");
    let [Operand::Value(slot), Operand::Const { value: 0, .. }] = slice.inputs.as_slice() else {
        panic!("not a zero-offset slice: {slice:?}");
    };
    assert_eq!(ssa.values[slot.index()].size, 8);
    let assembly = ops().find(|o| o.output == Some(*slot)).expect("slot def");
    assert_eq!(assembly.code, OpCode::Piece, "{assembly:?}");
    let Some(Operand::Value(byte)) = assembly.inputs.get(1) else {
        panic!("missing low operand: {assembly:?}");
    };
    assert_eq!(ssa.values[byte.index()].size, 1);
    assert!(ops().any(|o| o.code == OpCode::Load && o.output == Some(*byte)));
}

fn assert_ecx_parameter(ssa: &SsaFunc, expected: bool) {
    let abi = Abi::for_bits(32);
    let frame = analyze_frame(ssa, &abi, budget()).value;
    let sig = infer_signature(ssa, &frame, &abi, &[], &[], budget());
    assert!(sig.done, "{:?}", sig.diagnostics);
    let [ecx_slot, _] = abi.fastcall_args else { panic!("PE32 ABI") };
    assert_eq!(
        sig.value.params.iter().any(|p| p.loc == ParamLoc::Reg(*ecx_slot)),
        expected,
        "ECX parameter evidence: {:?}",
        sig.value
    );
}

#[test]
fn lea_of_a_fresh_low_byte_does_not_read_the_old_ecx() {
    let ssa = build(32, |a| {
        a.mov(edx, dword_ptr(esp + 4))?;
        a.mov(cl, byte_ptr(edx))?;
        a.lea(eax, dword_ptr(ecx + 1))?;
        a.mov(byte_ptr(edx), al)?;
        a.mov(ecx, 0)?;
        a.mov(eax, 0)?;
        a.ret()
    });
    assert_wide_ecx_add(&ssa);
    assert_ecx_parameter(&ssa, false);
}

#[test]
fn a_full_store_still_reads_the_high_bytes_of_the_lea_input() {
    let ssa = build(32, |a| {
        a.mov(edx, dword_ptr(esp + 4))?;
        a.mov(cl, byte_ptr(edx))?;
        a.lea(eax, dword_ptr(ecx + 1))?;
        a.mov(dword_ptr(edx), eax)?;
        a.mov(ecx, 0)?;
        a.mov(eax, 0)?;
        a.ret()
    });
    assert_wide_ecx_add(&ssa);
    assert_ecx_parameter(&ssa, true);
}

#[test]
fn a_narrow_store_does_not_hide_the_arithmetic_flags_reader() {
    let ssa = build(32, |a| {
        let mut nonzero = a.create_label();
        a.mov(edx, dword_ptr(esp + 4))?;
        a.mov(cl, byte_ptr(edx))?;
        a.add(ecx, 1)?;
        a.mov(byte_ptr(edx), cl)?;
        a.jne(nonzero)?;
        a.mov(byte_ptr(edx + 1), 0)?;
        a.set_label(&mut nonzero)?;
        a.mov(ecx, 0)?;
        a.mov(eax, 0)?;
        a.ret()
    });
    assert_wide_ecx_add(&ssa);
    assert_ecx_parameter(&ssa, true);
}

#[test]
fn an_implicit_eax_return_still_reads_the_transformed_argument() {
    let ssa = build(32, |a| {
        a.mov(edx, dword_ptr(esp + 4))?;
        a.mov(cl, byte_ptr(edx))?;
        a.lea(eax, dword_ptr(ecx + 1))?;
        a.mov(ecx, 0)?;
        a.ret()
    });
    assert_wide_ecx_add(&ssa);
    assert_ecx_parameter(&ssa, true);
}

const EXTERNAL_TARGET: u64 = 0x42_0000;

#[test]
fn a_call_can_read_ecx_before_the_later_overwrite() {
    let ssa = build(32, |a| {
        a.mov(edx, dword_ptr(esp + 4))?;
        a.mov(cl, byte_ptr(edx))?;
        a.lea(ecx, dword_ptr(ecx + 1))?;
        a.mov(byte_ptr(edx), cl)?;
        a.call(EXTERNAL_TARGET)?;
        a.mov(ecx, 0)?;
        a.mov(eax, 0)?;
        a.ret()
    });
    assert_wide_ecx_add(&ssa);
    assert!(ssa.blocks.iter().flat_map(|b| &b.ops).any(|o| {
        o.code == OpCode::Call
            && matches!(o.inputs.first(), Some(Operand::Const { value: EXTERNAL_TARGET, .. }))
    }));
    // The target operand is a constant; only implicit call state can read the
    // entire computed ECX. The store before it reads just the low byte, and
    // the return follows an independent overwrite.
    assert_ecx_parameter(&ssa, true);
}

#[test]
fn an_external_conditional_edge_can_read_ecx_before_the_fallthrough_overwrite() {
    let ssa = build(32, |a| {
        a.mov(edx, dword_ptr(esp + 4))?;
        a.mov(cl, byte_ptr(edx))?;
        a.lea(ecx, dword_ptr(ecx + 1))?;
        a.mov(byte_ptr(edx), cl)?;
        // The condition is independent of the transformed value.
        a.test(byte_ptr(edx + 1), 1)?;
        a.jne(EXTERNAL_TARGET)?;
        a.mov(ecx, 0)?;
        a.mov(eax, 0)?;
        a.ret()
    });
    assert_wide_ecx_add(&ssa);
    let branch = ssa
        .blocks
        .iter()
        .find(|b| {
            b.ops.iter().any(|o| {
                o.code == OpCode::CBranch
                    && matches!(
                        o.inputs.first(),
                        Some(Operand::Const { value: EXTERNAL_TARGET, .. })
                    )
            })
        })
        .expect("a conditional transfer to the external address survived optimization");
    assert_eq!(branch.succs.len(), 1, "only the fallthrough is part of this function");
    assert!(!ssa.blocks.iter().any(|b| b.start == EXTERNAL_TARGET));
    assert_ecx_parameter(&ssa, true);
}

fn defining_op(ssa: &SsaFunc, value: ValueId) -> &SsaOp {
    ssa.blocks
        .iter()
        .flat_map(|b| &b.ops)
        .find(|o| o.output == Some(value))
        .unwrap_or_else(|| panic!("expected a definition for {value:?}"))
}

fn operand_width(ssa: &SsaFunc, operand: Operand) -> u16 {
    match operand {
        Operand::Value(v) => ssa.values[v.index()].size,
        Operand::Const { size, .. } => size,
    }
}

/// Follow the byte actually stored through optimized SSA. Guard both its
/// index in the arithmetic result and the operation's full-width ECX read;
/// a lifter that already computed just a byte would not exercise B4 demand.
fn assert_store_demands_from_wide_ecx(ssa: &SsaFunc, operation: OpCode, wanted_byte: u16) {
    let store = ssa.blocks.iter().flat_map(|b| &b.ops).find(|o| o.code == OpCode::Store).unwrap();
    let mut value = store.inputs[1];
    assert_eq!(operand_width(ssa, value), 1, "{store:?}");
    let mut byte = 0;
    for _ in 0..16 {
        let Operand::Value(v) = value else { panic!("stored byte is constant, not {operation:?}") };
        let op = defining_op(ssa, v);
        if op.code == operation {
            assert_eq!(byte, wanted_byte, "{op:?}");
            assert!(ssa.values[v.index()].size >= 4, "arithmetic was narrowed: {op:?}");
            let Some(Operand::Value(input)) = op.inputs.first().copied() else {
                panic!("expected the variable ECX operand: {op:?}");
            };
            // x86 IMUL computes an eight-byte product of sign-extended
            // dwords. Its low result must still trace back to the full ECX.
            let input = match defining_op(ssa, input) {
                SsaOp { code: OpCode::IntSExt, inputs, .. } => match inputs.as_slice() {
                    [Operand::Value(x)] => *x,
                    _ => panic!("expected a sign-extended ECX operand"),
                },
                _ => input,
            };
            assert_eq!(ssa.values[input.index()].size, 4);
            let read = defining_op(ssa, input);
            assert_eq!(read.code, OpCode::SubPiece, "{read:?}");
            let [Operand::Value(slot), Operand::Const { value: 0, .. }] = read.inputs.as_slice()
            else {
                panic!("not a low dword register read: {read:?}");
            };
            assert_eq!(ssa.values[slot.index()].location, Location::Slot(Varnode::reg(8, 8)));
            assert_eq!(defining_op(ssa, *slot).code, OpCode::Piece);
            return;
        }
        match (op.code, op.inputs.as_slice()) {
            (OpCode::Copy, &[input]) => value = input,
            (OpCode::SubPiece, &[source, Operand::Const { value: offset, .. }]) => {
                value = source;
                byte += u16::try_from(offset).unwrap();
            }
            (OpCode::Piece, &[hi, lo]) => {
                let low_width = operand_width(ssa, lo);
                value = if byte < low_width {
                    lo
                } else {
                    byte -= low_width;
                    hi
                };
            }
            _ => panic!("stored byte did not trace to {operation:?}: {op:?}"),
        }
    }
    panic!("stored byte did not reach {operation:?}");
}

type AssembleAlu = fn(&mut CodeAssembler) -> Result<(), IcedError>;

#[test]
fn narrow_stores_of_modular_and_bitwise_results_ignore_unneeded_entry_bytes() {
    let cases: [(OpCode, AssembleAlu); 8] = [
        (OpCode::IntAdd, |a| a.add(ecx, 17)),
        (OpCode::IntSub, |a| a.sub(ecx, 17)),
        (OpCode::IntMult, |a| a.imul_3(ecx, ecx, 7)),
        (OpCode::IntNegate, |a| a.neg(ecx)),
        (OpCode::IntAnd, |a| a.and(ecx, 0x7F77_BF7F)),
        (OpCode::IntOr, |a| a.or(ecx, 0x4020_8040)),
        (OpCode::IntXor, |a| a.xor(ecx, 0x1234)),
        (OpCode::IntNot, |a| a.not(ecx)),
    ];
    for (operation, assemble) in cases {
        let ssa = build(32, |a| {
            a.mov(edx, dword_ptr(esp + 4))?;
            a.mov(cl, byte_ptr(edx))?;
            assemble(a)?;
            a.mov(byte_ptr(edx), cl)?;
            a.mov(ecx, 0)?;
            a.mov(eax, 0)?;
            a.ret()
        });
        assert_store_demands_from_wide_ecx(&ssa, operation, 0);
        assert_ecx_parameter(&ssa, false);
    }
}

#[test]
fn a_hole_below_the_required_byte_is_preserved_for_bitwise_but_not_for_add() {
    let cases: [(OpCode, AssembleAlu, bool); 2] = [
        (OpCode::IntXor, |a| a.xor(ecx, 0x1234), false),
        (OpCode::IntAdd, |a| a.add(ecx, 1), true),
    ];
    for (operation, assemble, expects_ecx) in cases {
        let ssa = build(32, |a| {
            a.mov(edx, dword_ptr(esp + 4))?;
            a.mov(ch, byte_ptr(edx))?;
            assemble(a)?;
            a.mov(byte_ptr(edx), ch)?;
            a.mov(ecx, 0)?;
            a.mov(eax, 0)?;
            a.ret()
        });
        // Only byte 1 is stored. XOR does not read the untouched byte 0;
        // adding one can carry from that old byte into the stored byte.
        assert_store_demands_from_wide_ecx(&ssa, operation, 1);
        assert_ecx_parameter(&ssa, expects_ecx);
    }
}

#[test]
fn a_live_ecx_phi_keeps_entry_bytes_only_when_the_call_can_read_them() {
    for with_call in [false, true] {
        let ssa = build(32, |a| {
            let mut other = a.create_label();
            let mut join = a.create_label();
            a.mov(edx, dword_ptr(esp + 4))?;
            a.mov(cl, byte_ptr(edx))?;
            a.test(byte_ptr(edx + 1), 1)?;
            a.jne(other)?;
            a.lea(ecx, dword_ptr(ecx + 1))?;
            a.jmp(join)?;
            a.set_label(&mut other)?;
            a.lea(ecx, dword_ptr(ecx + 2))?;
            a.set_label(&mut join)?;
            a.mov(byte_ptr(edx), cl)?;
            if with_call {
                a.call(EXTERNAL_TARGET)?;
            }
            a.mov(ecx, 0)?;
            a.mov(eax, 0)?;
            a.ret()
        });
        let (join, phi) = ssa
            .blocks
            .iter()
            .find_map(|b| {
                b.phis
                    .iter()
                    .find(|p| {
                        ssa.values[p.output.index()].location == Location::Slot(Varnode::reg(8, 8))
                    })
                    .map(|p| (b, p))
            })
            .expect("optimized SSA must still merge the two ECX versions");
        assert_eq!(phi.args.len(), 2);
        let mut increments = Vec::new();
        for &(_, arg) in &phi.args {
            let slot = defining_op(&ssa, arg);
            assert_eq!(slot.code, OpCode::Piece, "{slot:?}");
            let Some(Operand::Value(lo)) = slot.inputs.get(1) else {
                panic!("missing low dword feeding the ECX phi: {slot:?}");
            };
            assert_eq!(ssa.values[lo.index()].size, 4);
            let add = defining_op(&ssa, *lo);
            assert_eq!(add.code, OpCode::IntAdd, "{add:?}");
            let Some(Operand::Const { value, .. }) = add.inputs.get(1) else {
                panic!("expected a distinct constant on each input edge: {add:?}");
            };
            increments.push(*value);
        }
        increments.sort_unstable();
        assert_eq!(increments, [1, 2]);
        let store = join.ops.iter().find(|o| o.code == OpCode::Store).expect("live phi reader");
        let Operand::Value(stored) = store.inputs[1] else { panic!("not a live stored byte") };
        assert_eq!(ssa.values[stored.index()].size, 1);
        let read = defining_op(&ssa, stored);
        assert_eq!(read.code, OpCode::SubPiece, "{read:?}");
        assert!(matches!(
            read.inputs.as_slice(),
            [Operand::Value(v), Operand::Const { value: 0, .. }] if *v == phi.output
        ));
        assert_eq!(join.ops.iter().any(|o| o.code == OpCode::Call), with_call);
        assert_ecx_parameter(&ssa, with_call);
    }
}

#[test]
fn win64_a_fresh_dl_needs_old_rdx_only_for_the_full_store() {
    let abi = Abi::for_bits(64);
    let [rcx_slot, rdx_slot, ..] = abi.int_args else { panic!("Win64 ABI") };
    for full in [false, true] {
        let ssa = build(64, |a| {
            a.mov(dl, byte_ptr(rcx))?;
            a.lea(rax, qword_ptr(rdx + 1))?;
            if full {
                a.mov(qword_ptr(rcx), rax)?;
            } else {
                a.mov(byte_ptr(rcx), al)?;
            }
            // No old RDX or RAX bytes are handed back at the return.
            a.mov(edx, 0)?;
            a.mov(eax, 0)?;
            a.ret()
        });
        let store =
            ssa.blocks.iter().flat_map(|b| &b.ops).find(|o| o.code == OpCode::Store).unwrap();
        let Operand::Value(stored) = store.inputs[1] else { panic!("expected the LEA value") };
        assert_eq!(ssa.values[stored.index()].size, if full { 8 } else { 1 });
        let add = if full {
            defining_op(&ssa, stored)
        } else {
            let slice = defining_op(&ssa, stored);
            assert_eq!(slice.code, OpCode::SubPiece, "{slice:?}");
            let [Operand::Value(value), Operand::Const { value: 0, .. }] = slice.inputs.as_slice()
            else {
                panic!("not a low byte of the LEA result: {slice:?}");
            };
            assert_eq!(ssa.values[value.index()].size, 8);
            defining_op(&ssa, *value)
        };
        assert_eq!(add.code, OpCode::IntAdd, "{add:?}");
        let [Operand::Value(rdx_value), Operand::Const { value: 1, .. }] = add.inputs.as_slice()
        else {
            panic!("expected a full read of RDX + 1: {add:?}");
        };
        assert_eq!(ssa.values[rdx_value.index()].location, Location::Slot(*rdx_slot));
        let splice = defining_op(&ssa, *rdx_value);
        assert_eq!(splice.code, OpCode::Piece, "{splice:?}");
        let Some(Operand::Value(byte)) = splice.inputs.get(1) else {
            panic!("missing the new DL: {splice:?}");
        };
        assert_eq!(ssa.values[byte.index()].size, 1);
        assert_eq!(defining_op(&ssa, *byte).code, OpCode::Load);

        let frame = analyze_frame(&ssa, &abi, budget()).value;
        let sig = infer_signature(&ssa, &frame, &abi, &[], &[], budget());
        assert!(sig.done, "{:?}", sig.diagnostics);
        let takes = |slot| sig.value.params.iter().any(|p| p.loc == ParamLoc::Reg(slot));
        assert!(takes(*rcx_slot), "RCX is the actual load/store address: {:?}", sig.value);
        assert_eq!(takes(*rdx_slot), full, "RDX parameter evidence: {:?}", sig.value);
    }
}

#[test]
fn reading_only_an_extended_byte_still_needs_the_source_sign_byte() {
    let ssa = build(32, |a| {
        a.mov(edx, dword_ptr(esp + 4))?;
        a.mov(ch, byte_ptr(edx))?;
        a.xor(ecx, 0x1234)?;
        a.movsx(eax, cl)?;
        a.mov(byte_ptr(edx), ah)?;
        a.mov(ecx, 0)?;
        a.mov(eax, 0)?;
        a.ret()
    });
    let store = ssa.blocks.iter().flat_map(|b| &b.ops).find(|o| o.code == OpCode::Store).unwrap();
    let Operand::Value(stored) = store.inputs[1] else { panic!("expected a byte of MOVSX") };
    assert_eq!(ssa.values[stored.index()].size, 1);
    let read = defining_op(&ssa, stored);
    assert_eq!(read.code, OpCode::SubPiece, "{read:?}");
    let [Operand::Value(extended), Operand::Const { value: 1, .. }] = read.inputs.as_slice() else {
        panic!("store must read a byte above the source of the sign extension: {read:?}");
    };
    let extend = defining_op(&ssa, *extended);
    assert_eq!(extend.code, OpCode::IntSExt, "{extend:?}");
    assert_eq!(operand_width(&ssa, extend.inputs[0]), 1);
    // Filling CH does not define the old CL sign bit; AH observes it via
    // MOVSX even though neither CL itself nor the full EAX is stored.
    assert_ecx_parameter(&ssa, true);
}
