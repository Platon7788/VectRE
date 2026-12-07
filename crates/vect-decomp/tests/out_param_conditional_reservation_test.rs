//! PUSH ECX reserves a slot, but the bytes it saved are an ABI input
//! only if something can observe them. A status-dependent write does not
//! make the pointer an unconditional OutParam.
mod common;

use common::{ORIGIN32, budget, build, build_from};
use iced_x86::code_asm::*;
use vect_analysis::oracle2::{FUEL, STACK, seed_machine};
use vect_decomp::abi::RCX;
use vect_decomp::frame::{Frame, Rel, SlotKind};
use vect_decomp::{Abi, Convention, ParamLoc, Signature, analyze_frame, infer_signature};
use vect_ir::{ImageHashMap, OpCode, Operand, SsaFunc, Varnode};
use vect_vir_interp::Stop;
use vect_vir_interp::states::states;

const CALLEE_OFF: u64 = 0x40;
const CALLEE: u64 = ORIGIN32 + CALLEE_OFF;
const UNKNOWN: u64 = CALLEE + 0x120;
const RETURN: u64 = ORIGIN32 + 0x200;
const OLD: u64 = 0x5566_7799;
const REPLACEMENT: i32 = 0x1234_5678;
const OBSERVED: u64 = STACK + 0x48;

#[derive(Clone, Copy, Debug)]
enum Effect {
    Complete,
    ReadBeforeWrite,
    OmitStatusOne,
    ShortWrite,
    ReturnsPointer,
}

fn callee(effect: Effect) -> SsaFunc {
    callee_with_entry_call(effect, false)
}

fn callee_with_entry_call(effect: Effect, forward_eax: bool) -> SsaFunc {
    build_from(
        32,
        CALLEE_OFF,
        |a| {
            for _ in 0..CALLEE_OFF {
                a.nop()?;
            }
            if forward_eax {
                // The helper sees live entry EAX, before any reset.
                a.call(UNKNOWN)?;
            }
            let (mut failure, mut done) = (a.create_label(), a.create_label());
            a.mov(eax, dword_ptr(esp + 8))?;
            a.cmp(eax, 1)?;
            a.ja(failure)?;
            a.mov(edx, dword_ptr(esp + 4))?;
            if matches!(effect, Effect::ReadBeforeWrite) {
                a.mov(ecx, dword_ptr(edx))?;
                a.mov(dword_ptr(OBSERVED), ecx)?;
            }
            if matches!(effect, Effect::OmitStatusOne) {
                a.test(eax, eax)?;
                a.jnz(done)?;
            }
            if matches!(effect, Effect::ShortWrite) {
                a.mov(byte_ptr(edx), 0x5a)?;
            } else {
                a.mov(ecx, eax)?;
                a.add(ecx, REPLACEMENT)?;
                a.mov(dword_ptr(edx), ecx)?;
            }
            a.set_label(&mut done)?;
            if !matches!(effect, Effect::ReturnsPointer) {
                a.xor(edx, edx)?;
            }
            a.ret()?;
            a.set_label(&mut failure)?;
            a.mov(eax, 2)?;
            a.ret()
        },
        &ImageHashMap::default(),
    )
}

fn caller(real_ecx_argument: bool) -> SsaFunc {
    build(32, |a| {
        let (mut read, mut done) = (a.create_label(), a.create_label());
        a.push(ecx)?; // reserve the dword at entry ESP - 4
        if real_ecx_argument {
            a.push(ecx)?; // separately use entry ECX as the selector by value
        } else {
            a.push(dword_ptr(esp + 8))?; // selector is the caller's stack argument
        }
        a.lea(eax, dword_ptr(esp + 4))?;
        a.push(eax)?;
        a.call(CALLEE)?;
        a.add(esp, 8)?;
        a.test(eax, eax)?;
        a.jz(read)?;
        a.cmp(eax, 1)?;
        a.je(read)?;
        a.mov(eax, u32::MAX)?;
        a.jmp(done)?;
        a.set_label(&mut read)?;
        a.mov(eax, dword_ptr(esp))?;
        a.set_label(&mut done)?;
        a.pop(ecx)?;
        a.ret()
    })
}

/// Check status, memory writes, and the observable pre-read on real lifted
/// callee bytes. Run the callee itself: the SSA interpreter stubs CALL.
fn check_callee_bytes(ssa: &SsaFunc, effect: Effect) {
    assert_eq!(ssa.entry_addr, CALLEE);
    let eax_vn = Varnode::reg(0, 4);
    let out = STACK + 0x40;
    let seed = &states()[0];
    for status in 0..=2 {
        let mut m = seed_machine(seed, 32, None);
        for (addr, value) in
            [(STACK, RETURN), (STACK + 4, out), (STACK + 8, status), (out, OLD), (OBSERVED, 0)]
        {
            m.write(&Varnode::ram(addr, 4), value).unwrap();
        }
        assert_eq!(m.run_ssa(ssa, ssa.entry_addr, ssa.end, FUEL).unwrap(), Stop::Left(RETURN));
        assert_eq!(m.read(&eax_vn).unwrap(), status);
        if status < 2 {
            let edx_vn = Varnode::reg(16, 4);
            let expected_edx = if matches!(effect, Effect::ReturnsPointer) { out } else { 0 };
            assert_eq!(m.read(&edx_vn).unwrap(), expected_edx);
        }
        let expected = match (effect, status) {
            (_, 2) | (Effect::OmitStatusOne, 1) => OLD,
            (Effect::ShortWrite, _) => (OLD & !0xff) | 0x5a,
            _ => REPLACEMENT as u64 + status,
        };
        assert_eq!(m.read(&Varnode::ram(out, 4)).unwrap(), expected, "{effect:?}, status {status}");
        let observed =
            if matches!(effect, Effect::ReadBeforeWrite) && status < 2 { OLD } else { 0 };
        assert_eq!(m.read(&Varnode::ram(OBSERVED, 4)).unwrap(), observed);
    }
}

fn check_caller(ssa: &SsaFunc, frame: &Frame) -> u64 {
    assert!(frame.balanced);
    let site = frame.calls.iter().find(|c| c.target == Some(CALLEE)).expect("typed direct call");
    assert_eq!(site.sp, Some(-12));
    assert!(
        frame.slots.iter().any(|slot| {
            slot.offset == -4 && slot.size == 4 && slot.kind == SlotKind::Local && !slot.opaque()
        }),
        "expected the addressable reservation at ESP(entry)-4: {:?}",
        frame.slots
    );
    let mut matching = ssa.blocks.iter().flat_map(|b| &b.ops).filter(|op| {
        matches!(
            (op.code, op.inputs.as_slice()),
            (OpCode::Store, [Operand::Value(dst), Operand::Value(val)])
                if frame.rel[dst.index()] == Rel::Known(-12)
                    && frame.rel[val.index()] == Rel::Known(-4)
        )
    });
    let pass = matching.next().expect("store of &reservation to the first argument");
    assert!(pass.addr < site.at && matching.next().is_none());
    site.at
}

fn inferred_ecx(effect: Effect, real_ecx_argument: bool) -> bool {
    inferred_ecx_in(effect, &caller(real_ecx_argument))
}

fn inferred_ecx_in(effect: Effect, caller: &SsaFunc) -> bool {
    let abi = Abi::for_bits(32);
    let callee = callee(effect);
    check_callee_bytes(&callee, effect);
    let frame = analyze_frame(&callee, &abi, budget());
    assert!(frame.value.balanced);
    let callee_sig = infer_signature(&callee, &frame.value, &abi, &[], &[], budget());
    assert!(callee_sig.done, "{:?}", callee_sig.diagnostics);
    assert_eq!(callee_sig.value.convention, Convention::Cdecl);
    let places: Vec<_> = callee_sig.value.params.iter().map(|p| p.loc).collect();
    assert_eq!(places, [ParamLoc::Stack { offset: 4 }, ParamLoc::Stack { offset: 8 }]);
    // Use body-derived evidence only. None of the callees writes on failure.
    assert!(callee_sig.value.out_params.is_empty());
    let reservations = &callee_sig.value.reservation_access;
    match effect {
        Effect::Complete => assert!(
            reservations
                .iter()
                .any(|o| { o.index == 0 && o.incomplete_statuses.as_deref() == Some(&[2]) })
        ),
        Effect::ReadBeforeWrite | Effect::ReturnsPointer => assert!(reservations.is_empty()),
        Effect::OmitStatusOne | Effect::ShortWrite => assert!(
            reservations.iter().any(|o| { o.index == 0 && o.incomplete_statuses.is_none() })
        ),
    }

    caller_takes_ecx(caller, &callee_sig.value)
}

fn caller_takes_ecx(caller: &SsaFunc, callee_sig: &Signature) -> bool {
    let abi = Abi::for_bits(32);
    let frame = analyze_frame(caller, &abi, budget());
    let at = check_caller(caller, &frame.value);
    let sig = infer_signature(caller, &frame.value, &abi, &[(at, callee_sig)], &[], budget());
    assert!(sig.done, "{:?}", sig.diagnostics);
    sig.value.params.iter().any(|p| matches!(p.loc, ParamLoc::Reg(r) if r.offset == RCX.offset))
}

#[test]
fn the_success_guard_does_not_make_entry_ecx_an_argument() {
    assert!(!inferred_ecx(Effect::Complete, false), "only statuses 0 and 1 can read the slot");
}

#[test]
fn the_result_of_another_call_does_not_justify_a_read() {
    let caller = build(32, |a| {
        let mut done = a.create_label();
        a.push(ecx)?;
        a.push(dword_ptr(esp + 8))?;
        a.lea(eax, dword_ptr(esp + 4))?;
        a.push(eax)?;
        a.call(CALLEE)?;
        a.add(esp, 8)?;
        a.call(CALLEE + 0x120)?;
        a.test(eax, eax)?;
        a.jnz(done)?;
        a.mov(eax, dword_ptr(esp))?;
        a.set_label(&mut done)?;
        a.pop(ecx)?;
        a.ret()
    });
    assert!(inferred_ecx_in(Effect::Complete, &caller));
}

#[test]
fn an_unwritten_success_or_partial_write_keeps_entry_ecx() {
    for effect in [Effect::OmitStatusOne, Effect::ShortWrite] {
        assert!(inferred_ecx(effect, false), "{effect:?} leaves the input observable");
    }
}

#[test]
fn a_pre_read_or_a_separate_by_value_argument_keeps_entry_ecx() {
    assert!(inferred_ecx(Effect::ReadBeforeWrite, false));
    assert!(inferred_ecx(Effect::Complete, true));
    assert!(inferred_ecx(Effect::ReturnsPointer, false));
}

/// The caller uses the result flag, never the addressable slot's contents.
/// The only load of the slot is the volatile ECX restore just before RET.
fn status_only_caller() -> SsaFunc {
    status_only_caller_with_reuse(false)
}

fn status_only_caller_with_reuse(reuse_outgoing_pointer: bool) -> SsaFunc {
    let caller = build(32, |a| {
        a.push(ecx)?;
        a.push(dword_ptr(esp + 8))?;
        a.lea(eax, dword_ptr(esp + 4))?;
        a.push(eax)?;
        a.call(CALLEE)?;
        if reuse_outgoing_pointer {
            // No store or stack cleanup between calls: the pointer is still arg 1.
            a.call(UNKNOWN)?;
        }
        a.add(esp, 8)?;
        a.test(eax, eax)?;
        a.setne(al)?;
        a.movzx(eax, al)?;
        a.pop(ecx)?;
        a.ret()
    });
    let abi = Abi::for_bits(32);
    let frame = analyze_frame(&caller, &abi, budget()).value;
    let ops = || caller.blocks.iter().flat_map(|b| &b.ops);
    let ret = ops().find(|op| op.code == OpCode::Return).expect("fixture RET").addr;
    for op in ops().filter(|op| op.code == OpCode::Load) {
        if let Some(Operand::Value(addr)) = op.inputs.first()
            && frame.rel[addr.index()] == Rel::Known(-4)
        {
            assert_eq!(op.addr, ret - 1, "only the epilogue may load the reservation");
        }
    }
    caller
}

#[test]
fn an_unread_reservation_is_not_an_ecx_parameter_even_without_a_write() {
    // The callee can return status 1 without writing. Unlike the guarded
    // readback scenario, there is nothing requiring a write on any status.
    assert!(
        !inferred_ecx_in(Effect::OmitStatusOne, &status_only_caller()),
        "the reservation is never observed by either function"
    );
}

#[test]
fn a_switch_hint_alone_cannot_hide_entry_ecx() {
    use std::borrow::Cow;
    use vect_analysis::{CodeSource, build_ssa, lift_function, recover_cfg, run_passes};
    use vect_disasm::Disassembler;
    use vect_lift::x86::X86Lifter;

    struct Image {
        slice: common::Slice,
        read_only: bool,
    }

    impl CodeSource for Image {
        fn bytes_at(&self, addr: u64, len: usize) -> Option<Cow<'_, [u8]>> {
            self.slice.bytes_at(addr, len)
        }

        fn is_executable(&self, addr: u64) -> bool {
            self.slice.is_executable(addr)
        }

        fn is_read_only(&self, addr: u64, len: u64) -> bool {
            self.read_only
                && usize::try_from(len).ok().is_some_and(|len| self.bytes_at(addr, len).is_some())
        }
    }

    const MAP: u32 = ORIGIN32 as u32 + 0x80;
    const TABLE: u32 = MAP + 4;
    let mut a = CodeAssembler::new(32).unwrap();
    let (mut jump, mut case, mut default) = (a.create_label(), a.create_label(), a.create_label());
    a.push(ecx).unwrap();
    a.push(dword_ptr(esp + 8)).unwrap();
    a.lea(eax, dword_ptr(esp + 4)).unwrap();
    a.push(eax).unwrap();
    a.call(CALLEE).unwrap();
    a.add(esp, 8).unwrap();
    a.mov(eax, dword_ptr(esp + 8)).unwrap();
    a.cmp(eax, 2).unwrap();
    a.ja(default).unwrap();
    a.movzx(eax, byte_ptr(eax + MAP)).unwrap();
    a.set_label(&mut jump).unwrap();
    a.jmp(dword_ptr(eax * 4 + TABLE)).unwrap();
    for (label, result) in [(&mut case, 0), (&mut default, 1)] {
        a.set_label(label).unwrap();
        a.mov(eax, result).unwrap();
        a.pop(ecx).unwrap();
        a.ret().unwrap();
    }
    let encoded = a
        .assemble_options(ORIGIN32, iced_x86::BlockEncoderOptions::RETURN_NEW_INSTRUCTION_OFFSETS)
        .unwrap();
    let dispatch = encoded.label_ip(&jump).unwrap();
    let selected = encoded.label_ip(&case).unwrap();
    let end = ORIGIN32 + encoded.inner.code_buffer.len() as u64;
    let mut bytes = encoded.inner.code_buffer;
    assert!(end < u64::from(MAP));
    bytes.resize((u64::from(TABLE) - ORIGIN32) as usize, 0);
    bytes.extend_from_slice(&u32::try_from(selected).unwrap().to_le_bytes());
    bytes.extend_from_slice(&[0; 4]);
    let mut image = Image { slice: common::Slice { base: ORIGIN32, bytes }, read_only: true };
    let dis = Disassembler::new(32).unwrap();
    let lifter = X86Lifter::new(32);
    for complete in [true, false] {
        image.read_only = complete;
        let cfg = recover_cfg(&image, &dis, ORIGIN32, Some(end));
        assert_eq!(cfg.indirect_targets_complete(dispatch), complete);
        assert_eq!(cfg.block(cfg.block_at(dispatch).unwrap()).succs.len(), 1);
        let lifted = lift_function(&image, &dis, &cfg, &lifter);
        assert!(lifted.is_complete(), "{:?}", lifted.refused);
        let mut ssa = build_ssa(&lifted, &cfg, &lifter.layout()).unwrap();
        run_passes(&mut ssa);
        let branch = ssa.blocks.iter().find(|b| b.start <= dispatch && dispatch < b.end).unwrap();
        assert_eq!(ssa.indirect_targets_complete(branch), complete);
        assert_eq!(inferred_ecx_in(Effect::OmitStatusOne, &ssa), !complete);
    }
}

#[test]
fn an_observable_callee_pre_read_keeps_ecx_even_if_the_caller_ignores_the_slot() {
    assert!(
        inferred_ecx_in(Effect::ReadBeforeWrite, &status_only_caller()),
        "the callee's pre-read observes the caller's entry ECX"
    );
}

#[test]
fn an_unknown_second_call_can_read_the_reused_outgoing_pointer() {
    let caller = status_only_caller_with_reuse(true);
    let abi = Abi::for_bits(32);
    let frame = analyze_frame(&caller, &abi, budget()).value;
    let [first, second] = frame.calls.as_slice() else {
        panic!("expected exactly two direct calls");
    };
    assert_eq!((first.target, second.target), (Some(CALLEE), Some(UNKNOWN)));
    assert_eq!((first.sp, second.sp), (Some(-12), Some(-12)));
    assert_eq!(second.at, first.at + 5);
    assert!(
        inferred_ecx_in(Effect::OmitStatusOne, &caller),
        "the second call can observe entry ECX through the still-live stack pointer word"
    );
}

#[test]
fn a_borrower_can_forward_entry_eax_to_an_unknown_helper() {
    let abi = Abi::for_bits(32);
    let effect = Effect::OmitStatusOne;
    let callee = callee_with_entry_call(effect, true);
    // The interpreter stubs CALL; only the ordinary stack-parameter body is observed.
    check_callee_bytes(&callee, effect);
    let frame = analyze_frame(&callee, &abi, budget()).value;
    let [helper] = frame.calls.as_slice() else {
        panic!("expected one unknown helper call");
    };
    assert_eq!((helper.at, helper.target, helper.sp), (CALLEE, Some(UNKNOWN), Some(0)));
    let sig = infer_signature(&callee, &frame, &abi, &[], &[], budget());
    assert!(sig.done, "{:?}", sig.diagnostics);
    assert!(sig.value.out_params.is_empty());
    assert!(
        caller_takes_ecx(&status_only_caller(), &sig.value),
        "the unknown entry call can observe entry ECX through the caller's EAX pointer"
    );
}

#[test]
fn an_open_continuation_does_not_prove_the_reservation_unread() {
    let caller = build(32, |a| {
        let mut uncovered = a.create_label();
        a.push(ecx)?;
        a.push(dword_ptr(esp + 8))?;
        a.lea(eax, dword_ptr(esp + 4))?;
        a.push(eax)?;
        a.call(CALLEE)?;
        a.add(esp, 8)?;
        a.test(eax, eax)?;
        a.jnz(uncovered)?;
        a.pop(ecx)?;
        a.ret()?;
        a.set_label(&mut uncovered)?;
        a.nop()
    });
    let outside = caller
        .blocks
        .iter()
        .find(|b| b.end == caller.end && b.start == caller.end - 1)
        .expect("fixture NOP at the analyzed extent");
    assert!(outside.ops.is_empty() && outside.succs.is_empty());
    let [pred] = outside.preds.as_slice() else {
        panic!("expected a reachable, uncovered continuation");
    };
    assert!(matches!(
        caller.block(*pred).ops.last(),
        Some(op)
            if op.code == OpCode::CBranch
                && matches!(op.inputs.first(), Some(Operand::Const { value, .. })
                    if *value == outside.start)
    ));
    assert!(
        inferred_ecx_in(Effect::OmitStatusOne, &caller),
        "the uncovered continuation might observe entry ECX"
    );
}

/// Second reading (G1 task 5): the caller reads the slot only on the status
/// the callee leaves unwritten (2): entry ECX is observed.
#[test]
fn a_read_on_the_unwritten_status_keeps_entry_ecx() {
    let caller = build(32, |a| {
        let (mut read, mut done) = (a.create_label(), a.create_label());
        a.push(ecx)?;
        a.push(dword_ptr(esp + 8))?;
        a.lea(eax, dword_ptr(esp + 4))?;
        a.push(eax)?;
        a.call(CALLEE)?;
        a.add(esp, 8)?;
        a.cmp(eax, 2)?;
        a.je(read)?;
        a.xor(eax, eax)?;
        a.jmp(done)?;
        a.set_label(&mut read)?;
        a.mov(eax, dword_ptr(esp))?;
        a.set_label(&mut done)?;
        a.pop(ecx)?;
        a.ret()
    });
    assert!(inferred_ecx_in(Effect::Complete, &caller), "status 2 leaves entry ECX in the slot");
}

/// Second reading: a byte read of the slot on the unwritten status is a read.
#[test]
fn a_byte_read_on_the_unwritten_status_keeps_entry_ecx() {
    let caller = build(32, |a| {
        let mut done = a.create_label();
        a.push(ecx)?;
        a.push(dword_ptr(esp + 8))?;
        a.lea(eax, dword_ptr(esp + 4))?;
        a.push(eax)?;
        a.call(CALLEE)?;
        a.add(esp, 8)?;
        a.cmp(eax, 1)?;
        a.jbe(done)?;
        a.movzx(eax, byte_ptr(esp + 3))?;
        a.set_label(&mut done)?;
        a.pop(ecx)?;
        a.ret()
    });
    assert!(inferred_ecx_in(Effect::Complete, &caller));
}

/// Second reading: after the loan, the slot's address goes to an unknown
/// function, which may read it on every status.
#[test]
fn the_slot_address_passed_to_an_unknown_call_keeps_entry_ecx() {
    let caller = build(32, |a| {
        a.push(ecx)?;
        a.push(dword_ptr(esp + 8))?;
        a.lea(eax, dword_ptr(esp + 4))?;
        a.push(eax)?;
        a.call(CALLEE)?;
        a.add(esp, 8)?;
        a.lea(eax, dword_ptr(esp))?;
        a.push(eax)?;
        a.call(UNKNOWN)?;
        a.add(esp, 4)?;
        a.pop(ecx)?;
        a.ret()
    });
    assert!(inferred_ecx_in(Effect::Complete, &caller));
}

/// Second reading: the slot's address kept in a callee-saved register
/// across the call and read through it on the unwritten status.
#[test]
fn a_read_through_a_saved_copy_of_the_address_keeps_entry_ecx() {
    let caller = build(32, |a| {
        let mut done = a.create_label();
        a.push(esi)?;
        a.push(ecx)?;
        a.lea(esi, dword_ptr(esp))?;
        a.push(dword_ptr(esp + 12))?;
        a.push(esi)?;
        a.call(CALLEE)?;
        a.add(esp, 8)?;
        a.cmp(eax, 2)?;
        a.jne(done)?;
        a.mov(eax, dword_ptr(esi))?;
        a.set_label(&mut done)?;
        a.pop(ecx)?;
        a.pop(esi)?;
        a.ret()
    });
    let abi = Abi::for_bits(32);
    let callee = callee(Effect::Complete);
    let frame = analyze_frame(&callee, &abi, budget());
    let callee_sig = infer_signature(&callee, &frame.value, &abi, &[], &[], budget());
    let frame = analyze_frame(&caller, &abi, budget());
    let at = frame.value.calls.iter().find(|c| c.target == Some(CALLEE)).expect("call").at;
    let sig =
        infer_signature(&caller, &frame.value, &abi, &[(at, &callee_sig.value)], &[], budget());
    assert!(sig.done, "{:?}", sig.diagnostics);
    assert!(
        sig.value
            .params
            .iter()
            .any(|p| matches!(p.loc, ParamLoc::Reg(r) if r.offset == RCX.offset))
    );
}

/// Second reading: a status tested through arithmetic (`dec eax; jnz`)
/// reads the slot on statuses 0 and 2; 2 leaves entry ECX there.
#[test]
fn a_status_tested_through_arithmetic_keeps_entry_ecx() {
    let caller = build(32, |a| {
        let mut done = a.create_label();
        a.push(ecx)?;
        a.push(dword_ptr(esp + 8))?;
        a.lea(eax, dword_ptr(esp + 4))?;
        a.push(eax)?;
        a.call(CALLEE)?;
        a.add(esp, 8)?;
        a.dec(eax)?;
        a.jz(done)?;
        a.mov(eax, dword_ptr(esp))?;
        a.set_label(&mut done)?;
        a.pop(ecx)?;
        a.ret()
    });
    assert!(inferred_ecx_in(Effect::Complete, &caller));
}
