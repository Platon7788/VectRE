//! A write of a register's low byte, read back as that byte, reads nothing
//! of the register's old value: `mov cl, [m]; and cl, 0Fh` makes no `ecx`
//! input when `ecx` is overwritten next (MSVC /O2 `sub_401000` of lua: the
//! SSA slice fold, `vect_analysis::fold_slices`).
mod common;
use common::{budget, build};
use iced_x86::code_asm::*;
use vect_decomp::{Abi, Convention, ParamLoc, analyze_frame, infer_signature};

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
