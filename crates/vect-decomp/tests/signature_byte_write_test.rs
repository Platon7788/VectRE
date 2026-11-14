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
