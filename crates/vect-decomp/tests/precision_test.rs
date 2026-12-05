//! Uses of x87 values that may hold more than a `double`.

mod common;

use common::{ORIGIN32, Slice};
use iced_x86::IcedError;
use iced_x86::code_asm::*;
use vect_analysis::{
    apply_x87_helpers, build_ssa_with_purges, lift_function, recover_cfg, run_passes,
};
use vect_decomp::{DiagnosticKind, precision};
use vect_disasm::Disassembler;
use vect_ir::ImageHashMap;
use vect_lift::x86::{X86Lifter, X87Helper};

const FTOL: u64 = 0x40_9000;

/// Whether `f`, in which a call of [`FTOL`] is `_ftol`, has such a use.
fn marked(f: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> bool {
    let mut a = CodeAssembler::new(32).unwrap();
    f(&mut a).unwrap();
    let code = Slice { base: ORIGIN32, bytes: a.assemble(ORIGIN32).unwrap() };
    let cfg = recover_cfg(&code, &Disassembler::new(32).unwrap(), ORIGIN32, None);
    let lifter = X86Lifter::new(32);
    let low = lift_function(&code, &Disassembler::new(32).unwrap(), &cfg, &lifter);
    let ftol = |at| (at == FTOL).then(|| X87Helper::new("int32", true)).flatten();
    let low = apply_x87_helpers(low, &ftol, &|_| None);
    let none = ImageHashMap::default();
    let mut ssa = build_ssa_with_purges(&low, &cfg, &lifter.layout(), &none).unwrap();
    run_passes(&mut ssa);
    precision(&ssa).is_some_and(|d| d.kind == DiagnosticKind::Precision)
}

#[test]
fn a_result_of_a_call_may_be_wider_than_a_double() {
    assert!(marked(|a| {
        a.call(0x40_8000)?;
        a.fchs()?;
        a.call(FTOL)?;
        a.ret()
    }));
}

#[test]
fn a_loaded_value_is_a_double() {
    assert!(!marked(|a| {
        a.fld(qword_ptr(esp + 4))?;
        a.call(FTOL)?;
        a.ret()
    }));
    // The store rounds what the call left.
    assert!(!marked(|a| {
        a.call(0x40_8000)?;
        a.fstp(qword_ptr(0x50_0000))?;
        a.fld(qword_ptr(0x50_0000))?;
        a.call(FTOL)?;
        a.ret()
    }));
}
