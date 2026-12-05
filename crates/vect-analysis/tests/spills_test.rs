//! A value stored only for an x87 instruction to load is the value itself
//! (`forward_spills`), and the code still does the same (oracle 2).

mod oracle2;

use iced_x86::IcedError;
use iced_x86::code_asm::*;
use oracle2::{Agreement, Oracle2};
use vect_analysis::run_passes;
use vect_ir::OpCode;

/// The loads left by the passes.
fn loads(code: impl Fn(&mut CodeAssembler) -> Result<(), IcedError>) -> usize {
    let mut loads = 0;
    let result = Oracle2::new(32).check(code, |f| {
        run_passes(f);
        f.validate().unwrap();
        loads = f.blocks.iter().flat_map(|b| &b.ops).filter(|op| op.code == OpCode::Load).count();
    });
    let agreements = result.unwrap_or_else(|d| panic!("{d}"));
    assert!(agreements.iter().all(|a| matches!(a, Agreement::Same(_))), "{agreements:?}");
    loads
}

#[test]
fn a_stored_integer_is_what_fild_loads() {
    let with = |between: fn(&mut CodeAssembler) -> Result<(), IcedError>| {
        loads(|a| {
            a.mov(dword_ptr(esp - 8), eax)?;
            between(a)?;
            a.fild(dword_ptr(esp - 8))?;
            a.fstp(qword_ptr(esp - 24))
        })
    };
    assert_eq!(with(|_| Ok(())), 0);
    assert_eq!(with(|a| a.mov(dword_ptr(esp - 12), ecx)), 0, "another place");
    assert_eq!(with(|a| a.mov(byte_ptr(esp - 5), cl)), 1, "its last byte is written");
    assert_eq!(with(|a| a.mov(dword_ptr(esi), ecx)), 1, "a pointer may be there");
}

#[test]
fn what_fistp_stores_is_the_integer() {
    let halves = loads(|a| {
        a.fild(dword_ptr(esp - 4))?;
        a.fistp(qword_ptr(esp - 16))?;
        a.mov(eax, dword_ptr(esp - 16))?;
        a.mov(edx, dword_ptr(esp - 12))
    });
    assert_eq!(halves, 1, "the first `fild` has no store");
}

#[test]
fn an_ordinary_reload_stays() {
    let n = loads(|a| {
        a.mov(dword_ptr(esp - 8), eax)?;
        a.mov(ecx, dword_ptr(esp - 8))?;
        a.fild(dword_ptr(esp - 12))?;
        a.fstp(qword_ptr(esp - 24))
    });
    assert_eq!(n, 2);
}

#[test]
fn the_store_rounds_a_number_from_outside() {
    let n = loads(|a| {
        a.fstp(qword_ptr(esp - 16))?;
        a.fld(qword_ptr(esp - 16))?;
        a.fstp(qword_ptr(esp - 24))
    });
    assert_eq!(n, 1);
}
