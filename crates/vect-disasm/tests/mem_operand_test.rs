//! LST-2: явный операнд памяти — база, смещение со знаком, доступ.

use vect_disasm::{Disassembler, MemAccess, MemBase, MemOperand};

const AT: u64 = 0x1000;

fn op(bits: u32, bytes: &[u8]) -> Option<MemOperand> {
    Disassembler::new(bits).expect("bitness").mem_operand(bytes, AT)
}

#[test]
fn ebp_reads_and_writes_carry_a_signed_displacement() {
    // mov edi, [ebp+0Ch]
    let m = op(32, &[0x8B, 0x7D, 0x0C]).expect("memory operand");
    assert_eq!((m.base, m.disp, m.access, m.size), (MemBase::Fp, 12, MemAccess::Read, 4));
    assert!(!m.indexed);
    // mov [ebp-8], eax
    let m = op(32, &[0x89, 0x45, 0xF8]).expect("memory operand");
    assert_eq!((m.base, m.disp, m.access), (MemBase::Fp, -8, MemAccess::Write));
    // add [ebp-4], 1
    let m = op(32, &[0x83, 0x45, 0xFC, 0x01]).expect("memory operand");
    assert_eq!(m.access, MemAccess::ReadWrite);
    assert!(m.access.writes());
}

#[test]
fn push_pop_and_call_report_only_the_explicit_operand() {
    // push dword [ebp+8] — операнд читается; запись в [esp-4] неявная.
    let m = op(32, &[0xFF, 0x75, 0x08]).expect("memory operand");
    assert_eq!((m.base, m.disp, m.access), (MemBase::Fp, 8, MemAccess::Read));
    // pop dword [esp+10h] — операнд пишется.
    let m = op(32, &[0x8F, 0x44, 0x24, 0x10]).expect("memory operand");
    assert_eq!((m.base, m.disp, m.access), (MemBase::Sp, 0x10, MemAccess::Write));
    // call [esp+4]
    let m = op(32, &[0xFF, 0x54, 0x24, 0x04]).expect("memory operand");
    assert_eq!(m.access, MemAccess::Read);
    // push eax, ret — явной памяти нет.
    assert_eq!(op(32, &[0x50]), None);
    assert_eq!(op(32, &[0xC3]), None);
}

#[test]
fn lea_takes_the_address_and_an_index_is_seen() {
    // lea ecx, [esp+eax*4+18h]
    let m = op(32, &[0x8D, 0x4C, 0x84, 0x18]).expect("memory operand");
    assert_eq!((m.base, m.disp, m.access), (MemBase::Sp, 0x18, MemAccess::Address));
    assert!(m.indexed);
}

#[test]
fn x64_rsp_rbp_and_rip_bases() {
    // mov rax, [rsp+20h]
    let m = op(64, &[0x48, 0x8B, 0x44, 0x24, 0x20]).expect("memory operand");
    assert_eq!((m.base, m.disp, m.size), (MemBase::Sp, 0x20, 8));
    // mov [rbp-10h], rcx
    let m = op(64, &[0x48, 0x89, 0x4D, 0xF0]).expect("memory operand");
    assert_eq!((m.base, m.disp, m.access), (MemBase::Fp, -0x10, MemAccess::Write));
    // mov rax, [rip+100h] — без базы.
    let m = op(64, &[0x48, 0x8B, 0x05, 0x00, 0x01, 0x00, 0x00]).expect("memory operand");
    assert_eq!(m.base, MemBase::None);
    // mov eax, [rcx+8] — другая база.
    assert_eq!(op(64, &[0x8B, 0x41, 0x08]).map(|m| m.base), Some(MemBase::Other));
}
