//! A guarded jump table: `cmp`/`ja` bound the selector, the jump indexes the
//! table with it. MSVC may schedule pushes between the guard and the jump;
//! the bound still holds while nothing there writes the selector.
use iced_x86::code_asm::*;
use iced_x86::{Decoder, DecoderOptions};
use vect_disasm::{Disassembler, GuardedTable};

const ORIGIN: u64 = 0x40_1000;
const TABLE: u64 = 0x40_2000;

/// Assembles `cmp ecx, 0Ah; ja out; <between>; jmp [ecx*4+TABLE]` and asks
/// the recogniser about the whole sequence.
fn guard_of(between: impl FnOnce(&mut CodeAssembler)) -> Option<GuardedTable> {
    let mut a = CodeAssembler::new(32).unwrap();
    let mut out = a.create_label();
    a.cmp(ecx, 0xA).unwrap();
    a.ja(out).unwrap();
    between(&mut a);
    a.jmp(dword_ptr(ecx * 4 + TABLE as i32)).unwrap();
    a.set_label(&mut out).unwrap();
    a.ret().unwrap();
    let bytes = a.assemble(ORIGIN).unwrap();
    let mut decoder = Decoder::with_ip(32, &bytes, ORIGIN, DecoderOptions::NONE);
    let mut parts = Vec::new();
    let mut at = 0usize;
    while decoder.can_decode() {
        let i = decoder.decode();
        parts.push((i.ip(), &bytes[at..at + i.len()]));
        at += i.len();
    }
    parts.pop(); // ret
    Disassembler::new(32).unwrap().guarded_jump_table(&parts)
}

#[test]
fn pushes_between_the_guard_and_the_jump_keep_the_bound() {
    let g = guard_of(|a| {
        a.push(ebx).unwrap();
        a.push(esi).unwrap();
    })
    .expect("the guard bounds the table");
    assert_eq!((g.table, g.slots), (TABLE, 11));
}

#[test]
fn an_instruction_writing_the_selector_voids_the_bound() {
    assert_eq!(guard_of(|a| a.pop(ecx).unwrap()), None);
    assert_eq!(guard_of(|a| a.mov(cl, 3).unwrap()), None);
}

#[test]
fn adjacent_guard_and_jump_still_recognised() {
    assert_eq!(guard_of(|_| {}).map(|g| g.slots), Some(11));
}
