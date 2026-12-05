//! Идиома обнуления общего регистра: `xor r, r` и `sub r, r` — запись нуля,
//! не чтение старого `r` (иначе у функции появляется входной «параметр»).
mod oracle;
use iced_x86::code_asm::*;
use oracle::Oracle;
use vect_ir::{FuncIr, OpCode, Space};
use vect_lift::x86::X86Lifter;

/// Подъём `bytes` не читает ни одного регистра общего назначения.
fn reads_no_gp_register(bits: u32, bytes: &[u8]) -> bool {
    let mut ir = FuncIr::new();
    X86Lifter::new(bits).lift_bytes(bytes, 0x1000, &mut ir).unwrap();
    let gp_end = 16 * 8;
    ir.ops()
        .flat_map(|(_, op)| op.inputs.iter())
        .all(|v| v.space != Space::Register || v.offset >= gp_end)
}

#[test]
fn self_xor_and_self_sub_write_zero_without_reading_the_register() {
    // xor eax,eax; sub ecx,ecx; xor r8d,r8d (x64); xor ax,ax; sub bl,bl.
    for (bits, bytes) in [
        (64, &[0x31, 0xc0][..]),
        (64, &[0x29, 0xc9]),
        (64, &[0x45, 0x31, 0xc0]),
        (64, &[0x48, 0x31, 0xc0]),
        (32, &[0x31, 0xc0]),
        (32, &[0x66, 0x31, 0xc0]),
        (32, &[0x28, 0xdb]),
        // or eax, -1; or rax, -1; and eax, 0
        (32, &[0x83, 0xc8, 0xff]),
        (64, &[0x48, 0x83, 0xc8, 0xff]),
        (32, &[0x83, 0xe0, 0x00]),
    ] {
        assert!(reads_no_gp_register(bits, bytes), "{bits}: {bytes:02x?}");
    }
    // Разные регистры — обычное чтение обоих.
    assert!(!reads_no_gp_register(64, &[0x31, 0xc8]), "xor eax, ecx");
    assert!(!reads_no_gp_register(32, &[0x83, 0xc8, 0x00]), "or eax, 0");
    assert!(!reads_no_gp_register(32, &[0x83, 0xe0, 0xff]), "and eax, -1");
    let mut ir = FuncIr::new();
    X86Lifter::new(64).lift_bytes(&[0x31, 0xc8], 0x1000, &mut ir).unwrap();
    assert!(ir.ops().any(|(_, op)| op.code == OpCode::IntXor));
}

#[test]
fn the_emulator_agrees_on_value_and_flags_of_the_zero_idioms() {
    let mut o = Oracle::new(64);
    o.check(|a| a.xor(eax, eax)).expect("xor eax, eax");
    o.check(|a| a.xor(rax, rax)).expect("xor rax, rax");
    o.check(|a| a.xor(r8d, r8d)).expect("xor r8d, r8d");
    o.check(|a| a.xor(ax, ax)).expect("xor ax, ax");
    o.check(|a| a.xor(ah, ah)).expect("xor ah, ah");
    o.check(|a| a.sub(ecx, ecx)).expect("sub ecx, ecx");
    o.check(|a| a.sub(rdx, rdx)).expect("sub rdx, rdx");
    o.check(|a| a.sub(bl, bl)).expect("sub bl, bl");
    o.check(|a| a.or(rax, -1)).expect("or rax, -1");
    o.check(|a| a.and(ecx, 0)).expect("and ecx, 0");
    let mut o = Oracle::new(32);
    o.check(|a| a.xor(eax, eax)).expect("xor eax, eax");
    o.check(|a| a.xor(cx, cx)).expect("xor cx, cx");
    o.check(|a| a.sub(edx, edx)).expect("sub edx, edx");
    o.check(|a| a.sub(bh, bh)).expect("sub bh, bh");
}
