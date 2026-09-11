mod oracle;

use iced_x86::code_asm::*;
use oracle::Oracle;

#[test]
fn moves_agree_in_32_bit_mode() {
    let mut o = Oracle::new(32);
    o.check(|a| a.mov(ebx, eax)).expect("mov ebx, eax");
    let mut o = Oracle::new(32);
    o.check(|a| a.mov(eax, dword_ptr(esp))).expect("mov eax, [esp]");
}

#[test]
fn arithmetic_agrees_in_32_bit_mode() {
    let mut o = Oracle::new(32);
    o.check(|a| a.add(eax, ecx)).expect("add");
    let mut o = Oracle::new(32);
    o.check(|a| a.sub(eax, ecx)).expect("sub");
    let mut o = Oracle::new(32);
    o.check(|a| a.cmp(eax, ecx)).expect("cmp");
    let mut o = Oracle::new(32);
    o.check(|a| a.xor(eax, ecx)).expect("xor");
}

#[test]
fn the_stack_moves_by_four_not_eight() {
    // Тот же код лифтера, другая ширина указателя. Если бы размер стекового
    // шага был зашит константой, это упало бы здесь.
    let mut o = Oracle::new(32);
    o.check(|a| a.push(eax)).expect("push eax");
    let mut o = Oracle::new(32);
    o.check(|a| {
        a.push(eax)?;
        a.pop(ecx)
    })
    .expect("push/pop");
}

#[test]
fn shifts_agree_in_32_bit_mode() {
    let mut o = Oracle::new(32);
    o.check(|a| a.shl(eax, 4u32)).expect("shl");
    let mut o = Oracle::new(32);
    o.check(|a| a.sar(eax, 4u32)).expect("sar");
}

#[test]
fn there_is_no_upper_half_to_zero_in_32_bit_mode() {
    // Правило «запись 32-битного имени обнуляет старшие 32 бита» — свойство
    // 64-битного режима. Здесь обнулять нечего, и лифтер не должен пытаться.
    let mut o = Oracle::new(32);
    o.check(|a| a.mov(eax, ecx)).expect("mov eax, ecx");
    let mut o = Oracle::new(32);
    o.check(|a| a.add(eax, 1i32)).expect("add eax, 1");
}
