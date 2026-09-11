mod oracle;

use iced_x86::code_asm::*;
use oracle::{Oracle, OracleError};

#[test]
fn the_harness_agrees_with_the_emulator_on_a_register_move() {
    // Первая инструкция, которую умеет лифтер: она здесь не ради покрытия, а
    // чтобы доказать, что харнесс работает.
    let mut o = Oracle::new(64);
    o.check(|a| a.mov(rbx, rax)).expect("mov rbx, rax");
}

#[test]
fn the_harness_can_actually_fail() {
    // Ворота, неспособные упасть, — не ворота. Здесь сравнение намеренно
    // кормят состоянием, которого лифтер не производил, и оракул обязан это
    // заметить.
    let mut o = Oracle::new(64);
    let divergence = o.check_against_wrong_lift(|a| a.mov(rbx, rax));

    // Не `is_err()`: под него подошла бы и неудача сборки, и отказ подъёма —
    // то есть ровно те исходы, которые означают, что сравнение до дела не
    // дошло. Проверять надо, что сработало именно сравнение.
    assert!(
        matches!(&divergence, Err(OracleError::Diverged(_))),
        "ожидалось расхождение сравнения, получено {divergence:?}"
    );
}

#[test]
fn an_instruction_the_lifter_refuses_is_reported_as_such() {
    // Отказ лифтера — не расхождение семантики, и оракул обязан различать
    // «мы не умеем» и «мы неправы».
    let mut o = Oracle::new(64);
    let err = o.check(|a| a.cpuid());
    assert!(format!("{err:?}").contains("Unsupported"), "got {err:?}");
}

#[test]
fn a_move_from_memory_agrees() {
    let mut o = Oracle::new(64);
    o.check(|a| a.mov(rax, qword_ptr(rsp))).expect("mov rax, [rsp]");
}

#[test]
fn a_move_to_memory_agrees() {
    let mut o = Oracle::new(64);
    o.check(|a| a.mov(qword_ptr(rsp + 8), rcx)).expect("mov [rsp+8], rcx");
}

#[test]
fn a_scaled_index_agrees() {
    // база + индекс * масштаб + смещение — весь адресный режим сразу.
    let mut o = Oracle::new(64);
    o.check(|a| {
        a.mov(rdx, 2i64)?;
        a.mov(rax, qword_ptr(rsp + rdx * 8 + 16))
    })
    .expect("mov rax, [rsp+rdx*8+16]");
}

#[test]
fn an_immediate_agrees() {
    let mut o = Oracle::new(64);
    o.check(|a| a.mov(rax, 0x1234_5678i64)).expect("mov rax, imm");
}

#[test]
fn writing_a_32_bit_name_zeroes_the_upper_half() {
    // Правило x86-64, которое у нас не особый случай: пишем в узкое окно и
    // зануляем остаток, потому что варнод это окно и есть.
    let mut o = Oracle::new(64);
    o.check(|a| a.mov(eax, ecx)).expect("mov eax, ecx");
}

#[test]
fn writing_a_16_bit_name_leaves_the_upper_half_alone() {
    // И это не симметрично предыдущему: обнуление старшей половины — правило
    // только для 32-битных имён.
    let mut o = Oracle::new(64);
    o.check(|a| a.mov(ax, cx)).expect("mov ax, cx");
}

#[test]
fn writing_ah_leaves_al_alone() {
    let mut o = Oracle::new(64);
    o.check(|a| a.mov(ah, cl)).expect("mov ah, cl");
}
