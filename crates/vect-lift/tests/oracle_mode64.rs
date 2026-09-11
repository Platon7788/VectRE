mod oracle;

use iced_x86::code_asm::*;
use oracle::Oracle;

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
    assert!(
        divergence.is_err(),
        "оракул принял заведомо неверный подъём — значит он ничего не проверяет"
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
