use vect_ir::{IntrinsicId, Op, OpCode, Varnode};
use vect_vir_interp::{InterpError, Machine};

#[test]
fn a_store_then_a_load_round_trips_through_memory() {
    let mut m = Machine::new(256);
    // Ровно четыре байта: пятый обязан остаться неотображённым, иначе
    // проверка ниже ничего не докажет.
    m.map(0x2000, 4);

    let addr = Varnode::reg(32, 8);
    m.write(&addr, 0x2000).unwrap();
    m.write(&Varnode::reg(0, 4), 0xDEAD_BEEF).unwrap();

    m.step_op(&Op::new(OpCode::Store, &[addr, Varnode::reg(0, 4)])).unwrap();

    let out = Varnode::reg(8, 4);
    m.step_op(&Op::with_output(OpCode::Load, out, &[addr])).unwrap();

    assert_eq!(m.read(&out).unwrap(), 0xDEAD_BEEF);

    // Обратный ход сам по себе слеп к одинаковой ошибке в обе стороны: если бы
    // и `Store`, и `Load` брали ширину адресного операнда вместо ширины
    // значения, восемь байт легли бы и восемь же прочитались, а маска на
    // записи в четырёхбайтовый регистр срезала бы разницу. Поэтому проверяется
    // ещё и то, что за краем значения не записано ничего.
    assert!(
        m.read(&Varnode::ram(0x2004, 1)).is_err(),
        "запись четырёх байт не должна трогать пятый"
    );
}

#[test]
fn memory_is_little_endian() {
    let mut m = Machine::new(256);
    m.map(0x2000, 8);
    let addr = Varnode::reg(32, 8);
    m.write(&addr, 0x2000).unwrap();
    m.write(&Varnode::reg(0, 4), 0x1122_3344).unwrap();

    m.step_op(&Op::new(OpCode::Store, &[addr, Varnode::reg(0, 4)])).unwrap();

    assert_eq!(m.read(&Varnode::ram(0x2000, 1)).unwrap(), 0x44);
    assert_eq!(m.read(&Varnode::ram(0x2003, 1)).unwrap(), 0x11);
}

#[test]
fn reading_unmapped_memory_is_an_error_not_a_zero() {
    // Ноль был бы правдоподобным и неверным ответом: оракул сравнивает нас с
    // эмулятором, у которого неотображённое чтение — отказ, и тихий ноль
    // превратил бы расхождение в совпадение.
    let m = Machine::new(256);
    assert_eq!(m.read(&Varnode::ram(0x9999, 1)), Err(InterpError::Unmapped { addr: 0x9999 }));
}

#[test]
fn writing_unmapped_memory_is_refused_and_leaves_the_mapped_part_alone() {
    // Симметричная пара к проверке чтения — и заодно единственное место, где
    // защита на записи вообще достижима. Без этого теста её можно было бы
    // удалить, и ни один тест бы не упал: «ничего не сломала» и «никогда не
    // выполняется» выглядят одинаково.
    let mut m = Machine::new(256);
    m.map(0x2000, 4);

    let addr = Varnode::reg(32, 8);
    m.write(&addr, 0x2000).unwrap();
    m.write(&Varnode::reg(0, 8), 0xAAAA_AAAA_AAAA_AAAA).unwrap();

    // Восемь байт туда, где отображены четыре.
    let err = m.step_op(&Op::new(OpCode::Store, &[addr, Varnode::reg(0, 8)]));
    assert_eq!(err, Err(InterpError::Unmapped { addr: 0x2004 }));

    // И отказ атомарен: отображённое начало не тронуто. Проверка не
    // косметическая — интерпретатор, испортивший половину записи и вернувший
    // ошибку, разойдётся с эмулятором, который отвергает запись целиком.
    assert_eq!(m.read(&Varnode::ram(0x2000, 4)).unwrap(), 0);
}

#[test]
fn a_conditional_branch_is_taken_only_when_the_predicate_is_set() {
    let mut m = Machine::new(256);
    let cond = Varnode::reg(131, 1);

    m.write(&cond, 0).unwrap();
    m.step_op(&Op::new(OpCode::CBranch, &[Varnode::constant(0x1000, 8), cond])).unwrap();
    assert_eq!(m.taken_branch(), None);

    m.write(&cond, 1).unwrap();
    m.step_op(&Op::new(OpCode::CBranch, &[Varnode::constant(0x1000, 8), cond])).unwrap();
    assert_eq!(m.taken_branch(), Some(0x1000));

    // А теперь то, что порядок «сначала не взят» скрывает: ложный предикат при
    // уже выставленной цели. В настоящей трассе это обычный случай, и здесь
    // проверяется, что невзятый переход её не подменяет.
    m.write(&cond, 0).unwrap();
    m.step_op(&Op::new(OpCode::CBranch, &[Varnode::constant(0x9999, 8), cond])).unwrap();
    assert_eq!(
        m.taken_branch(),
        Some(0x1000),
        "невзятый переход не должен ни ставить свою цель, ни стирать чужую"
    );
}

#[test]
fn an_unconditional_branch_is_always_taken() {
    let mut m = Machine::new(256);
    m.step_op(&Op::new(OpCode::Branch, &[Varnode::constant(0x4000, 8)])).unwrap();
    assert_eq!(m.taken_branch(), Some(0x4000));

    m.clear_branch();
    assert_eq!(m.taken_branch(), None);
}

#[test]
fn an_operation_with_too_few_inputs_is_an_error() {
    let mut m = Machine::new(256);
    let err = m.step_op(&Op::new(OpCode::Store, &[Varnode::constant(0x2000, 8)]));
    // Не `matches!` с `..`: тот пропустил бы ошибку, называющую чужой опкод
    // или бессмысленные числа, а имя теста обещает большее.
    assert_eq!(err, Err(InterpError::Arity { code: OpCode::Store, expected: 2, got: 1 }));
}

#[test]
fn an_intrinsic_is_refused_rather_than_guessed() {
    // AVX и прочее уходят в Intrinsic намеренно. Интерпретатор обязан
    // отказаться, а не вернуть правдоподобное число: молчаливая догадка в
    // оракуле хуже отсутствия ответа.
    let mut m = Machine::new(256);
    let err = m.step_op(&Op::with_output(
        OpCode::Intrinsic(IntrinsicId(0)),
        Varnode::temp(0, 8),
        &[Varnode::constant(0, 8)],
    ));
    assert_eq!(err, Err(InterpError::Unsupported(OpCode::Intrinsic(IntrinsicId(0)))));
}
