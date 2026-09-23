use vect_ir::{FuncIr, IntrinsicId, Op, OpCode, Varnode};

#[test]
fn an_operation_records_its_inputs_and_output() {
    let sum = Varnode::reg(0, 8);
    let op = Op::with_output(OpCode::IntAdd, sum, &[Varnode::reg(0, 8), Varnode::constant(1, 8)]);

    assert_eq!(op.code, OpCode::IntAdd);
    assert_eq!(op.output, Some(sum));
    assert_eq!(op.inputs.len(), 2);
}

#[test]
fn a_store_has_no_output() {
    let op = Op::new(OpCode::Store, &[Varnode::reg(32, 8), Varnode::reg(0, 8)]);

    assert_eq!(op.output, None);
}

#[test]
fn the_arena_keeps_operations_in_the_order_they_were_pushed() {
    let mut ir = FuncIr::new();
    let a =
        ir.push(0x1000, Op::with_output(OpCode::Copy, Varnode::temp(0, 8), &[Varnode::reg(0, 8)]));
    let b = ir.push(
        0x1000,
        Op::with_output(
            OpCode::IntAdd,
            Varnode::reg(0, 8),
            &[Varnode::temp(0, 8), Varnode::constant(1, 8)],
        ),
    );

    assert_eq!(ir.len(), 2);
    assert_eq!(ir.op(a).code, OpCode::Copy);
    assert_eq!(ir.op(b).code, OpCode::IntAdd);
    assert_eq!(ir.ops().count(), 2);
}

#[test]
fn operations_remember_which_instruction_produced_them() {
    // Одна инструкция даёт несколько операций, и карта «операция → адрес»
    // это то, чем позже живёт синхронизация видов: клик по строке находит
    // породившие её байты.
    let mut ir = FuncIr::new();
    ir.push(
        0x1000,
        Op::with_output(
            OpCode::IntSub,
            Varnode::temp(0, 8),
            &[Varnode::reg(0, 8), Varnode::reg(8, 8)],
        ),
    );
    ir.push(
        0x1000,
        Op::with_output(
            OpCode::IntEqual,
            Varnode::reg(131, 1),
            &[Varnode::temp(0, 8), Varnode::constant(0, 8)],
        ),
    );
    ir.push(0x1004, Op::new(OpCode::Return, &[]));

    assert_eq!(ir.ops_at(0x1000).count(), 2);
    assert_eq!(ir.ops_at(0x1004).count(), 1);
    assert_eq!(ir.ops_at(0x2000).count(), 0);
}

#[test]
fn a_fresh_arena_is_empty() {
    let ir = FuncIr::new();
    assert!(ir.is_empty());
    assert_eq!(ir.len(), 0);
}

/// Сколько опкодов в `OpCode`.
///
/// Второе место, которое придётся тронуть при добавлении варианта, — и это
/// сделано нарочно. Первое (`index_in_all`) не даст скомпилироваться, второе
/// уронит тест. Два громких отказа лучше одного тихого проскока.
const OPCODE_COUNT: usize = 41;

/// Каждый опкод перечня — ровно один раз и на своём месте.
///
/// Список дублирует перечисление намеренно. Раньше здесь стояло обещание, что
/// забытый опкод сломает компиляцию, — и это было неправдой: массив констант
/// такого не обещает, он спокойно скомпилируется на единицу короче.
/// Настоящую проверку делает `index_in_all` ниже.
const ALL: &[OpCode] = &[
    OpCode::Copy,
    OpCode::IntAdd,
    OpCode::IntSub,
    OpCode::IntMult,
    OpCode::IntNegate,
    OpCode::IntNot,
    OpCode::IntAnd,
    OpCode::IntOr,
    OpCode::IntXor,
    OpCode::IntLeft,
    OpCode::IntRight,
    OpCode::IntSRight,
    OpCode::IntDiv,
    OpCode::IntSDiv,
    OpCode::IntRem,
    OpCode::IntSRem,
    OpCode::IntEqual,
    OpCode::IntNotEqual,
    OpCode::IntLess,
    OpCode::IntSLess,
    OpCode::IntLessEqual,
    OpCode::IntSLessEqual,
    OpCode::IntCarry,
    OpCode::IntSCarry,
    OpCode::IntSBorrow,
    OpCode::IntZExt,
    OpCode::IntSExt,
    OpCode::SubPiece,
    OpCode::Piece,
    OpCode::BoolAnd,
    OpCode::BoolOr,
    OpCode::BoolNot,
    OpCode::Load,
    OpCode::Store,
    OpCode::Branch,
    OpCode::CBranch,
    OpCode::BranchInd,
    OpCode::Call,
    OpCode::CallInd,
    OpCode::Return,
    // Представитель: номер здесь не значит ничего, кроме того, что вариант в
    // списке есть.
    OpCode::Intrinsic(IntrinsicId(0)),
];

/// Место опкода в `ALL` — исчерпывающим сопоставлением.
///
/// Здесь нет ветки `_`, и в этом весь смысл функции: добавьте вариант в
/// `OpCode`, и компилятор откажется собирать этот файл, назвав забытый
/// вариант по имени. Три теста ниже классифицируют опкоды, обходя `ALL`, —
/// и молча перестали бы что-либо утверждать о варианте, которого в списке
/// нет.
///
/// Чего это не ловит само по себе: можно выдать новому варианту номер и не
/// дописать его в `ALL`. Поэтому есть `OPCODE_COUNT` и тест длины — вторая
/// ручная правка, которая падает громко.
fn index_in_all(code: OpCode) -> usize {
    match code {
        OpCode::Copy => 0,
        OpCode::IntAdd => 1,
        OpCode::IntSub => 2,
        OpCode::IntMult => 3,
        OpCode::IntNegate => 4,
        OpCode::IntNot => 5,
        OpCode::IntAnd => 6,
        OpCode::IntOr => 7,
        OpCode::IntXor => 8,
        OpCode::IntLeft => 9,
        OpCode::IntRight => 10,
        OpCode::IntSRight => 11,
        OpCode::IntDiv => 12,
        OpCode::IntSDiv => 13,
        OpCode::IntRem => 14,
        OpCode::IntSRem => 15,
        OpCode::IntEqual => 16,
        OpCode::IntNotEqual => 17,
        OpCode::IntLess => 18,
        OpCode::IntSLess => 19,
        OpCode::IntLessEqual => 20,
        OpCode::IntSLessEqual => 21,
        OpCode::IntCarry => 22,
        OpCode::IntSCarry => 23,
        OpCode::IntSBorrow => 24,
        OpCode::IntZExt => 25,
        OpCode::IntSExt => 26,
        OpCode::SubPiece => 27,
        OpCode::Piece => 28,
        OpCode::BoolAnd => 29,
        OpCode::BoolOr => 30,
        OpCode::BoolNot => 31,
        OpCode::Load => 32,
        OpCode::Store => 33,
        OpCode::Branch => 34,
        OpCode::CBranch => 35,
        OpCode::BranchInd => 36,
        OpCode::Call => 37,
        OpCode::CallInd => 38,
        OpCode::Return => 39,
        OpCode::Intrinsic(_) => 40,
    }
}

#[test]
fn the_opcode_list_holds_every_opcode_exactly_once() {
    // Каждая запись стоит там, где её место: это разом исключает и повтор, и
    // перестановку, потому что номера выдаёт независимый источник.
    for (i, code) in ALL.iter().copied().enumerate() {
        assert_eq!(index_in_all(code), i, "{code:?} стоит в ALL не на своём месте");
    }

    // А это ловит недостачу: вариант, которому выдали номер, но не дописали
    // в список.
    assert_eq!(
        ALL.len(),
        OPCODE_COUNT,
        "в ALL {} опкодов из {OPCODE_COUNT} — список разошёлся с перечислением",
        ALL.len()
    );
}

#[test]
fn exactly_the_control_and_store_opcodes_have_no_output() {
    let without: Vec<OpCode> = ALL.iter().copied().filter(|c| !c.has_output()).collect();

    assert_eq!(
        without,
        vec![
            OpCode::Store,
            OpCode::Branch,
            OpCode::CBranch,
            OpCode::BranchInd,
            OpCode::Call,
            OpCode::CallInd,
            OpCode::Return,
        ]
    );
}

#[test]
fn every_predicate_produces_a_value_and_no_other_opcode_claims_to() {
    let predicates: Vec<OpCode> = ALL.iter().copied().filter(|c| c.is_predicate()).collect();

    assert_eq!(
        predicates,
        vec![
            OpCode::IntEqual,
            OpCode::IntNotEqual,
            OpCode::IntLess,
            OpCode::IntSLess,
            OpCode::IntLessEqual,
            OpCode::IntSLessEqual,
            OpCode::IntCarry,
            OpCode::IntSCarry,
            OpCode::IntSBorrow,
            OpCode::BoolAnd,
            OpCode::BoolOr,
            OpCode::BoolNot,
        ]
    );

    // Предикат, который ничего не возвращает, — противоречие: две
    // классификации обязаны быть согласованы, а не просто каждая верна.
    for code in predicates {
        assert!(code.has_output(), "{code:?} — предикат без выхода");
    }
}

#[test]
fn an_intrinsic_without_an_output_is_legal_and_prints_its_id() {
    // `has_output` отвечает «может»: у `int3` приёмника нет, у `cpuid` —
    // четыре. Опкод один, и `Op::output` у него — честный `Option`.
    assert!(OpCode::Intrinsic(IntrinsicId(7)).has_output());

    let op = Op::new(OpCode::Intrinsic(IntrinsicId(7)), &[]);
    assert_eq!(op.output, None);
    assert_eq!(op.to_string(), "INTRINSIC#7");

    let with = Op::with_output(
        OpCode::Intrinsic(IntrinsicId(7)),
        Varnode::temp(0, 8),
        &[Varnode::reg(0, 8), Varnode::constant(1, 4)],
    );
    assert_eq!(with.to_string(), "t0:8 = INTRINSIC#7 reg[0]:8, 0x1:4");
}

#[test]
fn intrinsics_with_different_ids_are_different_opcodes() {
    // Идентичность интринсика — его номер: два узла с разными номерами —
    // разные операции, и `OpCode` обязан это различать, а не склеивать в
    // один «непрозрачный» вариант.
    assert_ne!(OpCode::Intrinsic(IntrinsicId(1)), OpCode::Intrinsic(IntrinsicId(2)));
    assert_eq!(OpCode::Intrinsic(IntrinsicId(1)), OpCode::Intrinsic(IntrinsicId(1)));
}

#[test]
fn addr_of_gives_back_the_address_an_operation_was_pushed_with() {
    let mut ir = FuncIr::new();
    let a = ir.push(0x1000, Op::new(OpCode::Return, &[]));
    let b = ir.push(0x2000, Op::new(OpCode::Return, &[]));

    assert_eq!(ir.addr_of(a), 0x1000);
    assert_eq!(ir.addr_of(b), 0x2000);
}

#[test]
fn truncate_discards_operations_pushed_after_a_partial_lift() {
    // Сценарий `add_register_terms`: адрес операнда наполовину посчитан, а
    // потом инструкция отказывает на индексном регистре, которого модель не
    // знает. Откат обязан вернуть арену туда, где она была до отказавшей
    // инструкции, а не куда-то ещё.
    let mut ir = FuncIr::new();
    ir.push(0x1000, Op::new(OpCode::Return, &[]));
    let before = ir.len();
    ir.push(0x1004, Op::with_output(OpCode::Copy, Varnode::temp(0, 8), &[Varnode::reg(0, 8)]));
    ir.push(0x1004, Op::with_output(OpCode::Copy, Varnode::temp(16, 8), &[Varnode::reg(8, 8)]));

    ir.truncate(before);

    assert_eq!(ir.len(), before);
    assert_eq!(ir.ops_at(0x1004).count(), 0, "операции отказавшей инструкции не должны остаться");
    assert_eq!(ir.op(ir.ops().next().unwrap().0).code, OpCode::Return, "предыдущая операция цела");
}

#[test]
#[should_panic(expected = "truncate")]
fn truncate_refuses_to_cut_into_an_already_closed_block() {
    let mut ir = FuncIr::new();
    ir.push(0x1000, Op::new(OpCode::Return, &[]));
    let mut cb = vect_ir::CfgBuilder::new(0x1000);
    let b0 = cb.add_block(0x1000, 0x1001);
    ir.add_block(b0, 0x1000, 0x1001, 0..1);

    ir.truncate(0);
}

/// ANA-8: операции инструкции по одной её операции — соседние с тем же
/// адресом, те же, что `ops_at`, без обхода всей арены.
#[test]
fn ops_of_insn_are_the_neighbours_with_the_same_address() {
    let mut ir = FuncIr::new();
    let a = ir.push(0x1000, Op::new(OpCode::Return, &[]));
    let b = ir.push(0x1004, Op::new(OpCode::Return, &[]));
    let c = ir.push(0x1004, Op::new(OpCode::Return, &[]));
    let d = ir.push(0x1004, Op::new(OpCode::Return, &[]));
    let e = ir.push(0x1008, Op::new(OpCode::Return, &[]));
    for id in [b, c, d] {
        let got: Vec<_> = ir.ops_of_insn(id).map(|(i, _)| i).collect();
        let want: Vec<_> = ir.ops_at(0x1004).map(|(i, _)| i).collect();
        assert_eq!(got, want);
        assert_eq!(got, vec![b, c, d]);
    }
    assert_eq!(ir.ops_of_insn(a).map(|(i, _)| i).collect::<Vec<_>>(), vec![a]);
    assert_eq!(ir.ops_of_insn(e).map(|(i, _)| i).collect::<Vec<_>>(), vec![e]);
}

/// IR-1: `Cfg::block_at` по адресу из середины блока — двоичным поиском,
/// с тем же ответом, что у линейного поиска, и при перекрытии блоков
/// (переход внутрь инструкции): блок с меньшим индексом.
#[test]
fn block_at_answers_like_a_linear_search_even_with_overlaps() {
    let mut cb = vect_ir::CfgBuilder::new(0x1000);
    let ranges = [(0x1030, 0x1040), (0x1000, 0x1010), (0x1008, 0x1020), (0x1050, 0x1051)];
    for (s, e) in ranges {
        cb.add_block(s, e);
    }
    let cfg = cb.build();
    for addr in 0x0FF0..0x1060u64 {
        let linear = ranges
            .iter()
            .position(|&(s, e)| (s..e).contains(&addr))
            .map(|i| cfg.blocks().nth(i).unwrap().0);
        let exact =
            ranges.iter().position(|&(s, _)| s == addr).map(|i| cfg.blocks().nth(i).unwrap().0);
        assert_eq!(cfg.block_at(addr), exact.or(linear), "{addr:#x}");
    }
}
