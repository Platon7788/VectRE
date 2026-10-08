use smallvec::smallvec;
use vect_ir::{
    CfgBuilder, Def, Location, Op, OpCode, Operand, Origin, Phi, RegisterLayout, SsaBlock, SsaFunc,
    SsaOp, Varnode,
};

fn layout() -> RegisterLayout {
    RegisterLayout::new(vec![Varnode::reg(0, 8)], vec![])
}

#[test]
fn validation_rejects_an_early_exit_before_a_definition() {
    let (mut f, _, body) = loop_func();
    f.block_mut(body).ops.insert(
        0,
        SsaOp {
            code: OpCode::CBranch,
            output: None,
            inputs: smallvec![
                Operand::Const { value: 0x120, size: 8 },
                Operand::Const { value: 1, size: 1 }
            ],
            addr: 0x110,
        },
    );
    assert!(f.validate().unwrap_err().contains("operations after a control exit"));
}

// Два блока, φ на слиянии: `b0` — вход, `b1` — заголовок цикла с обратным
// ребром на себя же, так что у его φ ровно два предшественника: `b0` (первый
// заход) и сам `b1` (следующая итерация).
fn loop_func() -> (SsaFunc, vect_ir::BlockId, vect_ir::BlockId) {
    let mut cb = CfgBuilder::new(0x100);
    let b0 = cb.add_block(0x100, 0x110);
    let b1 = cb.add_block(0x110, 0x120);

    let mut f = SsaFunc::new(layout(), b0, 0x100, 0x120);
    let reg0 = Varnode::reg(0, 8);
    let v_entry = f.new_value(Location::Slot(reg0), 8, Origin::Entry);
    let v_phi = f.new_value(Location::Slot(reg0), 8, Origin::Phi);
    let v_next = f.new_value(Location::Slot(reg0), 8, Origin::Op);

    f.add_block(SsaBlock {
        id: b0,
        start: 0x100,
        end: 0x110,
        phis: vec![],
        ops: vec![],
        succs: vec![b1],
        preds: vec![],
        live_out_candidates: vec![(reg0, v_entry)],
    });
    f.add_block(SsaBlock {
        id: b1,
        start: 0x110,
        end: 0x120,
        phis: vec![Phi { output: v_phi, args: vec![(b0, v_entry), (b1, v_next)] }],
        ops: vec![SsaOp {
            code: OpCode::IntAdd,
            output: Some(v_next),
            inputs: smallvec![Operand::Value(v_phi), Operand::Const { value: 1, size: 8 }],
            addr: 0x110,
        }],
        succs: vec![b1],
        preds: vec![b0, b1],
        live_out_candidates: vec![(reg0, v_next)],
    });
    (f, b0, b1)
}

#[test]
fn two_blocks_with_a_loop_phi_validate_clean() {
    let (f, _b0, _b1) = loop_func();
    assert_eq!(f.validate(), Ok(()));
}

#[test]
fn a_phi_missing_an_argument_for_a_pred_fails_validation() {
    let (mut f, _b0, b1) = loop_func();
    // Обрываем аргумент от обратного ребра: остаётся один аргумент при двух
    // предшественниках.
    f.block_mut(b1).phis[0].args.truncate(1);
    let err = f.validate().expect_err("должно быть красным");
    assert!(err.contains("phi") || err.contains("φ"), "сообщение: {err}");
}

#[test]
fn reading_a_value_defined_later_in_the_same_block_fails_validation() {
    let mut cb = CfgBuilder::new(0x200);
    let b0 = cb.add_block(0x200, 0x210);
    let mut f = SsaFunc::new(layout(), b0, 0x200, 0x210);
    let va = f.new_value(Location::Scratch, 8, Origin::Op);
    let vb = f.new_value(Location::Scratch, 8, Origin::Op);
    f.add_block(SsaBlock {
        id: b0,
        start: 0x200,
        end: 0x210,
        phis: vec![],
        ops: vec![
            // op0 читает `vb`, который определён позже, op1.
            SsaOp {
                code: OpCode::Copy,
                output: Some(va),
                inputs: smallvec![Operand::Value(vb)],
                addr: 0x200,
            },
            SsaOp {
                code: OpCode::Copy,
                output: Some(vb),
                inputs: smallvec![Operand::Const { value: 0, size: 8 }],
                addr: 0x204,
            },
        ],
        succs: vec![],
        preds: vec![],
        live_out_candidates: vec![],
    });
    let err = f.validate().expect_err("должно быть красным");
    assert!(err.contains("later") || err.contains("позже"), "сообщение: {err}");
}

#[test]
fn defining_the_same_value_twice_fails_validation() {
    let mut cb = CfgBuilder::new(0x300);
    let b0 = cb.add_block(0x300, 0x310);
    let mut f = SsaFunc::new(layout(), b0, 0x300, 0x310);
    let v = f.new_value(Location::Scratch, 8, Origin::Op);
    f.add_block(SsaBlock {
        id: b0,
        start: 0x300,
        end: 0x310,
        phis: vec![],
        ops: vec![
            SsaOp {
                code: OpCode::Copy,
                output: Some(v),
                inputs: smallvec![Operand::Const { value: 1, size: 8 }],
                addr: 0x300,
            },
            SsaOp {
                code: OpCode::Copy,
                output: Some(v),
                inputs: smallvec![Operand::Const { value: 2, size: 8 }],
                addr: 0x304,
            },
        ],
        succs: vec![],
        preds: vec![],
        live_out_candidates: vec![],
    });
    let err = f.validate().expect_err("должно быть красным");
    assert!(err.contains("определено 2 раз"), "сообщение: {err}");
}

#[test]
fn an_op_reading_its_own_output_fails_validation() {
    // Значение `v` ещё не произведено в момент, когда его же операция
    // читает его как вход — это чтение «позже в том же блоке» в предельном
    // случае «в той же самой операции».
    let mut cb = CfgBuilder::new(0x350);
    let b0 = cb.add_block(0x350, 0x360);
    let mut f = SsaFunc::new(layout(), b0, 0x350, 0x360);
    let v = f.new_value(Location::Scratch, 8, Origin::Op);
    f.add_block(SsaBlock {
        id: b0,
        start: 0x350,
        end: 0x360,
        phis: vec![],
        ops: vec![SsaOp {
            code: OpCode::Copy,
            output: Some(v),
            inputs: smallvec![Operand::Value(v)],
            addr: 0x350,
        }],
        succs: vec![],
        preds: vec![],
        live_out_candidates: vec![],
    });
    let err = f.validate().expect_err("должно быть красным");
    assert!(err.contains("later") || err.contains("позже"), "сообщение: {err}");
}

#[test]
fn entry_value_must_be_a_register_slot() {
    let mut cb = CfgBuilder::new(0x400);
    let b0 = cb.add_block(0x400, 0x410);
    let mut f = SsaFunc::new(layout(), b0, 0x400, 0x410);
    // Entry на Scratch — нарушение инварианта (4).
    let _v = f.new_value(Location::Scratch, 8, Origin::Entry);
    f.add_block(SsaBlock {
        id: b0,
        start: 0x400,
        end: 0x410,
        phis: vec![],
        ops: vec![],
        succs: vec![],
        preds: vec![],
        live_out_candidates: vec![],
    });
    let err = f.validate().expect_err("должно быть красным");
    assert!(err.contains("Origin::Entry") && err.contains("Location::Slot"), "сообщение: {err}");
}

#[test]
fn asymmetric_succs_preds_fail_validation() {
    let mut cb = CfgBuilder::new(0x500);
    let b0 = cb.add_block(0x500, 0x510);
    let b1 = cb.add_block(0x510, 0x520);
    let mut f = SsaFunc::new(layout(), b0, 0x500, 0x520);
    f.add_block(SsaBlock {
        id: b0,
        start: 0x500,
        end: 0x510,
        phis: vec![],
        ops: vec![],
        succs: vec![b1],
        preds: vec![],
        live_out_candidates: vec![],
    });
    // b1 "забыл" перечислить b0 среди preds.
    f.add_block(SsaBlock {
        id: b1,
        start: 0x510,
        end: 0x520,
        phis: vec![],
        ops: vec![],
        succs: vec![],
        preds: vec![],
        live_out_candidates: vec![],
    });
    let err = f.validate().expect_err("должно быть красным");
    assert!(err.contains("преемником") && err.contains("предшественником"), "сообщение: {err}");
}

#[test]
fn display_prints_one_op_per_line_with_slot_versions() {
    let mut cb = CfgBuilder::new(0x600);
    let b0 = cb.add_block(0x600, 0x608);
    let mut f = SsaFunc::new(layout(), b0, 0x600, 0x608);
    let reg0 = Varnode::reg(0, 8);
    let v0 = f.new_value(Location::Slot(reg0), 8, Origin::Entry);
    let v1 = f.new_value(Location::Slot(reg0), 8, Origin::Op);
    f.add_block(SsaBlock {
        id: b0,
        start: 0x600,
        end: 0x608,
        phis: vec![],
        ops: vec![SsaOp {
            code: OpCode::IntAdd,
            output: Some(v1),
            inputs: smallvec![Operand::Value(v0), Operand::Const { value: 1, size: 8 }],
            addr: 0x600,
        }],
        succs: vec![],
        preds: vec![],
        live_out_candidates: vec![],
    });
    let text = f.to_string();
    assert!(text.contains("block 0 @ 0x600:"), "{text}");
    assert!(text.contains("reg[0]#1:8 = IntAdd reg[0]#0, 0x1:8"), "{text}");
}

#[test]
fn display_prints_phis_before_ops_and_op_without_output_has_no_equals() {
    let (f, _b0, b1) = loop_func();
    let text = f.to_string();
    assert!(text.contains("block 1 @ 0x110:"), "{text}");
    // φ печатается по слоту reg[0], с версиями предшественника и обратного ребра.
    assert!(text.contains("PHI ["), "{text}");
    assert!(text.contains("0: reg[0]#0") && text.contains("1: reg[0]#2"), "{text}");

    let mut cb = CfgBuilder::new(0x700);
    let mut f2 = SsaFunc::new(layout(), b1, 0x700, 0x708);
    let b0 = cb.add_block(0x700, 0x708);
    f2.add_block(SsaBlock {
        id: b0,
        start: 0x700,
        end: 0x708,
        phis: vec![],
        ops: vec![SsaOp { code: OpCode::Return, output: None, inputs: smallvec![], addr: 0x700 }],
        succs: vec![],
        preds: vec![],
        live_out_candidates: vec![],
    });
    let text2 = f2.to_string();
    assert!(text2.contains("Return") && !text2.contains("= Return"), "{text2}");
}

#[test]
fn replace_uses_rewrites_op_inputs_phi_args_and_live_out_candidates() {
    let (mut f, b0, b1) = loop_func();
    let v_entry = f.block(b0).live_out_candidates[0].1;
    let v_next = f.block(b1).live_out_candidates[0].1;
    let v_phi = f.block(b1).phis[0].output;
    let v_new = f.new_value(Location::Scratch, 8, Origin::Op);

    // `v_entry` — аргумент φ от `b0` и живой-на-выходе `b0`.
    f.replace_uses(v_entry, v_new);
    assert_eq!(f.block(b1).phis[0].args[0].1, v_new);
    assert_eq!(f.block(b0).live_out_candidates[0].1, v_new);

    // `v_next` — аргумент φ от обратного ребра (`b1` на себя) и
    // живой-на-выходе самого `b1`.
    f.replace_uses(v_next, v_new);
    assert_eq!(f.block(b1).phis[0].args[1].1, v_new);
    assert_eq!(f.block(b1).live_out_candidates[0].1, v_new);

    // `v_phi` — единственный вход операции `IntAdd`: только эта замена
    // проверяет ветку `replace_uses` над `op.inputs`, которую предыдущие две
    // не задевали (в этой фикстуре `v_entry`/`v_next` — только аргументы φ и
    // live_out, а не вход ни одной операции).
    f.replace_uses(v_phi, v_new);
    match f.block(b1).ops[0].inputs[0] {
        Operand::Value(v) => assert_eq!(v, v_new),
        _ => panic!("вход IntAdd — не значение"),
    }
}

#[test]
fn compact_renumbers_the_survivors_and_drops_orphaned_live_out_entries() {
    let (mut f, b0, b1) = loop_func();
    let v_entry = f.block(b0).live_out_candidates[0].1;
    let v_phi = f.block(b1).phis[0].output;
    let v_next = f.block(b1).ops[0].output.expect("IntAdd даёт значение");
    // Значение, которое никто не определяет и не читает, — такое оставляет
    // DCE, удалив операцию; в `live_out_candidates` оно ещё названо.
    let v_dead = f.new_value(Location::Scratch, 8, Origin::Op);
    f.block_mut(b0).live_out_candidates.push((Varnode::reg(0, 8), v_dead));
    assert!(f.validate().is_err(), "осиротевшее определение обязано ломать validate");

    let mut removed = vec![false; f.values.len()];
    removed[v_dead.index()] = true;
    f.compact(&removed);

    assert_eq!(f.validate(), Ok(()));
    assert_eq!(f.values.len(), 3);
    // Порядок уцелевших сохранён: вход, φ, результат сложения.
    assert_eq!(f.values[0].origin, Origin::Entry);
    assert_eq!(f.values[1].origin, Origin::Phi);
    assert_eq!(f.values[2].origin, Origin::Op);
    let (n_entry, n_phi, n_next) = (
        f.block(b0).live_out_candidates[0].1,
        f.block(b1).phis[0].output,
        f.block(b1).ops[0].output.unwrap(),
    );
    assert_eq!((n_entry, n_phi, n_next), (v_entry, v_phi, v_next), "удалённое было последним");
    assert_eq!(f.block(b1).phis[0].args, vec![(b0, n_entry), (b1, n_next)]);
    assert_eq!(f.block(b1).ops[0].inputs[0], Operand::Value(n_phi));
    // Запись про удалённое значение выброшена, а не оставлена висеть.
    assert_eq!(f.block(b0).live_out_candidates, vec![(Varnode::reg(0, 8), n_entry)]);
}

#[test]
fn compact_shifts_ids_when_a_removed_value_sits_in_the_middle() {
    let (mut f, b0, b1) = loop_func();
    // Удаляется φ-значение #1 — и вместе с ней сама φ (иначе она читала бы
    // удалённое): остаются вход #0 и результат #2 → #1.
    let v_phi = f.block(b1).phis[0].output;
    let v_next = f.block(b1).ops[0].output.unwrap();
    f.block_mut(b1).phis.clear();
    f.block_mut(b1).ops[0].inputs[0] = Operand::Const { value: 0, size: 8 };
    let mut removed = vec![false; f.values.len()];
    removed[v_phi.index()] = true;
    f.compact(&removed);

    assert_eq!(f.validate(), Ok(()));
    assert_eq!(f.values.len(), 2);
    let n_next = f.block(b1).ops[0].output.unwrap();
    assert_eq!(n_next.index(), 1);
    assert_ne!(n_next, v_next, "номер сдвинулся на место удалённого");
    assert_eq!(f.block(b1).live_out_candidates[0].1, n_next);
    assert_eq!(f.block(b0).live_out_candidates[0].1.index(), 0);
}

#[test]
fn uses_of_counts_op_inputs_and_phi_args() {
    let (f, _b0, b1) = loop_func();
    let v_phi = f.block(b1).phis[0].output;
    // `v_phi` читается один раз — как первый вход IntAdd.
    assert_eq!(f.uses_of(v_phi), 1);
    let v_entry = f.block(_b0).live_out_candidates[0].1;
    // `v_entry` читается один раз — как аргумент φ от `b0`.
    assert_eq!(f.uses_of(v_entry), 1);
}

#[test]
#[should_panic]
fn add_block_panics_if_the_index_does_not_match_block_count() {
    let mut cb = CfgBuilder::new(0x800);
    let b0 = cb.add_block(0x800, 0x808);
    let b1 = cb.add_block(0x808, 0x810);
    let mut f = SsaFunc::new(layout(), b0, 0x800, 0x810);
    // Пропускаем индекс 0 — блок с id b1 (индекс 1) добавляется первым.
    f.add_block(SsaBlock {
        id: b1,
        start: 0x808,
        end: 0x810,
        phis: vec![],
        ops: vec![],
        succs: vec![],
        preds: vec![],
        live_out_candidates: vec![],
    });
}

// `Op`/`OpCode` не завязаны на SSA напрямую, но использованы, чтобы
// подтвердить, что модуль не сломал реэкспорт из `op.rs`.
#[test]
fn ssa_module_does_not_shadow_the_low_level_op_type() {
    let _ = Op::new(OpCode::Copy, &[Varnode::reg(0, 8)]);
    let _: Option<Def> = None;
}

// ── Значения вызова (B0, задача 3) ───────────────────────────────────────

/// `reg0 = Copy 1; Call 0x9000; reg0 = IntAdd <результат вызова>, 2` — с
/// результатом вызова для `reg0` или без него.
fn call_func(with_result: bool) -> SsaFunc {
    let mut cb = CfgBuilder::new(0x700);
    let b0 = cb.add_block(0x700, 0x710);
    let mut f = SsaFunc::new(layout(), b0, 0x700, 0x710);
    let reg0 = Varnode::reg(0, 8);
    let one = f.new_value(Location::Slot(reg0), 8, Origin::Op);
    let returned = f.new_value(Location::Slot(reg0), 8, Origin::Call { at: 0x703 });
    let sum = f.new_value(Location::Slot(reg0), 8, Origin::Op);
    let mut ops = vec![
        SsaOp {
            code: OpCode::Copy,
            output: Some(one),
            inputs: smallvec![Operand::Const { value: 1, size: 8 }],
            addr: 0x700,
        },
        SsaOp {
            code: OpCode::Call,
            output: None,
            inputs: smallvec![Operand::Const { value: 0x9000, size: 8 }],
            addr: 0x703,
        },
        SsaOp {
            code: OpCode::IntAdd,
            output: Some(sum),
            inputs: smallvec![Operand::Value(returned), Operand::Const { value: 2, size: 8 }],
            addr: 0x708,
        },
    ];
    if !with_result {
        // Вызов на другом адресе: результат остаётся без владельца.
        ops[1].addr = 0x704;
    }
    f.add_block(SsaBlock {
        id: b0,
        start: 0x700,
        end: 0x710,
        phis: vec![],
        ops,
        succs: vec![],
        preds: vec![],
        live_out_candidates: vec![],
    });
    f
}

#[test]
fn a_call_result_is_defined_by_its_call_and_prints_right_after_it() {
    let f = call_func(true);
    assert_eq!(f.validate(), Ok(()));
    let text = f.to_string();
    let expected = "reg[0]#0:8 = Copy 0x1:8\nCall 0x9000:8\nreg[0]#1:8 = CALL_RESULT reg[0]\nreg[0]#2:8 = IntAdd reg[0]#1, 0x2:8\n";
    assert!(text.ends_with(expected), "{text}");
    let results = f.call_results();
    assert_eq!(results.len(), 1);
    assert_eq!(results[&0x703].len(), 1);
    assert_eq!(f.values[results[&0x703][0].index()].origin, Origin::Call { at: 0x703 });
}

#[test]
fn a_call_result_without_its_call_fails_validation() {
    let f = call_func(false);
    let err = f.validate().expect_err("должно быть красным");
    assert!(err.contains("Origin::Call") && err.contains("0x703"), "сообщение: {err}");
}

#[test]
fn a_call_result_must_be_a_register_slot() {
    let mut cb = CfgBuilder::new(0x800);
    let b0 = cb.add_block(0x800, 0x810);
    let mut f = SsaFunc::new(layout(), b0, 0x800, 0x810);
    let _v = f.new_value(Location::Scratch, 8, Origin::Call { at: 0x800 });
    f.add_block(SsaBlock {
        id: b0,
        start: 0x800,
        end: 0x810,
        phis: vec![],
        ops: vec![SsaOp {
            code: OpCode::Call,
            output: None,
            inputs: smallvec![Operand::Const { value: 0x9000, size: 8 }],
            addr: 0x800,
        }],
        succs: vec![],
        preds: vec![],
        live_out_candidates: vec![],
    });
    let err = f.validate().expect_err("должно быть красным");
    assert!(err.contains("Origin::Call") && err.contains("Location::Slot"), "сообщение: {err}");
}

#[test]
fn compact_drops_a_call_result_like_any_other_value() {
    // Мёртвый результат вызова выбрасывается `compact`, как любое значение:
    // после него `call_results` пуст, а функция остаётся корректной.
    let mut f = call_func(true);
    let returned = f.call_results()[&0x703][0];
    let one = f.blocks[0].ops[0].output.expect("выход Copy");
    f.replace_uses(returned, one);
    let mut removed = vec![false; f.values.len()];
    removed[returned.index()] = true;
    f.compact(&removed);
    assert!(f.call_results().is_empty());
    assert_eq!(f.validate(), Ok(()));
}

/// Вход внутри цикла — один блок, ребро на себя: `reg0 = φ(·, reg0 + 1)`.
/// Без синтетического входа у φ нет аргумента для `Entry`-значения.
fn self_loop_func() -> SsaFunc {
    let mut cb = CfgBuilder::new(0x900);
    let b0 = cb.add_block(0x900, 0x910);
    let mut f = SsaFunc::new(layout(), b0, 0x900, 0x910);
    let reg0 = Varnode::reg(0, 8);
    let v_entry = f.new_value(Location::Slot(reg0), 8, Origin::Entry);
    let v_phi = f.new_value(Location::Slot(reg0), 8, Origin::Phi);
    let v_next = f.new_value(Location::Slot(reg0), 8, Origin::Op);
    f.add_block(SsaBlock {
        id: b0,
        start: 0x900,
        end: 0x910,
        phis: vec![Phi { output: v_phi, args: vec![(b0, v_next)] }],
        ops: vec![SsaOp {
            code: OpCode::IntAdd,
            output: Some(v_next),
            inputs: smallvec![Operand::Value(v_phi), Operand::Const { value: 1, size: 8 }],
            addr: 0x900,
        }],
        succs: vec![b0],
        preds: vec![b0],
        live_out_candidates: vec![(reg0, v_next)],
    });
    let front = f.add_synthetic_entry();
    f.block_mut(b0).phis[0].args.insert(0, (front, v_entry));
    f
}

#[test]
fn a_synthetic_entry_is_wired_before_the_real_one_and_prints_as_one_line() {
    let f = self_loop_func();
    assert!(f.synthetic_entry);
    let front = f.block(f.entry);
    let real = f.blocks[0].id;
    assert_eq!(front.id.index(), 1, "идентификатор — за последним блоком");
    assert_eq!((front.start, front.end), (0x900, 0x900));
    assert_eq!(front.succs, vec![real]);
    assert!(front.preds.is_empty() && front.ops.is_empty() && front.phis.is_empty());
    assert_eq!(f.block(real).preds, vec![front.id, real], "синтетический — первым");
    assert_eq!(f.validate(), Ok(()));

    let text = f.to_string();
    let mut lines = text.lines();
    assert_eq!(lines.next(), Some("; block 1: synthetic entry -> block 0 @ 0x900"));
    assert_eq!(lines.next(), Some("block 0 @ 0x900:"));
    assert_eq!(lines.next(), Some("reg[0]#1:8 = PHI [1: reg[0]#0, 0: reg[0]#2]"));
    assert!(!text.contains("block 1 @"), "синтетический блок не печатается заголовком:\n{text}");
}

#[test]
#[should_panic(expected = "синтетический вход уже есть")]
fn a_second_synthetic_entry_is_a_panic() {
    let mut f = self_loop_func();
    f.add_synthetic_entry();
}

#[test]
fn a_synthetic_entry_with_operations_or_edges_fails_validation() {
    let mut f = self_loop_func();
    let front = f.entry;
    f.block_mut(front).ops.push(SsaOp {
        code: OpCode::Copy,
        output: None,
        inputs: smallvec![Operand::Const { value: 0, size: 8 }],
        addr: 0x900,
    });
    let err = f.validate().expect_err("операции в синтетическом входе");
    assert!(err.contains("синтетический вход"), "{err}");

    let mut f = self_loop_func();
    let front = f.entry;
    f.block_mut(front).end = 0x901;
    let err = f.validate().expect_err("синтетический вход шириной в байт");
    assert!(err.contains("синтетический вход"), "{err}");

    // Флаг без самого блока: `entry` — обычный блок с операциями.
    let (mut f, _, _) = loop_func();
    f.synthetic_entry = true;
    f.block_mut(f.entry).ops.push(SsaOp {
        code: OpCode::Copy,
        output: None,
        inputs: smallvec![Operand::Const { value: 0, size: 8 }],
        addr: 0x100,
    });
    assert!(f.validate().is_err());
}

/// ENG-10: `try_compact` на удалённом, но читаемом значении — `Err`, и
/// функция не тронута; `compact` на том же входе по-прежнему паникует.
#[test]
fn try_compact_refuses_a_removed_value_that_is_still_read_and_changes_nothing() {
    let mut f = self_loop_func();
    let Some(read) =
        f.blocks.iter().flat_map(|b| &b.ops).flat_map(|op| &op.inputs).find_map(|i| match i {
            Operand::Value(v) => Some(*v),
            _ => None,
        })
    else {
        panic!("fixture reads a value");
    };
    let mut removed = vec![false; f.values.len()];
    removed[read.index()] = true;
    let before = f.clone();
    let err = f.try_compact(&removed).unwrap_err();
    assert!(err.contains(&format!("#{}", read.index())), "{err}");
    assert_eq!(f, before);
    assert!(std::panic::catch_unwind(move || f.compact(&removed)).is_err());
}
