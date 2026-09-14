mod oracle;

use iced_x86::code_asm::*;
use oracle::{Oracle, OracleError};
use vect_lift::LiftError;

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
fn the_harness_can_fail_on_a_vector_register() {
    // То же для xmm: сравнение шестнадцати векторных регистров обязано
    // уметь упасть отдельно от общих. Подменяется только `xmm0`, и общие
    // регистры при этом сходятся, — так что расхождение, если оно есть,
    // могло прийти только из сравнения xmm.
    let mut o = Oracle::new(64);
    let divergence = o.check_against_wrong_vector_lift(|a| a.mov(rbx, rax));
    assert!(
        matches!(&divergence, Err(OracleError::Diverged(d)) if d.what == "xmm0"),
        "ожидалось расхождение по xmm0, получено {divergence:?}"
    );
}

#[test]
fn an_instruction_the_lifter_refuses_is_reported_as_such() {
    // Отказ лифтера — не расхождение семантики, и оракул обязан различать
    // «мы не умеем» и «мы неправы». `enter`, а не `cpuid`: тот с задачи
    // 12 — интринсик, и отказывает на нём уже не лифтер, а интерпретатор;
    // `hlt` не годится с другой стороны — на нём отказывает эмулятор, и до
    // лифтера оракул не доходит. `enter` эмулятор исполняет, а компилятор
    // не порождает, так что эта стадия его не заявит.
    let mut o = Oracle::new(64);
    let err = o.check(|a| a.enter(0x10u32, 0u32));
    assert!(
        matches!(&err, Err(OracleError::Lift(LiftError::Unsupported(_)))),
        "ожидался отказ лифтера, получено {err:?}"
    );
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

#[test]
fn addition_sets_every_flag_the_processor_sets() {
    let mut o = Oracle::new(64);
    o.check(|a| a.add(rax, rcx)).expect("add rax, rcx");
}

#[test]
fn addition_that_carries_agrees_on_cf() {
    let mut o = Oracle::new(64);
    o.check(|a| {
        a.mov(rax, -1i64)?;
        a.add(rax, 1i32)
    })
    .expect("add с переносом");
}

#[test]
fn addition_that_overflows_signed_agrees_on_of() {
    let mut o = Oracle::new(64);
    o.check(|a| {
        a.mov(rax, 0x7FFF_FFFF_FFFF_FFFFi64)?;
        a.add(rax, 1i32)
    })
    .expect("add со знаковым переполнением");
}

#[test]
fn subtraction_agrees() {
    let mut o = Oracle::new(64);
    o.check(|a| a.sub(rax, rcx)).expect("sub rax, rcx");
}

#[test]
fn comparison_writes_flags_and_nothing_else() {
    let mut o = Oracle::new(64);
    o.check(|a| a.cmp(rax, rcx)).expect("cmp rax, rcx");
}

#[test]
fn logical_operations_clear_carry_and_overflow() {
    let mut o = Oracle::new(64);
    o.check(|a| a.and(rax, rcx)).expect("and");
    let mut o = Oracle::new(64);
    o.check(|a| a.or(rax, rcx)).expect("or");
    let mut o = Oracle::new(64);
    o.check(|a| a.xor(rax, rcx)).expect("xor");
    let mut o = Oracle::new(64);
    o.check(|a| a.test(rax, rcx)).expect("test");
}

#[test]
fn increment_and_decrement_leave_carry_alone() {
    // inc и dec — единственные арифметические инструкции, не трогающие CF.
    //
    // Проверять это на значении, которое при ±1 не переносится, бессмысленно:
    // и «флаг оставлен как был», и «флаг пересчитан и вышел ноль» дают ноль,
    // и тест их не различает. Поэтому CF сперва выставляется в единицу
    // настоящим сложением, и только потом спрашивается, пережил ли он inc.
    let mut o = Oracle::new(64);
    o.check(|a| {
        a.mov(rax, -1i64)?;
        a.add(rax, 1i32)?;
        a.inc(rcx)
    })
    .expect("inc сохраняет CF");

    let mut o = Oracle::new(64);
    o.check(|a| {
        a.mov(rax, -1i64)?;
        a.add(rax, 1i32)?;
        a.dec(rcx)
    })
    .expect("dec сохраняет CF");
}

#[test]
fn negation_and_complement_agree() {
    let mut o = Oracle::new(64);
    o.check(|a| a.neg(rax)).expect("neg rax");

    // `not` не трогает ни одного флага — единственная логическая инструкция,
    // которая этого не делает. И доказывается это только на ненулевом
    // состоянии флагов, по той же причине, что у inc и dec выше.
    let mut o = Oracle::new(64);
    o.check(|a| {
        a.mov(rax, -1i64)?;
        a.add(rax, 1i32)?;
        a.not(rcx)
    })
    .expect("not сохраняет флаги");
}

#[test]
fn byte_width_arithmetic_agrees() {
    // Узкая ширина — там, где перепутанная маска видна.
    let mut o = Oracle::new(64);
    o.check(|a| a.add(al, cl)).expect("add al, cl");
    let mut o = Oracle::new(64);
    o.check(|a| a.sub(ah, cl)).expect("sub ah, cl");
}

#[test]
fn arithmetic_with_a_memory_operand_agrees() {
    let mut o = Oracle::new(64);
    o.check(|a| a.add(rax, qword_ptr(rsp))).expect("add rax, [rsp]");
    let mut o = Oracle::new(64);
    o.check(|a| a.sub(qword_ptr(rsp), rcx)).expect("sub [rsp], rcx");
}

#[test]
fn shifts_by_an_immediate_agree() {
    let mut o = Oracle::new(64);
    o.check(|a| a.shl(rax, 4u32)).expect("shl rax, 4");
    let mut o = Oracle::new(64);
    o.check(|a| a.shr(rax, 4u32)).expect("shr rax, 4");
    let mut o = Oracle::new(64);
    o.check(|a| a.sar(rax, 4u32)).expect("sar rax, 4");
}

#[test]
fn an_arithmetic_shift_of_a_negative_value_agrees() {
    let mut o = Oracle::new(64);
    o.check(|a| {
        a.mov(rax, -8i64)?;
        a.sar(rax, 2u32)
    })
    .expect("sar отрицательного");
}

#[test]
fn a_shift_count_is_masked_by_the_operand_width() {
    // 64 маскируется в 0 при 64-битном операнде — то есть сдвига не будет, и
    // флаги остаются нетронутыми.
    let mut o = Oracle::new(64);
    o.check(|a| a.shl(rax, 64u32)).expect("shl rax, 64");
    // А при 32-битном операнде маска пятибитная: 33 это сдвиг на 1.
    let mut o = Oracle::new(64);
    o.check(|a| a.shl(eax, 33u32)).expect("shl eax, 33");
}

#[test]
fn a_shift_by_one_sets_overflow_the_way_the_processor_does() {
    // Единственный счётчик, при котором OF определён, и определён по-разному
    // для трёх инструкций. Первый случай — тот, который прошлая редакция
    // проваливала бы: старшие два бита различаются, и OF обязан стать
    // единицей.
    let mut o = Oracle::new(64);
    o.check(|a| {
        a.mov(rax, 0x4000_0000_0000_0000i64)?;
        a.shl(rax, 1u32)
    })
    .expect("shl на единицу, старшие биты различны");

    let mut o = Oracle::new(64);
    o.check(|a| {
        a.mov(rax, -1i64)?;
        a.shl(rax, 1u32)
    })
    .expect("shl на единицу, старшие биты одинаковы");

    let mut o = Oracle::new(64);
    o.check(|a| {
        a.mov(rax, -1i64)?;
        a.shr(rax, 1u32)
    })
    .expect("shr на единицу со старшим битом");

    let mut o = Oracle::new(64);
    o.check(|a| {
        a.mov(rax, -1i64)?;
        a.sar(rax, 1u32)
    })
    .expect("sar на единицу");
}

#[test]
fn a_shift_by_cl_agrees() {
    let mut o = Oracle::new(64);
    o.check(|a| {
        a.mov(rcx, 3i64)?;
        a.shl(rax, cl)
    })
    .expect("shl rax, cl");
}

#[test]
fn double_shifts_agree_on_result_cf_and_of_at_one() {
    // Счётчики: 1 (OF определён), 3, 31, 63, 64 (маска даёт ноль — флаги не
    // тронуты) и `cl` из состояния. Для 16-битных форм — только 1..=16:
    // счётчик больше ширины SDM оставляет неопределённым.
    let mut o = Oracle::new(64);
    for n in [1u32, 3, 31, 63, 64] {
        o.check(|a| a.shrd(rax, rcx, n)).unwrap_or_else(|e| panic!("shrd r64 by {n}: {e:?}"));
        o.check(|a| a.shld(rax, rcx, n)).unwrap_or_else(|e| panic!("shld r64 by {n}: {e:?}"));
    }
    for n in [1u32, 3, 31, 32] {
        o.check(|a| a.shrd(eax, ecx, n)).unwrap_or_else(|e| panic!("shrd r32 by {n}: {e:?}"));
        o.check(|a| a.shld(eax, ecx, n)).unwrap_or_else(|e| panic!("shld r32 by {n}: {e:?}"));
    }
    for n in [1u32, 7, 16] {
        o.check(|a| a.shrd(ax, cx, n)).unwrap_or_else(|e| panic!("shrd r16 by {n}: {e:?}"));
        o.check(|a| a.shld(ax, cx, n)).unwrap_or_else(|e| panic!("shld r16 by {n}: {e:?}"));
    }
    o.check(|a| a.shrd(rax, rdx, cl)).expect("shrd r64, r64, cl");
    o.check(|a| a.shld(rax, rdx, cl)).expect("shld r64, r64, cl");
    o.check(|a| a.shrd(qword_ptr(rsp + 8), rcx, 5u32)).expect("shrd m64, r64, imm");
    o.check(|a| a.shld(dword_ptr(rsp + 8), ecx, cl)).expect("shld m32, r32, cl");
}

#[test]
fn lea_computes_an_address_without_touching_memory() {
    let mut o = Oracle::new(64);
    o.check(|a| a.lea(rax, qword_ptr(rsp + 0x20))).expect("lea");
}

#[test]
fn lea_with_a_32_bit_destination_truncates_the_address_before_zero_extending() {
    // `rcx + rdx` в состояниях оракула регулярно превышает 4 ГиБ (граничные
    // состояния и большая часть случайных лежат выше этой границы) — адрес
    // считается в восьми байтах, но `eax` обязан получить только младшие
    // четыре, зеро-расширенные в `rax`. До исправления `write_register`
    // видел уже восьмибайтовое значение и «зеро-расширял» восемь байт в
    // восемь — без обрезания верхней половины адреса.
    let mut o = Oracle::new(64);
    o.check(|a| a.lea(eax, dword_ptr(rcx + rdx))).expect("lea eax, [rcx+rdx]");
}

#[test]
fn lea_with_a_16_bit_destination_writes_only_the_low_word() {
    // Тот же адрес, но приёмник — `ax`: обычное правило шестнадцатибитного
    // имени регистра — пишутся только два байта, верхние шесть остаются
    // нетронутыми. Адрес по-прежнему считается в восьми байтах, так что
    // случай пин зависит от того же перекоса состояний к большим числам.
    let mut o = Oracle::new(64);
    o.check(|a| a.lea(ax, word_ptr(rcx + rdx))).expect("lea ax, [rcx+rdx]");
}

#[test]
fn zero_and_sign_extending_moves_agree() {
    let mut o = Oracle::new(64);
    o.check(|a| a.movzx(rax, cl)).expect("movzx rax, cl");
    let mut o = Oracle::new(64);
    o.check(|a| a.movsx(rax, cl)).expect("movsx rax, cl");
}

#[test]
fn push_and_pop_move_the_stack_pointer_the_right_way() {
    let mut o = Oracle::new(64);
    o.check(|a| a.push(rax)).expect("push rax");
    let mut o = Oracle::new(64);
    o.check(|a| {
        a.push(rax)?;
        a.pop(rcx)
    })
    .expect("push/pop");
}

#[test]
fn a_call_pushes_the_return_address() {
    // Наблюдаемая часть — RSP и то, что легло на стек; куда ушло управление,
    // проверяет следующий тест.
    let mut o = Oracle::new(64);
    o.check(|a| {
        let mut target = a.create_label();
        a.call(target)?;
        a.set_label(&mut target)?;
        a.nop()
    })
    .expect("call");
}

#[test]
fn a_branch_target_is_what_the_lifter_says_it_is() {
    use iced_x86::{Decoder, DecoderOptions, Instruction};
    use vect_ir::FuncIr;
    use vect_lift::Lifter;
    use vect_lift::x86::X86Lifter;
    use vect_vir_interp::Machine;

    // jmp +2 — два байта вперёд от конца инструкции.
    let code = [0xEB, 0x02u8];
    let mut decoder = Decoder::with_ip(64, &code, 0x1000, DecoderOptions::NONE);
    let mut insn = Instruction::default();
    decoder.decode_out(&mut insn);

    let mut ir = FuncIr::new();
    X86Lifter::new(64).lift(&insn, &mut ir).expect("jmp поднимается");

    let mut m = Machine::new(vect_lift::x86::regfile::REG_FILE_BYTES);
    for (_, op) in ir.ops() {
        m.step_op(op).expect("исполняется");
    }
    assert_eq!(m.taken_branch(), Some(0x1004));
}

#[test]
fn a_narrow_push_moves_the_stack_by_its_own_width() {
    // `push ax` двигает указатель на два, а не на восемь. Шаг, взятый из
    // ширины режима, здесь и вылезет: RSP — сравниваемый регистр, и
    // расхождение в шесть байт оракул увидит сразу.
    let mut o = Oracle::new(64);
    o.check(|a| a.push(ax)).expect("push ax");
    let mut o = Oracle::new(64);
    o.check(|a| {
        a.push(ax)?;
        a.pop(cx)
    })
    .expect("push ax / pop cx");
}

#[test]
fn movsxd_widens_thirty_two_to_sixty_four() {
    // Та же ветка, что у movzx и movsx, но единственная форма, где источник
    // шире байта. Делит с ними код — и потому проходила бы незамеченной.
    let mut o = Oracle::new(64);
    o.check(|a| a.movsxd(rax, ecx)).expect("movsxd rax, ecx");
}

#[test]
fn a_call_goes_where_the_lifter_says_it_goes() {
    use iced_x86::{Decoder, DecoderOptions, Instruction};
    use vect_ir::FuncIr;
    use vect_lift::Lifter;
    use vect_lift::x86::{X86Lifter, regfile};
    use vect_vir_interp::Machine;

    // e8 rel32 — пять байт, цель считается от конца инструкции. Тест
    // существует, чтобы перепутанные `next_ip` и `near_branch_target`
    // (вызов, прыгающий сам в себя) были видны: адрес возврата и цель здесь
    // намеренно разные.
    let code = [0xE8, 0x05, 0x00, 0x00, 0x00u8];
    let mut decoder = Decoder::with_ip(64, &code, 0x1000, DecoderOptions::NONE);
    let mut insn = Instruction::default();
    decoder.decode_out(&mut insn);

    let mut ir = FuncIr::new();
    X86Lifter::new(64).lift(&insn, &mut ir).expect("call поднимается");

    let mut m = Machine::new(regfile::REG_FILE_BYTES);
    m.map(0x2_0000, 0x1000);
    m.write(&vect_ir::Varnode::reg(32, 8), 0x2_0100).expect("rsp");
    for (_, op) in ir.ops() {
        m.step_op(op).expect("исполняется");
    }
    assert_eq!(m.taken_branch(), Some(0x100A), "цель, а не адрес возврата");
}

#[test]
fn ret_takes_the_return_address_and_the_callers_arguments_with_it() {
    use iced_x86::{Decoder, DecoderOptions, Instruction, Mnemonic};
    use vect_ir::{FuncIr, Varnode};
    use vect_lift::Lifter;
    use vect_lift::x86::{X86Lifter, regfile};
    use vect_vir_interp::Machine;

    // `ret` и `ret 8` — одна мнемоника и разный шаг стека; форма с
    // непосредственным операндом — обычное дело в stdcall и thiscall.
    // Оракул сюда не дотягивается: чтобы он исполнил возврат, адрес возврата
    // должен вести в отображённый код, и тест выродился бы в проверку
    // харнесса. Поэтому здесь проверяется наблюдаемое: куда ушло управление
    // и где остался указатель.
    const STACK: u64 = 0x2_0000;

    for (code, extra) in [(&[0xC3u8][..], 0u64), (&[0xC2, 0x08, 0x00][..], 8)] {
        let mut decoder = Decoder::with_ip(64, code, 0x1000, DecoderOptions::NONE);
        let mut insn = Instruction::default();
        decoder.decode_out(&mut insn);
        assert_eq!(insn.mnemonic(), Mnemonic::Ret, "обе формы — один Ret");

        let mut ir = FuncIr::new();
        X86Lifter::new(64).lift(&insn, &mut ir).expect("ret поднимается");

        let mut m = Machine::new(regfile::REG_FILE_BYTES);
        m.map(STACK, 0x1000);
        m.write(&Varnode::reg(32, 8), STACK + 0x100).expect("rsp");
        m.write(&Varnode::ram(STACK + 0x100, 8), 0xDEAD_0000).expect("адрес возврата");
        for (_, op) in ir.ops() {
            m.step_op(op).expect("исполняется");
        }

        assert_eq!(m.taken_branch(), Some(0xDEAD_0000));
        assert_eq!(
            m.read(&Varnode::reg(32, 8)).expect("rsp"),
            STACK + 0x100 + 8 + extra,
            "ret с довеском {extra} обязан снять и адрес возврата, и аргументы"
        );
    }
}

#[test]
fn pushing_the_stack_pointer_pushes_what_it_was_before() {
    // Единственный операнд, который инструкция и читает, и меняет. Руководство
    // говорит прямо: на стек ложится значение указателя, каким оно было ДО
    // инструкции. Порядок «сначала сдвинуть, потом прочитать» даёт здесь
    // число на восемь меньше — и это видно только в памяти, поэтому тест
    // появился вместе со сравнением страницы.
    let mut o = Oracle::new(64);
    o.check(|a| a.push(rsp)).expect("push rsp");

    // И то же самое с обратным ходом: то, что легло, обязано вернуться.
    let mut o = Oracle::new(64);
    o.check(|a| {
        a.push(rsp)?;
        a.pop(rcx)
    })
    .expect("push rsp / pop rcx");
}

#[test]
fn an_immediate_push_fills_the_whole_slot() {
    // `push 5` кодирует один байт, а кладёт на стек восемь. Декодер отдаёт
    // значение уже расширенным по знаку — лифтеру остаётся не соврать о
    // ширине ячейки.
    //
    // Проверка идёт парой push/pop: оракул сравнивает регистры и флаги, но не
    // память, поэтому один `push` показал бы только сдвиг указателя. Забрав
    // положенное обратно в rcx, мы делаем содержимое ячейки наблюдаемым.
    // Отрицательные значения здесь главные: на -1 ошибка в расширении видна
    // сразу, потому что правильный ответ заполняет ячейку целиком.
    for imm in [5i32, -1, 0x1234_5678, i32::MIN] {
        let mut o = Oracle::new(64);
        o.check(|a| a.push(imm)).unwrap_or_else(|e| panic!("push {imm}: {e:?}"));
        let mut o = Oracle::new(64);
        o.check(|a| {
            a.push(imm)?;
            a.pop(rcx)
        })
        .unwrap_or_else(|e| panic!("push {imm} / pop rcx: {e:?}"));
    }
}

#[test]
fn signed_and_unsigned_conditions_agree_where_they_differ() {
    // Пара, на которой знаковое и беззнаковое сравнение расходятся: -1 меньше
    // единицы знаково и больше беззнаково. Условие, собранное не из тех
    // флагов, здесь и вылезет.
    //
    // Последние две пары стоят здесь не ради самих значений, а ради запаса.
    // Проверка ниже требует от каждого условия обеих развязок, и на первых
    // шести парах у `je` переход берётся ровно однажды — на (0, 0), — а у
    // `jo` ровно однажды срабатывает переполнение. Запас в одну пару значит,
    // что проверка держится на одном значении: достаточно ошибке пощадить
    // именно его, и ворота снова ничего не стерегут. Вторая пара равных и
    // вторая переполняющаяся убирают это.
    let pairs: &[(u64, u64)] = &[
        (0, 0),
        (1, 0),
        (0, 1),
        (u64::MAX, 1),
        (1, u64::MAX),
        (0x7FFF_FFFF_FFFF_FFFF, u64::MAX),
        (0x1234, 0x1234),
        (0x8000_0000_0000_0000, 1),
    ];

    // Тип указан явно: без него массив разнородных замыканий не собрать.
    // Указатель на функцию `Copy`, поэтому `build` в цикле законно.
    //
    // Все шестнадцать, а не шесть. Правильность предикатов до сих пор
    // подтверждалась чтением кода против определений — а чтением
    // подтверждается то, что написано, а не то, что исполняется. Десять
    // лишних строк превращают «выглядит верно» в «проверено на настоящем
    // процессоре через эмулятор, который с ним сверен».
    type Build = fn(&mut CodeAssembler, &mut CodeLabel) -> Result<(), IcedError>;
    let conditions: &[(&str, Build)] = &[
        ("je", |a, t| a.je(*t)),
        ("jne", |a, t| a.jne(*t)),
        ("jb", |a, t| a.jb(*t)),
        ("jae", |a, t| a.jae(*t)),
        ("jbe", |a, t| a.jbe(*t)),
        ("ja", |a, t| a.ja(*t)),
        ("jl", |a, t| a.jl(*t)),
        ("jge", |a, t| a.jge(*t)),
        ("jle", |a, t| a.jle(*t)),
        ("jg", |a, t| a.jg(*t)),
        ("js", |a, t| a.js(*t)),
        ("jns", |a, t| a.jns(*t)),
        ("jo", |a, t| a.jo(*t)),
        ("jno", |a, t| a.jno(*t)),
        ("jp", |a, t| a.jp(*t)),
        ("jnp", |a, t| a.jnp(*t)),
    ];

    for &(name, build) in conditions {
        let mut outcomes = Vec::new();
        for &(lhs, rhs) in pairs {
            let mut o = Oracle::new(64);
            let taken = o
                .check_branch(lhs, rhs, build)
                .unwrap_or_else(|e| panic!("{name} {lhs:#x},{rhs:#x}: {e:?}"));
            outcomes.push(taken);
        }

        // Ворота, неспособные упасть, — не ворота. Лифтер, который вовсе не
        // сообщает о переходе, отвечает «провалились» всегда и совпал бы с
        // эмулятором на каждой паре, где переход не берётся. Поэтому от
        // набора требуются обе развязки: тогда совпадение что-то значит.
        //
        // Считаются именно обе стороны, а не «хотя бы одна»: условие, взятое
        // на всех парах, стерегло бы ровно так же плохо, как не взятое ни на
        // одной.
        //
        // И требуется по две, а не по одной. Запас в одну пару значит, что
        // проверка держится на единственном значении: ошибке достаточно
        // пощадить именно его, и покрытие снова вырождается. Двойка — это не
        // круглое число, а ровно та граница, ниже которой утверждение
        // перестаёт что-либо утверждать о наборе.
        let taken = outcomes.iter().filter(|&&t| t).count();
        let missed = outcomes.len() - taken;
        assert!(
            taken >= 2 && missed >= 2,
            "{name}: развязки распределены {taken}/{missed} ({outcomes:?}) — \
             нужно хотя бы по две, иначе покрытие держится на одной паре"
        );
    }
}

#[test]
fn the_loop_family_decrements_the_counter_and_branches_on_it() {
    let mut o = Oracle::new(64);
    // loop: rcx − 1 ≠ 0. rcx = 1 → не взят; 2 → взят; 0 → взят (оборот).
    assert!(!o.check_branch(5, 1, |a, l| a.loop_(*l)).expect("loop, rcx = 1"));
    assert!(o.check_branch(5, 2, |a, l| a.loop_(*l)).expect("loop, rcx = 2"));
    assert!(o.check_branch(5, 0, |a, l| a.loop_(*l)).expect("loop, rcx = 0"));
    // loope: и ZF. cmp rax, rcx перед переходом — ZF от пары.
    assert!(o.check_branch(5, 5, |a, l| a.loope(*l)).expect("loope, equal"));
    assert!(!o.check_branch(3, 5, |a, l| a.loope(*l)).expect("loope, not equal"));
    assert!(!o.check_branch(1, 1, |a, l| a.loope(*l)).expect("loope, rcx→0"));
    assert!(o.check_branch(3, 5, |a, l| a.loopne(*l)).expect("loopne, not equal"));
    assert!(!o.check_branch(5, 5, |a, l| a.loopne(*l)).expect("loopne, equal"));
    // jrcxz: без декремента.
    assert!(o.check_branch(5, 0, |a, l| a.jrcxz(*l)).expect("jrcxz, 0"));
    assert!(!o.check_branch(5, 1, |a, l| a.jrcxz(*l)).expect("jrcxz, 1"));
    // jecxz в 64-битном режиме смотрит на ecx. Собирается байтами, а не
    // `a.jecxz(*l)`: `code_asm` жёстко кодирует `jecxz` как `Jecxz_rel8_32`,
    // которого в 64-битном режиме нет, а до `Jecxz_rel8_64` (`67 E3 cb`)
    // через метку не добраться — `CodeLabel::id()` виден только внутри iced.
    // Префикс `67` форсирует 32-битный счётчик; смещение `+1` перепрыгивает
    // единственный `nop`, который `branch_once` ставит перед меткой `taken`.
    assert!(
        o.check_branch(5, 0x1_0000_0000, |a, _l| a.db(&[0x67, 0xE3, 0x01]))
            .expect("jecxz, ecx = 0")
    );
    // Счётчик после loop — через check: rcx сравнивается регистром.
    o.check(|a| {
        let mut end = a.create_label();
        a.loop_(end)?;
        a.set_label(&mut end)?;
        a.nop()
    })
    .expect("loop decrements rcx");
}

#[test]
fn a_loop_with_a_32_bit_counter_zero_extends_rcx() {
    // Форма с префиксом размера адреса (`67 E2 cb`) считает по `ecx`, и
    // запись счётчика обязана обнулить верх `rcx`, как любая 32-битная
    // запись регистра. `67 E2 00` — `loop` по `ecx` со смещением 0: цель —
    // следующая инструкция, так что `run` доходит до выхода при любом
    // исходе, а сравнение спросит уже с `rcx`. Собирается байтами: у
    // `code_asm` нет 64-битного `loop` по `ecx`.
    let mut o = Oracle::new(64);
    o.check(|a| {
        a.mov(rcx, 0x1_0000_0005i64)?;
        a.db(&[0x67, 0xE2, 0x00])
    })
    .expect("loop на ecx обнуляет верх rcx");
}

#[test]
fn a_divergence_on_a_later_state_is_reported_with_its_number() {
    // Испорченный подъём ломается на состоянии #0, поэтому проверяем
    // не его, а то, что номер состояния доезжает до сообщения.
    //
    // Смотрим на `Display` расхождения, а не на `Debug` ошибки: русский
    // текст с номером живёт только там, а `Debug` печатает имена полей.
    let mut o = Oracle::new(64);
    let d = match o.check_against_wrong_lift(|a| a.mov(rbx, rax)) {
        Err(OracleError::Diverged(d)) => d,
        other => panic!("ожидалось расхождение сравнения, получено {other:?}"),
    };
    let text = d.to_string();
    assert!(text.contains("состояние #"), "{text}");
}

#[test]
fn initial_flags_reach_both_sides() {
    // `nop` ничего не меняет, и сравнение флагов после него проверяет
    // ровно одно: обе стороны получили из состояния одни и те же начальные
    // флаги. Состояние #7 поднимает все семь — если оракул записал их в
    // эмулятор и забыл в интерпретатор, здесь разойдётся всё сразу.
    let mut o = Oracle::new(64);
    o.check(|a| a.nop()).expect("nop на всех состояниях");
}

#[test]
fn leave_restores_rsp_and_pops_rbp() {
    // Кадр строится тут же: `rbp = rsp; rsp -= 0x20`, чтобы `leave` было что
    // разбирать. Стек лежит в отображённой странице, так что `pop rbp`
    // читает то, что оракул положил в состояние, и сравнивает целиком.
    let mut o = Oracle::new(64);
    o.check(|a| {
        a.mov(rbp, rsp)?;
        a.sub(rsp, 0x20i32)?;
        a.leave()
    })
    .expect("leave");
    // 66 c9 — `leavew`: `rsp = rbp` по-прежнему целиком, а со стека
    // снимается два байта в `bp`. Единственная форма, где две ширины из
    // SDM расходятся, и потому единственная, где их смешение видно.
    o.check(|a| {
        a.mov(rbp, rsp)?;
        a.sub(rsp, 0x20i32)?;
        a.db(&[0x66, 0xC9])
    })
    .expect("leavew");
}

#[test]
fn the_sign_extension_family_agrees() {
    let mut o = Oracle::new(64);
    o.check(|a| a.cdq()).expect("cdq");
    o.check(|a| a.cqo()).expect("cqo");
    o.check(|a| a.cwd()).expect("cwd");
    o.check(|a| a.cdqe()).expect("cdqe");
    o.check(|a| a.cwde()).expect("cwde");
    o.check(|a| a.cbw()).expect("cbw");
}

#[test]
fn xchg_swaps_registers_and_memory() {
    let mut o = Oracle::new(64);
    o.check(|a| a.xchg(rax, rcx)).expect("xchg r, r");
    o.check(|a| a.xchg(eax, ecx)).expect("xchg r32, r32");
    o.check(|a| a.xchg(qword_ptr(rsp + 8), rcx)).expect("xchg m, r");
    o.check(|a| a.xchg(al, ah)).expect("xchg al, ah");
    // `87 C0` — `xchg eax, eax` через ModRM, а не однобайтовый `90`, который
    // декодер читает как `nop`. Обмен регистра с самим собой ничего не
    // меняет в 32 битах, но в 64-битном режиме это запись в 32-битный
    // приёмник, и старшая половина `rax` обязана обнулиться: инструкция
    // без видимого эффекта, у которой эффект всё-таки есть.
    o.check(|a| a.db(&[0x87, 0xC0])).expect("xchg eax, eax (87 C0)");
    // Регистр-источник участвует в адресе. Если адрес считать заново после
    // записи в регистр, вторая половина обмена уйдёт по новому адресу —
    // ровно тот случай, ради которого адрес памятной формы берётся один раз.
    o.check(|a| {
        a.mov(rax, rsp)?;
        a.xchg(qword_ptr(rax), rax)
    })
    .expect("xchg [rax], rax");
}

#[test]
fn xadd_adds_and_hands_back_the_old_value_with_flags() {
    let mut o = Oracle::new(64);
    o.check(|a| a.xadd(rax, rcx)).expect("xadd r, r");
    o.check(|a| a.xadd(eax, ecx)).expect("xadd r32, r32");
    o.check(|a| a.xadd(qword_ptr(rsp + 8), rcx)).expect("xadd m, r");
    // Та же ловушка с адресом, что у `xchg`: регистр в адресе меняется.
    o.check(|a| {
        a.mov(rax, rsp)?;
        a.xadd(qword_ptr(rax), rax)
    })
    .expect("xadd [rax], rax");
}

#[test]
fn xadd_on_one_register_doubles_it_as_the_processor_does() {
    use vect_ir::{FuncIr, Varnode};
    use vect_lift::x86::{X86Lifter, regfile};
    use vect_vir_interp::Machine;

    // Оба операнда — один регистр. SDM пишет `SRC ← DEST`, потом
    // `DEST ← TEMP`, и только этот порядок удваивает `rax`; обратный
    // возвращает старое значение и на всех прочих формах от верного
    // неотличим.
    //
    // Не через оракула, и это единственная проверка стадии, где так: remu64
    // пишет сначала приёмник, потом источник, и на этой форме отдаёт старое
    // значение. Процессор — нет: `xadd rax, rax` с 0x1122334455667788 даёт
    // 0x22446688AACCEF10, проверено `asm!` на хосте. Число ниже — оттуда, а
    // не из головы; расхождение с эмулятором записано в журнал стадии.
    const BEFORE: u64 = 0x1122_3344_5566_7788;
    // Не `rax`: это имя здесь занято ассемблером iced.
    let slot_a = Varnode::reg(0, 8);
    // 48 0f c1 c0 — xadd rax, rax; без REX.W те же байты — xadd eax, eax,
    // и в 32-битном режиме это единственная форма.
    for (bits, code, expected) in [
        (64u32, &[0x48, 0x0F, 0xC1, 0xC0][..], BEFORE.wrapping_mul(2)),
        (32, &[0x0F, 0xC1, 0xC0][..], (BEFORE as u32).wrapping_mul(2) as u64),
    ] {
        let mut ir = FuncIr::new();
        X86Lifter::new(bits).lift_bytes(code, 0x1000, &mut ir).expect("xadd поднимается");
        let mut m = Machine::new(regfile::REG_FILE_BYTES);
        m.write(&slot_a, BEFORE).expect("rax");
        for (_, op) in ir.ops() {
            m.step_op(op).expect("исполняется");
        }
        let got = m.read(&slot_a).expect("rax");
        let mask = if bits == 64 { u64::MAX } else { 0xFFFF_FFFF };
        assert_eq!(got & mask, expected, "{bits} бит: xadd на одном регистре обязан удваивать");
    }
}

#[test]
fn xadd_on_one_register_agrees_with_the_corrected_emulator() {
    // remu64 исправлен в A2c (порядок SRC → DEST); до этого форма
    // проверялась только интерпретаторным тестом с измеренным на хосте
    // значением.
    let mut o = Oracle::new(64);
    o.check(|a| a.xadd(rax, rax)).expect("xadd rax, rax");
    o.check(|a| a.xadd(ecx, ecx)).expect("xadd ecx, ecx");
}

#[test]
fn cmpxchg_writes_the_destination_always_and_the_accumulator_only_on_mismatch() {
    // Состояния с равными rax и [m] — не случайность: `mov [rsp+8], rax`
    // перед половиной форм делает сравнение успешным, вторая половина
    // сравнивает со случайной страницей. Измерено на хосте: при успехе
    // rax не тронут (верх 32-битной формы сохраняется), при неудаче — eax
    // пишется с обнулением верха.
    let mut o = Oracle::new(64);
    o.check(|a| a.cmpxchg(rcx, rdx)).expect("cmpxchg r64, r64");
    o.check(|a| a.cmpxchg(ecx, edx)).expect("cmpxchg r32, r32");
    o.check(|a| a.cmpxchg(cx, dx)).expect("cmpxchg r16, r16");
    o.check(|a| a.cmpxchg(cl, dl)).expect("cmpxchg r8, r8");
    o.check(|a| a.cmpxchg(qword_ptr(rsp + 8), rdx)).expect("cmpxchg m64, r64");
    o.check(|a| a.cmpxchg(dword_ptr(rsp + 8), edx)).expect("cmpxchg m32, r32");
    o.check(|a| {
        a.mov(qword_ptr(rsp + 8), rax)?;
        a.cmpxchg(qword_ptr(rsp + 8), rdx)
    })
    .expect("cmpxchg m64 on success");
    o.check(|a| {
        a.mov(dword_ptr(rsp + 8), eax)?;
        a.cmpxchg(dword_ptr(rsp + 8), edx)
    })
    .expect("cmpxchg m32 on success keeps the upper half of rax");
    o.check(|a| {
        a.mov(rcx, rax)?;
        a.lock().cmpxchg(qword_ptr(rsp + 8), rcx)
    })
    .expect("lock cmpxchg");
    // Приёмник — сам аккумулятор: сравнение вырождается в тождество, и
    // ZF обязан быть единицей на каждом из тридцати двух состояний.
    o.check(|a| a.cmpxchg(rax, rax)).expect("cmpxchg rax, rax");
    o.check(|a| a.cmpxchg(eax, ecx)).expect("cmpxchg eax, ecx (приёмник — аккумулятор)");
}

#[test]
fn cmpxchg8b_and_16b_compare_the_pair_and_write_only_zf() {
    // `cmpxchg16b` требует 16-байтного выравнивания: `STACK = DATA + 0x800`
    // выровнен, и `rsp + 16` остаётся выровненным вместе с ним.
    let mut o = Oracle::new(64);
    o.check(|a| a.cmpxchg8b(qword_ptr(rsp + 8))).expect("cmpxchg8b");
    o.check(|a| {
        a.mov(dword_ptr(rsp + 8), eax)?;
        a.mov(dword_ptr(rsp + 12), edx)?;
        a.cmpxchg8b(qword_ptr(rsp + 8))
    })
    .expect("cmpxchg8b on success");
    o.check(|a| a.cmpxchg16b(xmmword_ptr(rsp + 16))).expect("cmpxchg16b");
    o.check(|a| {
        a.mov(qword_ptr(rsp + 16), rax)?;
        a.mov(qword_ptr(rsp + 24), rdx)?;
        a.cmpxchg16b(xmmword_ptr(rsp + 16))
    })
    .expect("cmpxchg16b on success");
}

#[test]
fn the_cmpxchg_gate_can_fail() {
    let mut o = Oracle::new(64);
    assert!(matches!(
        o.check_against_wrong_lift(|a| a.cmpxchg(rcx, rdx)),
        Err(OracleError::Diverged(_))
    ));
}

#[test]
fn bswap_reverses_bytes_in_both_widths() {
    let mut o = Oracle::new(64);
    o.check(|a| a.bswap(rax)).expect("bswap r64");
    // Правило регистра, не инструкции: 32-битный приёмник обнуляет
    // старшую половину и здесь.
    o.check(|a| a.bswap(eax)).expect("bswap r32");
}

#[test]
fn three_operand_imul_agrees_on_result_cf_and_of() {
    use iced_x86::{Code, Decoder, DecoderOptions};

    let mut o = Oracle::new(64);
    o.check(|a| a.imul_3(rax, rcx, 0x1234i32)).expect("imul r64, r/m64, imm32");
    // Однобайтовая константа при восьмибайтовом приёмнике: расширяется
    // знаком до 64 бит, и ширину ей лифтер берёт у операнда 0. Что iced
    // выбрал именно `imm8`-форму, а не `imm32`, — проверено декодированием,
    // а не предположено по размеру числа: иначе тест мог бы гонять не ту
    // кодировку, которую называет.
    let mut asm = CodeAssembler::new(64).expect("assembler");
    asm.imul_3(rax, rcx, -3i32).expect("imul r64, r/m64, imm8");
    let bytes = asm.assemble(0).expect("assemble");
    let insn = Decoder::with_ip(64, &bytes, 0, DecoderOptions::NONE).decode();
    assert_eq!(insn.code(), Code::Imul_r64_rm64_imm8, "{bytes:02x?}");
    o.check(|a| a.imul_3(rax, rcx, -3i32)).expect("imul r64, r/m64, imm8");
    o.check(|a| a.imul_3(eax, ecx, -3i32)).expect("imul r32, r/m32, imm8");
    o.check(|a| a.imul_3(ax, cx, 0x7FFFi32)).expect("imul r16, r/m16, imm16");
    // Однобайтовая константа при двухбайтовом приёмнике: ширину константы
    // лифтер берёт у операнда 0, и здесь это проверяется исполнением.
    o.check(|a| a.imul_3(ax, cx, -3i32)).expect("imul r16, r/m16, imm8");
    o.check(|a| a.imul_3(rax, qword_ptr(rsp + 8), 0x1234i32)).expect("imul r, m, imm");
}

#[test]
fn two_operand_imul_agrees() {
    // Операнд 0 — и источник, и приёмник: оба множителя читаются до записи.
    let mut o = Oracle::new(64);
    o.check(|a| a.imul_2(rax, rcx)).expect("imul r, r");
    o.check(|a| a.imul_2(rax, qword_ptr(rsp + 8))).expect("imul r, m");
    o.check(|a| a.imul_2(eax, ecx)).expect("imul r32, r32");
    o.check(|a| a.imul_2(ax, cx)).expect("imul r16, r16");
}

#[test]
fn one_operand_mul_and_imul_fill_rdx_rax() {
    let mut o = Oracle::new(64);
    o.check(|a| a.mul(rcx)).expect("mul r64");
    o.check(|a| a.imul(rcx)).expect("imul r64");
    o.check(|a| a.mul(ecx)).expect("mul r32");
    o.check(|a| a.imul(ecx)).expect("imul r32");
    o.check(|a| a.mul(cx)).expect("mul r16");
    o.check(|a| a.imul(cx)).expect("imul r16");
    o.check(|a| a.mul(qword_ptr(rsp + 8))).expect("mul m64");
    // Байтовая форма пишет `ax` как `ah:al`, а не `dx:ax`.
    o.check(|a| a.mul(cl)).expect("mul r8 — результат в ax");
    o.check(|a| a.imul(cl)).expect("imul r8");
}

#[test]
fn a_wrong_lift_of_mul_is_still_caught_with_its_flags_masked() {
    // Оракул не сравнивает у `mul` четыре неопределённых флага. Это не
    // должно ослепить его на регистрах: испорченный `rax` обязан быть
    // замечен, как и прежде.
    let mut o = Oracle::new(64);
    let err = o.check_against_wrong_lift(|a| a.mul(rcx));
    assert!(matches!(&err, Err(OracleError::Diverged(_))), "{err:?}");
}

#[test]
fn division_agrees_where_the_processor_does_not_fault() {
    // Делитель гарантированно ненулевой, и частное помещается: старшая
    // часть делимого обнуляется (или получает знак младшей), делитель —
    // единица плюс что-то. Для знакового деления делитель ещё и
    // положительный: `MIN / -1` — #DE, а `-1` в состояниях встречается.
    let mut o = Oracle::new(64);
    o.check(|a| {
        a.xor(edx, edx)?;
        a.or(rcx, 1i32)?;
        a.div(rcx)
    })
    .expect("div r64");
    o.check(|a| {
        a.xor(edx, edx)?;
        a.or(rcx, 1i32)?;
        a.mov(qword_ptr(rsp + 8), rcx)?;
        a.div(qword_ptr(rsp + 8))
    })
    .expect("div m64");
    o.check(|a| {
        a.xor(edx, edx)?;
        a.or(ecx, 1i32)?;
        a.div(ecx)
    })
    .expect("div r32");
    o.check(|a| {
        a.xor(dx, dx)?;
        a.or(cx, 1i32)?;
        a.div(cx)
    })
    .expect("div r16");
    // Байтовая форма делит `ax` и кладёт частное в `al`, остаток в `ah`.
    // `ah` обнуляется, чтобы частное помещалось в байт.
    o.check(|a| {
        a.mov(ah, 0i32)?;
        a.or(cl, 1i32)?;
        a.div(cl)
    })
    .expect("div r8 — ah:al");
    o.check(|a| {
        a.mov(rdx, 0i64)?;
        a.mov(rax, 1000i64)?;
        a.mov(rcx, -7i64)?;
        a.idiv(rcx)
    })
    .expect("idiv r64 с известным ответом: -142, остаток 6");
    o.check(|a| {
        a.cqo()?;
        a.shr(rcx, 1u32)?;
        a.or(rcx, 1i32)?;
        a.idiv(rcx)
    })
    .expect("idiv r64");
    o.check(|a| {
        a.cdq()?;
        a.shr(ecx, 1u32)?;
        a.or(ecx, 1i32)?;
        a.idiv(ecx)
    })
    .expect("idiv r32");
    o.check(|a| {
        a.cwd()?;
        a.shr(cx, 1u32)?;
        a.or(cx, 1i32)?;
        a.idiv(cx)
    })
    .expect("idiv r16");
    o.check(|a| {
        a.cbw()?;
        a.shr(cl, 1u32)?;
        a.or(cl, 1i32)?;
        a.idiv(cl)
    })
    .expect("idiv r8");
}

#[test]
fn a_division_that_faults_is_an_error_on_both_sides_not_a_divergence() {
    let mut o = Oracle::new(64);
    let err = o.check(|a| {
        a.xor(ecx, ecx)?;
        a.div(rcx)
    });
    // remu64 генерирует #DE, и оракул отдаёт это как
    // `Emulate("Division by zero")` — ошибку эталона до сравнения
    // (текст установлен прогоном, не предположен). Именно её здесь и ждут,
    // а не «что угодно, кроме Diverged»: под такое подошёл бы и `Ok(())`, а
    // ворота, неспособные упасть, — не ворота. Интерпретатор до своего
    // `DivideByZero` здесь не доходит: эмулятор исполняется первым.
    assert!(matches!(err, Err(OracleError::Emulate(_))), "{err:?}");
    // Частное, не помещающееся в приёмник, — тоже #DE у процессора. Лифтер
    // исключений не порождает и усекает; оракул на такое состояние не
    // смотрит, потому что эмулятор до сравнения не доходит.
    let err = o.check(|a| {
        a.mov(rdx, 1i64)?;
        a.mov(rcx, 1i64)?;
        a.div(rcx)
    });
    assert!(matches!(err, Err(OracleError::Emulate(_))), "{err:?}");
}

#[test]
fn the_lifted_division_by_zero_stops_the_interpreter_rather_than_yielding_a_value() {
    use vect_ir::{FuncIr, Varnode};
    use vect_lift::x86::{X86Lifter, regfile};
    use vect_vir_interp::{InterpError, Machine};

    // Оракул до этой стороны не доходит: эмулятор падает первым. Поэтому
    // обещание «интерпретатор — DivideByZero» проверяется напрямую, а не
    // выводится из того, что оракул не сказал `Diverged`.
    //
    // 48 f7 f1 — div rcx.
    let mut ir = FuncIr::new();
    X86Lifter::new(64).lift_bytes(&[0x48, 0xF7, 0xF1], 0x1000, &mut ir).expect("div поднимается");
    let mut m = Machine::new(regfile::REG_FILE_BYTES);
    m.write(&Varnode::reg(0, 8), 42).expect("rax");
    m.write(&Varnode::reg(8, 8), 0).expect("rcx");
    let outcome = ir.ops().map(|(_, op)| m.step_op(op)).find(Result::is_err);
    assert!(
        matches!(outcome, Some(Err(InterpError::DivideByZero))),
        "ожидался DivideByZero, получено {outcome:?}"
    );
    // Частное не тронуто: `rax` остался делимым, а не стал чем-то.
    assert_eq!(m.read(&Varnode::reg(0, 8)).expect("rax"), 42);
}

#[test]
fn adc_and_sbb_agree_with_the_carry_both_clear_and_set() {
    // Состояния #1 и #6 различаются только CF; на них adc обязан дать
    // разные результаты — иначе это add.
    let mut o = Oracle::new(64);
    o.check(|a| a.adc(rax, rcx)).expect("adc r, r");
    o.check(|a| a.sbb(rax, rcx)).expect("sbb r, r");
    o.check(|a| a.adc(rax, 1i32)).expect("adc r, imm");
    o.check(|a| a.sbb(qword_ptr(rsp + 8), rcx)).expect("sbb m, r");
    o.check(|a| a.adc(rax, qword_ptr(rsp + 8))).expect("adc r, m");
    o.check(|a| a.sbb(eax, eax)).expect("sbb eax, eax — идиома «−CF»");
    o.check(|a| a.adc(al, cl)).expect("adc r8");
    o.check(|a| a.sbb(ax, cx)).expect("sbb r16");
    o.check(|a| a.adc(eax, ecx)).expect("adc r32");
    o.check(|a| a.sbb(rax, -1i32)).expect("sbb r, imm8 со знаком");
}

#[test]
fn rotates_agree_including_count_zero_and_full_width() {
    // Счётчик у поворота живёт по двум правилам сразу: сначала маска ширины
    // (`0x3F` для восьми байт, `0x1F` для прочих), потом модуль ширины в
    // битах. Для r32 и r64 второе правило совпадает с первым, для r16 и r8 —
    // нет: `ror ax, 20` поворачивает на четыре. Флаги же смотрят на счётчик
    // после маски, а не после модуля: `ror ax, 16` оставляет значение
    // прежним и всё равно пишет CF, а `ror rax, 64` — не трогает ничего.
    let mut o = Oracle::new(64);
    o.check(|a| a.rol(rax, 1u32)).expect("rol 1 — OF определён");
    o.check(|a| a.ror(rax, 1u32)).expect("ror 1");
    o.check(|a| a.rol(rax, 13u32)).expect("rol 13");
    o.check(|a| a.ror(eax, 7u32)).expect("ror r32");
    o.check(|a| a.ror(ax, 20u32)).expect("ror r16 на 20 — счётчик по модулю 16");
    o.check(|a| a.rol(rax, cl)).expect("rol r, cl");
    o.check(|a| a.ror(rax, 64u32)).expect("ror на 64 — маска даёт 0, флаги не тронуты");
    o.check(|a| a.ror(eax, 33u32)).expect("ror r32 на 33 — маска даёт 1, OF определён");
    o.check(|a| a.ror(al, cl)).expect("ror r8, cl — счётчик по модулю 8 после маски 0x1F");
    o.check(|a| a.ror(ax, 16u32)).expect("ror r16 на 16 — значение прежнее, CF записан");
    o.check(|a| a.rol(al, 1u32)).expect("rol r8, 1 — OF на байте");
    o.check(|a| a.ror(ax, 1u32)).expect("ror r16, 1 — OF на слове");
    o.check(|a| a.rol(qword_ptr(rsp + 8), cl)).expect("rol m64, cl");
    o.check(|a| a.ror(dword_ptr(rsp + 8), 3u32)).expect("ror m32, imm");
}

#[test]
fn rotates_through_carry_agree() {
    // Кольцо из `w + 1` бит: старый CF входит в значение, и счётчик берётся
    // по модулю `w + 1` — не степень двойки, так что маской не обойтись.
    // Состояния #1 и #6 различаются только CF, и `rcl` обязан дать на них
    // разные результаты — иначе это `rol`.
    let mut o = Oracle::new(64);
    o.check(|a| a.rcl(rax, 1u32)).expect("rcl 1");
    o.check(|a| a.rcr(rax, 1u32)).expect("rcr 1");
    o.check(|a| a.rcl(eax, cl)).expect("rcl r32, cl");
    o.check(|a| a.rcr(ax, 5u32)).expect("rcr r16");
    o.check(|a| a.rcl(rax, cl)).expect("rcl r64, cl — кольцо из 65 бит в шестнадцати байтах");
    o.check(|a| a.rcr(rax, cl)).expect("rcr r64, cl");
    o.check(|a| a.rcl(al, cl)).expect("rcl r8, cl — счётчик по модулю 9");
    o.check(|a| a.rcr(al, 1u32)).expect("rcr r8, 1 — OF на байте");
    o.check(|a| a.rcl(ax, 17u32)).expect("rcl r16 на 17 — полный оборот кольца, CF прежний");
    o.check(|a| a.rcr(rax, 64u32)).expect("rcr на 64 — маска даёт 0, флаги не тронуты");
    o.check(|a| a.rcr(qword_ptr(rsp + 8), 1u32)).expect("rcr m64, 1");
    o.check(|a| a.rcl(dword_ptr(rsp + 8), cl)).expect("rcl m32, cl");
}

#[test]
fn every_setcc_agrees_on_both_outcomes() {
    // Состояния различаются флагами — восемь граничных и двадцать четыре со
    // случайными, — так что каждое из шестнадцати условий получает на
    // тридцати двух прогонах и истину, и ложь. Одно состояние поймало бы
    // только предикат, неверный на нём самом.
    let mut o = Oracle::new(64);
    o.check(|a| a.sete(al)).expect("sete");
    o.check(|a| a.setne(cl)).expect("setne");
    o.check(|a| a.setb(al)).expect("setb");
    o.check(|a| a.setae(al)).expect("setae");
    o.check(|a| a.setl(al)).expect("setl");
    o.check(|a| a.setge(al)).expect("setge");
    o.check(|a| a.setle(al)).expect("setle");
    o.check(|a| a.setg(al)).expect("setg");
    o.check(|a| a.seta(al)).expect("seta");
    o.check(|a| a.setbe(al)).expect("setbe");
    o.check(|a| a.sets(al)).expect("sets");
    o.check(|a| a.setns(al)).expect("setns");
    o.check(|a| a.seto(al)).expect("seto");
    o.check(|a| a.setno(al)).expect("setno");
    o.check(|a| a.setp(al)).expect("setp");
    o.check(|a| a.setnp(al)).expect("setnp");
    // Старший байт и память: приёмник — любой `r/m8`, а не только `al`.
    o.check(|a| a.setl(ah)).expect("setl ah — al не тронут");
    o.check(|a| a.setne(byte_ptr(rsp + 8))).expect("setne m8");
}

#[test]
fn cmovcc_moves_only_when_the_condition_holds() {
    // Те же шестнадцать условий, что у `setcc`, но выбор между старым и
    // новым значением: при лжи приёмник обязан остаться прежним, и это
    // видно только на состояниях, где он отличается от источника.
    let mut o = Oracle::new(64);
    o.check(|a| a.cmove(rax, rcx)).expect("cmove");
    o.check(|a| a.cmovne(rax, rcx)).expect("cmovne");
    o.check(|a| a.cmovb(rax, rcx)).expect("cmovb");
    o.check(|a| a.cmovae(rax, rcx)).expect("cmovae");
    o.check(|a| a.cmovl(rax, rcx)).expect("cmovl");
    o.check(|a| a.cmovge(rax, rcx)).expect("cmovge");
    o.check(|a| a.cmovle(rax, rcx)).expect("cmovle");
    o.check(|a| a.cmovg(rax, rcx)).expect("cmovg");
    o.check(|a| a.cmova(rax, rcx)).expect("cmova");
    o.check(|a| a.cmovbe(rax, rcx)).expect("cmovbe");
    o.check(|a| a.cmovs(rax, rcx)).expect("cmovs");
    o.check(|a| a.cmovns(rax, rcx)).expect("cmovns");
    o.check(|a| a.cmovo(rax, rcx)).expect("cmovo");
    o.check(|a| a.cmovno(rax, rcx)).expect("cmovno");
    o.check(|a| a.cmovp(rax, rcx)).expect("cmovp");
    o.check(|a| a.cmovnp(rax, rcx)).expect("cmovnp");
}

#[test]
fn cmovcc_zeroes_the_upper_half_of_a_32_bit_name_even_when_it_does_not_move() {
    // SDM: «the upper 32 bits are cleared regardless» — обнуление верха у
    // 32-битного имени случается и при ложном условии. Это правило записи в
    // регистр, не инструкции; лифтер пишет приёмник всегда — старое или
    // новое значение — и правило срабатывает само. 16-битное имя, напротив,
    // при лжи не тронуто вовсе.
    let mut o = Oracle::new(64);
    o.check(|a| a.cmovne(eax, ecx)).expect("cmovne r32 — верх обнуляется в обоих случаях");
    o.check(|a| a.cmove(eax, dword_ptr(rsp + 8))).expect("cmove r32, m32");
    o.check(|a| a.cmovns(ax, cx)).expect("cmovns r16 — верх при лжи прежний");
    o.check(|a| a.cmovs(ax, word_ptr(rsp + 8))).expect("cmovs r16, m16");
    o.check(|a| a.cmovl(rax, qword_ptr(rsp + 8))).expect("cmovl r64, m64");
    o.check(|a| a.cmovg(r8d, r9d)).expect("cmovg r8d, r9d — обнуление и у старших восьми");
}

#[test]
fn full_width_vector_moves_agree() {
    // Шестнадцать байт целиком, во всех формах операндов. Шесть мнемоник
    // различаются только тем, как процессор обращается с выравниванием и
    // с портами исполнения, — семантика у них одна, и здесь она одна.
    let mut o = Oracle::new(64);
    o.check(|a| a.movups(xmm0, xmm1)).expect("movups r, r");
    o.check(|a| a.movups(xmm2, xmmword_ptr(rsp + 0x10))).expect("movups r, m");
    o.check(|a| a.movups(xmmword_ptr(rsp + 0x20), xmm3)).expect("movups m, r");
    // Невыровненный адрес: `movups` его допускает, и лифтер тоже.
    o.check(|a| a.movups(xmm4, xmmword_ptr(rsp + 0x13))).expect("movups r, m — не по 16");
    o.check(|a| a.movaps(xmm4, xmm5)).expect("movaps r, r");
    o.check(|a| a.movaps(xmm6, xmmword_ptr(rsp + 0x30))).expect("movaps r, m");
    o.check(|a| a.movaps(xmmword_ptr(rsp + 0x40), xmm7)).expect("movaps m, r");
    o.check(|a| a.movupd(xmm0, xmm1)).expect("movupd r, r");
    o.check(|a| a.movupd(xmm2, xmmword_ptr(rsp + 0x10))).expect("movupd r, m");
    o.check(|a| a.movupd(xmmword_ptr(rsp + 0x20), xmm3)).expect("movupd m, r");
    o.check(|a| a.movapd(xmm0, xmm1)).expect("movapd r, r");
    o.check(|a| a.movapd(xmm2, xmmword_ptr(rsp + 0x10))).expect("movapd r, m");
    o.check(|a| a.movapd(xmmword_ptr(rsp + 0x20), xmm3)).expect("movapd m, r");
    o.check(|a| a.movdqa(xmm0, xmm1)).expect("movdqa r, r");
    o.check(|a| a.movdqa(xmm6, xmmword_ptr(rsp + 0x30))).expect("movdqa r, m");
    o.check(|a| a.movdqa(xmmword_ptr(rsp + 0x40), xmm7)).expect("movdqa m, r");
    o.check(|a| a.movdqu(xmm0, xmm1)).expect("movdqu r, r");
    o.check(|a| a.movdqu(xmm6, xmmword_ptr(rsp + 0x30))).expect("movdqu r, m");
    o.check(|a| a.movdqu(xmmword_ptr(rsp + 0x40), xmm7)).expect("movdqu m, r");
    // Верхние восемь: их номер приходит через REX, и смещение в файле —
    // через ту же арифметику, что у младших.
    o.check(|a| a.movaps(xmm15, xmm8)).expect("movaps xmm15, xmm8");
    o.check(|a| a.movdqu(xmmword_ptr(rsp + 0x50), xmm9)).expect("movdqu m, xmm9");
    o.check(|a| a.movups(xmm14, xmmword_ptr(rsp + 0x60))).expect("movups xmm14, m");
}

#[test]
fn partial_vector_moves_touch_only_the_lane_they_name() {
    // SDM, «Operation» у каждой: из регистра в регистр — только младшая
    // дорожка, остальное приёмника сохраняется; из памяти в регистр — то же
    // плюс обнуление всего выше дорожки; в память — дорожка и ничего кроме.
    // Правило про верх не симметрично, и это худшее место для догадки:
    // состояния с ненулевым верхом здесь не запас, а необходимость.
    let mut o = Oracle::new(64);
    o.check(|a| a.movsd_2(xmm0, xmm1)).expect("movsd r, r — верх приёмника сохраняется");
    o.check(|a| a.movsd_2(xmm0, qword_ptr(rsp + 8))).expect("movsd r, m — верх обнуляется");
    o.check(|a| a.movsd_2(qword_ptr(rsp + 8), xmm0)).expect("movsd m, r");
    o.check(|a| a.movsd_2(xmm12, xmm13)).expect("movsd xmm12, xmm13");
    o.check(|a| a.movss(xmm0, xmm1)).expect("movss r, r — выше четырёх байт сохраняется");
    o.check(|a| a.movss(xmm0, dword_ptr(rsp + 8))).expect("movss r, m — выше четырёх обнуляется");
    o.check(|a| a.movss(dword_ptr(rsp + 8), xmm0)).expect("movss m, r");
    // Половины: без обнуления другой половины в любой форме.
    o.check(|a| a.movlpd(xmm0, qword_ptr(rsp + 8))).expect("movlpd r, m — низ, верх сохраняется");
    o.check(|a| a.movlpd(qword_ptr(rsp + 8), xmm0)).expect("movlpd m, r — низ");
    o.check(|a| a.movlps(xmm0, qword_ptr(rsp + 8))).expect("movlps r, m");
    o.check(|a| a.movlps(qword_ptr(rsp + 8), xmm0)).expect("movlps m, r");
    o.check(|a| a.movhpd(xmm0, qword_ptr(rsp + 8))).expect("movhpd r, m — верх, низ сохраняется");
    o.check(|a| a.movhpd(qword_ptr(rsp + 8), xmm0)).expect("movhpd m, r — в память идёт ВЕРХ");
    o.check(|a| a.movhps(xmm0, qword_ptr(rsp + 8))).expect("movhps r, m");
    o.check(|a| a.movhps(qword_ptr(rsp + 8), xmm0)).expect("movhps m, r");
    o.check(|a| a.movhps(xmm11, qword_ptr(rsp + 8))).expect("movhps xmm11, m");
}

#[test]
fn moves_between_vector_and_scalar_registers_zero_extend_into_the_vector() {
    // `movd`/`movq` в xmm обнуляют всё выше дорожки — включая регистровую
    // форму `movq xmm, xmm`, единственную пересылку регистр-регистр в этом
    // семействе, которая верх НЕ сохраняет. Из xmm — младшие байты, и в
    // 64-битном режиме `movd r32` подчиняется общему правилу обнуления
    // старшей половины.
    let mut o = Oracle::new(64);
    o.check(|a| a.movd(xmm0, eax)).expect("movd xmm, r32 — обнуляет остальное");
    o.check(|a| a.movd(xmm0, dword_ptr(rsp + 8))).expect("movd xmm, m32");
    o.check(|a| a.movq(xmm0, rax)).expect("movq xmm, r64");
    o.check(|a| a.movq(xmm0, qword_ptr(rsp + 8))).expect("movq xmm, m64");
    o.check(|a| a.movd(eax, xmm0)).expect("movd r32, xmm — верх rax обнуляется");
    o.check(|a| a.movd(dword_ptr(rsp + 8), xmm0)).expect("movd m32, xmm");
    o.check(|a| a.movq(rax, xmm0)).expect("movq r64, xmm");
    o.check(|a| a.movq(qword_ptr(rsp + 8), xmm0)).expect("movq m64, xmm");
    o.check(|a| a.movq(xmm0, xmm1)).expect("movq xmm, xmm — обнуляет верх");
    o.check(|a| a.movq(r9, xmm11)).expect("movq r9, xmm11");
    o.check(|a| a.movd(xmm10, r8d)).expect("movd xmm10, r8d");
}

#[test]
fn vector_bitwise_ops_agree() {
    // Побитовые на 128 бит: имя различает тип данных ради портов
    // исполнения, результат от него не зависит. `andn` — `(NOT a) AND b`,
    // и порядок операндов тут единственное, в чём можно ошибиться.
    let mut o = Oracle::new(64);
    o.check(|a| a.xorps(xmm0, xmm0)).expect("xorps self — идиома обнуления");
    o.check(|a| a.xorps(xmm0, xmm1)).expect("xorps");
    o.check(|a| a.xorps(xmm0, xmmword_ptr(rsp + 0x10))).expect("xorps m");
    o.check(|a| a.xorpd(xmm0, xmm1)).expect("xorpd");
    o.check(|a| a.pxor(xmm0, xmm1)).expect("pxor");
    o.check(|a| a.pxor(xmm0, xmmword_ptr(rsp + 0x10))).expect("pxor m");
    o.check(|a| a.andps(xmm0, xmm1)).expect("andps");
    o.check(|a| a.andpd(xmm0, xmm1)).expect("andpd");
    o.check(|a| a.pand(xmm0, xmm1)).expect("pand");
    o.check(|a| a.pand(xmm0, xmmword_ptr(rsp + 0x10))).expect("pand m");
    o.check(|a| a.andnps(xmm0, xmm1)).expect("andnps — NOT a AND b");
    o.check(|a| a.andnpd(xmm0, xmm1)).expect("andnpd");
    o.check(|a| a.pandn(xmm0, xmm1)).expect("pandn");
    o.check(|a| a.pandn(xmm0, xmmword_ptr(rsp + 0x10))).expect("pandn m");
    o.check(|a| a.orps(xmm0, xmm1)).expect("orps");
    o.check(|a| a.orpd(xmm0, xmm1)).expect("orpd");
    o.check(|a| a.por(xmm0, xmm1)).expect("por");
    o.check(|a| a.por(xmm0, xmmword_ptr(rsp + 0x10))).expect("por m");
    o.check(|a| a.pxor(xmm9, xmm10)).expect("pxor xmm9, xmm10");
    o.check(|a| a.andnps(xmm15, xmm8)).expect("andnps xmm15, xmm8");
}

#[test]
fn a_misaligned_aligned_move_faults_on_the_emulator_and_is_not_a_divergence() {
    // `movaps` по адресу не по шестнадцати — #GP на процессоре, и remu64
    // это воспроизводит. Лифтер выравнивание не моделирует: у него это та
    // же пересылка, что `movups`, — исключение, а не значение, и в VIR ему
    // пока некуда лечь. Как и у деления на ноль, это ошибка эмулятора до
    // сравнения, а не расхождение; тест закрепляет, что решение принято
    // сознательно, а не осталось незамеченным.
    let mut o = Oracle::new(64);
    let err = o.check(|a| a.movaps(xmm0, xmmword_ptr(rsp + 0x13)));
    assert!(matches!(err, Err(OracleError::Emulate(_))), "{err:?}");
    let err = o.check(|a| a.movdqa(xmmword_ptr(rsp + 0x13), xmm0));
    assert!(matches!(err, Err(OracleError::Emulate(_))), "{err:?}");
}

#[test]
fn a_gs_relative_load_reads_from_the_segment_base() {
    // Под x64 Windows `gs` указывает на TEB: `gs:[0x30]` — сам TEB,
    // `gs:[0x60]` — PEB, `gs:[0x28]` — стековый маркер, и прологи MSVC
    // ходят туда постоянно. Оракул держит базу `gs` внутри страницы данных
    // (`DATA + 0x900`), и страница в случайных состояниях не нулевая: подъём,
    // принявший `gs:[0x60]` за линейный адрес 0x60, прочитал бы не то и
    // разошёлся бы по значению — гейт здесь сам оракул. Формы без базового
    // регистра ассемблер кодирует как `moffs`, форма с `rcx` — обычный
    // ModRM; обе должны сложить базу сегмента.
    let mut o = Oracle::new(64);
    o.check(|a| a.mov(rax, qword_ptr(0x60).gs())).expect("mov rax, gs:[0x60] — PEB");
    o.check(|a| a.mov(rcx, qword_ptr(0x30).gs())).expect("gs:[0x30] — TEB");
    o.check(|a| a.mov(eax, dword_ptr(0x68).gs())).expect("32-битный из gs");
    o.check(|a| a.mov(qword_ptr(0x28).gs(), rax)).expect("запись в gs:[0x28]");
    // `rcx` из состояния случайный, и адрес ушёл бы со страницы; малое
    // значение кладётся первым.
    o.check(|a| {
        a.mov(ecx, 8)?;
        a.mov(rax, qword_ptr(rcx + 0x10).gs())
    })
    .expect("gs с базой-регистром");
    o.check(|a| {
        a.mov(ecx, 8)?;
        a.mov(rax, qword_ptr(rcx * 2 + 0x10).gs())
    })
    .expect("gs с индексом");
    // `fs` в 64-битном режиме — тоже база, просто не TEB.
    o.check(|a| a.mov(rax, qword_ptr(0x10).fs())).expect("fs:[0x10]");
}

#[test]
fn ds_and_es_overrides_are_accepted_with_a_zero_base() {
    // Явный байт префикса `3e` или `26` в 64-битном режиме ничего не
    // значит: базы `cs`, `ds`, `es`, `ss` там ноль по определению. Лифтер
    // обязан принять такую форму, а не отказать, — и считать адрес так же,
    // как без префикса.
    let mut o = Oracle::new(64);
    o.check(|a| a.mov(rax, qword_ptr(rsp + 0x10).ds())).expect("ds:[rsp+0x10]");
    o.check(|a| a.mov(qword_ptr(rsp + 0x10).es(), rax)).expect("es:[rsp+0x10]");
}

#[test]
fn bit_tests_agree_on_cf_and_the_modified_bit() {
    // Регистровая форма берёт бит по модулю ширины; форма с памятью и
    // регистровым смещением — нет: смещение знаковое и адресует байты ЗА
    // операндом. Оба правила — из SDM, и оракул проверяет оба.
    let mut o = Oracle::new(64);
    o.check(|a| a.bt(rax, rcx)).expect("bt r, r — бит по модулю 64");
    o.check(|a| a.bt(eax, 5u32)).expect("bt r32, imm");
    o.check(|a| a.bt(ax, 20u32)).expect("bt r16, imm за шириной — по модулю 16");
    o.check(|a| a.bts(rax, rcx)).expect("bts");
    o.check(|a| a.btr(rax, 3u32)).expect("btr");
    o.check(|a| a.btc(ax, cx)).expect("btc r16");
    o.check(|a| a.btc(eax, ecx)).expect("btc r32 — обнуляет верх");
    o.check(|a| a.bts(qword_ptr(rsp + 8), 9u32)).expect("bts m, imm — внутри операнда");
    o.check(|a| a.bt(dword_ptr(rsp + 8), 40u32)).expect("bt m32, imm за шириной — по модулю 32");
    o.check(|a| a.btr(word_ptr(rsp + 8), 3u32)).expect("btr m16, imm");
    o.check(|a| {
        // bt m, r адресует биты ЗА операндом: rcx = 100 → байт +12, бит 4.
        a.mov(rcx, 100i64)?;
        a.bt(qword_ptr(rsp + 8), rcx)
    })
    .expect("bt m, r — смещение за пределы операнда");
    o.check(|a| {
        a.mov(rcx, -9i64)?;
        a.bts(qword_ptr(rsp + 0x20), rcx)
    })
    .expect("bts m, r — отрицательное смещение");
    o.check(|a| {
        a.mov(ecx, 0x1234)?;
        a.btc(dword_ptr(rsp + 8), ecx)
    })
    .expect("btc m32, r32 — далеко за операндом");
    o.check(|a| {
        a.mov(rcx, -0x2000i64)?;
        a.btr(qword_ptr(rsp + 0x10), rcx)
    })
    .expect("btr m, r — далеко назад");
    o.check(|a| {
        a.mov(cx, -9i32)?;
        a.bts(word_ptr(rsp + 0x20), cx)
    })
    .expect("bts m16, r16 — знак из шестнадцати бит");
}

#[test]
fn a_lock_prefix_changes_nothing_for_one_thread() {
    // `lock` — про другие ядра, которых у оракула нет. Ни одна ветка лифтера
    // на него не смотрит, и формы с ним обязаны подниматься как без него.
    let mut o = Oracle::new(64);
    o.check(|a| a.lock().xadd(qword_ptr(rsp + 8), rcx)).expect("lock xadd");
    o.check(|a| a.lock().or(qword_ptr(rsp + 8), rcx)).expect("lock or");
    o.check(|a| a.lock().inc(qword_ptr(rsp + 8))).expect("lock inc");
    o.check(|a| a.lock().bts(qword_ptr(rsp + 8), 5u32)).expect("lock bts");
}

#[test]
fn single_string_ops_step_by_df() {
    // Состояние #7 поднимает DF; остальные — вразнобой из генератора. `lea`
    // перед каждой — потому что `rdi`/`rsi` из состояния случайны, а
    // страница одна; на `DF = 1` шаг назад тоже остаётся внутри неё.
    let mut o = Oracle::new(64);
    o.check(|a| {
        a.lea(rdi, qword_ptr(rsp + 0x100))?;
        a.stosd()
    })
    .expect("stosd");
    o.check(|a| {
        a.lea(rdi, qword_ptr(rsp + 0x100))?;
        a.stosq()
    })
    .expect("stosq");
    o.check(|a| {
        a.lea(rdi, qword_ptr(rsp + 0x100))?;
        a.stosb()
    })
    .expect("stosb");
    o.check(|a| {
        a.lea(rdi, qword_ptr(rsp + 0x100))?;
        a.stosw()
    })
    .expect("stosw");
    o.check(|a| {
        a.lea(rsi, qword_ptr(rsp + 0x100))?;
        a.lea(rdi, qword_ptr(rsp + 0x200))?;
        a.movsd()
    })
    .expect("movsd (string)");
    o.check(|a| {
        a.lea(rsi, qword_ptr(rsp + 0x100))?;
        a.lea(rdi, qword_ptr(rsp + 0x200))?;
        a.movsb()
    })
    .expect("movsb");
    o.check(|a| {
        a.lea(rsi, qword_ptr(rsp + 0x100))?;
        a.lea(rdi, qword_ptr(rsp + 0x200))?;
        a.movsw()
    })
    .expect("movsw");
    o.check(|a| {
        a.lea(rsi, qword_ptr(rsp + 0x100))?;
        a.lea(rdi, qword_ptr(rsp + 0x200))?;
        a.movsq()
    })
    .expect("movsq");
    o.check(|a| {
        a.lea(rsi, qword_ptr(rsp + 0x100))?;
        a.lodsd()
    })
    .expect("lodsd — обнуляет верх rax");
    o.check(|a| {
        a.lea(rsi, qword_ptr(rsp + 0x100))?;
        a.lodsb()
    })
    .expect("lodsb");
    o.check(|a| {
        a.lea(rsi, qword_ptr(rsp + 0x100))?;
        a.lodsw()
    })
    .expect("lodsw");
    o.check(|a| {
        a.lea(rsi, qword_ptr(rsp + 0x100))?;
        a.lodsq()
    })
    .expect("lodsq");
    o.check(|a| {
        a.lea(rdi, qword_ptr(rsp + 0x100))?;
        a.scasb()
    })
    .expect("scasb — флаги как cmp al, [rdi]");
    o.check(|a| {
        a.lea(rdi, qword_ptr(rsp + 0x100))?;
        a.scasw()
    })
    .expect("scasw");
    o.check(|a| {
        a.lea(rdi, qword_ptr(rsp + 0x100))?;
        a.scasd()
    })
    .expect("scasd");
    o.check(|a| {
        a.lea(rdi, qword_ptr(rsp + 0x100))?;
        a.scasq()
    })
    .expect("scasq");
    o.check(|a| {
        a.lea(rsi, qword_ptr(rsp + 0x100))?;
        a.lea(rdi, qword_ptr(rsp + 0x200))?;
        a.cmpsd()
    })
    .expect("cmpsd");
    o.check(|a| {
        a.lea(rsi, qword_ptr(rsp + 0x100))?;
        a.lea(rdi, qword_ptr(rsp + 0x200))?;
        a.cmpsb()
    })
    .expect("cmpsb");
    o.check(|a| {
        a.lea(rsi, qword_ptr(rsp + 0x100))?;
        a.lea(rdi, qword_ptr(rsp + 0x200))?;
        a.cmpsw()
    })
    .expect("cmpsw");
    o.check(|a| {
        a.lea(rsi, qword_ptr(rsp + 0x100))?;
        a.lea(rdi, qword_ptr(rsp + 0x200))?;
        a.cmpsq()
    })
    .expect("cmpsq");
    // Один адрес с обеих сторон: `cmps` обязан дать ZF на любой странице.
    o.check(|a| {
        a.lea(rsi, qword_ptr(rsp + 0x100))?;
        a.lea(rdi, qword_ptr(rsp + 0x100))?;
        a.cmpsd()
    })
    .expect("cmpsd на одном адресе");
}

#[test]
fn cld_and_std_write_df_and_the_string_ops_read_it() {
    // DF задаётся и сравнивается оракулом; `cld`/`std` — единственные в
    // стадии, кто его пишет. Третий и четвёртый случаи ставят флаг той же
    // сборкой, что и строковая: шаг обязан взяться из только что
    // записанного DF, а не из начального состояния.
    let mut o = Oracle::new(64);
    o.check(|a| a.cld()).expect("cld");
    o.check(|a| a.std()).expect("std");
    o.check(|a| {
        a.std()?;
        a.lea(rdi, qword_ptr(rsp + 0x100))?;
        a.stosd()
    })
    .expect("std; stosd — шаг назад на каждом состоянии");
    o.check(|a| {
        a.cld()?;
        a.lea(rsi, qword_ptr(rsp + 0x100))?;
        a.lea(rdi, qword_ptr(rsp + 0x200))?;
        a.movsq()
    })
    .expect("cld; movsq — шаг вперёд на каждом состоянии");
}

#[test]
fn rep_stos_and_movs_run_rcx_times_and_leave_rcx_at_zero() {
    // `and rcx, 63` — формирование счётчика внутри сборки, как делитель у
    // `div`: случайный rcx — до 2⁶⁴ витков. Ноль тоже случается (состояние
    // #1) — тело не должно выполниться ни разу. Адреса — внутри страницы с
    // запасом 64·8 в обе стороны: состояние #7 поднимает DF.
    let mut o = Oracle::new(64);
    for (name, build) in [
        (
            "rep stosb",
            (|a: &mut CodeAssembler| a.rep().stosb())
                as fn(&mut CodeAssembler) -> Result<(), IcedError>,
        ),
        ("rep stosw", |a| a.rep().stosw()),
        ("rep stosd", |a| a.rep().stosd()),
        ("rep stosq", |a| a.rep().stosq()),
    ] {
        o.check(|a| {
            a.and(rcx, 63i32)?;
            a.lea(rdi, qword_ptr(rsp + 0x100))?;
            build(a)
        })
        .expect(name);
    }
    for (name, build) in [
        (
            "rep movsb",
            (|a: &mut CodeAssembler| a.rep().movsb())
                as fn(&mut CodeAssembler) -> Result<(), IcedError>,
        ),
        ("rep movsw", |a| a.rep().movsw()),
        ("rep movsd", |a| a.rep().movsd()),
        ("rep movsq", |a| a.rep().movsq()),
        ("rep lodsb", |a| a.rep().lodsb()),
        ("rep lodsq", |a| a.rep().lodsq()),
    ] {
        o.check(|a| {
            a.and(rcx, 63i32)?;
            a.lea(rsi, qword_ptr(rsp - 0x300))?;
            a.lea(rdi, qword_ptr(rsp + 0x100))?;
            build(a)
        })
        .expect(name);
    }
}

#[test]
fn repe_and_repne_scas_cmps_stop_on_the_flag_or_the_counter() {
    // Страница в состояниях #1/#2 однородна — `repe cmpsb` бежит до конца
    // счётчика; в случайных — останавливается на первом различии. Оба исхода
    // нужны, и оба есть. Флаги — последнего витка; при rcx = 0 — не тронуты.
    let mut o = Oracle::new(64);
    for (name, build) in [
        (
            "repe scasb",
            (|a: &mut CodeAssembler| a.repe().scasb())
                as fn(&mut CodeAssembler) -> Result<(), IcedError>,
        ),
        ("repne scasb", |a| a.repne().scasb()),
        ("repe scasd", |a| a.repe().scasd()),
        ("repne scasq", |a| a.repne().scasq()),
    ] {
        o.check(|a| {
            a.and(rcx, 63i32)?;
            a.lea(rdi, qword_ptr(rsp + 0x100))?;
            build(a)
        })
        .expect(name);
    }
    for (name, build) in [
        (
            "repe cmpsb",
            (|a: &mut CodeAssembler| a.repe().cmpsb())
                as fn(&mut CodeAssembler) -> Result<(), IcedError>,
        ),
        ("repne cmpsb", |a| a.repne().cmpsb()),
        ("repe cmpsq", |a| a.repe().cmpsq()),
        ("repne cmpsw", |a| a.repne().cmpsw()),
    ] {
        o.check(|a| {
            a.and(rcx, 63i32)?;
            a.lea(rsi, qword_ptr(rsp - 0x300))?;
            a.lea(rdi, qword_ptr(rsp + 0x100))?;
            build(a)
        })
        .expect(name);
    }
}

#[test]
fn a_rep_with_a_zero_counter_touches_nothing() {
    let mut o = Oracle::new(64);
    o.check(|a| {
        a.xor(rcx, rcx)?;
        a.lea(rdi, qword_ptr(rsp + 0x100))?;
        a.rep().stosq()
    })
    .expect("rep stosq, rcx = 0");
}

#[test]
fn the_rep_gate_can_fail() {
    // Ворота, которые не могут упасть, — не ворота: испорченный подъём
    // обязан разойтись по памяти или регистрам.
    let mut o = Oracle::new(64);
    assert!(matches!(
        o.check_against_wrong_lift(|a| {
            a.and(rcx, 63i32)?;
            a.lea(rdi, qword_ptr(rsp + 0x100))?;
            a.rep().stosq()
        }),
        Err(OracleError::Diverged(_))
    ));
}

#[test]
fn pushfq_writes_the_modelled_flags_over_the_fixed_word_and_popfq_reads_them_back() {
    // Слово на стеке сравнивается страницей целиком: биты вне модели у
    // обеих сторон одинаковы — `0x202` (бит 1 и IF), потому что эмулятор
    // получает IF в начальном состоянии, а лифтер пишет его константой.
    //
    // 16-битная форма в `code_asm` — `pushf`/`popf`, а не `pushfw`/`popfw`
    // (тех имён нет); её мнемоника — `Pushf`/`Popf`, и в файле она законна в
    // обоих режимах.
    let mut o = Oracle::new(64);
    o.check(|a| a.pushfq()).expect("pushfq");
    o.check(|a| {
        a.pushfq()?;
        a.pop(rax)
    })
    .expect("pushfq; pop rax");
    // popfq из случайного слова: изменить обязан ровно семь флагов.
    o.check(|a| {
        a.push(rcx)?;
        a.popfq()
    })
    .expect("push rcx; popfq");
    o.check(|a| {
        a.pushfq()?;
        a.popfq()
    })
    .expect("pushfq; popfq round-trip");
    o.check(|a| a.pushf()).expect("pushf (16)");
    o.check(|a| {
        a.push(cx)?;
        a.popf()
    })
    .expect("push cx; popf (16)");
}
