//! Оракул 2: SSA, построенная `build_ssa`, исполняется так же, как Low, на
//! каждом из 32 состояний. Первая половина — без проходов (расхождение —
//! ошибка построения или исполнителя); вторая — после `run_passes`
//! (расхождение — ошибка прохода).

mod oracle2;

use std::sync::Arc;

use iced_x86::code_asm::*;
use oracle2::{Agreement, Divergence2, Oracle2};
use vect_analysis::oracle2::ImageMap;
use vect_analysis::{eliminate_dead, propagate_copies, run_passes};
use vect_ir::{Location, OpCode, Operand, SsaFunc, SsaOp};
use vect_vir_interp::{Segment, Stop};

const STATES: usize = oracle2::state::STATES;

/// Проходов нет: проверяется само построение.
fn none(_: &mut SsaFunc) {}

/// Куда уходит `ret` функции, чей вызов вернулся: вызываемый снял адрес
/// возврата, положенный `call`, и `ret` читает слово по `STACK` — то, что
/// лежало в странице состояния с самого начала.
fn return_slot(state: usize) -> Stop {
    let st = &oracle2::state::states()[state];
    let at = (vect_analysis::oracle2::STACK - oracle2::state::DATA) as usize;
    Stop::Left(u64::from_le_bytes(st.page[at..at + 8].try_into().expect("8 байт")))
}

/// Все состояния ушли по `ret` со стека, не тронутого вызовом: ни одна не
/// остановилась на самом вызове (`Left(цель)`), как было до B0.
fn all_return_from_the_page(stops: &[Stop]) {
    for (i, stop) in stops.iter().enumerate() {
        assert_eq!(*stop, return_slot(i), "состояние #{i}: {stops:?}");
    }
}

/// Все состояния согласны — и не по отказу.
fn all_same(result: Result<Vec<Agreement>, Divergence2>) -> Vec<Stop> {
    let agreements = result.unwrap_or_else(|d| panic!("{d}"));
    assert_eq!(agreements.len(), STATES);
    agreements
        .into_iter()
        .map(|a| match a {
            Agreement::Same(stop) => stop,
            Agreement::SameError(e) => panic!("согласие по отказу там, где ждали исполнения: {e}"),
        })
        .collect()
}

#[test]
fn a_straight_line_agrees() {
    let o = Oracle2::new(64);
    all_same(o.check(
        |a| {
            a.mov(rax, 1i64)?;
            a.add(rax, 2i32)?;
            a.xor(rcx, rax)?;
            a.ret()
        },
        none,
    ));
}

#[test]
fn a_compare_with_two_exits_agrees_on_both_sides_of_the_branch() {
    let o = Oracle2::new(64);
    let stops = all_same(o.check(
        |a| {
            let mut less = a.create_label();
            a.cmp(rax, rcx)?;
            a.jl(less)?;
            a.mov(rdx, 1i64)?;
            a.ret()?;
            a.set_label(&mut less)?;
            a.mov(rdx, 2i64)?;
            a.ret()
        },
        none,
    ));
    // `ret` уходит по адресу со стека — наружу, на обеих сторонах одинаково.
    assert!(stops.iter().all(|s| matches!(s, Stop::Left(_))), "{stops:?}");
}

#[test]
fn a_loop_agrees() {
    let o = Oracle2::new(64);
    all_same(o.check(
        |a| {
            let mut head = a.create_label();
            a.and(rcx, 63i32)?;
            a.inc(rcx)?;
            a.set_label(&mut head)?;
            a.add(rax, rcx)?;
            a.loop_(head)?;
            a.ret()
        },
        none,
    ));
}

#[test]
fn an_entry_inside_a_loop_agrees_through_its_synthetic_front_door() {
    // B0, задача 4: точка входа с предшественником строится через
    // синтетический входной блок, и исполнитель SSA начинает с него, не
    // тратя топлива на проваливание, — иначе стороны разошлись бы на
    // счётчике переходов. Цикл ограничен младшими битами: все 32 состояния
    // исполняются до конца, и без проходов, и после них.
    let bounded = |a: &mut CodeAssembler| {
        let mut head = a.create_label();
        a.set_label(&mut head)?;
        a.add(rax, 1i32)?;
        a.test(al, 0xFi32)?;
        a.jnz(head)?;
        a.ret()
    };
    let o = Oracle2::new(64);
    all_same(o.check(bounded, none));
    all_same(o.check(bounded, run_passes));

    // Форма из брифа: `jl` по знаковому сравнению — от отрицательного rax
    // цикл не кончается за топливо, и это согласие по отказу, не
    // расхождение.
    let signed = |a: &mut CodeAssembler| {
        let mut head = a.create_label();
        a.set_label(&mut head)?;
        a.add(rax, 1i32)?;
        a.cmp(rax, 10i32)?;
        a.jl(head)?;
        a.ret()
    };
    for passes in [none as fn(&mut SsaFunc), |ssa: &mut SsaFunc| {
        run_passes(ssa);
    }] {
        let agreements = o.check(signed, passes).unwrap_or_else(|d| panic!("{d}"));
        assert_eq!(agreements.len(), STATES);
        assert!(
            agreements.iter().any(|a| matches!(a, Agreement::Same(_))),
            "ни одно состояние не дошло до `ret`: {agreements:?}"
        );
    }
}

#[test]
fn a_rep_stosq_agrees() {
    let o = Oracle2::new(64);
    all_same(o.check(
        |a| {
            a.and(rcx, 63i32)?;
            a.lea(rdi, qword_ptr(rsp + 0x100))?;
            a.rep().stosq()?;
            a.ret()
        },
        none,
    ));
}

#[test]
fn a_partial_write_then_a_full_read_agrees() {
    let o = Oracle2::new(64);
    all_same(o.check(
        |a| {
            a.mov(al, 1u32)?;
            a.mov(rcx, rax)?;
            a.mov(ah, cl)?;
            a.mov(rdx, rax)?;
            a.ret()
        },
        none,
    ));
}

#[test]
fn an_adc_after_an_add_agrees() {
    let o = Oracle2::new(64);
    all_same(o.check(
        |a| {
            a.add(rax, rcx)?;
            a.adc(rdx, rbx)?;
            a.ret()
        },
        none,
    ));
}

#[test]
fn a_call_outside_returns_on_both_sides() {
    // До B0 обе стороны останавливались на вызове (`Left(0x9000)`); теперь
    // вызов возвращается, и функция доходит до своего `ret`.
    let o = Oracle2::new(64);
    let stops = all_same(o.check(
        |a| {
            a.mov(rax, 0x9000i64)?;
            a.call(rax)?;
            a.ret()
        },
        none,
    ));
    all_return_from_the_page(&stops);
}

#[test]
fn a_jump_into_a_gap_between_blocks_leaves_on_both_sides() {
    // Форма из notepad64 (`0x140008c70`): функция из нескольких кусков, и
    // переход на адрес между её блоками — внутри адресного размаха, но ни в
    // одном блоке. Здесь `gap` недостижим по CFG (`jmp rax` ребра не даёт,
    // а сам `jmp` блок закрывает), и SSA его не знает: цель — снаружи. Low,
    // разбиравший цель как «nop, продолжаем со следующей операции»,
    // исполнял чужой блок.
    let o = Oracle2::new(64);
    let stops = all_same(o.check(
        |a| {
            let mut gap = a.create_label();
            let mut tail = a.create_label();
            a.test(ecx, ecx)?;
            a.jne(tail)?;
            a.lea(rax, qword_ptr(gap))?;
            a.jmp(rax)?;
            a.set_label(&mut gap)?;
            a.mov(rdx, 1i64)?;
            a.ret()?;
            a.set_label(&mut tail)?;
            a.mov(rdx, 2i64)?;
            a.ret()
        },
        none,
    ));
    // Состояние #1 — нули: `ecx == 0`, переход в разрыв — уход на адрес
    // внутри размаха функции, а не `Left(0)` со стека, куда вёл бы
    // исполненный `ret` чужого блока.
    assert!(
        matches!(stops[1], Stop::Left(a) if a > oracle2::CODE && a < oracle2::CODE + 0x20),
        "{stops:?}"
    );
}

#[test]
fn a_call_into_a_block_of_the_function_returns_on_both_sides() {
    // Форма из wintrust64 (`0x180032b50`): функция зовёт `helper` и потом
    // уходит в него хвостовым `jmp` — CFG держит его блок как свой. Low мог
    // бы исполнить `helper` по вызову как переход и вернуться по `ret`; SSA
    // не может — у `helper` один предшественник, конец входного блока, и
    // его версии там ещё не произведены. Вызов — не ребро: обе стороны на
    // нём возвращаются, идут в `helper` хвостовым `jmp` и уходят по его
    // `ret` — со стека, не тронутого вызовом.
    let o = Oracle2::new(64);
    let stops = all_same(o.check(
        |a| {
            let mut helper = a.create_label();
            a.mov(rbx, rcx)?;
            a.call(helper)?;
            a.lea(rcx, qword_ptr(rbx + 0x40))?;
            a.jmp(helper)?;
            a.set_label(&mut helper)?;
            a.mov(rax, rcx)?;
            a.ret()
        },
        none,
    ));
    all_return_from_the_page(&stops);
}

#[test]
fn a_read_through_an_unknown_pointer_is_invented_the_same_way_on_both_sides() {
    // Рулинг B0-R3: память, которой нет ни у образа, ни у состояния,
    // ленивая — обе стороны выдумывают по адресу одни и те же байты, и
    // функция, прежде отказывавшая `unmapped memory` на первом же
    // указателе, доходит до `ret`. Результат чтения кладётся на страницу
    // `DATA` — там его сравнивают.
    let o = Oracle2::new(64);
    let stops = all_same(o.check(
        |a| {
            a.mov(rax, qword_ptr(rcx + 0x10))?;
            a.mov(qword_ptr(oracle2::state::DATA + 0x20), rax)?;
            a.ret()
        },
        run_passes,
    ));
    assert!(stops.iter().all(|s| matches!(s, Stop::Left(_))), "{stops:?}");
}

#[test]
fn a_sabotaged_read_through_an_unknown_pointer_still_diverges() {
    // Ворота ленивой памяти: выдумка детерминирована по адресу, так что
    // SSA, читающая на восемь байт дальше, приносит другие байты — и
    // запись их на страницу расходится по памяти. `rax` затёрт после
    // записи: регистры равны, разницу видит только страница.
    let o = Oracle2::new(64);
    let result = o.check(
        |a| {
            a.mov(rax, qword_ptr(rcx + 0x10))?;
            a.mov(qword_ptr(oracle2::state::DATA + 0x20), rax)?;
            a.xor(rax, rax)?;
            a.ret()
        },
        |ssa| {
            let slot = ssa
                .blocks
                .iter_mut()
                .flat_map(|b| b.ops.iter_mut())
                .flat_map(|op| op.inputs.iter_mut())
                .find(|input| matches!(input, Operand::Const { value: 0x10, .. }))
                .expect("смещение 0x10 в функции есть");
            *slot = Operand::Const { value: 0x18, size: 8 };
        },
    );
    let d = result.expect_err("испорченная SSA обязана разойтись");
    assert!(d.what.starts_with("память"), "{d}");
}

#[test]
fn a_sabotaged_ssa_diverges() {
    // Ворота: оракул, неспособный упасть, — не оракул. Одна константа в
    // SSA подменяется — и сравнение обязано это увидеть.
    let o = Oracle2::new(64);
    let result = o.check(
        |a| {
            a.mov(rax, 1i64)?;
            a.add(rax, 2i32)?;
            a.ret()
        },
        |ssa| {
            // Первая константа функции — единица из `mov rax, 1`.
            let slot = ssa
                .blocks
                .iter_mut()
                .flat_map(|b| b.ops.iter_mut())
                .flat_map(|op| op.inputs.iter_mut())
                .find(|input| matches!(input, Operand::Const { .. }))
                .expect("в функции есть константа");
            *slot = Operand::Const { value: 0x41, size: 8 };
        },
    );
    let d = result.expect_err("испорченная SSA обязана разойтись");
    assert!(d.what.contains("rax"), "{d}");
}

// ── Память образа ────────────────────────────────────────────────────────

/// Два сегмента, как у образа: `.rdata` (read-only) и `.data`.
const RDATA: u64 = 0x3_0000;
const DATA_SEG: u64 = 0x4_0000;

fn image() -> ImageMap {
    ImageMap::from_segments(vec![
        Segment { base: RDATA, bytes: Arc::from(&[0x11u8; 0x100][..]), writable: false },
        Segment { base: DATA_SEG, bytes: Arc::from(&[0u8; 0x100][..]), writable: true },
    ])
}

#[test]
fn a_global_is_read_from_the_image_instead_of_stopping_unmapped() {
    // Без образа тот же код читал бы выдумку ленивой памяти (B0-R3); с
    // образом он исполняется до `ret`, и `.rdata` читается по-настоящему —
    // что именно, проверяет `a_sabotaged_store_into_data_diverges_in_the_overlay`.
    let o = Oracle2::new(64).with_image(image());
    let stops = all_same(o.check(
        |a| {
            a.mov(rax, qword_ptr(RDATA + 8))?;
            a.mov(rcx, 0x4_0000i64)?;
            a.mov(qword_ptr(rcx + 0x10), rax)?;
            a.ret()
        },
        run_passes,
    ));
    assert!(stops.iter().all(|s| matches!(s, Stop::Left(_))), "{stops:?}");
}

#[test]
fn a_write_into_read_only_memory_is_the_same_error_on_both_sides() {
    let o = Oracle2::new(64).with_image(image());
    let agreements = o
        .check(
            |a| {
                a.mov(rcx, 0x3_0000i64)?;
                a.mov(qword_ptr(rcx), rax)?;
                a.ret()
            },
            none,
        )
        .unwrap_or_else(|d| panic!("{d}"));
    assert_eq!(agreements.len(), STATES);
    for a in agreements {
        match a {
            Agreement::SameError(e) => assert!(e.contains("read-only memory"), "{e}"),
            Agreement::Same(stop) => panic!("исполнилось там, где ждали отказа: {stop:?}"),
        }
    }
}

#[test]
fn a_sabotaged_store_into_data_diverges_in_the_overlay() {
    // Мутационные ворота памяти образа: регистры на выходе равны (`rax`
    // затёрт после записи), страница `DATA` не тронута, и разницу видит
    // только оверлей — записанный в `.data` байт.
    let o = Oracle2::new(64).with_image(image());
    let result = o.check(
        |a| {
            a.mov(rcx, 0x4_0000i64)?;
            a.mov(rax, 5i64)?;
            a.mov(qword_ptr(rcx), rax)?;
            a.xor(rax, rax)?;
            a.ret()
        },
        |ssa| {
            let slot = ssa
                .blocks
                .iter_mut()
                .flat_map(|b| b.ops.iter_mut())
                .flat_map(|op| op.inputs.iter_mut())
                .find(|input| matches!(input, Operand::Const { value: 5, .. }))
                .expect("в функции есть константа 5");
            *slot = Operand::Const { value: 0x41, size: 8 };
        },
    );
    let d = result.expect_err("испорченная запись в .data обязана разойтись");
    assert_eq!(d.what, "память [0x40000]", "{d}");
    assert_eq!(d.low, "0x5", "{d}");
    assert_eq!(d.ssa, "0x41", "{d}");
}

#[test]
fn a_sabotaged_store_before_a_shared_refusal_diverges_rather_than_agrees_on_the_error() {
    // Мутационные ворота согласия по отказу (финальная рецензия B0):
    // функция пишет через ленивый указатель и уходит в цикл до конца
    // топлива — обе стороны отказывают одним текстом. Пока `SameError`
    // сравнивал только текст, запись до отказа могла быть любой; теперь
    // сравниваются оверлеи, и подменённая константа в SSA — расхождение.
    let o = Oracle2::new(64);
    let build = |a: &mut CodeAssembler| {
        let mut spin = a.create_label();
        a.mov(rcx, 0x5_0000i64)?;
        a.mov(rax, 5i64)?;
        a.mov(qword_ptr(rcx), rax)?;
        a.set_label(&mut spin)?;
        a.inc(rdx)?;
        a.jmp(spin)
    };
    // Без порчи — согласие по отказу на каждом состоянии.
    let agreements = o.check(build, run_passes).unwrap_or_else(|d| panic!("{d}"));
    assert_eq!(agreements.len(), STATES);
    for a in &agreements {
        match a {
            Agreement::SameError(e) => assert!(e.contains("ran out of fuel"), "{e}"),
            Agreement::Same(stop) => panic!("исполнилось там, где ждали отказа: {stop:?}"),
        }
    }
    // С порчей (сырой SSA, как в `a_sabotaged_store_into_data_diverges_in_the_overlay`)
    // — расхождение по памяти, а не `SameError`.
    let result = o.check(build, |ssa| {
        let slot = ssa
            .blocks
            .iter_mut()
            .flat_map(|b| b.ops.iter_mut())
            .flat_map(|op| op.inputs.iter_mut())
            .find(|input| matches!(input, Operand::Const { value: 5, .. }))
            .expect("в функции есть константа 5");
        *slot = Operand::Const { value: 0x41, size: 8 };
    });
    let d = result.expect_err("испорченная запись до общего отказа обязана разойтись");
    assert_eq!(d.what, "память [0x50000]", "{d}");
    assert_eq!(d.low, "0x5", "{d}");
    assert_eq!(d.ssa, "0x41", "{d}");
}

// ── С проходами: копии → условия → DCE ───────────────────────────────────
//
// Расхождение здесь — ошибка прохода: оракул — судья, ожидание не правится.

#[test]
fn passes_a_compare_before_ret_agrees() {
    let o = Oracle2::new(64);
    all_same(o.check(
        |a| {
            a.cmp(rax, rcx)?;
            a.ret()
        },
        run_passes,
    ));
}

#[test]
fn passes_a_compare_with_two_exits_agrees() {
    let o = Oracle2::new(64);
    let stops = all_same(o.check(
        |a| {
            let mut less = a.create_label();
            a.cmp(rax, rcx)?;
            a.jl(less)?;
            a.mov(rdx, 1i64)?;
            a.ret()?;
            a.set_label(&mut less)?;
            a.mov(rdx, 2i64)?;
            a.ret()
        },
        run_passes,
    ));
    assert!(stops.iter().all(|s| matches!(s, Stop::Left(_))), "{stops:?}");
}

#[test]
fn passes_an_adc_after_an_add_agrees() {
    let o = Oracle2::new(64);
    all_same(o.check(
        |a| {
            a.add(rax, rcx)?;
            a.adc(rdx, rbx)?;
            a.ret()
        },
        run_passes,
    ));
}

#[test]
fn passes_a_cmov_from_memory_agrees() {
    let o = Oracle2::new(64);
    all_same(o.check(
        |a| {
            a.test(rax, rax)?;
            a.cmovz(rax, qword_ptr(rsp + 8))?;
            a.ret()
        },
        run_passes,
    ));
}

#[test]
fn passes_a_pushfq_after_a_compare_agrees() {
    let o = Oracle2::new(64);
    all_same(o.check(
        |a| {
            a.cmp(rax, rcx)?;
            a.pushfq()?;
            a.ret()
        },
        run_passes,
    ));
}

#[test]
fn passes_a_partial_write_agrees() {
    let o = Oracle2::new(64);
    all_same(o.check(
        |a| {
            a.mov(al, 1u32)?;
            a.ret()
        },
        run_passes,
    ));
}

#[test]
fn passes_a_loop_agrees() {
    let o = Oracle2::new(64);
    all_same(o.check(
        |a| {
            let mut head = a.create_label();
            a.and(rcx, 63i32)?;
            a.inc(rcx)?;
            a.set_label(&mut head)?;
            a.add(rax, rcx)?;
            a.loop_(head)?;
            a.ret()
        },
        run_passes,
    ));
}

#[test]
fn passes_a_rep_stosq_agrees() {
    let o = Oracle2::new(64);
    all_same(o.check(
        |a| {
            a.and(rcx, 63i32)?;
            a.lea(rdi, qword_ptr(rsp + 0x100))?;
            a.rep().stosq()?;
            a.ret()
        },
        run_passes,
    ));
}

#[test]
fn passes_a_move_between_registers_agrees() {
    // Первый же `mov r, r`: после протяжки копий читателей у `rax#1` нет,
    // но регистр на выходе обязан быть записан.
    let o = Oracle2::new(64);
    all_same(o.check(
        |a| {
            a.mov(rax, rcx)?;
            a.add(rdx, rax)?;
            a.ret()
        },
        run_passes,
    ));
}

#[test]
fn passes_a_write_after_a_call_outside_wins_on_both_sides() {
    // `rcx = 5` до вызова, `rcx = 7` после, в том же блоке: обе стороны
    // возвращаются из вызова и доходят до `ret`, и на выходе `rcx = 7`
    // поверх синтетики вызова. Что версия `5` (аргумент) переживает DCE,
    // этот тест **не** видит: вызываемый не исполняется, а слот затирается
    // синтетикой — это закрепляет `passes_test`
    // (`a_call_inside_a_block_keeps_the_registers_reaching_it_not_only_the_blocks_end`).
    let o = Oracle2::new(64);
    let stops = all_same(o.check(
        |a| {
            a.mov(rcx, 5i64)?;
            a.mov(rax, 0x9000i64)?;
            a.call(rax)?;
            a.mov(rcx, 7i64)?;
            a.ret()
        },
        run_passes,
    ));
    all_return_from_the_page(&stops);
}

#[test]
fn passes_a_function_ending_in_a_conditional_jump_keeps_what_the_fall_through_sees() {
    // Функция кончается `jl` назад: взятая дорога — в блок, невзятая —
    // наружу, за границу функции, где в CFG нет ни блока, ни дуги. `rcx`,
    // записанный в блоке с `jl`, обязан дойти до выхода — граница функции
    // и есть `exit` исполнителя.
    let o = Oracle2::new(64);
    let stops = all_same(o.check_bounded(
        |a| {
            let mut head = a.create_label();
            let mut end = a.create_label();
            a.and(rax, 63i32)?;
            a.and(rbx, 63i32)?;
            a.set_label(&mut head)?;
            a.inc(rax)?;
            a.mov(rcx, 5i64)?;
            a.cmp(rax, rbx)?;
            a.jl(head)?;
            a.set_label(&mut end)?;
            // За границей функции: байты есть, но они не её.
            a.mov(rdx, 1i64)?;
            a.ret()?;
            Ok(end)
        },
        run_passes,
    ));
    assert!(stops.iter().all(|s| *s == Stop::Exit), "{stops:?}");
}

#[test]
fn passes_a_call_in_a_merge_block_sees_the_register_of_the_taken_branch() {
    // rdx = 1 по невзятой дороге, rdx = 2 по взятой (её блок стоит по
    // адресу позже и в `preds` — вторым); в блоке слияния rdx впервые
    // пишется *после* вызова, φ для него нет, и вызов видит версию
    // предшественника. На 32 состояниях `jl` берётся и не берётся — обе
    // дороги исполняются, и на каждой вызываемый обязан видеть свою.
    let o = Oracle2::new(64);
    let stops = all_same(o.check(
        |a| {
            let mut less = a.create_label();
            let mut merge = a.create_label();
            a.cmp(rax, rcx)?;
            a.jl(less)?;
            a.mov(rdx, 1i64)?;
            a.jmp(merge)?;
            a.set_label(&mut less)?;
            a.mov(rdx, 2i64)?;
            a.set_label(&mut merge)?;
            a.mov(rbx, 0x9000i64)?;
            a.call(rbx)?;
            a.mov(rdx, 3i64)?;
            a.ret()
        },
        run_passes,
    ));
    all_return_from_the_page(&stops);
}

#[test]
fn passes_a_rep_at_the_function_bound_leaves_with_the_register_it_sees() {
    // Виток `rep stosb` начинается `CBranch` на следующую инструкцию —
    // первой операцией блока; граница функции сразу за `rep`, и за ней ни
    // блока, ни дуги: уход наружу — из середины блока. `rdx = 7` обязан
    // дойти до выхода.
    let o = Oracle2::new(64);
    let stops = all_same(o.check_bounded(
        |a| {
            let mut end = a.create_label();
            a.and(rcx, 63i32)?;
            a.lea(rdi, ptr(rsp - 0x100))?;
            a.mov(rdx, 7i64)?;
            a.rep().stosb()?;
            a.set_label(&mut end)?;
            a.ret()?;
            Ok(end)
        },
        run_passes,
    ));
    assert!(stops.iter().all(|s| *s == Stop::Exit), "{stops:?}");
}

/// DCE, считающий флаги мёртвыми везде — и там, где их читают: настоящие
/// проходы, а после них выбрасывается всякая операция с выходом во
/// флаг-слот. Одна строка отличия от честного правила — «флаг жив, если его
/// читают».
fn eliminate_dead_wrongly_treating_flags_as_dead_everywhere(ssa: &mut SsaFunc) {
    run_passes(ssa);
    let flag_output = |ssa: &SsaFunc, op: &SsaOp| {
        op.output.is_some_and(|o| match ssa.values[o.index()].location {
            Location::Slot(slot) => ssa.layout.is_flag(slot),
            Location::Scratch => false,
        })
    };
    for i in 0..ssa.blocks.len() {
        let mut ops = std::mem::take(&mut ssa.blocks[i].ops);
        ops.retain(|op| !flag_output(ssa, op));
        ssa.blocks[i].ops = ops;
    }
}

#[test]
fn a_dce_that_kills_read_flags_diverges_on_adc() {
    // Мутационные ворота: оракул обязан заметить пропавший CF между `add`
    // и `adc` — SSA спотыкается о непроизведённое значение (`adc` читает
    // CF, которого никто не записал), Low доходит до `ret`. Расхождение —
    // по исходу, на первом же состоянии.
    let o = Oracle2::new(64);
    let result = o.check(
        |a| {
            a.add(rax, rcx)?;
            a.adc(rdx, rbx)?;
            a.ret()
        },
        eliminate_dead_wrongly_treating_flags_as_dead_everywhere,
    );
    let d = result.expect_err("DCE без правила о живых флагах обязан разойтись");
    assert_eq!(d.what, "исход", "{d}");
    assert_eq!(d.state, 0, "{d}");
    assert!(d.low.starts_with("Left("), "Low доходит до `ret`: {d}");
    assert!(d.ssa.contains("is read before it is defined"), "SSA читает непроизведённый CF: {d}");
}

// ── Свёртка условий ──────────────────────────────────────────────────────

type Jcc = fn(&mut CodeAssembler, CodeLabel) -> Result<(), IcedError>;

const JUMPS: [(&str, Jcc); 16] = [
    ("jl", |a, l| a.jl(l)),
    ("jge", |a, l| a.jge(l)),
    ("jle", |a, l| a.jle(l)),
    ("jg", |a, l| a.jg(l)),
    ("jb", |a, l| a.jb(l)),
    ("jae", |a, l| a.jae(l)),
    ("jbe", |a, l| a.jbe(l)),
    ("ja", |a, l| a.ja(l)),
    ("je", |a, l| a.je(l)),
    ("jne", |a, l| a.jne(l)),
    ("js", |a, l| a.js(l)),
    ("jns", |a, l| a.jns(l)),
    ("jo", |a, l| a.jo(l)),
    ("jno", |a, l| a.jno(l)),
    ("jp", |a, l| a.jp(l)),
    ("jnp", |a, l| a.jnp(l)),
];

#[test]
fn passes_every_jcc_after_a_compare_agrees() {
    let o = Oracle2::new(64);
    for (name, jcc) in JUMPS {
        let result = o.check(
            |a| {
                let mut taken = a.create_label();
                a.cmp(rax, rcx)?;
                jcc(a, taken)?;
                a.mov(rdx, 1i64)?;
                a.ret()?;
                a.set_label(&mut taken)?;
                a.mov(rdx, 2i64)?;
                a.ret()
            },
            run_passes,
        );
        all_same(result.map_err(|d| panic!("{name}: {d}")));
    }
}

#[test]
fn passes_every_jcc_after_a_compare_with_memory_and_a_narrow_register_agrees() {
    // Операнды `cmp` — не версии регистров целиком: `eax` — кусок `rax`,
    // второй — `Load`. Свёртка ставит их на место флагов как есть.
    let o = Oracle2::new(64);
    for (name, jcc) in JUMPS {
        let result = o.check(
            |a| {
                let mut taken = a.create_label();
                a.cmp(eax, dword_ptr(rsp + 8))?;
                jcc(a, taken)?;
                a.mov(rdx, 1i64)?;
                a.ret()?;
                a.set_label(&mut taken)?;
                a.mov(rdx, 2i64)?;
                a.ret()
            },
            run_passes,
        );
        all_same(result.map_err(|d| panic!("{name}: {d}")));
    }
}

#[test]
fn passes_every_jcc_after_a_compare_of_narrow_registers_agrees() {
    // `ax`, `cl`, `ah` — куски регистров: операнды `cmp` читаются через
    // `SubPiece`, по одному на чтение.
    let o = Oracle2::new(64);
    for (name, jcc) in JUMPS {
        let result = o.check(
            |a| {
                let mut taken = a.create_label();
                a.cmp(ax, cx)?;
                jcc(a, taken)?;
                a.cmp(ah, cl)?;
                jcc(a, taken)?;
                a.cmp(ebx, 200i32)?;
                jcc(a, taken)?;
                a.mov(rdx, 1i64)?;
                a.ret()?;
                a.set_label(&mut taken)?;
                a.mov(rdx, 2i64)?;
                a.ret()
            },
            run_passes,
        );
        all_same(result.map_err(|d| panic!("{name}: {d}")));
    }
}

#[test]
fn passes_a_jz_after_test_agrees() {
    let o = Oracle2::new(64);
    all_same(o.check(
        |a| {
            let mut zero = a.create_label();
            a.test(rax, rax)?;
            a.jz(zero)?;
            a.mov(rdx, 1i64)?;
            a.ret()?;
            a.set_label(&mut zero)?;
            a.mov(rdx, 2i64)?;
            a.ret()
        },
        run_passes,
    ));
}

#[test]
fn passes_setcc_and_cmovcc_after_a_compare_agree() {
    let o = Oracle2::new(64);
    all_same(o.check(
        |a| {
            a.cmp(rax, rcx)?;
            a.setl(dl)?;
            a.setbe(bl)?;
            a.sete(al)?;
            a.ret()
        },
        run_passes,
    ));
    all_same(o.check(
        |a| {
            a.cmp(rax, rcx)?;
            a.cmovl(rdx, rbx)?;
            a.cmova(rbx, rax)?;
            a.cmovne(rcx, rdx)?;
            a.ret()
        },
        run_passes,
    ));
}

#[test]
fn passes_a_sub_and_a_dec_before_jcc_agree() {
    // `sub`/`dec` — та же `IntSub`-цепочка, что у `cmp`; результат при
    // этом ещё и записывается.
    let o = Oracle2::new(64);
    all_same(o.check(
        |a| {
            let mut taken = a.create_label();
            a.sub(rax, rcx)?;
            a.jbe(taken)?;
            a.dec(rdx)?;
            a.jle(taken)?;
            a.mov(rbx, 1i64)?;
            a.ret()?;
            a.set_label(&mut taken)?;
            a.mov(rbx, 2i64)?;
            a.ret()
        },
        run_passes,
    ));
}

#[test]
fn passes_a_compare_whose_carry_feeds_adc_agrees() {
    // `adc` читает CF от `cmp`: свёртка подставляет `a < b` — тот же бит.
    let o = Oracle2::new(64);
    all_same(o.check(
        |a| {
            a.cmp(rax, rcx)?;
            a.adc(rdx, rbx)?;
            a.ret()
        },
        run_passes,
    ));
}

#[test]
fn passes_a_je_beside_a_pushf_agrees() {
    let o = Oracle2::new(64);
    all_same(o.check(
        |a| {
            let mut eq = a.create_label();
            a.cmp(rax, rcx)?;
            a.je(eq)?;
            a.pushfq()?;
            a.pop(rdx)?;
            a.ret()?;
            a.set_label(&mut eq)?;
            a.mov(rdx, 2i64)?;
            a.ret()
        },
        run_passes,
    ));
}

/// `cmp rax, rcx; rol rdx, 1; jl`: SF — от `cmp`, OF — от `rol` (поворот
/// пишет только CF и OF). Два флага от двух инструкций.
fn cmp_rol_jl(a: &mut CodeAssembler) -> Result<(), IcedError> {
    let mut less = a.create_label();
    a.cmp(rax, rcx)?;
    a.rol(rdx, 1u32)?;
    a.jl(less)?;
    a.mov(rdx, 1i64)?;
    a.ret()?;
    a.set_label(&mut less)?;
    a.mov(rdx, 2i64)?;
    a.ret()
}

/// `cmp rax, rcx; add rdx, 1; jl`: SF и OF — оба от `add`.
fn cmp_add_jl(a: &mut CodeAssembler) -> Result<(), IcedError> {
    let mut less = a.create_label();
    a.cmp(rax, rcx)?;
    a.add(rdx, 1i32)?;
    a.jl(less)?;
    a.mov(rdx, 1i64)?;
    a.ret()?;
    a.set_label(&mut less)?;
    a.mov(rdx, 2i64)?;
    a.ret()
}

#[test]
fn passes_flags_from_two_instructions_agree_and_stay_flags() {
    let o = Oracle2::new(64);
    all_same(o.check(cmp_rol_jl, run_passes));
    all_same(o.check(cmp_add_jl, run_passes));
}

/// Свёртка без правила «один и тот же `t`»: `IntNotEqual(SF, OF)`, где SF
/// — от `IntSub(a, b)` какого-то `cmp`, становится `IntSLess(a, b)` — а от
/// чего OF, не проверяется. Настоящие проходы вокруг: копии до, DCE после.
fn fold_conditions_ignoring_where_of_comes_from(ssa: &mut SsaFunc) {
    propagate_copies(ssa);
    let is_flag = |ssa: &SsaFunc, v: vect_ir::ValueId| match ssa.values[v.index()].location {
        Location::Slot(slot) => ssa.layout.is_flag(slot),
        Location::Scratch => false,
    };
    let def = |ssa: &SsaFunc, v: vect_ir::ValueId| -> Option<SsaOp> {
        ssa.blocks.iter().flat_map(|b| b.ops.iter()).find(|op| op.output == Some(v)).cloned()
    };
    // SF = IntSLess(t, 0), t = IntSub(a, b) — операнды `a`, `b`.
    let cmp_operands = |ssa: &SsaFunc, sf: vect_ir::ValueId| -> Option<(Operand, Operand)> {
        let sf_op = def(ssa, sf)?;
        let Operand::Value(t) = sf_op.inputs[0] else { return None };
        let sub = def(ssa, t)?;
        (sf_op.code == OpCode::IntSLess && sub.code == OpCode::IntSub)
            .then(|| (sub.inputs[0], sub.inputs[1]))
    };
    for bi in 0..ssa.blocks.len() {
        for i in 0..ssa.blocks[bi].ops.len() {
            let op = ssa.blocks[bi].ops[i].clone();
            if op.code != OpCode::IntNotEqual {
                continue;
            }
            let [Operand::Value(x), Operand::Value(y)] = op.inputs.as_slice() else { continue };
            if !is_flag(ssa, *x) || !is_flag(ssa, *y) {
                continue;
            }
            if let Some((a, b)) = cmp_operands(ssa, *x) {
                let folded = &mut ssa.blocks[bi].ops[i];
                folded.code = OpCode::IntSLess;
                folded.inputs = [a, b].into_iter().collect();
            }
        }
    }
    eliminate_dead(ssa);
}

#[test]
fn a_fold_that_does_not_check_the_same_t_diverges_on_cmp_rol_jl() {
    // Мутационные ворота: `rax < rcx` — не то, что решает `jl` после
    // `rol`, и оракул обязан это увидеть хотя бы на одном состоянии.
    let o = Oracle2::new(64);
    let result = o.check(cmp_rol_jl, fold_conditions_ignoring_where_of_comes_from);
    let d = result.expect_err("свёртка без «одного t» обязана разойтись");
    assert!(d.what.contains("rdx"), "{d}");
}

/// RV-F3, корень 438 из 592 отказов переписи kernel32: на состоянии
/// «единицы» (`rcx = -1`) слово `[rcx]` идёт через `u64::MAX`, и исполнитель
/// отказывал `unmapped memory at 0xffffffffffffffff` на первом же чтении —
/// сравнение функции кончалось, не начавшись. С ленивой памятью адрес идёт
/// по модулю 2^64, обе стороны видят одни байты.
#[test]
fn a_load_and_store_through_an_all_ones_pointer_agree_instead_of_refusing() {
    for bits in [64, 32] {
        let o = Oracle2::new(bits);
        if bits == 64 {
            all_same(o.check(
                |a| {
                    a.mov(rax, qword_ptr(rcx))?;
                    a.add(rax, 1i32)?;
                    a.mov(qword_ptr(rcx + 8), rax)?;
                    a.ret()
                },
                run_passes,
            ));
        } else {
            all_same(o.check(
                |a| {
                    a.mov(eax, dword_ptr(ecx + 2))?;
                    a.mov(dword_ptr(ecx + 6), eax)?;
                    a.ret()
                },
                run_passes,
            ));
        }
    }
}

/// RV-F3: интринсик с выходом (`addsd`) — хеш своих входов у обеих сторон;
/// функция сравнивается целиком, а не «согласна по отказу» на `addsd`.
#[test]
fn an_sse_intrinsic_agrees_as_a_function_of_its_inputs() {
    let o = Oracle2::new(64);
    all_same(o.check(
        |a| {
            a.addsd(xmm0, xmm1)?;
            a.mulsd(xmm0, xmm0)?;
            a.movq(rax, xmm0)?;
            a.ret()
        },
        run_passes,
    ));
}

/// RV-F3: топливо кончается на одном и том же переходе у обеих сторон —
/// адрес перехода входит в сравнение. Мутация: SSA называет переход цикла
/// другим адресом, исполняется так же — это расхождение, а не «обе
/// кончили топливо».
#[test]
fn running_out_of_fuel_at_different_places_is_a_divergence() {
    let o = Oracle2::new(64);
    let endless = |a: &mut CodeAssembler| {
        let mut head = a.create_label();
        a.set_label(&mut head)?;
        a.inc(rax)?;
        a.jmp(head)
    };
    let agreed = o.check(endless, none).unwrap_or_else(|d| panic!("{d}"));
    assert!(agreed.iter().all(|a| matches!(a, Agreement::SameError(e) if e.contains("fuel"))));
    let d = o
        .check(endless, |ssa: &mut SsaFunc| {
            for b in &mut ssa.blocks {
                for op in &mut b.ops {
                    if op.code == OpCode::Branch {
                        op.addr += 1;
                    }
                }
            }
        })
        .expect_err("переход назван другим адресом — стороны кончили топливо в разных местах");
    assert_eq!(d.what, "исход", "{d}");
}

/// RV-F3, корень расхождений переписи kernel32 из плана quality-hardening
/// («память … SSA не записано», «ran out of fuel»): `0f7d154` принимал
/// повторный вход в блок с одним предшественником за цикл без определений,
/// даже когда цепочка уже прошла φ заголовка, — и подставлял значение
/// регистра на входе функции (φ(v, entry) вместо v). Исправлено `2ce7086`;
/// откат одной его правки на HEAD возвращает 16 расхождений на kernel32.
/// Функция — kernel32 `0x18008328c` байт в байт (сравнение 16-битных
/// кусков двух слов, сдвигом на 48, 32, 16, 0): `eax = 1` до цикла, и на
/// `ret` из заголовка SSA с ошибкой видела `rax` на входе.
#[test]
fn kernel32_word_compare_loop_keeps_eax_from_before_the_loop() {
    let o = Oracle2::new(64);
    for passes in [none as fn(&mut SsaFunc), |f: &mut SsaFunc| drop(run_passes(f))] {
        all_same(o.check(
            |a| {
                let mut head = a.create_label();
                let mut next = a.create_label();
                let mut differ = a.create_label();
                let mut out = a.create_label();
                a.mov(eax, 1u32)?;
                a.mov(r10, rcx)?;
                a.mov(r9, rdx)?;
                a.lea(ecx, dword_ptr(rax + 0x2f))?;
                a.set_label(&mut head)?;
                a.test(ecx, ecx)?;
                a.js(out)?;
                a.mov(r8, r10)?;
                a.mov(rdx, r9)?;
                a.shr(r8, cl)?;
                a.shr(rdx, cl)?;
                a.cmp(r8w, dx)?;
                a.je(next)?;
                a.mov(r11d, 0xffffu32)?;
                a.cmp(r8w, r11w)?;
                a.jne(differ)?;
                a.set_label(&mut next)?;
                a.sub(ecx, 0x10i32)?;
                a.jmp(head)?;
                a.set_label(&mut differ)?;
                a.xor(eax, eax)?;
                a.cmp(r8w, dx)?;
                a.setb(al)?;
                a.set_label(&mut out)?;
                a.ret()
            },
            passes,
        ));
    }
}
