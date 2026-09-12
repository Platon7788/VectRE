//! Оракул 2: SSA, построенная `build_ssa`, исполняется так же, как Low, на
//! каждом из 32 состояний. Первая половина — без проходов (расхождение —
//! ошибка построения или исполнителя); вторая — после `run_passes`
//! (расхождение — ошибка прохода).

mod oracle2;

use iced_x86::code_asm::*;
use oracle2::{Agreement, Divergence2, Oracle2};
use vect_analysis::run_passes;
use vect_ir::{Location, Operand, SsaFunc, SsaOp};
use vect_vir_interp::Stop;

const STATES: usize = oracle2::state::STATES;

/// Проходов нет: проверяется само построение.
fn none(_: &mut SsaFunc) {}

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
fn a_call_outside_leaves_on_both_sides() {
    let o = Oracle2::new(64);
    let stops = all_same(o.check(
        |a| {
            a.mov(rax, 0x9000i64)?;
            a.call(rax)?;
            a.ret()
        },
        none,
    ));
    assert!(stops.iter().all(|s| *s == Stop::Left(0x9000)), "{stops:?}");
}

#[test]
fn an_unmapped_read_is_the_same_error_on_both_sides() {
    let o = Oracle2::new(64);
    let agreements = o
        .check(
            |a| {
                a.mov(rax, qword_ptr(0x10))?;
                a.ret()
            },
            none,
        )
        .unwrap_or_else(|d| panic!("{d}"));
    assert_eq!(agreements.len(), STATES);
    for a in agreements {
        match a {
            Agreement::SameError(e) => assert!(e.contains("unmapped"), "{e}"),
            Agreement::Same(stop) => panic!("исполнилось там, где ждали отказа: {stop:?}"),
        }
    }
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

// ── С проходами: копии → DCE ─────────────────────────────────────────────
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
fn passes_a_call_outside_sees_the_registers_at_the_call() {
    // `rcx` перезаписан после вызова в том же блоке: в конце блока живёт 7,
    // а вызываемый видит 5 — и обе стороны останавливаются на вызове.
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
    assert!(stops.iter().all(|s| *s == Stop::Left(0x9000)), "{stops:?}");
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
    // и `adc` — SSA спотыкается о непроизведённое значение, Low доходит до
    // `ret`.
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
    assert!(d.what.contains("rdx") || d.what.contains("исход"), "{d}");
}
