//! DQ-25: барьер свёртки чтений сверяет пересечение **интервалов** байт,
//! а не равенство смещений.
//!
//! Ревью 2026-09-25: `aliases()` считал 8-байтовую запись в `SP-16` и
//! 4-байтовое чтение `SP-12` независимыми (смещения разные), и однократное
//! чтение сворачивалось в дерево за записью — High читал уже новое значение.

mod common;
use common::{budget, build};
use iced_x86::code_asm::*;
use vect_analysis::oracle2::{self, seed_machine};
use vect_decomp::abi::Abi;
use vect_decomp::high::{ExprKind, HighFunc, Stmt, build_high};
use vect_decomp::{Signature, analyze_frame, eval_high};
use vect_ir::{SsaFunc, Varnode};
use vect_vir_interp::states::states;

fn high_with_frame(ssa: &SsaFunc) -> HighFunc {
    let abi = Abi::for_bits(64);
    let frame = analyze_frame(ssa, &abi, budget()).value;
    let p = build_high(ssa, &frame, &abi, &Signature::bottom(&abi), &[], budget());
    assert!(p.done, "{:?}", p.diagnostics);
    p.value
}

fn has_load(h: &HighFunc, e: vect_decomp::ExprId) -> bool {
    let mut stack = vec![e];
    while let Some(x) = stack.pop() {
        match h.expr(x) {
            ExprKind::Load { .. } => return true,
            ExprKind::Op { args, .. } => stack.extend(args.iter().copied()),
            _ => {}
        }
    }
    false
}

/// Операторы блока входа (настоящего, не синтетического).
fn body(h: &HighFunc) -> Vec<Stmt> {
    h.blocks.iter().flat_map(|b| b.stmts.iter().cloned()).collect()
}

/// Индекс первого `Store` и есть ли до него `Assign` с чтением памяти.
fn load_bound_before_store(h: &HighFunc) -> bool {
    let stmts = body(h);
    let store = stmts.iter().position(|s| matches!(s, Stmt::Store { .. })).expect("Store");
    stmts[..store].iter().any(|s| matches!(s, Stmt::Assign { src, .. } if has_load(h, *src)))
}

/// Пример ревью: `movsxd rax, [rsp-12]` (чтение 4 байт; `sext` в High не
/// держится `Assign`-ом, в отличие от `zext` от `mov eax, …`, и чтение
/// сворачивается в `add`) ; `mov [rsp-16], rcx` (запись 8 байт, накрывает
/// `[-12, -8)`) ; `add rax, 1` ; `ret`.
fn overlapping() -> SsaFunc {
    build(64, |a| {
        a.movsxd(rax, dword_ptr(rsp - 12))?;
        a.mov(qword_ptr(rsp - 16), rcx)?;
        a.add(rax, 1)?;
        a.ret()
    })
}

/// Зеркально: чтение 8 байт `[rsp-16]`, запись 4 байт в его старшую
/// половину `[rsp-12]`.
fn overlapping_upper_half() -> SsaFunc {
    build(64, |a| {
        a.mov(rax, qword_ptr(rsp - 16))?;
        a.mov(dword_ptr(rsp - 12), ecx)?;
        a.add(rax, 1)?;
        a.ret()
    })
}

#[test]
fn a_load_is_not_folded_past_an_overlapping_wider_store() {
    let h = high_with_frame(&overlapping());
    assert!(
        load_bound_before_store(&h),
        "чтение [rsp-12]:4 обязано остаться Assign до записи [rsp-16]:8: {:#?}",
        body(&h)
    );
}

#[test]
fn a_wide_load_is_not_folded_past_a_store_into_its_upper_half() {
    let h = high_with_frame(&overlapping_upper_half());
    assert!(
        load_bound_before_store(&h),
        "чтение [rsp-16]:8 обязано остаться Assign до записи [rsp-12]:4: {:#?}",
        body(&h)
    );
}

/// Смысл: High против SSA на состояниях — старшая половина rcx не равна
/// прежнему слову в памяти, и свёрнутое чтение дало бы другой rax.
fn assert_high_matches_ssa(ssa: &SsaFunc) {
    let h = high_with_frame(ssa);
    let rax_slot = Varnode::reg(0, 8);
    for (i, st) in states().iter().take(8).enumerate() {
        let mut m_ssa = seed_machine(st, 64, None);
        let mut m_high = seed_machine(st, 64, None);
        let a = m_ssa.run_ssa(ssa, ssa.entry_addr, ssa.end, oracle2::FUEL);
        let b = eval_high(&mut m_high, &h, ssa.entry_addr, ssa.end);
        assert_eq!(a.is_ok(), b.is_ok(), "#{i}: {a:?} vs {b:?}");
        let x = m_ssa.read(&rax_slot).unwrap();
        let y = m_high.read(&rax_slot).unwrap();
        assert_eq!(x, y, "#{i}: rax SSA {x:#x}, High {y:#x}");
    }
}

#[test]
fn eval_high_matches_ssa_on_the_overlapping_store() {
    assert_high_matches_ssa(&overlapping());
    assert_high_matches_ssa(&overlapping_upper_half());
}

/// Контроль: запись `[rsp-16]:4` не пересекает `[rsp-12]:4` — чтение
/// по-прежнему сворачивается в `add` (барьер не стал «всегда»).
#[test]
fn a_load_still_folds_past_a_disjoint_store() {
    let ssa = build(64, |a| {
        a.movsxd(rax, dword_ptr(rsp - 12))?;
        a.mov(dword_ptr(rsp - 16), ecx)?;
        a.add(rax, 1)?;
        a.ret()
    });
    let h = high_with_frame(&ssa);
    assert!(
        !load_bound_before_store(&h),
        "непересекающаяся запись не барьер: чтение сворачивается: {:#?}",
        body(&h)
    );
    let stmts = body(&h);
    let store = stmts.iter().position(|s| matches!(s, Stmt::Store { .. })).expect("Store");
    assert!(
        stmts[store..].iter().any(|s| matches!(s, Stmt::Assign { src, .. } if has_load(&h, *src))),
        "свёрнутое чтение — в дереве после записи: {stmts:#?}"
    );
}
