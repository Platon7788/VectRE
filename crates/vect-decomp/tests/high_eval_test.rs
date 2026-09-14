//! `eval_high` (B2): деревья High на той же `Machine`, что `run_ssa`.
//!
//! Оракул 2′ на синтетике: `add eax, 1; ret` — EAX совпадает на 8 состояниях;
//! порча `IntAdd` (+2 вместо +1) обязана разойтись.

mod common;
use common::{budget, build};
use iced_x86::code_asm::*;
use vect_analysis::oracle2::{self, seed_machine};
use vect_decomp::high::{ExprKind, HighFunc, build_high};
use vect_decomp::{Abi, Frame, Signature, eval_high};
use vect_ir::{OpCode, SsaFunc, Varnode};
use vect_vir_interp::states::states;
use vect_vir_interp::{InterpError, Machine, Stop};

/// Сколько состояний прогоняет кадр задачи 4 (первые 8 из `states()`).
const STATES: usize = 8;
/// EAX — младшие четыре байта слота `rax`.
const EAX: Varnode = Varnode { space: vect_ir::Space::Register, offset: 0, size: 4 };

fn add_eax_1() -> (SsaFunc, HighFunc) {
    let ssa = build(64, |a| {
        a.add(eax, 1u32)?;
        a.ret()
    });
    let high = from_ssa(&ssa);
    (ssa, high)
}

fn from_ssa(ssa: &SsaFunc) -> HighFunc {
    let abi = Abi::for_bits(64);
    let p = build_high(ssa, &Frame::empty(), &abi, &Signature::bottom(&abi), &[], budget());
    assert!(p.done, "{:?}", p.diagnostics);
    p.value
}

fn run_pair(
    ssa: &SsaFunc,
    high: &HighFunc,
    st: &vect_vir_interp::states::State,
) -> (Result<Stop, InterpError>, Result<Stop, InterpError>, Machine, Machine) {
    let mut m_ssa = seed_machine(st, 64, None);
    let mut m_high = seed_machine(st, 64, None);
    let ssa_stop = m_ssa.run_ssa(ssa, ssa.entry_addr, ssa.end, oracle2::FUEL);
    let high_stop = eval_high(&mut m_high, high, ssa.entry_addr, ssa.end);
    (ssa_stop, high_stop, m_ssa, m_high)
}

/// `add eax, 1; ret` — High и SSA дают один EAX на 8 состояниях.
#[test]
fn add_eax_1_ret_matches_ssa_eax_on_eight_states() {
    let (ssa, high) = add_eax_1();
    let mut stops = Vec::with_capacity(STATES);
    for (i, st) in states().iter().take(STATES).enumerate() {
        let (ssa_stop, high_stop, m_ssa, m_high) = run_pair(&ssa, &high, st);
        let ssa_stop = ssa_stop.unwrap_or_else(|e| panic!("состояние #{i}: SSA отказала: {e}"));
        let high_stop = high_stop.unwrap_or_else(|e| panic!("состояние #{i}: High отказала: {e}"));
        assert_eq!(ssa_stop, high_stop, "состояние #{i}: Stop");
        let ssa_eax = m_ssa.read(&EAX).expect("eax ssa");
        let high_eax = m_high.read(&EAX).expect("eax high");
        assert_eq!(ssa_eax, high_eax, "состояние #{i}: EAX SSA {ssa_eax:#x} High {high_eax:#x}");
        stops.push(ssa_stop);
    }
    // Журнал задачи 4: 8 состояний, Stop каждой — Left с адреса возврата со стека.
    eprintln!("add eax,1; ret: states={STATES} stops={stops:?}");
    assert_eq!(stops.len(), STATES);
    assert!(stops.iter().all(|s| matches!(s, Stop::Left(_))), "{stops:?}");
}

/// Ворота: оракул, неспособный упасть, — не оракул. Константа `+1` в дереве
/// High становится `+2` — EAX обязан разойтись с SSA хотя бы на одном состоянии.
#[test]
fn a_sabotaged_intadd_plus_two_diverges_from_ssa() {
    let (ssa, mut high) = add_eax_1();
    let victim = high
        .exprs
        .iter()
        .find_map(|e| match e {
            ExprKind::Op { code: OpCode::IntAdd, args, .. } => args
                .iter()
                .copied()
                .find(|&a| matches!(high.expr(a), ExprKind::Const { value: 1, .. })),
            _ => None,
        })
        .expect("в дереве add eax,1 есть IntAdd с константой 1");
    match &mut high.exprs[victim.index()] {
        ExprKind::Const { value, .. } => *value = 2,
        other => panic!("жертва — Const, а не {other:?}"),
    }

    let mut diverged = false;
    for (i, st) in states().iter().take(STATES).enumerate() {
        let (ssa_stop, high_stop, m_ssa, m_high) = run_pair(&ssa, &high, st);
        let ssa_ok = ssa_stop.expect("SSA на add eax,1 исполняется");
        let high_ok = high_stop.expect("испорченный High тоже исполняется");
        let ssa_eax = m_ssa.read(&EAX).expect("eax ssa");
        let high_eax = m_high.read(&EAX).expect("eax high");
        if ssa_ok != high_ok || ssa_eax != high_eax {
            diverged = true;
            eprintln!(
                "sabotage +2: состояние #{i} Stop SSA={ssa_ok:?} High={high_ok:?} EAX {ssa_eax:#x} vs {high_eax:#x}"
            );
            break;
        }
    }
    assert!(diverged, "IntAdd +2 вместо +1 обязан разойтись с SSA по EAX");
}
