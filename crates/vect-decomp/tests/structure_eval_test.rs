//! `eval_structure` (B3): дерево регионов на той же `Machine`, что `eval_high`.
//!
//! Оракул 2″ на синтетике: `if (eax==0) eax=1 else eax=2; ret` — EAX совпадает
//! на 8 состояниях; порча `then`/`els` обязана разойтись.

mod common;
use common::ORIGIN;
use vect_analysis::oracle2::seed_machine;
use vect_decomp::high::{ExprKind, HighBlock, HighFunc, Stmt, TypeHint, VarOrigin};
use vect_decomp::{Region, Structured, eval_high, eval_structure};
use vect_ir::{CfgBuilder, OpCode, Varnode};
use vect_vir_interp::states::states;
use vect_vir_interp::{InterpError, Machine, Stop};

/// Сколько состояний прогоняет кадр задачи 2 (первые 8 из `states()`).
const STATES: usize = 8;
/// EAX — младшие четыре байта слота `rax`.
const EAX: Varnode = Varnode { space: vect_ir::Space::Register, offset: 0, size: 4 };

const ENTRY: u64 = ORIGIN;
const THEN: u64 = ORIGIN + 0x10;
const ELSE: u64 = ORIGIN + 0x20;
const EXIT: u64 = ORIGIN + 0x30;

fn if_eax_eq_0() -> (HighFunc, Structured) {
    let mut high = HighFunc::empty();
    let eax = high.intern_var(
        "v0".to_owned(),
        TypeHint::Unsigned { size: 4 },
        VarOrigin::LiveOut { slot: 0 },
    );
    let e_eax = high.intern(ExprKind::Var(eax));
    let e_zero = high.intern(ExprKind::Const { value: 0, size: 4 });
    let e_one = high.intern(ExprKind::Const { value: 1, size: 4 });
    let e_two = high.intern(ExprKind::Const { value: 2, size: 4 });
    let e_eq = high.intern(ExprKind::Op {
        code: OpCode::IntEqual,
        args: [e_eax, e_zero].into_iter().collect(),
        size: 1,
    });

    let mut cfg = CfgBuilder::new(ENTRY);
    let entry_id = cfg.add_block(ENTRY, THEN);
    let then_id = cfg.add_block(THEN, ELSE);
    let else_id = cfg.add_block(ELSE, EXIT);
    high.entry = Some(entry_id);
    high.blocks.push(HighBlock {
        id: entry_id,
        start: ENTRY,
        end: THEN,
        succs: vec![then_id, else_id],
        preds: Vec::new(),
        stmts: vec![Stmt::Branch {
            cond: Some(e_eq),
            taken: then_id,
            fall: Some(else_id),
            leave: None,
            addr: ENTRY,
        }],
    });
    high.blocks.push(HighBlock {
        id: then_id,
        start: THEN,
        end: ELSE,
        succs: Vec::new(),
        preds: vec![entry_id],
        stmts: vec![
            Stmt::Assign { dst: eax, src: e_one, addr: THEN },
            Stmt::Return { val: None, addr: THEN + 4 },
        ],
    });
    high.blocks.push(HighBlock {
        id: else_id,
        start: ELSE,
        end: EXIT,
        succs: Vec::new(),
        preds: vec![entry_id],
        stmts: vec![
            Stmt::Assign { dst: eax, src: e_two, addr: ELSE },
            Stmt::Return { val: None, addr: ELSE + 4 },
        ],
    });

    let mut tree = Structured::empty();
    let then_leaf = tree.intern(Region::Leaf(then_id));
    let else_leaf = tree.intern(Region::Leaf(else_id));
    let iff = tree.intern(Region::If { cond: e_eq, then: then_leaf, els: Some(else_leaf) });
    let ret = tree.intern(Region::Return { val: None });
    tree.root = Some(tree.intern(Region::Seq(vec![iff, ret])));
    (high, tree)
}

fn swap_if_arms(tree: &mut Structured) {
    for r in &mut tree.regions {
        if let Region::If { then, els: Some(els), .. } = r {
            std::mem::swap(then, els);
            return;
        }
    }
    panic!("в дереве if (eax==0) есть If с else");
}

fn run_pair(
    high: &HighFunc,
    tree: &Structured,
    st: &vect_vir_interp::states::State,
) -> (Result<Stop, InterpError>, Result<Stop, InterpError>, Machine, Machine) {
    let mut m_high = seed_machine(st, 64, None);
    let mut m_tree = seed_machine(st, 64, None);
    let high_stop = eval_high(&mut m_high, high, ENTRY, EXIT);
    let tree_stop = eval_structure(&mut m_tree, tree, high, ENTRY, EXIT);
    (high_stop, tree_stop, m_high, m_tree)
}

/// `if (eax==0) eax=1 else eax=2; ret` — дерево и High дают один EAX на 8 состояниях.
#[test]
fn a_hand_built_if_matches_eval_high_on_eight_states() {
    let (high, tree) = if_eax_eq_0();
    let mut stops = Vec::with_capacity(STATES);
    for (i, st) in states().iter().take(STATES).enumerate() {
        let (high_stop, tree_stop, m_high, m_tree) = run_pair(&high, &tree, st);
        let high_stop = high_stop.unwrap_or_else(|e| panic!("состояние #{i}: High отказала: {e}"));
        let tree_stop =
            tree_stop.unwrap_or_else(|e| panic!("состояние #{i}: дерево отказало: {e}"));
        assert_eq!(high_stop, tree_stop, "состояние #{i}: Stop");
        let high_eax = m_high.read(&EAX).expect("eax high");
        let tree_eax = m_tree.read(&EAX).expect("eax tree");
        assert_eq!(
            high_eax, tree_eax,
            "состояние #{i}: EAX High {high_eax:#x} дерево {tree_eax:#x}"
        );
        stops.push(tree_stop);
    }
    eprintln!("if (eax==0) eax=1 else eax=2; ret: states={STATES} stops={stops:?}");
    assert_eq!(stops.len(), STATES);
    assert!(stops.iter().all(|s| matches!(s, Stop::Left(_))), "{stops:?}");
}

/// Ворота: оракул, неспособный упасть, — не оракул. `then`/`els` переставлены —
/// EAX обязан разойтись с High хотя бы на одном из 8 состояний.
#[test]
fn a_swapped_if_diverges_from_high() {
    let (high, mut tree) = if_eax_eq_0();
    swap_if_arms(&mut tree);

    let mut diverged = false;
    for (i, st) in states().iter().take(STATES).enumerate() {
        let (high_stop, tree_stop, m_high, m_tree) = run_pair(&high, &tree, st);
        let high_ok = high_stop.expect("High на if (eax==0) исполняется");
        let tree_ok = tree_stop.expect("испорченное дерево тоже исполняется");
        let high_eax = m_high.read(&EAX).expect("eax high");
        let tree_eax = m_tree.read(&EAX).expect("eax tree");
        if high_ok != tree_ok || high_eax != tree_eax {
            diverged = true;
            eprintln!(
                "sabotage then/els: состояние #{i} Stop High={high_ok:?} дерево={tree_ok:?} EAX {high_eax:#x} vs {tree_eax:#x}"
            );
            break;
        }
    }
    assert!(diverged, "переставленные then/els обязаны разойтись с High по EAX");
}
