//! `structure` (B3): типы дерева регионов, пустое дерево и наивный `build_structure`.

mod common;
use common::{budget, build};
use iced_x86::code_asm::*;
use vect_analysis::oracle2::seed_machine;
use vect_decomp::high::{HighFunc, Stmt, build_high};
use vect_decomp::{
    Abi, Budget, Frame, Profile, Region, Signature, Structured, build_structure, eval_high,
    eval_structure, stmt_coverage,
};
use vect_ir::{SsaFunc, Varnode};
use vect_vir_interp::states::states;
use vect_vir_interp::{InterpError, Machine, Stop};

/// Сколько состояний прогоняет оракул 2″ задачи 3 (первые 8 из `states()`).
const STATES: usize = 8;
/// EAX — младшие четыре байта слота `rax`.
const EAX: Varnode = Varnode { space: vect_ir::Space::Register, offset: 0, size: 4 };

#[test]
fn an_empty_structured_has_no_regions_and_equals_another_empty() {
    let a = Structured::empty();
    let b = Structured::empty();
    assert!(a.regions.is_empty());
    assert!(a.root.is_none());
    assert!(a.labels.is_empty());
    assert_eq!(a, b);
}

#[test]
fn empty_high_is_a_complete_empty_structured() {
    let p =
        build_structure(&HighFunc::empty(), None, None, Budget::deterministic(Profile::Default));
    assert!(p.done, "{:?}", p.diagnostics);
    assert!(p.diagnostics.is_empty());
    assert_eq!(p.value, Structured::empty());
}

#[test]
fn add_eax_1_ret_is_a_leaf_then_return_and_covers_every_stmt() {
    let ssa = build(64, |a| {
        a.add(eax, 1u32)?;
        a.ret()
    });
    let high = from_ssa(&ssa);
    let p = build_structure(&high, None, None, Budget::deterministic(Profile::Default));
    assert!(p.done, "{:?}", p.diagnostics);
    stmt_coverage(&high, &p.value).unwrap();
    assert_eq!(count_kind(&p.value, |r| matches!(r, Region::Goto(_))), 0);
    agree_eax_eight(&ssa, &high, &p.value);
}

#[test]
fn cmp_jz_is_an_if_not_two_gotos() {
    // cmp eax, 0; jz t; mov eax, 2; jmp e; t: mov eax, 1; e: ret
    let ssa = build(64, |a| {
        let mut t = a.create_label();
        let mut e = a.create_label();
        a.cmp(eax, 0u32)?;
        a.jz(t)?;
        a.mov(eax, 2u32)?;
        a.jmp(e)?;
        a.set_label(&mut t)?;
        a.mov(eax, 1u32)?;
        a.set_label(&mut e)?;
        a.ret()
    });
    let high = from_ssa(&ssa);
    let p = build_structure(&high, None, None, budget());
    stmt_coverage(&high, &p.value).unwrap();
    assert!(has_kind(&p.value, |r| matches!(r, Region::If { .. })), "{:?}", p.value);
    agree_eax_eight(&ssa, &high, &p.value);
}

/// Саботаж: выкинуть Leaf с Assign — покрытие ловит дыру.
#[test]
fn stmt_coverage_err_when_a_leaf_assign_is_dropped() {
    let ssa = build(64, |a| {
        a.add(eax, 1u32)?;
        a.ret()
    });
    let high = from_ssa(&ssa);
    let p = build_structure(&high, None, None, Budget::deterministic(Profile::Default));
    assert!(p.done, "{:?}", p.diagnostics);
    stmt_coverage(&high, &p.value).unwrap();

    let mut hole = p.value.clone();
    let mut dropped = false;
    for r in &mut hole.regions {
        if let Region::Leaf(id) = *r {
            let block = high.blocks.iter().find(|b| b.id == id).expect("блок Leaf");
            if block.stmts.iter().any(|s| matches!(s, Stmt::Assign { .. })) {
                *r = Region::Seq(Vec::new());
                dropped = true;
                break;
            }
        }
    }
    assert!(dropped, "есть Leaf с Assign: {:?}", p.value);
    let err = stmt_coverage(&high, &hole).expect_err("дырка покрытия");
    assert!(!err.is_empty(), "{err}");
}

fn from_ssa(ssa: &SsaFunc) -> HighFunc {
    let abi = Abi::for_bits(64);
    let p = build_high(ssa, &Frame::empty(), &abi, &Signature::bottom(&abi), &[], budget());
    assert!(p.done, "{:?}", p.diagnostics);
    p.value
}

fn count_kind(st: &Structured, pred: impl Fn(&Region) -> bool) -> usize {
    st.regions.iter().filter(|r| pred(r)).count()
}

fn has_kind(st: &Structured, pred: impl Fn(&Region) -> bool) -> bool {
    st.regions.iter().any(pred)
}

fn agree_eax_eight(ssa: &SsaFunc, high: &HighFunc, tree: &Structured) {
    let mut stops = Vec::with_capacity(STATES);
    for (i, st) in states().iter().take(STATES).enumerate() {
        let (high_stop, tree_stop, m_high, m_tree) = run_pair(ssa, high, tree, st);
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
    eprintln!("structure 2″: states={STATES} stops={stops:?}");
    assert_eq!(stops.len(), STATES);
    assert!(stops.iter().all(|s| matches!(s, Stop::Left(_))), "{stops:?}");
}

fn run_pair(
    ssa: &SsaFunc,
    high: &HighFunc,
    tree: &Structured,
    st: &vect_vir_interp::states::State,
) -> (Result<Stop, InterpError>, Result<Stop, InterpError>, Machine, Machine) {
    let mut m_high = seed_machine(st, 64, None);
    let mut m_tree = seed_machine(st, 64, None);
    let high_stop = eval_high(&mut m_high, high, ssa.entry_addr, ssa.end);
    let tree_stop = eval_structure(&mut m_tree, tree, high, ssa.entry_addr, ssa.end);
    (high_stop, tree_stop, m_high, m_tree)
}
