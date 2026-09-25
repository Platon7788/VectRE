//! `eval_structure` (B3): дерево регионов на той же `Machine`, что `eval_high`.
//!
//! Оракул 2″ на синтетике: `if (eax==0) eax=1 else eax=2; ret` — EAX совпадает
//! на 8 состояниях; порча `then`/`els` обязана разойтись.

mod common;
use common::ORIGIN;
use vect_analysis::oracle2::seed_machine;
use vect_decomp::high::{ExprId, ExprKind, HighBlock, HighFunc, Stmt, TypeHint, VarId, VarOrigin};
use vect_decomp::{Label, Region, Structured, SwitchArm, eval_high, eval_structure};
use vect_ir::{BlockId, CfgBuilder, OpCode, Varnode};
use vect_vir_interp::states::states;
use vect_vir_interp::{InterpError, Machine, Stop};

/// Сколько состояний прогоняет кадр задачи 2 (первые 8 из `states()`).
const STATES: usize = 8;
/// EAX — младшие четыре байта слота `rax`.
const EAX: Varnode = Varnode { space: vect_ir::Space::Register, offset: 0, size: 4 };
const RCX: Varnode = Varnode { space: vect_ir::Space::Register, offset: 8, size: 8 };
const IMAGE_BASE: u64 = 0x1_4000_0000;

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

fn eax_live() -> (HighFunc, VarId, ExprId) {
    let mut high = HighFunc::empty();
    let eax = high.intern_var(
        "v0".to_owned(),
        TypeHint::Unsigned { size: 4 },
        VarOrigin::LiveOut { slot: 0 },
    );
    let e_eax = high.intern(ExprKind::Var(eax));
    (high, eax, e_eax)
}

fn push_assign(
    high: &mut HighFunc,
    cfg: &mut CfgBuilder,
    eax: VarId,
    src: ExprId,
    start: u64,
    end: u64,
) -> BlockId {
    let id = cfg.add_block(start, end);
    high.blocks.push(HighBlock {
        id,
        start,
        end,
        succs: Vec::new(),
        preds: Vec::new(),
        stmts: vec![Stmt::Assign { dst: eax, src, addr: start }],
    });
    id
}

fn run_eax(high: &HighFunc, tree: &Structured, eax: u64) -> u64 {
    let mut m = seed_machine(&states()[1], 64, None);
    m.write(&EAX, eax).expect("seed eax");
    eval_structure(&mut m, tree, high, ENTRY, EXIT).expect("eval_structure");
    m.read(&EAX).expect("eax")
}

/// `break` в `default` выходит из `switch`, не из объемлющего `while` (спек §5).
#[test]
fn switch_default_break_does_not_leave_enclosing_while() {
    let (mut high, eax, e_eax) = eax_live();
    let e_zero = high.intern(ExprKind::Const { value: 0, size: 4 });
    let e_one = high.intern(ExprKind::Const { value: 1, size: 4 });
    let e_eq = high.intern(ExprKind::Op {
        code: OpCode::IntEqual,
        args: [e_eax, e_zero].into_iter().collect(),
        size: 1,
    });
    let mut cfg = CfgBuilder::new(ENTRY);
    let set1 = push_assign(&mut high, &mut cfg, eax, e_one, THEN, ELSE);

    let mut tree = Structured::empty();
    let brk = tree.intern(Region::Break);
    let set1 = tree.intern(Region::Leaf(set1));
    let sw = tree.intern(Region::Switch {
        val: e_eax,
        cases: vec![(SwitchArm::Dense(99), brk)],
        default: Some(brk),
        dispatch: None,
    });
    let body = tree.intern(Region::Seq(vec![sw, set1]));
    let wh = tree.intern(Region::While { cond: e_eq, body });
    let ret = tree.intern(Region::Return { val: None });
    tree.root = Some(tree.intern(Region::Seq(vec![wh, ret])));

    assert_eq!(run_eax(&high, &tree, 0), 1, "default: break не должен выйти из while до eax=1");
}

/// Один `RegionId` на соседние руки — тело один раз, как `case 1: case 2: foo();`.
#[test]
fn switch_shared_region_on_consecutive_arms_runs_once() {
    let (mut high, eax, e_eax) = eax_live();
    let e_one = high.intern(ExprKind::Const { value: 1, size: 4 });
    let e_add = high.intern(ExprKind::Op {
        code: OpCode::IntAdd,
        args: [e_eax, e_one].into_iter().collect(),
        size: 4,
    });
    let mut cfg = CfgBuilder::new(ENTRY);
    let inc = push_assign(&mut high, &mut cfg, eax, e_add, THEN, ELSE);

    let mut tree = Structured::empty();
    let body = tree.intern(Region::Leaf(inc));
    let sw = tree.intern(Region::Switch {
        val: e_eax,
        cases: vec![(SwitchArm::Dense(1), body), (SwitchArm::Dense(2), body)],
        default: None,
        dispatch: None,
    });
    let ret = tree.intern(Region::Return { val: None });
    tree.root = Some(tree.intern(Region::Seq(vec![sw, ret])));

    assert_eq!(run_eax(&high, &tree, 1), 2, "case 1: case 2: eax++ должен дать 2, не 3");
}

/// `goto cleanup` внутрь вложенного `Seq`: после метки идёт сосед внешнего `Seq`.
#[test]
fn goto_into_nested_seq_runs_sibling_after() {
    let (mut high, eax, _) = eax_live();
    let e_one = high.intern(ExprKind::Const { value: 1, size: 4 });
    let e_two = high.intern(ExprKind::Const { value: 2, size: 4 });
    let e_skip = high.intern(ExprKind::Const { value: 99, size: 4 });
    let mut cfg = CfgBuilder::new(ENTRY);
    let skip = push_assign(&mut high, &mut cfg, eax, e_skip, THEN, ELSE);
    let cleanup = push_assign(&mut high, &mut cfg, eax, e_one, ELSE, EXIT);
    let sibling = push_assign(&mut high, &mut cfg, eax, e_two, EXIT, EXIT + 0x10);
    // `cleanup` проваливается в `sibling` — дуга CFG. Лист без преемников
    // дальше не идёт (вызов, который не возвращается), и без неё сосед
    // не исполнился бы.
    high.blocks.iter_mut().find(|b| b.id == cleanup).expect("cleanup").succs = vec![sibling];

    let mut tree = Structured::empty();
    let skip = tree.intern(Region::Leaf(skip));
    let cleanup = tree.intern(Region::Leaf(cleanup));
    let sibling = tree.intern(Region::Leaf(sibling));
    let inner = tree.intern(Region::Seq(vec![skip, cleanup]));
    let label = Label(0);
    tree.labels.insert(label, cleanup);
    let g = tree.intern(Region::Goto(label));
    let ret = tree.intern(Region::Return { val: None });
    tree.root = Some(tree.intern(Region::Seq(vec![g, inner, sibling, ret])));

    assert_eq!(
        run_eax(&high, &tree, 0),
        2,
        "после cleanup должен исполниться сосед внешнего Seq (eax=2)"
    );
}

fn return_dest_block() -> (HighFunc, BlockId, ExprId) {
    let (mut high, eax, _) = eax_live();
    let e_one = high.intern(ExprKind::Const { value: 1, size: 4 });
    let dest = high.intern(ExprKind::Const { value: 0x100, size: 8 });
    let mut cfg = CfgBuilder::new(ENTRY);
    let id = cfg.add_block(ENTRY, EXIT);
    high.entry = Some(id);
    high.blocks.push(HighBlock {
        id,
        start: ENTRY,
        end: EXIT,
        succs: Vec::new(),
        preds: Vec::new(),
        stmts: vec![
            Stmt::Assign { dst: eax, src: e_one, addr: ENTRY },
            Stmt::Return { val: Some(dest), addr: ENTRY + 4 },
        ],
    });
    (high, id, dest)
}

/// Лист Return-блока без `Region::Return` не даёт Stop: терминатор в дереве.
#[test]
fn a_bare_return_leaf_does_not_invent_stop() {
    let (high, id, _) = return_dest_block();
    let mut tree = Structured::empty();
    tree.root = Some(tree.intern(Region::Leaf(id)));
    let st = &states()[0];
    let mut m_high = seed_machine(st, 64, None);
    let mut m_tree = seed_machine(st, 64, None);
    let high_stop = eval_high(&mut m_high, &high, ENTRY, EXIT).expect("High Return");
    let tree_stop = eval_structure(&mut m_tree, &tree, &high, ENTRY, EXIT).expect("лист");
    assert_eq!(high_stop, Stop::Left(0x100), "High Return dest");
    assert_eq!(tree_stop, Stop::Exit, "голый Leaf не подменяет Region::Return");
}

/// `Seq(Leaf, Return)` — Stop как у High: терминатор в дереве, не в листе.
#[test]
fn leaf_then_region_return_matches_high_stop() {
    let (high, id, dest) = return_dest_block();
    let mut tree = Structured::empty();
    let leaf = tree.intern(Region::Leaf(id));
    let ret = tree.intern(Region::Return { val: Some(dest) });
    tree.root = Some(tree.intern(Region::Seq(vec![leaf, ret])));
    let st = &states()[0];
    let mut m_high = seed_machine(st, 64, None);
    let mut m_tree = seed_machine(st, 64, None);
    let high_stop = eval_high(&mut m_high, &high, ENTRY, EXIT).expect("High Return");
    let tree_stop = eval_structure(&mut m_tree, &tree, &high, ENTRY, EXIT).expect("дерево");
    assert_eq!(high_stop, tree_stop, "Stop");
    assert_eq!(high_stop, Stop::Left(0x100));
}

/// Builder stores `case -1` as `Dense(-1)` (sign_ext of 4-byte 0xffffffff).
/// Load/EAX is unsigned in `expr_signed`; matching must still hit that arm.
#[test]
fn switch_dense_minus_one_matches_eax_all_ones() {
    let (mut high, eax, e_eax) = eax_live();
    let e_one = high.intern(ExprKind::Const { value: 1, size: 4 });
    let e_two = high.intern(ExprKind::Const { value: 2, size: 4 });
    let mut cfg = CfgBuilder::new(ENTRY);
    let set1 = push_assign(&mut high, &mut cfg, eax, e_one, THEN, ELSE);
    let set2 = push_assign(&mut high, &mut cfg, eax, e_two, ELSE, EXIT);

    let mut tree = Structured::empty();
    let set1 = tree.intern(Region::Leaf(set1));
    let set2 = tree.intern(Region::Leaf(set2));
    let sw = tree.intern(Region::Switch {
        val: e_eax,
        cases: vec![(SwitchArm::Dense(-1), set1)],
        default: Some(set2),
        dispatch: None,
    });
    let ret = tree.intern(Region::Return { val: None });
    tree.root = Some(tree.intern(Region::Seq(vec![sw, ret])));

    assert_eq!(run_eax(&high, &tree, 0xffff_ffff), 1, "EAX=-1 должен взять case -1, не default");
    assert_eq!(run_eax(&high, &tree, 0), 2, "EAX=0 — default");
    assert_eq!(run_eax(&high, &tree, 11), 2, "EAX=11 — default");
}

/// Jump-table `dispatch`: Assigns таблицы (lea rcx=ImageBase) до руки, не на default.
#[test]
fn switch_dispatch_assigns_run_before_arm_not_default() {
    let (mut high, eax, e_eax) = eax_live();
    let rcx = high.intern_var(
        "rcx".to_owned(),
        TypeHint::Unsigned { size: 8 },
        VarOrigin::LiveOut { slot: 8 },
    );
    let e_ib = high.intern(ExprKind::Const { value: IMAGE_BASE, size: 8 });
    let e_ten = high.intern(ExprKind::Const { value: 10, size: 4 });
    let e_two = high.intern(ExprKind::Const { value: 2, size: 4 });
    let mut cfg = CfgBuilder::new(ENTRY);
    let table = cfg.add_block(ENTRY, THEN);
    high.blocks.push(HighBlock {
        id: table,
        start: ENTRY,
        end: THEN,
        succs: Vec::new(),
        preds: Vec::new(),
        stmts: vec![Stmt::Assign { dst: rcx, src: e_ib, addr: ENTRY }],
    });
    let dest = push_assign(&mut high, &mut cfg, eax, e_ten, THEN, ELSE);
    let def = push_assign(&mut high, &mut cfg, eax, e_two, ELSE, EXIT);

    let mut tree = Structured::empty();
    let dest_r = tree.intern(Region::Leaf(dest));
    let def_r = tree.intern(Region::Leaf(def));
    let sw = tree.intern(Region::Switch {
        val: e_eax,
        cases: vec![(SwitchArm::Dense(0), dest_r)],
        default: Some(def_r),
        dispatch: Some(table),
    });
    let ret = tree.intern(Region::Return { val: None });
    tree.root = Some(tree.intern(Region::Seq(vec![sw, ret])));

    let mut m = seed_machine(&states()[1], 64, None);
    m.write(&EAX, 0).expect("eax");
    eval_structure(&mut m, &tree, &high, ENTRY, EXIT).expect("case");
    assert_eq!(m.read(&EAX).unwrap(), 10, "рука dest");
    assert_eq!(m.read(&RCX).unwrap(), IMAGE_BASE, "dispatch lea rcx=ImageBase");

    let mut m = seed_machine(&states()[1], 64, None);
    m.write(&EAX, 99).expect("eax");
    let rcx0 = m.read(&RCX).unwrap();
    eval_structure(&mut m, &tree, &high, ENTRY, EXIT).expect("default");
    assert_eq!(m.read(&EAX).unwrap(), 2, "default");
    assert_eq!(m.read(&RCX).unwrap(), rcx0, "default не исполняет dispatch");
}

const SUCC: u64 = ORIGIN + 0x10;
const SUCC_EXIT: u64 = ORIGIN + 0x20;

/// Два блока: `Return { Const(succ.start) }` в голове. `with_edge` — дуга
/// b0 → b1, как у SSA `BranchInd` после recover_cfg.
fn two_block_high(with_edge: bool) -> (HighFunc, BlockId, ExprId) {
    let mut high = HighFunc::empty();
    let v0 = high.intern_var(
        "v0".to_owned(),
        TypeHint::Unsigned { size: 4 },
        VarOrigin::LiveOut { slot: 0 },
    );
    let e_one = high.intern(ExprKind::Const { value: 1, size: 4 });
    let dest = high.intern(ExprKind::Const { value: SUCC, size: 8 });
    let mut cfg = CfgBuilder::new(ORIGIN);
    let entry_id = cfg.add_block(ORIGIN, SUCC);
    let succ_id = cfg.add_block(SUCC, SUCC_EXIT);
    high.entry = Some(entry_id);
    high.blocks.push(HighBlock {
        id: entry_id,
        start: ORIGIN,
        end: SUCC,
        succs: if with_edge { vec![succ_id] } else { Vec::new() },
        preds: Vec::new(),
        stmts: vec![Stmt::Return { val: Some(dest), addr: ORIGIN }],
    });
    high.blocks.push(HighBlock {
        id: succ_id,
        start: SUCC,
        end: SUCC_EXIT,
        succs: Vec::new(),
        preds: if with_edge { vec![entry_id] } else { Vec::new() },
        stmts: vec![Stmt::Assign { dst: v0, src: e_one, addr: SUCC }],
    });
    (high, entry_id, dest)
}

fn two_block_return(with_edge: bool) -> (HighFunc, Structured) {
    let (high, entry_id, dest) = two_block_high(with_edge);
    let mut tree = Structured::empty();
    let leaf = tree.intern(Region::Leaf(entry_id));
    let ret = tree.intern(Region::Return { val: Some(dest) });
    tree.root = Some(tree.intern(Region::Seq(vec![leaf, ret])));
    (high, tree)
}

/// `Return` dest = начало преемника и dest в `succs` — как High: преемник, не Left.
#[test]
fn a_return_dest_along_a_cfg_edge_matches_eval_high() {
    let (high, tree) = two_block_return(true);
    let mut m_high = Machine::new(64);
    let mut m_tree = Machine::new(64);
    let high_stop = eval_high(&mut m_high, &high, ORIGIN, SUCC_EXIT).expect("High");
    let tree_stop = eval_structure(&mut m_tree, &tree, &high, ORIGIN, SUCC_EXIT).expect("tree");
    assert_eq!(tree_stop, high_stop, "Stop");
    assert_eq!(high_stop, Stop::Exit, "преемник по дуге исполняется до exit");
    assert_eq!(m_high.read(&EAX).unwrap(), 1, "High: блок-преемник исполнился");
    assert_eq!(m_tree.read(&EAX).unwrap(), 1, "дерево: блок-преемник исполнился");
}

/// Таблица без Leaf: `Return` один, `cur` нет — всё равно преемник по дуге.
#[test]
fn a_bare_region_return_still_follows_cfg_successor() {
    let (high, _, dest) = two_block_high(true);
    let mut tree = Structured::empty();
    tree.root = Some(tree.intern(Region::Return { val: Some(dest) }));
    let mut m_high = Machine::new(64);
    let mut m_tree = Machine::new(64);
    let high_stop = eval_high(&mut m_high, &high, ORIGIN, SUCC_EXIT).expect("High");
    let tree_stop = eval_structure(&mut m_tree, &tree, &high, ORIGIN, SUCC_EXIT).expect("tree");
    assert_eq!(tree_stop, high_stop, "Stop");
    assert_eq!(high_stop, Stop::Exit);
    assert_eq!(m_tree.read(&EAX).unwrap(), 1, "преемник исполнился без Leaf");
}

/// Тот же dest, дуги нет — Left, преемник не исполняется (как High).
#[test]
fn a_return_dest_that_is_not_a_successor_start_leaves() {
    let (high, tree) = two_block_return(false);
    let mut m_high = Machine::new(64);
    let mut m_tree = Machine::new(64);
    let high_stop = eval_high(&mut m_high, &high, ORIGIN, SUCC_EXIT).expect("High");
    let tree_stop = eval_structure(&mut m_tree, &tree, &high, ORIGIN, SUCC_EXIT).expect("tree");
    assert_eq!(tree_stop, high_stop, "Stop");
    assert_eq!(high_stop, Stop::Left(SUCC), "нет дуги — Left(цель)");
    assert_eq!(m_tree.read(&EAX).unwrap(), 0, "преемник не исполняется");
}
