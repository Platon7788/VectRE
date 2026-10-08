//! Золотой вид регионов на asm (B3, задачи 4–5): `If` / `While` / `DoWhile` /
//! `Continue` / `Switch`, 0 `Goto`. Deopt jump-thread / хвостовое слияние /
//! дерево `cmp` — 2′ на 8 состояниях (High до/после).

mod common;
use common::{ORIGIN, Slice, budget, build};
use iced_x86::code_asm::*;
use smallvec::smallvec;
use vect_analysis::oracle2::seed_machine;
use vect_decomp::high::{ExprKind, HighBlock, HighFunc, Stmt, TypeHint, VarOrigin, build_high};
use vect_decomp::{
    Abi, Budget, Frame, Profile, Region, RegionId, Signature, Structured, SwitchArm,
    build_structure, deopt_cmp_tree, deopt_jump_thread, deopt_tail_merge, emit_c, eval_high,
    eval_structure, stmt_coverage,
};
use vect_ir::{
    CfgBuilder, Location, OpCode, Operand, Origin, RegisterLayout, SsaBlock, SsaFunc, SsaOp,
    ValueId, Varnode,
};
use vect_vir_interp::Stop;
use vect_vir_interp::states::states;

const STATES: usize = 8;
const EAX: Varnode = Varnode { space: vect_ir::Space::Register, offset: 0, size: 4 };

fn skip_seq(st: &Structured, id: RegionId) -> &Region {
    match st.region(id) {
        Region::Seq(xs) if xs.len() == 1 => skip_seq(st, xs[0]),
        r => r,
    }
}

fn from_ssa(ssa: &SsaFunc) -> HighFunc {
    let abi = Abi::for_bits(64);
    let p = build_high(ssa, &Frame::empty(), &abi, &Signature::bottom(&abi), &[], budget());
    assert!(p.done, "{:?}", p.diagnostics);
    p.value
}

fn walk_kinds(st: &Structured, mut pred: impl FnMut(&Region) -> bool) -> (usize, bool) {
    let Some(root) = st.root else {
        return (0, false);
    };
    let mut stack = vec![root];
    let mut seen = std::collections::HashSet::new();
    let mut n = 0;
    let mut any = false;
    while let Some(id) = stack.pop() {
        if !seen.insert(id) {
            continue;
        }
        let r = st.region(id);
        if pred(r) {
            n += 1;
            any = true;
        }
        match r {
            Region::Seq(xs) => stack.extend(xs.iter().copied()),
            Region::If { then, els, .. } => {
                stack.push(*then);
                if let Some(e) = els {
                    stack.push(*e);
                }
            }
            Region::While { body, .. }
            | Region::DoWhile { body, .. }
            | Region::For { body, .. } => stack.push(*body),
            Region::Switch { cases, default, .. } => {
                stack.extend(cases.iter().map(|(_, b)| *b));
                if let Some(d) = default {
                    stack.push(*d);
                }
            }
            _ => {}
        }
    }
    (n, any)
}

fn count_kind(st: &Structured, pred: impl Fn(&Region) -> bool) -> usize {
    walk_kinds(st, pred).0
}

fn has_kind(st: &Structured, pred: impl Fn(&Region) -> bool) -> bool {
    walk_kinds(st, pred).1
}

fn structure_of(ssa: &SsaFunc) -> (HighFunc, Structured) {
    let high = from_ssa(ssa);
    let p = build_structure(&high, Some(ssa), None, Budget::deterministic(Profile::Default));
    assert!(p.done, "{:?}", p.diagnostics);
    stmt_coverage(&high, &p.value).unwrap();
    (high, p.value)
}

fn agree_eax_eight(ssa: &SsaFunc, high: &HighFunc, tree: &Structured) {
    for (i, st) in states().iter().take(STATES).enumerate() {
        let mut m_high = seed_machine(st, 64, None);
        let mut m_tree = seed_machine(st, 64, None);
        let high_stop = eval_high(&mut m_high, high, ssa.entry_addr, ssa.end)
            .unwrap_or_else(|e| panic!("состояние #{i}: High отказала: {e}"));
        let tree_stop = eval_structure(&mut m_tree, tree, high, ssa.entry_addr, ssa.end)
            .unwrap_or_else(|e| panic!("состояние #{i}: дерево отказало: {e}"));
        assert_eq!(high_stop, tree_stop, "состояние #{i}: Stop");
        let high_eax = m_high.read(&EAX).expect("eax high");
        let tree_eax = m_tree.read(&EAX).expect("eax tree");
        assert_eq!(
            high_eax, tree_eax,
            "состояние #{i}: EAX High {high_eax:#x} дерево {tree_eax:#x}"
        );
    }
}

fn agree_high_eight(before: &HighFunc, after: &HighFunc, entry: u64, exit: u64) {
    for (i, st) in states().iter().take(STATES).enumerate() {
        let mut m0 = seed_machine(st, 64, None);
        let mut m1 = seed_machine(st, 64, None);
        let s0 = eval_high(&mut m0, before, entry, exit)
            .unwrap_or_else(|e| panic!("состояние #{i}: до deopt: {e}"));
        let s1 = eval_high(&mut m1, after, entry, exit)
            .unwrap_or_else(|e| panic!("состояние #{i}: после deopt: {e}"));
        assert_eq!(s0, s1, "состояние #{i}: Stop");
        let a0 = m0.read(&EAX).expect("eax до");
        let a1 = m1.read(&EAX).expect("eax после");
        assert_eq!(a0, a1, "состояние #{i}: EAX до {a0:#x} после {a1:#x}");
    }
}

/// `cmp`/`jg`/`jle` цепочка как `sign` — корень `If`.
#[test]
fn sign_like_cmp_jg_jle_is_if() {
    let ssa = build(64, |a| {
        let mut pos = a.create_label();
        let mut neg = a.create_label();
        a.cmp(eax, 0u32)?;
        a.jg(pos)?;
        a.jl(neg)?;
        a.mov(eax, 0u32)?;
        a.ret()?;
        a.set_label(&mut neg)?;
        a.mov(eax, u32::MAX)?;
        a.ret()?;
        a.set_label(&mut pos)?;
        a.mov(eax, 1u32)?;
        a.ret()
    });
    let (high, tree) = structure_of(&ssa);
    assert_eq!(count_kind(&tree, |r| matches!(r, Region::Goto(_))), 0, "{tree:?}");
    assert!(has_kind(&tree, |r| matches!(r, Region::If { .. })), "{tree:?}");
    if let Some(root) = tree.root {
        assert!(
            matches!(skip_seq(&tree, root), Region::If { .. } | Region::Seq(_)),
            "{:?}",
            skip_seq(&tree, root)
        );
    }
    agree_eax_eight(&ssa, &high, &tree);
}

/// `xor ecx,ecx; L: cmp ecx,n; jge E; add; inc; jmp L; E:` — `While`.
#[test]
fn counted_loop_is_while() {
    let ssa = build(64, |a| {
        let mut l = a.create_label();
        let mut e = a.create_label();
        a.xor(ecx, ecx)?;
        a.set_label(&mut l)?;
        a.cmp(ecx, 4u32)?;
        a.jge(e)?;
        a.add(eax, ecx)?;
        a.inc(ecx)?;
        a.jmp(l)?;
        a.set_label(&mut e)?;
        a.ret()
    });
    let (high, tree) = structure_of(&ssa);
    assert_eq!(count_kind(&tree, |r| matches!(r, Region::Goto(_))), 0, "{tree:?}");
    assert!(has_kind(&tree, |r| matches!(r, Region::While { .. })), "{tree:?}");
    agree_eax_eight(&ssa, &high, &tree);
}

/// Тело, затем `cmp`/`jg` назад — `DoWhile`.
#[test]
fn body_then_cmp_jg_back_is_do_while() {
    let ssa = build(64, |a| {
        let mut body = a.create_label();
        a.mov(ecx, 10u32)?;
        a.xor(edx, edx)?;
        a.set_label(&mut body)?;
        a.inc(edx)?;
        a.sub(ecx, 3u32)?;
        a.cmp(ecx, 0u32)?;
        a.jg(body)?;
        a.mov(eax, edx)?;
        a.ret()
    });
    let (high, tree) = structure_of(&ssa);
    assert_eq!(count_kind(&tree, |r| matches!(r, Region::Goto(_))), 0, "{tree:?}");
    assert!(has_kind(&tree, |r| matches!(r, Region::DoWhile { .. })), "{tree:?}");
    agree_eax_eight(&ssa, &high, &tree);
}

/// `for` с `inc` на защёлке + `cmp` — `For` или `While`.
#[test]
fn for_with_inc_latch_is_for_or_while() {
    let ssa = build(64, |a| {
        let mut test = a.create_label();
        let mut latch = a.create_label();
        let mut done = a.create_label();
        a.xor(ecx, ecx)?;
        a.jmp(test)?;
        a.set_label(&mut latch)?;
        a.inc(ecx)?;
        a.set_label(&mut test)?;
        a.cmp(ecx, 4u32)?;
        a.jge(done)?;
        a.add(eax, ecx)?;
        a.jmp(latch)?;
        a.set_label(&mut done)?;
        a.ret()
    });
    let (high, tree) = structure_of(&ssa);
    assert_eq!(count_kind(&tree, |r| matches!(r, Region::Goto(_))), 0, "{tree:?}");
    assert!(
        has_kind(&tree, |r| matches!(r, Region::For { .. } | Region::While { .. })),
        "{tree:?}"
    );
    agree_eax_eight(&ssa, &high, &tree);
}

/// `jmp` из середины на `inc` — `Continue` внутри цикла, 0 `Goto`.
#[test]
fn jmp_to_inc_is_continue_not_goto() {
    let ssa = build(64, |a| {
        let mut l = a.create_label();
        let mut inc = a.create_label();
        let mut e = a.create_label();
        a.xor(ecx, ecx)?;
        a.set_label(&mut l)?;
        a.cmp(ecx, 4u32)?;
        a.jge(e)?;
        a.test(eax, 1u32)?;
        a.jz(inc)?;
        a.add(eax, ecx)?;
        a.set_label(&mut inc)?;
        a.inc(ecx)?;
        a.jmp(l)?;
        a.set_label(&mut e)?;
        a.ret()
    });
    let (high, tree) = structure_of(&ssa);
    assert_eq!(count_kind(&tree, |r| matches!(r, Region::Goto(_))), 0, "{tree:?}");
    assert!(has_kind(&tree, |r| matches!(r, Region::Continue)), "{tree:?}");
    assert!(
        has_kind(&tree, |r| matches!(
            r,
            Region::While { .. } | Region::For { .. } | Region::DoWhile { .. }
        )),
        "{tree:?}"
    );
    agree_eax_eight(&ssa, &high, &tree);
}

/// Неприводимый цикл (два входа) — `Goto` или `Opaque`, не притворный `While`.
#[test]
fn irreducible_loop_is_goto_or_opaque_not_while() {
    let mut high = HighFunc::empty();
    let pred = high.intern_var(
        "v0".to_owned(),
        vect_decomp::high::TypeHint::Unsigned { size: 4 },
        vect_decomp::high::VarOrigin::LiveOut { slot: 0 },
    );
    let cond = high.intern(ExprKind::Var(pred));
    let mut cfg = CfgBuilder::new(ORIGIN);
    let entry = cfg.add_block(ORIGIN, ORIGIN + 4);
    let a = cfg.add_block(ORIGIN + 4, ORIGIN + 8);
    let b = cfg.add_block(ORIGIN + 8, ORIGIN + 12);
    let exit = cfg.add_block(ORIGIN + 12, ORIGIN + 16);
    high.entry = Some(entry);
    high.blocks.push(HighBlock {
        id: entry,
        start: ORIGIN,
        end: ORIGIN + 4,
        succs: vec![a, b],
        preds: Vec::new(),
        stmts: vec![Stmt::Branch {
            cond: Some(cond),
            taken: a,
            fall: Some(b),
            leave: None,
            addr: ORIGIN,
        }],
    });
    high.blocks.push(HighBlock {
        id: a,
        start: ORIGIN + 4,
        end: ORIGIN + 8,
        succs: vec![b, exit],
        preds: vec![entry, b],
        stmts: vec![
            Stmt::Assign { dst: pred, src: cond, addr: ORIGIN + 4 },
            Stmt::Branch {
                cond: Some(cond),
                taken: b,
                fall: Some(exit),
                leave: None,
                addr: ORIGIN + 6,
            },
        ],
    });
    high.blocks.push(HighBlock {
        id: b,
        start: ORIGIN + 8,
        end: ORIGIN + 12,
        succs: vec![a],
        preds: vec![entry, a],
        stmts: vec![
            Stmt::Assign { dst: pred, src: cond, addr: ORIGIN + 8 },
            Stmt::Branch { cond: None, taken: a, fall: None, leave: None, addr: ORIGIN + 10 },
        ],
    });
    high.blocks.push(HighBlock {
        id: exit,
        start: ORIGIN + 12,
        end: ORIGIN + 16,
        succs: Vec::new(),
        preds: vec![a],
        stmts: vec![Stmt::Return { val: None, addr: ORIGIN + 12 }],
    });
    let p = build_structure(&high, None, None, Budget::deterministic(Profile::Default));
    assert!(
        has_kind(&p.value, |r| matches!(r, Region::Goto(_) | Region::Opaque { .. })),
        "{:?}",
        p.value
    );
    assert!(
        !has_kind(&p.value, |r| matches!(r, Region::While { .. } | Region::DoWhile { .. })),
        "неприводимый цикл не While: {:?}",
        p.value
    );
}

/// Deopt 1: пустой блок и константный `cbranch` не меняют EAX на 8 состояниях.
#[test]
fn jump_thread_deopt_agrees_on_eight_states() {
    let mut high = HighFunc::empty();
    let zero = high.intern(ExprKind::Const { value: 0, size: 4 });
    let two = high.intern(ExprKind::Const { value: 2, size: 4 });
    let dst = high.intern_var(
        "v0".to_owned(),
        vect_decomp::high::TypeHint::Unsigned { size: 4 },
        vect_decomp::high::VarOrigin::LiveOut { slot: 0 },
    );
    let mut cfg = CfgBuilder::new(ORIGIN);
    let entry = cfg.add_block(ORIGIN, ORIGIN + 4);
    let empty = cfg.add_block(ORIGIN + 4, ORIGIN + 8);
    let dead = cfg.add_block(ORIGIN + 8, ORIGIN + 12);
    let live = cfg.add_block(ORIGIN + 12, ORIGIN + 16);
    high.entry = Some(entry);
    high.blocks.push(HighBlock {
        id: entry,
        start: ORIGIN,
        end: ORIGIN + 4,
        succs: vec![empty],
        preds: Vec::new(),
        stmts: vec![Stmt::Branch {
            cond: None,
            taken: empty,
            fall: None,
            leave: None,
            addr: ORIGIN,
        }],
    });
    high.blocks.push(HighBlock {
        id: empty,
        start: ORIGIN + 4,
        end: ORIGIN + 8,
        succs: vec![dead, live],
        preds: vec![entry],
        stmts: vec![Stmt::Branch {
            cond: Some(zero),
            taken: dead,
            fall: Some(live),
            leave: None,
            addr: ORIGIN + 4,
        }],
    });
    high.blocks.push(HighBlock {
        id: dead,
        start: ORIGIN + 8,
        end: ORIGIN + 12,
        succs: Vec::new(),
        preds: vec![empty],
        stmts: vec![
            Stmt::Assign { dst, src: zero, addr: ORIGIN + 8 },
            Stmt::Return { val: None, addr: ORIGIN + 10 },
        ],
    });
    high.blocks.push(HighBlock {
        id: live,
        start: ORIGIN + 12,
        end: ORIGIN + 16,
        succs: Vec::new(),
        preds: vec![empty],
        stmts: vec![
            Stmt::Assign { dst, src: two, addr: ORIGIN + 12 },
            Stmt::Return { val: None, addr: ORIGIN + 14 },
        ],
    });
    let after = deopt_jump_thread(&high);
    agree_high_eight(&high, &after, ORIGIN, ORIGIN + 0x100);
    let entry_b = after.blocks.iter().find(|b| b.id == entry).expect("entry");
    assert_eq!(entry_b.succs, vec![live], "пустой/константный cbranch схлопнут: {:?}", entry_b);
}

/// Плотный `switch` 0..3 + default — `Switch`, 0 `Goto`; EAX как у `dense` урезанно.
#[test]
fn dense_switch_0_to_3_is_switch_not_goto() {
    let ssa = build(64, |a| {
        let mut c0 = a.create_label();
        let mut c1 = a.create_label();
        let mut c2 = a.create_label();
        let mut c3 = a.create_label();
        a.cmp(eax, 0u32)?;
        a.je(c0)?;
        a.cmp(eax, 1u32)?;
        a.je(c1)?;
        a.cmp(eax, 2u32)?;
        a.je(c2)?;
        a.cmp(eax, 3u32)?;
        a.je(c3)?;
        a.mov(eax, u32::MAX)?;
        a.ret()?;
        a.set_label(&mut c0)?;
        a.mov(eax, 10u32)?;
        a.ret()?;
        a.set_label(&mut c1)?;
        a.mov(eax, 21u32)?;
        a.ret()?;
        a.set_label(&mut c2)?;
        a.mov(eax, 32u32)?;
        a.ret()?;
        a.set_label(&mut c3)?;
        a.mov(eax, 43u32)?;
        a.ret()
    });
    let (high, tree) = structure_of(&ssa);
    assert_eq!(count_kind(&tree, |r| matches!(r, Region::Goto(_))), 0, "{tree:?}");
    assert!(has_kind(&tree, |r| matches!(r, Region::Switch { .. })), "{tree:?}");
    agree_eax_eight(&ssa, &high, &tree);
    for (x, want) in
        [(0u64, 10u64), (1, 21), (2, 32), (3, 43), (u64::from(u32::MAX), u64::from(u32::MAX))]
    {
        let mut st = states()[0].clone();
        st.gp[0] = x;
        let mut m_high = seed_machine(&st, 64, None);
        let mut m_tree = seed_machine(&st, 64, None);
        eval_high(&mut m_high, &high, ssa.entry_addr, ssa.end).unwrap();
        eval_structure(&mut m_tree, &tree, &high, ssa.entry_addr, ssa.end).unwrap();
        assert_eq!(m_high.read(&EAX).unwrap(), want, "High x={x}");
        assert_eq!(m_tree.read(&EAX).unwrap(), want, "дерево x={x}");
    }
}

/// Fall 0→1→2: соседние `case` без `Break` — `Switch`, 0 `Goto`.
#[test]
fn fall_0_1_2_is_switch_and_falls_through() {
    let ssa = build(64, |a| {
        let mut c0 = a.create_label();
        let mut c1 = a.create_label();
        let mut c2 = a.create_label();
        let mut def = a.create_label();
        let mut end = a.create_label();
        a.xor(edx, edx)?;
        a.cmp(eax, 0u32)?;
        a.je(c0)?;
        a.cmp(eax, 1u32)?;
        a.je(c1)?;
        a.cmp(eax, 2u32)?;
        a.je(c2)?;
        a.jmp(def)?;
        a.set_label(&mut c0)?;
        a.add(edx, 1u32)?;
        a.set_label(&mut c1)?;
        a.add(edx, 2u32)?;
        a.set_label(&mut c2)?;
        a.add(edx, 4u32)?;
        a.jmp(end)?;
        a.set_label(&mut def)?;
        a.mov(edx, u32::MAX)?;
        a.set_label(&mut end)?;
        a.mov(eax, edx)?;
        a.ret()
    });
    let (high, tree) = structure_of(&ssa);
    assert_eq!(count_kind(&tree, |r| matches!(r, Region::Goto(_))), 0, "{tree:?}");
    assert!(has_kind(&tree, |r| matches!(r, Region::Switch { .. })), "{tree:?}");
    agree_eax_eight(&ssa, &high, &tree);
    for (x, want) in [(0u64, 7u64), (1, 6), (2, 4), (3, u64::from(u32::MAX))] {
        let mut st = states()[0].clone();
        st.gp[0] = x;
        let mut m_high = seed_machine(&st, 64, None);
        let mut m_tree = seed_machine(&st, 64, None);
        eval_high(&mut m_high, &high, ssa.entry_addr, ssa.end).unwrap();
        eval_structure(&mut m_tree, &tree, &high, ssa.entry_addr, ssa.end).unwrap();
        assert_eq!(m_high.read(&EAX).unwrap(), want, "High x={x}");
        assert_eq!(m_tree.read(&EAX).unwrap(), want, "дерево x={x}");
    }
}

/// `test`/`je` + `sub $1` fall: префиксы chain не переисполняются на
/// провале в соседний `case` — ecx как у High.
#[test]
fn sub_je_fall_does_not_rerun_dispatch_prefixes() {
    let ssa = build(64, |a| {
        let mut c0 = a.create_label();
        let mut c1 = a.create_label();
        let mut c2 = a.create_label();
        let mut def = a.create_label();
        let mut end = a.create_label();
        a.xor(edx, edx)?;
        a.test(ecx, ecx)?;
        a.je(c0)?;
        a.sub(ecx, 1u32)?;
        a.je(c1)?;
        a.sub(ecx, 1u32)?;
        a.je(c2)?;
        a.jmp(def)?;
        a.set_label(&mut c0)?;
        a.add(edx, 1u32)?;
        a.set_label(&mut c1)?;
        a.add(edx, 2u32)?;
        a.set_label(&mut c2)?;
        a.add(edx, 4u32)?;
        a.jmp(end)?;
        a.set_label(&mut def)?;
        a.mov(edx, u32::MAX)?;
        a.set_label(&mut end)?;
        a.mov(eax, edx)?;
        a.ret()
    });
    let (high, tree) = structure_of(&ssa);
    assert_eq!(count_kind(&tree, |r| matches!(r, Region::Goto(_))), 0, "{tree:?}");
    assert!(has_kind(&tree, |r| matches!(r, Region::Switch { .. })), "{tree:?}");
    const ECX: Varnode = Varnode { space: vect_ir::Space::Register, offset: 8, size: 4 };
    for (x, want) in [(0u64, 7u64), (1, 6), (2, 4), (3, u64::from(u32::MAX))] {
        let mut st = states()[0].clone();
        st.gp[1] = x;
        let mut m_high = seed_machine(&st, 64, None);
        let mut m_tree = seed_machine(&st, 64, None);
        eval_high(&mut m_high, &high, ssa.entry_addr, ssa.end).unwrap();
        eval_structure(&mut m_tree, &tree, &high, ssa.entry_addr, ssa.end).unwrap();
        assert_eq!(m_high.read(&EAX).unwrap(), want, "High eax x={x}");
        assert_eq!(m_tree.read(&EAX).unwrap(), want, "дерево eax x={x}");
        assert_eq!(
            m_high.read(&ECX).unwrap(),
            m_tree.read(&ECX).unwrap(),
            "ecx x={x}: High {:#x} дерево {:#x}",
            m_high.read(&ECX).unwrap(),
            m_tree.read(&ECX).unwrap()
        );
    }
}

/// Таблица: CFG не растит тела case из `BranchInd`. Missing arm — косвенный
/// переход таблицы `JumpInd`, не `Break` и не `return` (тот же `Stop::Left`,
/// что High; значения возврата у перехода нет — RV-G).
#[test]
fn table_missing_arm_is_jump_dest_not_break() {
    const TABLE: u64 = ORIGIN + 0x80;
    const DEST: [u64; 4] = [ORIGIN + 0x30, ORIGIN + 0x40, ORIGIN + 0x50, ORIGIN + 0x60];
    let mut cfg = CfgBuilder::new(ORIGIN);
    let head = cfg.add_block(ORIGIN, ORIGIN + 0x10);
    let table = cfg.add_block(ORIGIN + 0x10, ORIGIN + 0x20);
    let default = cfg.add_block(ORIGIN + 0x20, ORIGIN + 0x28);

    let mut ssa = SsaFunc::new(
        RegisterLayout::new(vec![Varnode::reg(0, 8)], vec![]),
        head,
        ORIGIN,
        ORIGIN + 0x100,
    );
    let v_idx = ssa.new_value(Location::Slot(Varnode::reg(0, 8)), 8, Origin::Entry);
    let v_scale = ssa.new_value(Location::Scratch, 8, Origin::Op);
    let v_addr = ssa.new_value(Location::Scratch, 8, Origin::Op);
    let v_load = ssa.new_value(Location::Scratch, 8, Origin::Op);
    let (guard, v_z) = table_guard(&mut ssa, v_idx, 3);
    ssa.add_block(SsaBlock {
        id: head,
        start: ORIGIN,
        end: ORIGIN + 0x10,
        phis: vec![],
        ops: guard,
        succs: vec![table, default],
        preds: vec![],
        live_out_candidates: vec![],
    });
    ssa.add_block(SsaBlock {
        id: table,
        start: ORIGIN + 0x10,
        end: ORIGIN + 0x20,
        phis: vec![],
        ops: vec![
            SsaOp {
                code: OpCode::IntMult,
                output: Some(v_scale),
                inputs: smallvec![Operand::Value(v_z), Operand::Const { value: 8, size: 8 }],
                addr: ORIGIN + 0x10,
            },
            SsaOp {
                code: OpCode::IntAdd,
                output: Some(v_addr),
                inputs: smallvec![
                    Operand::Const { value: TABLE, size: 8 },
                    Operand::Value(v_scale)
                ],
                addr: ORIGIN + 0x12,
            },
            SsaOp {
                code: OpCode::Load,
                output: Some(v_load),
                inputs: smallvec![Operand::Value(v_addr)],
                addr: ORIGIN + 0x14,
            },
            SsaOp {
                code: OpCode::BranchInd,
                output: None,
                inputs: smallvec![Operand::Value(v_load)],
                addr: ORIGIN + 0x16,
            },
        ],
        succs: vec![],
        preds: vec![head],
        live_out_candidates: vec![],
    });
    ssa.add_block(SsaBlock {
        id: default,
        start: ORIGIN + 0x20,
        end: ORIGIN + 0x28,
        phis: vec![],
        ops: vec![],
        succs: vec![],
        preds: vec![head],
        live_out_candidates: vec![],
    });

    let mut high = HighFunc::empty();
    let v0 = high.intern_var(
        "v0".to_owned(),
        TypeHint::Unsigned { size: 4 },
        VarOrigin::LiveOut { slot: 0 },
    );
    let val = high.intern(ExprKind::Var(v0));
    let three = high.intern(ExprKind::Const { value: 3, size: 4 });
    let cond =
        high.intern(ExprKind::Op { code: OpCode::IntLess, args: smallvec![three, val], size: 1 });
    let dest_ids: Vec<_> =
        DEST.iter().map(|&d| high.intern(ExprKind::Const { value: d, size: 8 })).collect();
    high.entry = Some(head);
    high.blocks.push(HighBlock {
        id: head,
        start: ORIGIN,
        end: ORIGIN + 0x10,
        succs: vec![default, table],
        preds: Vec::new(),
        stmts: vec![Stmt::Branch {
            cond: Some(cond),
            taken: default,
            fall: Some(table),
            leave: None,
            addr: ORIGIN,
        }],
    });
    high.blocks.push(HighBlock {
        id: table,
        start: ORIGIN + 0x10,
        end: ORIGIN + 0x20,
        succs: Vec::new(),
        preds: vec![head],
        stmts: vec![Stmt::JumpInd { target: dest_ids[0], addr: ORIGIN + 0x16 }],
    });
    high.blocks.push(HighBlock {
        id: default,
        start: ORIGIN + 0x20,
        end: ORIGIN + 0x28,
        succs: Vec::new(),
        preds: vec![head],
        stmts: vec![Stmt::Return { val: None, addr: ORIGIN + 0x20 }],
    });

    let mut table_bytes = Vec::with_capacity(32);
    for d in DEST {
        table_bytes.extend_from_slice(&d.to_le_bytes());
    }
    let code = code_with_table(TABLE, table_bytes, &DEST);
    let p =
        build_structure(&high, Some(&ssa), Some(&code), Budget::deterministic(Profile::Default));
    assert!(p.done, "{:?}", p.diagnostics);
    stmt_coverage(&high, &p.value).unwrap();
    assert_eq!(count_kind(&p.value, |r| matches!(r, Region::Goto(_))), 0, "{:?}", p.value);
    assert!(has_kind(&p.value, |r| matches!(r, Region::Switch { .. })), "{:?}", p.value);

    let Region::Switch { cases, .. } =
        p.value.regions.iter().find(|r| matches!(r, Region::Switch { .. })).expect("Switch")
    else {
        unreachable!()
    };
    assert_eq!(cases.len(), DEST.len(), "четыре слота: {cases:?}");
    for (i, (arm, body)) in cases.iter().enumerate() {
        assert_eq!(arm, &SwitchArm::Dense(i as i64), "{arm:?}");
        assert!(
            !matches!(p.value.region(*body), Region::Break),
            "слот {i}: missing arm не Break: {:?}",
            p.value.region(*body)
        );
        let r = skip_seq(&p.value, *body);
        assert!(
            matches!(r, Region::JumpInd { .. }),
            "слот {i}: JumpInd dest, не {r:?}: {:?}",
            p.value
        );
    }
}

/// Dest в High: рука таблицы — тело dest (`eax = 10`), не `Return dest` VA.
#[test]
fn table_dest_in_high_is_case_body_not_return_dest() {
    const TABLE: u64 = ORIGIN + 0x80;
    const DEST: [u64; 2] = [ORIGIN + 0x30, ORIGIN + 0x40];
    let mut cfg = CfgBuilder::new(ORIGIN);
    let head = cfg.add_block(ORIGIN, ORIGIN + 0x10);
    let table = cfg.add_block(ORIGIN + 0x10, ORIGIN + 0x20);
    let default = cfg.add_block(ORIGIN + 0x20, ORIGIN + 0x28);
    let dest0 = cfg.add_block(DEST[0], DEST[0] + 8);
    let dest1 = cfg.add_block(DEST[1], DEST[1] + 8);

    let mut ssa = SsaFunc::new(
        RegisterLayout::new(vec![Varnode::reg(0, 8)], vec![]),
        head,
        ORIGIN,
        ORIGIN + 0x100,
    );
    let v_idx = ssa.new_value(Location::Slot(Varnode::reg(0, 8)), 8, Origin::Entry);
    let v_scale = ssa.new_value(Location::Scratch, 8, Origin::Op);
    let v_addr = ssa.new_value(Location::Scratch, 8, Origin::Op);
    let v_load = ssa.new_value(Location::Scratch, 8, Origin::Op);
    let (guard, v_z) = table_guard(&mut ssa, v_idx, 1);
    ssa.add_block(SsaBlock {
        id: head,
        start: ORIGIN,
        end: ORIGIN + 0x10,
        phis: vec![],
        ops: guard,
        succs: vec![table, default],
        preds: vec![],
        live_out_candidates: vec![],
    });
    ssa.add_block(SsaBlock {
        id: table,
        start: ORIGIN + 0x10,
        end: ORIGIN + 0x20,
        phis: vec![],
        ops: vec![
            SsaOp {
                code: OpCode::IntMult,
                output: Some(v_scale),
                inputs: smallvec![Operand::Value(v_z), Operand::Const { value: 8, size: 8 }],
                addr: ORIGIN + 0x10,
            },
            SsaOp {
                code: OpCode::IntAdd,
                output: Some(v_addr),
                inputs: smallvec![
                    Operand::Const { value: TABLE, size: 8 },
                    Operand::Value(v_scale)
                ],
                addr: ORIGIN + 0x12,
            },
            SsaOp {
                code: OpCode::Load,
                output: Some(v_load),
                inputs: smallvec![Operand::Value(v_addr)],
                addr: ORIGIN + 0x14,
            },
            SsaOp {
                code: OpCode::BranchInd,
                output: None,
                inputs: smallvec![Operand::Value(v_load)],
                addr: ORIGIN + 0x16,
            },
        ],
        succs: vec![dest0, dest1],
        preds: vec![head],
        live_out_candidates: vec![],
    });
    ssa.add_block(SsaBlock {
        id: default,
        start: ORIGIN + 0x20,
        end: ORIGIN + 0x28,
        phis: vec![],
        ops: vec![],
        succs: vec![],
        preds: vec![head],
        live_out_candidates: vec![],
    });

    let mut high = HighFunc::empty();
    let v0 = high.intern_var(
        "v0".to_owned(),
        TypeHint::Unsigned { size: 4 },
        VarOrigin::LiveOut { slot: 0 },
    );
    let v_rcx = high.intern_var(
        "rcx".to_owned(),
        TypeHint::Unsigned { size: 8 },
        VarOrigin::LiveOut { slot: 8 },
    );
    let val = high.intern(ExprKind::Var(v0));
    let one = high.intern(ExprKind::Const { value: 1, size: 4 });
    let ten = high.intern(ExprKind::Const { value: 10, size: 4 });
    let twenty_one = high.intern(ExprKind::Const { value: 21, size: 4 });
    const IMAGE_BASE: u64 = 0x1_4000_0000;
    let e_ib = high.intern(ExprKind::Const { value: IMAGE_BASE, size: 8 });
    let cond =
        high.intern(ExprKind::Op { code: OpCode::IntLess, args: smallvec![one, val], size: 1 });
    let dest_ids: Vec<_> =
        DEST.iter().map(|&d| high.intern(ExprKind::Const { value: d, size: 8 })).collect();
    high.entry = Some(head);
    high.blocks.push(HighBlock {
        id: head,
        start: ORIGIN,
        end: ORIGIN + 0x10,
        succs: vec![default, table],
        preds: Vec::new(),
        stmts: vec![Stmt::Branch {
            cond: Some(cond),
            taken: default,
            fall: Some(table),
            leave: None,
            addr: ORIGIN,
        }],
    });
    high.blocks.push(HighBlock {
        id: table,
        start: ORIGIN + 0x10,
        end: ORIGIN + 0x20,
        succs: vec![dest0, dest1],
        preds: vec![head],
        stmts: vec![
            Stmt::Assign { dst: v_rcx, src: e_ib, addr: ORIGIN + 0x10 },
            Stmt::JumpInd { target: dest_ids[0], addr: ORIGIN + 0x16 },
        ],
    });
    high.blocks.push(HighBlock {
        id: default,
        start: ORIGIN + 0x20,
        end: ORIGIN + 0x28,
        succs: Vec::new(),
        preds: vec![head],
        stmts: vec![Stmt::Return { val: None, addr: ORIGIN + 0x20 }],
    });
    high.blocks.push(HighBlock {
        id: dest0,
        start: DEST[0],
        end: DEST[0] + 8,
        succs: Vec::new(),
        preds: vec![table],
        stmts: vec![
            Stmt::Assign { dst: v0, src: ten, addr: DEST[0] },
            Stmt::Return { val: Some(ten), addr: DEST[0] + 4 },
        ],
    });
    high.blocks.push(HighBlock {
        id: dest1,
        start: DEST[1],
        end: DEST[1] + 8,
        succs: Vec::new(),
        preds: vec![table],
        stmts: vec![
            Stmt::Assign { dst: v0, src: twenty_one, addr: DEST[1] },
            Stmt::Return { val: Some(twenty_one), addr: DEST[1] + 4 },
        ],
    });

    let mut table_bytes = Vec::with_capacity(16);
    for d in DEST {
        table_bytes.extend_from_slice(&d.to_le_bytes());
    }
    let code = code_with_table(TABLE, table_bytes, &DEST);
    let p =
        build_structure(&high, Some(&ssa), Some(&code), Budget::deterministic(Profile::Default));
    assert!(p.done, "{:?}", p.diagnostics);
    stmt_coverage(&high, &p.value).unwrap();
    assert_eq!(count_kind(&p.value, |r| matches!(r, Region::Goto(_))), 0, "{:?}", p.value);
    assert!(has_kind(&p.value, |r| matches!(r, Region::Switch { .. })), "{:?}", p.value);

    let Region::Switch { cases, dispatch, .. } =
        p.value.regions.iter().find(|r| matches!(r, Region::Switch { .. })).expect("Switch")
    else {
        unreachable!()
    };
    assert_eq!(*dispatch, Some(table), "Switch.dispatch — table leaf, не в C");
    assert_eq!(cases.len(), DEST.len(), "два слота: {cases:?}");
    // The arm is the dest body: `eax = 10` (leaf), then its `Return`.
    let r0 = match skip_seq(&p.value, cases[0].1) {
        Region::Seq(xs)
            if xs.len() == 2 && matches!(p.value.region(xs[0]), Region::Leaf(b) if *b == dest0) =>
        {
            p.value.region(xs[1])
        }
        r => r,
    };
    let Region::Return { val: Some(v) } = r0 else {
        panic!("рука 0 — Return dest-тела, не {r0:?}: {:?}", p.value);
    };
    assert_eq!(
        high.expr(*v),
        &ExprKind::Const { value: 10, size: 4 },
        "рука 0 — return 10, не dest VA: {:?}",
        p.value
    );

    let mut st = states()[0].clone();
    st.gp[0] = 0;
    let mut m_tree = seed_machine(&st, 64, None);
    let stop = eval_structure(&mut m_tree, &p.value, &high, ORIGIN, ORIGIN + 0x100).unwrap();
    assert_eq!(stop, Stop::Left(10), "eval руки dest — 10, не dest VA");
    const RCX: Varnode = Varnode { space: vect_ir::Space::Register, offset: 8, size: 8 };
    assert_eq!(
        m_tree.read(&RCX).unwrap(),
        IMAGE_BASE,
        "eval: dispatch lea rcx=ImageBase, как High"
    );

    // `Signature::bottom` is void now: the arm's value is checked under a
    // confirmed 4-byte return, as the function really returns `eax`.
    let mut sig = Signature::bottom(&Abi::for_bits(64));
    sig.ret = Some(vect_decomp::Return {
        kind: vect_decomp::ValueKind::Int,
        size: 4,
        confidence: vect_decomp::Confidence::Confirmed,
    });
    let d = emit_c(&high, &p.value, &sig, ORIGIN, 64, None);
    // The printer returns the return register's value (out of SSA), not
    // `Region::Return.val`: arm 0 writes 10 to it and returns that value —
    // not a bare `return;`, not the unknown-return boundary.
    let arm0 = d
        .text
        .split("case 0:")
        .nth(1)
        .and_then(|t| t.split("case 1:").next())
        .unwrap_or_else(|| panic!("нет руки case 0:\n{}", d.text));
    let ret_var = arm0
        .lines()
        .find_map(|l| l.trim().strip_prefix("return ")?.strip_suffix(';'))
        .unwrap_or_else(|| panic!("рука 0 возвращает значение:\n{}", d.text));
    assert!(!ret_var.contains("__vect_unknown_return"), "C тела dest:\n{}", d.text);
    let v0_is_10 = arm0.contains("v0 = 10;");
    assert!(
        v0_is_10 && (ret_var == "v0" || arm0.contains(&format!("{ret_var} = v0;"))),
        "рука 0 — return 10 (через регистр возврата), не dest VA:\n{}",
        d.text
    );
    assert!(
        !d.text.contains(&DEST[0].to_string()),
        "C не должен печатать dest VA {}:\n{}",
        DEST[0],
        d.text
    );
    assert!(
        !d.text.contains("140000000") && !d.text.contains(&IMAGE_BASE.to_string()),
        "C не печатает dispatch ImageBase:\n{}",
        d.text
    );
}

/// Dest вне [entry, end) — missing arm, не обрыв таблицы на первом слоте.
#[test]
fn table_dest_outside_function_is_missing_arm() {
    const TABLE: u64 = ORIGIN + 0x80;
    const DEST: [u64; 4] = [ORIGIN + 0x200, ORIGIN + 0x210, ORIGIN + 0x220, ORIGIN + 0x230];
    let mut cfg = CfgBuilder::new(ORIGIN);
    let head = cfg.add_block(ORIGIN, ORIGIN + 0x10);
    let table = cfg.add_block(ORIGIN + 0x10, ORIGIN + 0x20);
    let default = cfg.add_block(ORIGIN + 0x20, ORIGIN + 0x28);

    let mut ssa = SsaFunc::new(
        RegisterLayout::new(vec![Varnode::reg(0, 8)], vec![]),
        head,
        ORIGIN,
        ORIGIN + 0x28,
    );
    let v_idx = ssa.new_value(Location::Slot(Varnode::reg(0, 8)), 8, Origin::Entry);
    let v_scale = ssa.new_value(Location::Scratch, 8, Origin::Op);
    let v_addr = ssa.new_value(Location::Scratch, 8, Origin::Op);
    let v_load = ssa.new_value(Location::Scratch, 8, Origin::Op);
    let (guard, v_z) = table_guard(&mut ssa, v_idx, 3);
    ssa.add_block(SsaBlock {
        id: head,
        start: ORIGIN,
        end: ORIGIN + 0x10,
        phis: vec![],
        ops: guard,
        succs: vec![table, default],
        preds: vec![],
        live_out_candidates: vec![],
    });
    ssa.add_block(SsaBlock {
        id: table,
        start: ORIGIN + 0x10,
        end: ORIGIN + 0x20,
        phis: vec![],
        ops: vec![
            SsaOp {
                code: OpCode::IntMult,
                output: Some(v_scale),
                inputs: smallvec![Operand::Value(v_z), Operand::Const { value: 8, size: 8 }],
                addr: ORIGIN + 0x10,
            },
            SsaOp {
                code: OpCode::IntAdd,
                output: Some(v_addr),
                inputs: smallvec![
                    Operand::Const { value: TABLE, size: 8 },
                    Operand::Value(v_scale)
                ],
                addr: ORIGIN + 0x12,
            },
            SsaOp {
                code: OpCode::Load,
                output: Some(v_load),
                inputs: smallvec![Operand::Value(v_addr)],
                addr: ORIGIN + 0x14,
            },
            SsaOp {
                code: OpCode::BranchInd,
                output: None,
                inputs: smallvec![Operand::Value(v_load)],
                addr: ORIGIN + 0x16,
            },
        ],
        succs: vec![],
        preds: vec![head],
        live_out_candidates: vec![],
    });
    ssa.add_block(SsaBlock {
        id: default,
        start: ORIGIN + 0x20,
        end: ORIGIN + 0x28,
        phis: vec![],
        ops: vec![],
        succs: vec![],
        preds: vec![head],
        live_out_candidates: vec![],
    });

    let mut high = HighFunc::empty();
    let v0 = high.intern_var(
        "v0".to_owned(),
        TypeHint::Unsigned { size: 4 },
        VarOrigin::LiveOut { slot: 0 },
    );
    let val = high.intern(ExprKind::Var(v0));
    let three = high.intern(ExprKind::Const { value: 3, size: 4 });
    let cond =
        high.intern(ExprKind::Op { code: OpCode::IntLess, args: smallvec![three, val], size: 1 });
    let dest_ids: Vec<_> =
        DEST.iter().map(|&d| high.intern(ExprKind::Const { value: d, size: 8 })).collect();
    high.entry = Some(head);
    high.blocks.push(HighBlock {
        id: head,
        start: ORIGIN,
        end: ORIGIN + 0x10,
        succs: vec![default, table],
        preds: Vec::new(),
        stmts: vec![Stmt::Branch {
            cond: Some(cond),
            taken: default,
            fall: Some(table),
            leave: None,
            addr: ORIGIN,
        }],
    });
    high.blocks.push(HighBlock {
        id: table,
        start: ORIGIN + 0x10,
        end: ORIGIN + 0x20,
        succs: Vec::new(),
        preds: vec![head],
        stmts: vec![Stmt::JumpInd { target: dest_ids[0], addr: ORIGIN + 0x16 }],
    });
    high.blocks.push(HighBlock {
        id: default,
        start: ORIGIN + 0x20,
        end: ORIGIN + 0x28,
        succs: Vec::new(),
        preds: vec![head],
        stmts: vec![Stmt::Return { val: None, addr: ORIGIN + 0x20 }],
    });

    let mut table_bytes = Vec::with_capacity(32);
    for d in DEST {
        table_bytes.extend_from_slice(&d.to_le_bytes());
    }
    let code = code_with_table(TABLE, table_bytes, &DEST);
    let p =
        build_structure(&high, Some(&ssa), Some(&code), Budget::deterministic(Profile::Default));
    assert!(p.done, "{:?}", p.diagnostics);
    stmt_coverage(&high, &p.value).unwrap();
    let Region::Switch { cases, .. } =
        p.value.regions.iter().find(|r| matches!(r, Region::Switch { .. })).expect("Switch")
    else {
        unreachable!()
    };
    assert_eq!(cases.len(), DEST.len(), "четыре слота вне функции: {cases:?}");
}

/// Sparse 1/100/1000 — `Switch`, не лестница `If`.
#[test]
fn sparse_1_100_1000_is_switch_not_if_ladder() {
    let ssa = build(64, |a| {
        let mut c1 = a.create_label();
        let mut c100 = a.create_label();
        let mut c1000 = a.create_label();
        a.cmp(eax, 1u32)?;
        a.je(c1)?;
        a.cmp(eax, 100u32)?;
        a.je(c100)?;
        a.cmp(eax, 1000u32)?;
        a.je(c1000)?;
        a.xor(eax, eax)?;
        a.ret()?;
        a.set_label(&mut c1)?;
        a.mov(eax, 1u32)?;
        a.ret()?;
        a.set_label(&mut c100)?;
        a.mov(eax, 2u32)?;
        a.ret()?;
        a.set_label(&mut c1000)?;
        a.mov(eax, 3u32)?;
        a.ret()
    });
    let (high, tree) = structure_of(&ssa);
    assert_eq!(count_kind(&tree, |r| matches!(r, Region::Goto(_))), 0, "{tree:?}");
    assert!(
        has_kind(&tree, |r| matches!(r, Region::Switch { .. })),
        "обязан быть Switch, не лестница If: {tree:?}"
    );
    agree_eax_eight(&ssa, &high, &tree);
}

/// Deopt 4: схлопывание дерева `cmp` не меняет EAX на 8 состояниях.
#[test]
fn cmp_tree_deopt_agrees_on_eight_states() {
    let ssa = build(64, |a| {
        let mut c1 = a.create_label();
        let mut c100 = a.create_label();
        let mut c1000 = a.create_label();
        a.cmp(eax, 1u32)?;
        a.je(c1)?;
        a.cmp(eax, 100u32)?;
        a.je(c100)?;
        a.cmp(eax, 1000u32)?;
        a.je(c1000)?;
        a.xor(eax, eax)?;
        a.ret()?;
        a.set_label(&mut c1)?;
        a.mov(eax, 1u32)?;
        a.ret()?;
        a.set_label(&mut c100)?;
        a.mov(eax, 2u32)?;
        a.ret()?;
        a.set_label(&mut c1000)?;
        a.mov(eax, 3u32)?;
        a.ret()
    });
    let high = from_ssa(&ssa);
    let after = deopt_cmp_tree(&high);
    agree_high_eight(&high, &after, ssa.entry_addr, ssa.end);
}

/// Deopt 2: два одинаковых `Return` не схлопываются в `Goto` на общий хвост.
#[test]
fn tail_merge_does_not_join_two_returns_into_goto() {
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
    let after = deopt_tail_merge(&high);
    agree_high_eight(&high, &after, ssa.entry_addr, ssa.end);
    let p = build_structure(&after, None, None, Budget::deterministic(Profile::Default));
    assert_eq!(count_kind(&p.value, |r| matches!(r, Region::Goto(_))), 0, "{:?}", p.value);
}

fn from_ssa_bits(ssa: &SsaFunc, bits: u32) -> HighFunc {
    let abi = Abi::for_bits(bits);
    let p = build_high(ssa, &Frame::empty(), &abi, &Signature::bottom(&abi), &[], budget());
    assert!(p.done, "{:?}", p.diagnostics);
    p.value
}

/// x86 `sub`/`je` через `Piece`/`SubPiece` слота EAX — всё равно `Switch`.
#[test]
fn x86_sub_je_piece_chain_is_switch() {
    let ssa = build(32, |a| {
        let mut c1 = a.create_label();
        let mut c100 = a.create_label();
        let mut c1000 = a.create_label();
        a.cmp(eax, 1u32)?;
        a.je(c1)?;
        a.sub(eax, 1u32)?;
        a.cmp(eax, 99u32)?;
        a.je(c100)?;
        a.sub(eax, 99u32)?;
        a.cmp(eax, 900u32)?;
        a.je(c1000)?;
        a.xor(eax, eax)?;
        a.ret()?;
        a.set_label(&mut c1)?;
        a.mov(eax, 1u32)?;
        a.ret()?;
        a.set_label(&mut c100)?;
        a.mov(eax, 2u32)?;
        a.ret()?;
        a.set_label(&mut c1000)?;
        a.mov(eax, 3u32)?;
        a.ret()
    });
    let high = from_ssa_bits(&ssa, 32);
    let p = build_structure(&high, Some(&ssa), None, Budget::deterministic(Profile::Default));
    assert!(p.done, "{:?}", p.diagnostics);
    stmt_coverage(&high, &p.value).unwrap();
    assert_eq!(count_kind(&p.value, |r| matches!(r, Region::Goto(_))), 0, "{:?}", p.value);
    assert!(
        has_kind(&p.value, |r| matches!(r, Region::Switch { .. })),
        "x86 sub/je: Switch, не лестница If: {:?}",
        p.value
    );
    for (i, st) in states().iter().take(STATES).enumerate() {
        let mut m_high = seed_machine(st, 32, None);
        let mut m_tree = seed_machine(st, 32, None);
        let high_stop = eval_high(&mut m_high, &high, ssa.entry_addr, ssa.end)
            .unwrap_or_else(|e| panic!("#{i}: High: {e}"));
        let tree_stop = eval_structure(&mut m_tree, &p.value, &high, ssa.entry_addr, ssa.end)
            .unwrap_or_else(|e| panic!("#{i}: дерево: {e}"));
        assert_eq!(high_stop, tree_stop, "#{i}: Stop");
        assert_eq!(m_high.read(&EAX).expect("eax"), m_tree.read(&EAX).expect("eax"), "#{i}: EAX");
    }
}

/// Switch default = latch do-while, join родителя тоже latch: default не
/// инлайнит Leaf защёлки (иначе i++ дважды, High на `ja`/`jmp` — один раз).
#[test]
fn switch_default_that_is_loop_latch_is_not_replayed() {
    let ssa = build(64, |a| {
        let mut header = a.create_label();
        let mut c0 = a.create_label();
        let mut c1 = a.create_label();
        let mut latch = a.create_label();
        a.xor(ecx, ecx)?;
        a.set_label(&mut header)?;
        a.test(esi, esi)?;
        a.jz(latch)?;
        a.cmp(eax, 0u32)?;
        a.je(c0)?;
        a.cmp(eax, 1u32)?;
        a.je(c1)?;
        a.jmp(latch)?;
        a.set_label(&mut c0)?;
        a.mov(edx, 10u32)?;
        a.jmp(latch)?;
        a.set_label(&mut c1)?;
        a.mov(edx, 21u32)?;
        a.jmp(latch)?;
        a.set_label(&mut latch)?;
        a.inc(ecx)?;
        a.cmp(ecx, 3u32)?;
        a.jl(header)?;
        a.mov(eax, ecx)?;
        a.ret()
    });
    let (high, tree) = structure_of(&ssa);
    assert_eq!(count_kind(&tree, |r| matches!(r, Region::Goto(_))), 0, "{tree:?}");
    assert!(has_kind(&tree, |r| matches!(r, Region::Switch { .. })), "Switch: {tree:?}");
    agree_eax_eight(&ssa, &high, &tree);
}

/// Повёрнутый while: `if (exit) skip; do { body } while (cond)` — `While`.
#[test]
fn inverted_do_while_with_guard_is_while() {
    let ssa = build(64, |a| {
        let mut body = a.create_label();
        let mut done = a.create_label();
        a.xor(eax, eax)?;
        a.cmp(ecx, 4u32)?;
        a.jae(done)?;
        a.set_label(&mut body)?;
        a.add(eax, 1u32)?;
        a.inc(ecx)?;
        a.cmp(ecx, 4u32)?;
        a.jb(body)?;
        a.set_label(&mut done)?;
        a.ret()
    });
    let (high, tree) = structure_of(&ssa);
    assert_eq!(count_kind(&tree, |r| matches!(r, Region::Goto(_))), 0, "{tree:?}");
    assert!(has_kind(&tree, |r| matches!(r, Region::While { .. })), "повёрнутый while: {tree:?}");
    agree_eax_eight(&ssa, &high, &tree);
}

/// `goto` из внутреннего цикла на выход обоих — `Goto`, не `Break` внутреннего.
#[test]
fn goto_out_of_nested_loops_is_goto_not_inner_break() {
    let ssa = build(64, |a| {
        let mut outer = a.create_label();
        let mut inner = a.create_label();
        let mut next = a.create_label();
        let mut done = a.create_label();
        a.xor(eax, eax)?;
        a.xor(ecx, ecx)?;
        a.set_label(&mut outer)?;
        a.cmp(ecx, 2u32)?;
        a.jae(done)?;
        a.xor(edx, edx)?;
        a.set_label(&mut inner)?;
        a.cmp(edx, 2u32)?;
        a.jae(next)?;
        a.cmp(eax, 99u32)?;
        a.je(done)?;
        a.inc(edx)?;
        a.jmp(inner)?;
        a.set_label(&mut next)?;
        a.inc(ecx)?;
        a.jmp(outer)?;
        a.set_label(&mut done)?;
        a.ret()
    });
    let (high, tree) = structure_of(&ssa);
    assert!(count_kind(&tree, |r| matches!(r, Region::Goto(_))) <= 1, "goto out: {tree:?}");
    agree_eax_eight(&ssa, &high, &tree);
}

/// Образ функции: код с `ORIGIN` по последнюю цель таблицы (исполняемый, в
/// нём и таблица, как у MSVC x86 в `.text`) — цели `switch` исполняемы
/// (DEC-17 обрывает таблицу на первой неисполняемой).
fn code_with_table(table: u64, table_bytes: Vec<u8>, dest: &[u64]) -> Slice {
    let end =
        dest.iter().copied().max().unwrap_or(table).max(table + table_bytes.len() as u64) + 0x10;
    let mut bytes = vec![0xCC; (end - ORIGIN) as usize];
    let off = (table - ORIGIN) as usize;
    bytes[off..off + table_bytes.len()].copy_from_slice(&table_bytes);
    Slice { base: ORIGIN, bytes }
}

/// Охрана таблицы в SSA, как её даёт `cmp eax, bound; ja default` на x64:
/// `lo = SubPiece(idx, 0):4`, `IntLess(bound, lo)`, `CBranch` в `default`
/// (`ORIGIN + 0x20`); индекс слота — `ZExt(lo)` (запись в `eax` обнуляет
/// старшую половину). Без неё таблица не связана со сравнением (RV-H,
/// находка 30), и построитель её не читает.
fn table_guard(ssa: &mut SsaFunc, idx: ValueId, bound: u64) -> (Vec<SsaOp>, ValueId) {
    let lo = ssa.new_value(Location::Scratch, 4, Origin::Op);
    let cmp = ssa.new_value(Location::Scratch, 1, Origin::Op);
    let z = ssa.new_value(Location::Scratch, 8, Origin::Op);
    let ops = vec![
        SsaOp {
            code: OpCode::SubPiece,
            output: Some(lo),
            inputs: smallvec![Operand::Value(idx), Operand::Const { value: 0, size: 1 }],
            addr: ORIGIN,
        },
        SsaOp {
            code: OpCode::IntLess,
            output: Some(cmp),
            inputs: smallvec![Operand::Const { value: bound, size: 4 }, Operand::Value(lo)],
            addr: ORIGIN + 2,
        },
        SsaOp {
            code: OpCode::IntZExt,
            output: Some(z),
            inputs: smallvec![Operand::Value(lo)],
            addr: ORIGIN + 4,
        },
        SsaOp {
            code: OpCode::CBranch,
            output: None,
            inputs: smallvec![
                Operand::Const { value: ORIGIN + 0x20, size: 8 },
                Operand::Value(cmp)
            ],
            addr: ORIGIN + 6,
        },
    ];
    (ops, z)
}
