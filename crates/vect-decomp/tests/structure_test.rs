//! `structure` (B3): типы дерева регионов, пустое дерево и наивный `build_structure`.

mod common;
use common::{ORIGIN, budget, build};
use iced_x86::code_asm::*;
use vect_analysis::oracle2::seed_machine;
use vect_decomp::high::{ExprKind, HighBlock, HighFunc, Stmt, TypeHint, VarOrigin, build_high};
use vect_decomp::{
    Abi, Budget, DiagnosticKind, Frame, Profile, Region, Signature, Structured, SwitchArm,
    build_structure, eval_high, eval_structure, stmt_coverage,
};
use vect_ir::{CfgBuilder, SsaFunc, Varnode};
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

/// `leave: Some(addr)` — переход `JumpInd` на адрес, не `Return` (ни
/// молчаливый, ни `return <адрес>;` в C); Stop как у High.
#[test]
fn leave_is_not_a_silent_return() {
    const LEAVE: u64 = ORIGIN + 0x100;
    const EXIT: u64 = ORIGIN + 0x200;
    let mut high = HighFunc::empty();
    let dest = high.intern(ExprKind::Const { value: LEAVE, size: 8 });
    let mut cfg = CfgBuilder::new(ORIGIN);
    let id = cfg.add_block(ORIGIN, ORIGIN + 4);
    high.entry = Some(id);
    high.blocks.push(HighBlock {
        id,
        start: ORIGIN,
        end: ORIGIN + 4,
        succs: Vec::new(),
        preds: Vec::new(),
        stmts: vec![Stmt::Branch {
            cond: None,
            taken: id,
            fall: None,
            leave: Some(LEAVE),
            addr: ORIGIN,
        }],
    });
    let p = build_structure(&high, None, None, Budget::deterministic(Profile::Default));
    assert!(
        !has_kind(&p.value, |r| matches!(r, Region::Return { val: None })),
        "leave не молчаливый Return {{ None }}: {:?}",
        p.value
    );
    assert!(
        has_kind(&p.value, |r| matches!(r, Region::JumpInd { target } if *target == dest)),
        "leave с Const адреса — JumpInd: {:?}",
        p.value
    );
    assert!(!has_kind(&p.value, |r| matches!(r, Region::Return { .. })), "{:?}", p.value);
    let abi = Abi::for_bits(64);
    let c = vect_decomp::emit_c(&high, &p.value, &Signature::bottom(&abi), ORIGIN, 64, None);
    let transfer = format!("__vect_transfer_{ORIGIN:x}");
    assert!(c.text.contains(&format!("_Noreturn void {transfer}(uintptr_t);")), "{}", c.text);
    assert!(c.text.contains(&format!("{transfer}((uintptr_t)(0x{LEAVE:X}));")), "{}", c.text);
    assert!(!c.text.contains("goto *(") && !c.text.contains("    return"), "{}", c.text);
    assert!(
        c.diagnostics.iter().any(|d| d.kind == DiagnosticKind::IndirectUnresolved),
        "{:?}",
        c.diagnostics
    );

    let st = &states()[0];
    let mut m_high = seed_machine(st, 64, None);
    let mut m_tree = seed_machine(st, 64, None);
    let high_stop = eval_high(&mut m_high, &high, ORIGIN, EXIT).expect("High leave");
    let tree_stop =
        eval_structure(&mut m_tree, &p.value, &high, ORIGIN, EXIT).expect("дерево leave");
    assert_eq!(high_stop, tree_stop, "Stop leave");
    assert_eq!(high_stop, Stop::Left(LEAVE));
}

/// Return вне цикла (jump-table) — не enclosing `Goto` (тот даёт Exit vs High Left).
#[test]
fn return_from_loop_body_is_not_enclosing_goto() {
    let mut high = HighFunc::empty();
    let pred = high.intern_var(
        "v0".to_owned(),
        TypeHint::Unsigned { size: 4 },
        VarOrigin::LiveOut { slot: 0 },
    );
    let cond = high.intern(ExprKind::Var(pred));
    let dest = high.intern(ExprKind::Const { value: 0x20, size: 8 });
    let mut cfg = CfgBuilder::new(ORIGIN);
    let header = cfg.add_block(ORIGIN, ORIGIN + 4);
    let body = cfg.add_block(ORIGIN + 4, ORIGIN + 8);
    let ret = cfg.add_block(ORIGIN + 8, ORIGIN + 12);
    let after = cfg.add_block(ORIGIN + 12, ORIGIN + 16);
    high.entry = Some(header);
    high.blocks.push(HighBlock {
        id: header,
        start: ORIGIN,
        end: ORIGIN + 4,
        succs: vec![body, after],
        preds: vec![body],
        stmts: vec![Stmt::Branch {
            cond: Some(cond),
            taken: body,
            fall: Some(after),
            leave: None,
            addr: ORIGIN,
        }],
    });
    high.blocks.push(HighBlock {
        id: body,
        start: ORIGIN + 4,
        end: ORIGIN + 8,
        succs: vec![ret, header],
        preds: vec![header],
        stmts: vec![Stmt::Branch {
            cond: Some(cond),
            taken: ret,
            fall: Some(header),
            leave: None,
            addr: ORIGIN + 4,
        }],
    });
    high.blocks.push(HighBlock {
        id: ret,
        start: ORIGIN + 8,
        end: ORIGIN + 12,
        succs: Vec::new(),
        preds: vec![body],
        stmts: vec![Stmt::Return { val: Some(dest), addr: ORIGIN + 8 }],
    });
    high.blocks.push(HighBlock {
        id: after,
        start: ORIGIN + 12,
        end: ORIGIN + 16,
        succs: Vec::new(),
        preds: vec![header],
        stmts: vec![Stmt::Return { val: None, addr: ORIGIN + 12 }],
    });
    let p = build_structure(&high, None, None, Budget::deterministic(Profile::Default));
    stmt_coverage(&high, &p.value).unwrap();
    assert!(
        has_kind(&p.value, |r| matches!(r, Region::Return { val: Some(v) } if *v == dest)),
        "Return dest в дереве, не Goto: {:?}",
        p.value
    );
    let st = &states()[0];
    let mut m_high = seed_machine(st, 64, None);
    let mut m_tree = seed_machine(st, 64, None);
    let high_stop = eval_high(&mut m_high, &high, ORIGIN, ORIGIN + 0x20).expect("High");
    let tree_stop =
        eval_structure(&mut m_tree, &p.value, &high, ORIGIN, ORIGIN + 0x20).expect("tree");
    assert_eq!(high_stop, tree_stop, "Stop");
}

/// 33 блока при Default (32 итерации) не должны стать Opaque из-за tick на блок.
#[test]
fn thirty_three_fallthrough_blocks_complete_on_default_budget() {
    const N: usize = 33;
    let mut high = HighFunc::empty();
    let mut cfg = CfgBuilder::new(ORIGIN);
    let ids: Vec<_> = (0..N)
        .map(|i| {
            let start = ORIGIN + (i as u64) * 4;
            cfg.add_block(start, start + 4)
        })
        .collect();
    high.entry = Some(ids[0]);
    for i in 0..N {
        let start = ORIGIN + (i as u64) * 4;
        let last = i + 1 == N;
        high.blocks.push(HighBlock {
            id: ids[i],
            start,
            end: start + 4,
            succs: if last { Vec::new() } else { vec![ids[i + 1]] },
            preds: if i == 0 { Vec::new() } else { vec![ids[i - 1]] },
            stmts: if last { vec![Stmt::Return { val: None, addr: start }] } else { Vec::new() },
        });
    }
    let p = build_structure(&high, None, None, Budget::deterministic(Profile::Default));
    assert!(p.done, "{:?}", p.diagnostics);
    assert!(
        !has_kind(&p.value, |r| matches!(
            r,
            Region::Opaque { reason: DiagnosticKind::BudgetExhausted, .. }
        )),
        "tick не должен исчерпаться на 32 блоках: {:?}",
        p.value
    );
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

/// RV-F3 (lua_tolstring x64-Od): рука `switch` из нескольких блоков (`if`
/// внутри) падает последним блоком в тело следующей руки. Проверка «падает
/// ли рука» смотрела только на голову руки (у неё два преемника) и ставила
/// `break` — дерево и C уходили за `switch` мимо тела `case 4`.
#[test]
fn a_multi_block_switch_arm_falls_into_the_next_arm_not_out_of_the_switch() {
    let ssa = build(64, |a| {
        let mut c3 = a.create_label();
        let mut c4 = a.create_label();
        let mut skip = a.create_label();
        let mut end = a.create_label();
        a.mov(edx, 0x10u32)?;
        a.and(ecx, 1u32)?;
        a.add(ecx, 3u32)?;
        a.cmp(ecx, 4u32)?;
        a.je(c4)?;
        a.cmp(ecx, 3u32)?;
        a.je(c3)?;
        a.mov(edx, 7u32)?;
        a.jmp(end)?;
        a.set_label(&mut c3)?;
        a.test(r8d, r8d)?;
        a.jz(skip)?;
        a.add(edx, 1u32)?;
        a.set_label(&mut skip)?;
        a.add(edx, 2u32)?;
        a.set_label(&mut c4)?;
        a.add(edx, 0x100u32)?;
        a.set_label(&mut end)?;
        a.mov(eax, edx)?;
        a.ret()
    });
    let high = from_ssa(&ssa);
    let p = build_structure(&high, None, None, budget());
    stmt_coverage(&high, &p.value).unwrap();
    assert!(has_kind(&p.value, |r| matches!(r, Region::Switch { .. })), "{:?}", p.value);
    // Оба значения селектора (3 и 4) встречаются на восьми состояниях.
    let sels: std::collections::BTreeSet<u64> =
        states().iter().take(STATES).map(|st| (st.gp[1] & 1) + 3).collect();
    assert_eq!(sels.len(), 2, "{sels:?}");
    agree_eax_eight(&ssa, &high, &p.value);
}

/// RV-F3: значения рук цепочки сравнений считаются от базы селектора
/// (`raw = база − сдвиг`), а `switch` сравнивает первое сравниваемое
/// выражение. При `add ecx, 3; cmp ecx, 4` руки были `case 1`/`case 0`
/// при `val = ecx + 3` — дерево на любом селекторе уходило в `default`.
#[test]
fn a_compare_chain_on_an_offset_selector_dispatches_by_the_selector_value() {
    let ssa = build(64, |a| {
        let mut c3 = a.create_label();
        let mut c4 = a.create_label();
        let mut end = a.create_label();
        a.and(ecx, 1u32)?;
        a.add(ecx, 3u32)?;
        a.cmp(ecx, 4u32)?;
        a.je(c4)?;
        a.cmp(ecx, 3u32)?;
        a.je(c3)?;
        a.mov(eax, 7u32)?;
        a.jmp(end)?;
        a.set_label(&mut c3)?;
        a.mov(eax, 0x30u32)?;
        a.jmp(end)?;
        a.set_label(&mut c4)?;
        a.mov(eax, 0x40u32)?;
        a.set_label(&mut end)?;
        a.ret()
    });
    let high = from_ssa(&ssa);
    let p = build_structure(&high, None, None, budget());
    stmt_coverage(&high, &p.value).unwrap();
    assert!(has_kind(&p.value, |r| matches!(r, Region::Switch { .. })), "{:?}", p.value);
    agree_eax_eight(&ssa, &high, &p.value);
}

/// RV-F3 (luaV_lessthan x64-O2): путь внутри руки `switch` уходит в тело
/// `default` (`lessthanothers`), остальные пути руки кончаются `return`.
/// Выход руки по листьям — одно тело `default`, а `return` выхода не даёт;
/// прежде такой путь печатался пустым `then:` + `break` и падал за `switch`
/// (дерево — `Exit`, High — `ret`).
#[test]
fn a_switch_arm_path_into_the_default_body_runs_the_default() {
    let ssa = build(64, |a| {
        let mut c3 = a.create_label();
        let mut c4 = a.create_label();
        let mut dflt = a.create_label();
        let mut dsmall = a.create_label();
        a.and(ecx, 1u32)?;
        a.add(ecx, 3u32)?;
        a.cmp(ecx, 3u32)?;
        a.je(c3)?;
        a.cmp(ecx, 4u32)?;
        a.je(c4)?;
        a.set_label(&mut dflt)?;
        a.mov(eax, 7u32)?;
        a.test(r9b, 1u32)?;
        a.jz(dsmall)?;
        a.add(eax, 0x100u32)?;
        a.set_label(&mut dsmall)?;
        a.add(eax, 1u32)?;
        a.ret()?;
        a.set_label(&mut c3)?;
        a.test(dl, 1u32)?;
        a.jz(dflt)?;
        a.mov(eax, 0x30u32)?;
        a.ret()?;
        a.set_label(&mut c4)?;
        a.test(r8b, 1u32)?;
        a.jz(dflt)?;
        a.mov(eax, 0x40u32)?;
        a.ret()
    });
    let high = from_ssa(&ssa);
    let p = build_structure(&high, None, None, budget());
    stmt_coverage(&high, &p.value).unwrap();
    assert!(has_kind(&p.value, |r| matches!(r, Region::Switch { .. })), "{:?}", p.value);
    // Хотя бы одно состояние идёт из руки в `default`.
    let into_default = states().iter().take(STATES).any(|st| {
        let sel = (st.gp[1] & 1) + 3;
        (sel == 3 && st.gp[2] & 1 == 0) || (sel == 4 && st.gp[8] & 1 == 0)
    });
    assert!(into_default, "ни одно из восьми состояний не проходит путь руки в default");
    agree_eax_eight(&ssa, &high, &p.value);
}

/// RV-F3 (lua loadFunction x64-O2): `je` за пределы функции без `Const`
/// адреса в High — `Opaque` из самого блока (`leave_region`). Дерево уже
/// исполнило лист этого блока; непрозрачный регион входил в блок заново:
/// φ `eax` перечитывалась из регистра, который блок успел переписать, и
/// `edx = φ` (там: запись `[a1 + 12]`) получал не то значение.
#[test]
fn an_unresolved_leave_does_not_run_its_block_twice() {
    const FAR: u64 = ORIGIN + 0x10_0000;
    const EDX: Varnode = Varnode { space: vect_ir::Space::Register, offset: 16, size: 4 };
    let ssa = build(64, |a| {
        let mut p2 = a.create_label();
        let mut b = a.create_label();
        a.test(cl, 1u32)?;
        a.jz(p2)?;
        a.mov(eax, 3u32)?;
        a.jmp(b)?;
        a.set_label(&mut p2)?;
        a.mov(eax, 4u32)?;
        a.set_label(&mut b)?;
        a.mov(edx, eax)?;
        a.mov(eax, 9u32)?;
        a.test(r8b, 1u32)?;
        a.je(FAR)?;
        a.mov(eax, 7u32)?;
        a.ret()
    });
    let high = from_ssa(&ssa);
    let p = build_structure(&high, None, None, budget());
    assert!(
        has_kind(&p.value, |r| matches!(
            r,
            Region::Opaque { reason: DiagnosticKind::IndirectUnresolved, .. }
        )),
        "{:?}",
        p.value
    );
    let mut stops = Vec::new();
    for (i, st) in states().iter().take(STATES).enumerate() {
        let (h, t, m_high, m_tree) = run_pair(&ssa, &high, &p.value, st);
        assert_eq!(h, t, "состояние #{i}: Stop");
        assert_eq!(m_high.read(&EDX).unwrap(), m_tree.read(&EDX).unwrap(), "состояние #{i}: EDX");
        stops.push(t.unwrap());
    }
    assert!(stops.contains(&Stop::Left(FAR)), "ни одно состояние не ушло по `je`: {stops:?}");
}

// ── RV-H H1b: точный селектор `switch` из цепочки сравнений ─────────────────

/// Состояние `states()[0]` с `rcx = x` (и `rdx = r8 = DATA`, первые четыре
/// байта страницы — `mem`).
fn seeded(x: u64, mem: u32) -> vect_vir_interp::states::State {
    let mut st = states()[0].clone();
    st.gp[1] = x;
    st.gp[2] = vect_vir_interp::states::DATA;
    st.gp[8] = vect_vir_interp::states::DATA;
    st.page[..4].copy_from_slice(&mem.to_le_bytes());
    st
}

/// SSA, High и дерево на каждом из `seeds`: один исход и один EAX.
fn agree_on(ssa: &SsaFunc, high: &HighFunc, tree: &Structured, seeds: &[(u64, u32)]) {
    for &(x, mem) in seeds {
        let st = seeded(x, mem);
        let mut m_ssa = seed_machine(&st, 64, None);
        let ssa_stop = m_ssa.run_ssa(ssa, ssa.entry_addr, ssa.end, vect_analysis::oracle2::FUEL);
        let (high_stop, tree_stop, m_high, m_tree) = run_pair(ssa, high, tree, &st);
        let ssa_eax = m_ssa.read(&EAX).expect("eax ssa");
        let high_eax = m_high.read(&EAX).expect("eax high");
        let tree_eax = m_tree.read(&EAX).expect("eax tree");
        assert_eq!(ssa_stop, high_stop, "x={x:#x} mem={mem:#x}: исход SSA и High");
        assert_eq!(ssa_eax, high_eax, "x={x:#x} mem={mem:#x}: EAX SSA и High");
        assert_eq!(high_stop, tree_stop, "x={x:#x} mem={mem:#x}: исход High и дерева\n{tree:#?}");
        assert_eq!(
            high_eax, tree_eax,
            "x={x:#x} mem={mem:#x}: EAX High {high_eax:#x} дерево {tree_eax:#x}\n{tree:#?}"
        );
    }
}

/// Ключи `case` каждого `switch` дерева.
fn switch_keys(st: &Structured) -> Vec<Vec<i64>> {
    st.regions
        .iter()
        .filter_map(|r| match r {
            Region::Switch { cases, .. } => Some(
                cases
                    .iter()
                    .flat_map(|(arm, _)| match arm {
                        SwitchArm::Dense(v) => vec![*v],
                        SwitchArm::Range { lo, hi } => (*lo..=*hi).collect(),
                        SwitchArm::Cluster(xs) => xs.clone(),
                    })
                    .collect(),
            ),
            _ => None,
        })
        .collect()
}

fn structured(ssa: &SsaFunc) -> (HighFunc, Structured) {
    let high = from_ssa(ssa);
    let p = build_structure(&high, None, None, budget());
    stmt_coverage(&high, &p.value).unwrap();
    (high, p.value)
}

/// Находка 25: `x == 257` и `(u8)x == 1` — разные значения. Прежде база
/// после снятия `SubPiece` была одна, и цепочка сливалась в `switch (x)`
/// с `case 257`/`case 1`: `x = 0x201` уходил в `default`, а не во вторую
/// руку (`(u8)0x201 == 1`).
#[test]
fn a_full_width_compare_and_a_low_byte_compare_are_not_one_switch() {
    let ssa = build(64, |a| {
        let mut ca = a.create_label();
        let mut cb = a.create_label();
        a.cmp(ecx, 257u32)?;
        a.je(ca)?;
        a.cmp(cl, 1u32)?;
        a.je(cb)?;
        a.mov(eax, 7u32)?;
        a.ret()?;
        a.set_label(&mut ca)?;
        a.mov(eax, 0x10u32)?;
        a.ret()?;
        a.set_label(&mut cb)?;
        a.mov(eax, 0x20u32)?;
        a.ret()
    });
    let (high, tree) = structured(&ssa);
    let seeds: Vec<(u64, u32)> =
        [0x101u64, 0x201, 1, 0, 0x301, 0x100].iter().map(|&x| (x, 0)).collect();
    agree_on(&ssa, &high, &tree, &seeds);
}

/// Находка 25: два чтения одного адреса с записью между ними (через другой
/// указатель — псевдоним не доказан) — разные значения. Прежде `Load` с
/// равным адресом сливались: `switch (*p)` с `case 2`, хотя второе чтение
/// видит уже записанное 7.
#[test]
fn two_loads_of_one_address_with_a_store_between_are_not_one_switch() {
    let ssa = build(64, |a| {
        let mut ca = a.create_label();
        let mut cb = a.create_label();
        a.mov(eax, dword_ptr(rdx))?;
        a.cmp(eax, 1u32)?;
        a.je(ca)?;
        a.mov(dword_ptr(r8), 7u32)?;
        a.mov(eax, dword_ptr(rdx))?;
        a.cmp(eax, 2u32)?;
        a.je(cb)?;
        a.mov(eax, 9u32)?;
        a.ret()?;
        a.set_label(&mut ca)?;
        a.mov(eax, 0x10u32)?;
        a.ret()?;
        a.set_label(&mut cb)?;
        a.mov(eax, 0x20u32)?;
        a.ret()
    });
    let (high, tree) = structured(&ssa);
    let seeds: Vec<(u64, u32)> = [1u32, 2, 7, 0].iter().map(|&m| (0, m)).collect();
    agree_on(&ssa, &high, &tree, &seeds);
}

/// Охрана диапазона отсекает невозможные сравнения: после `x >u 5 → D`
/// сравнение `x == 7` не выполняется никогда. Прежде оно становилось
/// `case 7` при `default` = D, и `x = 7` шёл в руку, а не в D.
#[test]
fn a_range_guard_prunes_a_compare_it_makes_impossible() {
    let ssa = build(64, |a| {
        let mut d = a.create_label();
        let mut ca = a.create_label();
        let mut cb = a.create_label();
        a.cmp(ecx, 5u32)?;
        a.ja(d)?;
        a.cmp(ecx, 7u32)?;
        a.je(ca)?;
        a.cmp(ecx, 2u32)?;
        a.je(cb)?;
        a.cmp(ecx, 3u32)?;
        a.je(cb)?;
        a.set_label(&mut d)?;
        a.mov(eax, 1u32)?;
        a.ret()?;
        a.set_label(&mut ca)?;
        a.mov(eax, 2u32)?;
        a.ret()?;
        a.set_label(&mut cb)?;
        a.mov(eax, 3u32)?;
        a.ret()
    });
    let (high, tree) = structured(&ssa);
    let keys = switch_keys(&tree);
    assert!(keys.iter().all(|ks| !ks.contains(&7)), "case 7 невозможен: {keys:?}\n{tree:#?}");
    let seeds: Vec<(u64, u32)> = [7u64, 2, 3, 5, 6, 0x107, 0].iter().map(|&x| (x, 0)).collect();
    agree_on(&ssa, &high, &tree, &seeds);
}

/// Две охраны с разными `default` не сливаются в одну: `x >u 10 → D1`,
/// `x <u 3 → D2`, затем `case 5`/`case 6`, иначе D3. Прежде вторая охрана
/// переписывала `default`, а в итоге им становился D3: `x = 11` и `x = 1`
/// уходили в D3.
#[test]
fn two_range_guards_with_different_defaults_keep_both_defaults() {
    let ssa = build(64, |a| {
        let mut d1 = a.create_label();
        let mut d2 = a.create_label();
        let mut ca = a.create_label();
        let mut cb = a.create_label();
        a.cmp(ecx, 10u32)?;
        a.ja(d1)?;
        a.cmp(ecx, 3u32)?;
        a.jb(d2)?;
        a.cmp(ecx, 5u32)?;
        a.je(ca)?;
        a.cmp(ecx, 6u32)?;
        a.je(cb)?;
        a.mov(eax, 0x33u32)?;
        a.ret()?;
        a.set_label(&mut d1)?;
        a.mov(eax, 0x11u32)?;
        a.ret()?;
        a.set_label(&mut d2)?;
        a.mov(eax, 0x22u32)?;
        a.ret()?;
        a.set_label(&mut ca)?;
        a.mov(eax, 0x55u32)?;
        a.ret()?;
        a.set_label(&mut cb)?;
        a.mov(eax, 0x66u32)?;
        a.ret()
    });
    let (high, tree) = structured(&ssa);
    let seeds: Vec<(u64, u32)> = [11u64, 1, 5, 6, 7, 3, 0x105].iter().map(|&x| (x, 0)).collect();
    agree_on(&ssa, &high, &tree, &seeds);
}

/// Охрана с `default` D1, а цепочка кончается другим блоком: `switch` с
/// одним `default` это не выразит — охрана остаётся `if`, `switch` — по
/// цепочке за ней.
#[test]
fn a_guard_whose_default_differs_from_the_chain_end_stays_an_if() {
    let ssa = build(64, |a| {
        let mut d1 = a.create_label();
        let mut ca = a.create_label();
        let mut cb = a.create_label();
        a.cmp(ecx, 10u32)?;
        a.ja(d1)?;
        a.cmp(ecx, 5u32)?;
        a.je(ca)?;
        a.cmp(ecx, 6u32)?;
        a.je(cb)?;
        a.mov(eax, 0x33u32)?;
        a.ret()?;
        a.set_label(&mut d1)?;
        a.mov(eax, 0x11u32)?;
        a.ret()?;
        a.set_label(&mut ca)?;
        a.mov(eax, 0x55u32)?;
        a.ret()?;
        a.set_label(&mut cb)?;
        a.mov(eax, 0x66u32)?;
        a.ret()
    });
    let (high, tree) = structured(&ssa);
    assert_eq!(switch_keys(&tree), vec![vec![5, 6]], "{tree:#?}");
    let seeds: Vec<(u64, u32)> = [11u64, 5, 6, 7, 0x105].iter().map(|&x| (x, 0)).collect();
    agree_on(&ssa, &high, &tree, &seeds);
}

/// Значение, сравненное дважды: второе сравнение недостижимо, его рука не
/// становится вторым `case 5` (C не компилирует повтор метки).
#[test]
fn a_value_compared_twice_is_one_case() {
    let ssa = build(64, |a| {
        let mut ca = a.create_label();
        let mut cb = a.create_label();
        let mut cc = a.create_label();
        a.cmp(ecx, 5u32)?;
        a.je(ca)?;
        a.cmp(ecx, 5u32)?;
        a.je(cb)?;
        a.cmp(ecx, 6u32)?;
        a.je(cc)?;
        a.mov(eax, 0x33u32)?;
        a.ret()?;
        a.set_label(&mut ca)?;
        a.mov(eax, 0x55u32)?;
        a.ret()?;
        a.set_label(&mut cb)?;
        a.mov(eax, 0x5bu32)?;
        a.ret()?;
        a.set_label(&mut cc)?;
        a.mov(eax, 0x66u32)?;
        a.ret()
    });
    let (high, tree) = structured(&ssa);
    let keys = switch_keys(&tree);
    assert!(!keys.is_empty(), "{tree:#?}");
    for ks in keys {
        let mut u = ks.clone();
        u.sort_unstable();
        u.dedup();
        assert_eq!(u.len(), ks.len(), "повтор ключа: {ks:?}\n{tree:#?}");
    }
    let seeds: Vec<(u64, u32)> = [5u64, 6, 7].iter().map(|&x| (x, 0)).collect();
    agree_on(&ssa, &high, &tree, &seeds);
}
