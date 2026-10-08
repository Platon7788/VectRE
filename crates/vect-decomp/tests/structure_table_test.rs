//! Таблицы переходов в золотом виде регионов (B3): missing arm, тело
//! dest в High, цели вне функции. Перенесено без изменений из
//! `structure_gold_test.rs` (INT-1: храповик размера файлов).

mod common;
use common::{ORIGIN, Slice};
use smallvec::smallvec;
use vect_analysis::oracle2::seed_machine;
use vect_decomp::high::{ExprKind, HighBlock, HighFunc, Stmt, TypeHint, VarOrigin};
use vect_decomp::{
    Abi, Budget, Profile, Region, RegionId, Signature, Structured, SwitchArm, build_structure,
    emit_c, eval_structure, stmt_coverage,
};
use vect_ir::{
    CfgBuilder, Location, OpCode, Operand, Origin, RegisterLayout, SsaBlock, SsaFunc, SsaOp,
    ValueId, Varnode,
};
use vect_vir_interp::Stop;
use vect_vir_interp::states::states;

fn skip_seq(st: &Structured, id: RegionId) -> &Region {
    match st.region(id) {
        Region::Seq(xs) if xs.len() == 1 => skip_seq(st, xs[0]),
        r => r,
    }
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
