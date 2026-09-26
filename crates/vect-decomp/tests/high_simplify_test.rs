//! `simplify` (B2): семь правил egg, каждое с оракулом 2′ на 8 состояниях.
//!
//! Правило без исполняемого расхождения — декларация; `a_wrong_identity_is_caught_by_eval`
//! подменяет `x+0 → x` на `x+0 → 0` и ждёт, что eval разойдётся с SSA.

mod common;
use common::{budget, build};
use iced_x86::code_asm::*;
use vect_analysis::oracle2::{self, seed_machine};
use vect_decomp::high::{ExprKind, HighFunc, Stmt, VarId, VarOrigin, build_high};
use vect_decomp::{Abi, ExprId, Frame, Meter, Signature, eval_high, simplify};
use vect_ir::{OpCode, SsaFunc, Varnode};
use vect_vir_interp::states::states;
use vect_vir_interp::{InterpError, Machine, Stop};

const STATES: usize = 8;
const RAX: Varnode = Varnode { space: vect_ir::Space::Register, offset: 0, size: 8 };

fn from_ssa(ssa: &SsaFunc) -> HighFunc {
    let abi = Abi::for_bits(64);
    let p = build_high(ssa, &Frame::empty(), &abi, &Signature::bottom(&abi), &[], budget());
    assert!(p.done, "{:?}", p.diagnostics);
    p.value
}

fn simplify_ok(high: &mut HighFunc) {
    let mut meter = Meter::new(budget());
    simplify(high, &mut meter).expect("simplify в бюджете Default");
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

fn agree_on_eight(ssa: &SsaFunc, high: &HighFunc) {
    let mut compared = 0;
    for (i, st) in states().iter().take(STATES).enumerate() {
        let (ssa_stop, high_stop, m_ssa, m_high) = run_pair(ssa, high, st);
        assert_eq!(ssa_stop, high_stop, "состояние #{i}: Stop SSA={ssa_stop:?} High={high_stop:?}");
        let (Ok(_), Ok(_)) = (&ssa_stop, &high_stop) else { continue };
        compared += 1;
        let ssa_rax = m_ssa.read(&RAX).expect("rax ssa");
        let high_rax = m_high.read(&RAX).expect("rax high");
        assert_eq!(ssa_rax, high_rax, "состояние #{i}: RAX SSA {ssa_rax:#x} High {high_rax:#x}");
    }
    // Все состояния кончились ошибкой — регистры не сверены ни разу (RV-F1).
    assert!(compared > 0, "no state ran to the end: nothing compared");
}

fn dump_expr(high: &HighFunc, id: ExprId) -> String {
    match high.expr(id) {
        ExprKind::Const { value, size } => format!("C{value:#x}:{size}"),
        ExprKind::Var(v) => {
            let var = &high.vars[v.index()];
            format!("Var({}/{:?})", var.name, var.origin)
        }
        ExprKind::Op { code, args, size } => {
            let inner: Vec<String> = args.iter().map(|&a| dump_expr(high, a)).collect();
            format!("{code:?}:{size}({})", inner.join(", "))
        }
        ExprKind::Load { addr, size, .. } => format!("Load:{size}({})", dump_expr(high, *addr)),
    }
}

fn assigned_rax_src(high: &HighFunc) -> ExprId {
    high.blocks
        .iter()
        .flat_map(|b| &b.stmts)
        .find_map(|s| match s {
            Stmt::Assign { dst, src, .. }
                if matches!(high.vars[dst.index()].origin, VarOrigin::LiveOut { slot: 0 }) =>
            {
                Some(*src)
            }
            _ => None,
        })
        .expect("Assign на живой rax")
}

fn is_var_of_live_rax_in(high: &HighFunc, e: ExprId) -> bool {
    match high.expr(e) {
        ExprKind::Var(v) => {
            matches!(high.vars[v.index()].origin, VarOrigin::LiveOut { slot: 0 })
                && high.blocks.iter().flat_map(|b| &b.stmts).all(|s| match s {
                    Stmt::Assign { dst, .. } => *dst != *v,
                    _ => true,
                })
        }
        _ => false,
    }
}

fn contains_op(high: &HighFunc, e: ExprId, code: OpCode) -> bool {
    match high.expr(e) {
        ExprKind::Op { code: c, args, .. } => {
            *c == code || args.iter().any(|&a| contains_op(high, a, code))
        }
        ExprKind::Load { addr, .. } => contains_op(high, *addr, code),
        _ => false,
    }
}

fn swap_add_operands(high: &mut HighFunc, add: ExprId) {
    match &mut high.exprs[add.index()] {
        ExprKind::Op { code: OpCode::IntAdd, args, .. } if args.len() == 2 => args.swap(0, 1),
        other => panic!("IntAdd с двумя аргументами, а не {other:?}"),
    }
}

/// Правило 1: `x+0`, `0+x`, `x-0` → входной rax; eval совпадает с SSA.
#[test]
fn add_and_sub_zero_fold_to_the_input_var_and_match_ssa() {
    let ssa = build(64, |a| {
        a.add(rax, 0i32)?;
        a.ret()
    });
    let mut high = from_ssa(&ssa);
    let src = assigned_rax_src(&high);
    assert!(contains_op(&high, src, OpCode::IntAdd), "до simplify: {}", dump_expr(&high, src));
    simplify_ok(&mut high);
    let src = assigned_rax_src(&high);
    assert!(
        is_var_of_live_rax_in(&high, src),
        "x+0 → входной rax, а не {}: {}",
        "дерево",
        dump_expr(&high, src)
    );
    agree_on_eight(&ssa, &high);

    let ssa = build(64, |a| {
        a.sub(rax, 0i32)?;
        a.ret()
    });
    let mut high = from_ssa(&ssa);
    simplify_ok(&mut high);
    let src = assigned_rax_src(&high);
    assert!(is_var_of_live_rax_in(&high, src), "x-0 → входной rax: {}", dump_expr(&high, src));
    agree_on_eight(&ssa, &high);

    let ssa = build(64, |a| {
        a.add(rax, 0i32)?;
        a.ret()
    });
    let mut high = from_ssa(&ssa);
    let add = assigned_rax_src(&high);
    swap_add_operands(&mut high, add);
    simplify_ok(&mut high);
    let src = assigned_rax_src(&high);
    assert!(is_var_of_live_rax_in(&high, src), "0+x → входной rax: {}", dump_expr(&high, src));
    agree_on_eight(&ssa, &high);
}

/// Правило 7: `(x ^ y) + ((x & y) << 1) → x + y`.
#[test]
fn mba_xor_plus_twice_and_folds_to_add_and_matches_ssa() {
    let ssa = build(64, |a| {
        a.mov(rax, rcx)?;
        a.xor(rax, rdx)?;
        a.mov(r8, rcx)?;
        a.and(r8, rdx)?;
        a.shl(r8, 1i32)?;
        a.add(rax, r8)?;
        a.ret()
    });
    let mut high = from_ssa(&ssa);
    inline_mba_shift_const_one(&mut high);
    let before = assigned_rax_src(&high);
    assert!(
        contains_op(&high, before, OpCode::IntXor),
        "MBA до simplify: {}",
        dump_expr(&high, before)
    );
    simplify_ok(&mut high);
    let src = assigned_rax_src(&high);
    assert!(contains_op(&high, src, OpCode::IntAdd), "после: {}", dump_expr(&high, src));
    assert!(!contains_op(&high, src, OpCode::IntXor), "xor ушёл: {}", dump_expr(&high, src));
    agree_on_eight(&ssa, &high);
}

fn inline_mba_shift_const_one(high: &mut HighFunc) {
    let rax_src = assigned_rax_src(high);
    let (xor_or_add_args, shift_id) = match high.expr(rax_src) {
        ExprKind::Op { code: OpCode::IntAdd, args, .. } if args.len() == 2 => {
            let a = args[0];
            let b = args[1];
            let shift = match high.expr(b) {
                ExprKind::Var(v) => {
                    let vid = *v;
                    high.blocks
                        .iter()
                        .flat_map(|block| &block.stmts)
                        .find_map(|s| match s {
                            Stmt::Assign { dst, src, .. } if *dst == vid => Some(*src),
                            _ => None,
                        })
                        .expect("Var слагаемого — Assign на сдвиг")
                }
                _ => b,
            };
            ((a, shift), shift)
        }
        other => panic!("ожидали IntAdd MBA, а не {other:?}"),
    };
    match &mut high.exprs[rax_src.index()] {
        ExprKind::Op { args, .. } => args[1] = xor_or_add_args.1,
        _ => unreachable!(),
    }
    match high.expr(shift_id) {
        ExprKind::Op { code: OpCode::IntLeft, args, .. } if args.len() == 2 => {
            let count = args[1];
            let one = match high.expr(count) {
                ExprKind::Op { code: OpCode::IntAnd, args, .. } => args
                    .iter()
                    .copied()
                    .find(|&a| matches!(high.expr(a), ExprKind::Const { value: 1, .. }))
                    .expect("в маске сдвига есть Const 1"),
                ExprKind::Const { value: 1, .. } => count,
                other => panic!("счётчик сдвига: {other:?}"),
            };
            match &mut high.exprs[shift_id.index()] {
                ExprKind::Op { args, .. } => args[1] = one,
                _ => unreachable!(),
            }
        }
        other => panic!("сдвиг MBA: {other:?}"),
    }
}

/// Ложное правило `x+0 → 0` обязано разойтись с SSA хотя бы на одном состоянии.
#[test]
fn a_wrong_identity_is_caught_by_eval() {
    let ssa = build(64, |a| {
        a.add(rax, 0i32)?;
        a.ret()
    });
    let mut high = from_ssa(&ssa);
    let mut meter = Meter::new(budget());
    vect_decomp::simplify_wrong_add0_to_zero(&mut high, &mut meter).expect("ложное упрощение");
    let mut diverged = false;
    for (i, st) in states().iter().take(STATES).enumerate() {
        let (ssa_stop, high_stop, m_ssa, m_high) = run_pair(&ssa, &high, st);
        let ssa_ok = ssa_stop.expect("SSA на add rax,0 исполняется");
        let high_ok = high_stop.expect("ложный High тоже исполняется");
        let ssa_rax = m_ssa.read(&RAX).expect("rax ssa");
        let high_rax = m_high.read(&RAX).expect("rax high");
        if ssa_ok != high_ok || ssa_rax != high_rax {
            diverged = true;
            eprintln!(
                "wrong x+0→0: состояние #{i} Stop SSA={ssa_ok:?} High={high_ok:?} RAX {ssa_rax:#x} vs {high_rax:#x}"
            );
            break;
        }
    }
    assert!(diverged, "x+0 → Const(0) обязан разойтись с SSA по RAX");
}

/// Правило 2: `x*1 → x`, `x*0 → 0`.
#[test]
fn mul_by_one_and_zero_fold_and_match_ssa() {
    let ssa = build(64, |a| {
        a.lea(rax, ptr(rcx * 1))?;
        a.ret()
    });
    let mut high = from_ssa(&ssa);
    let src = assigned_rax_src(&high);
    assert!(contains_op(&high, src, OpCode::IntMult), "до: {}", dump_expr(&high, src));
    simplify_ok(&mut high);
    let src = assigned_rax_src(&high);
    assert!(!contains_op(&high, src, OpCode::IntMult), "x*1 → x: {}", dump_expr(&high, src));
    agree_on_eight(&ssa, &high);

    let ssa0 = build(64, |a| {
        a.mov(rax, 0u64)?;
        a.ret()
    });
    let mut high0 = from_ssa(&build(64, |a| {
        a.lea(rax, ptr(rcx * 1))?;
        a.ret()
    }));
    let src = assigned_rax_src(&high0);
    let one = match high0.expr(src) {
        ExprKind::Op { code: OpCode::IntMult, args, .. } => args
            .iter()
            .copied()
            .find(|&a| matches!(high0.expr(a), ExprKind::Const { value: 1, .. }))
            .expect("Const 1"),
        other => panic!("{other:?}"),
    };
    match &mut high0.exprs[one.index()] {
        ExprKind::Const { value, .. } => *value = 0,
        other => panic!("{other:?}"),
    }
    simplify_ok(&mut high0);
    let src = assigned_rax_src(&high0);
    assert!(
        matches!(high0.expr(src), ExprKind::Const { value: 0, .. }),
        "x*0 → 0: {}",
        dump_expr(&high0, src)
    );
    agree_on_eight(&ssa0, &high0);
}

/// Правило 3: `(x+y)-y → x`.
#[test]
fn add_then_sub_same_y_folds_to_x_and_matches_ssa() {
    let ssa = build(64, |a| {
        a.add(rax, rcx)?;
        a.sub(rax, rcx)?;
        a.ret()
    });
    let mut high = from_ssa(&ssa);
    let src = assigned_rax_src(&high);
    assert!(contains_op(&high, src, OpCode::IntSub), "до: {}", dump_expr(&high, src));
    simplify_ok(&mut high);
    let src = assigned_rax_src(&high);
    assert!(is_var_of_live_rax_in(&high, src), "(x+y)-y → x: {}", dump_expr(&high, src));
    agree_on_eight(&ssa, &high);
}

/// Правило 4: `SubPiece(ZExt(x), 0) → x`, если размеры совпали.
#[test]
fn subpiece_of_zext_at_zero_folds_when_sizes_match() {
    let ssa = build(64, |a| {
        a.mov(eax, 1u32)?;
        a.mov(dword_ptr(rcx), eax)?;
        a.ret()
    });
    let mut high = from_ssa(&ssa);
    let store_val = high
        .blocks
        .iter()
        .flat_map(|b| &b.stmts)
        .find_map(|s| match s {
            Stmt::Store { val, .. } => Some(*val),
            _ => None,
        })
        .expect("Store");
    assert!(contains_op(&high, store_val, OpCode::SubPiece), "до: {}", dump_expr(&high, store_val));
    simplify_ok(&mut high);
    let store_val = high
        .blocks
        .iter()
        .flat_map(|b| &b.stmts)
        .find_map(|s| match s {
            Stmt::Store { val, .. } => Some(*val),
            _ => None,
        })
        .expect("Store");
    assert!(
        matches!(high.expr(store_val), ExprKind::Const { value: 1, size: 4 }),
        "SubPiece(ZExt(1), 0) → Const 1:4: {}",
        dump_expr(&high, store_val)
    );
    agree_on_eight(&ssa, &high);
}

/// Оставшийся SF: `IntSLess(x wrapping_sub y, 0)` ≠ `IntSLess(x, y)` (SETL = SF⊕OF).
///
/// Оракул — `sub eax, ecx; sets al`: SSA так и пишет SF. `t` в High — Var
/// (результат `sub` ещё жив в eax), поэтому подставляем Assign, чтобы
/// левая часть тождества стояла в дереве. На переполнении (состояние #5)
/// SF и знаковое сравнение расходятся — свёртка обязана упасть.
#[test]
fn leftover_sf_of_wrapping_sub_matches_ssa_including_overflow() {
    let ssa = build(64, |a| {
        a.sub(eax, ecx)?;
        a.sets(al)?;
        a.ret()
    });
    let mut high = from_ssa(&ssa);
    inline_sf_sub(&mut high);
    let sls = find_sls(&high).expect("IntSLess");
    assert!(contains_op(&high, sls, OpCode::IntSub), "до: {}", dump_expr(&high, sls));
    match high.expr(sls) {
        ExprKind::Op { code: OpCode::IntSLess, args, .. } if args.len() == 2 => {
            assert!(
                matches!(high.expr(args[1]), ExprKind::Const { value: 0, .. }),
                "SF = IntSLess(t, 0): {}",
                dump_expr(&high, sls)
            );
        }
        other => panic!("ожидали IntSLess(t, 0), а не {other:?}"),
    }
    simplify_ok(&mut high);
    agree_on_eight(&ssa, &high);
    let sls = find_sls(&high).expect("IntSLess после");
    assert!(
        contains_op(&high, sls, OpCode::IntSub),
        "SF не сворачивается в SETL: {}",
        dump_expr(&high, sls)
    );
}

fn assigned_src(high: &HighFunc, v: VarId) -> Option<ExprId> {
    high.blocks.iter().flat_map(|b| &b.stmts).find_map(|s| match s {
        Stmt::Assign { dst, src, .. } if *dst == v => Some(*src),
        _ => None,
    })
}

fn inline_sf_sub(high: &mut HighFunc) {
    let sls = find_sls(high).expect("IntSLess");
    let t = match high.expr(sls) {
        ExprKind::Op { code: OpCode::IntSLess, args, .. } if args.len() == 2 => args[0],
        other => panic!("IntSLess: {other:?}"),
    };
    let mut cur = t;
    let sub = loop {
        match high.expr(cur) {
            ExprKind::Op { code: OpCode::IntSub, .. } => break cur,
            ExprKind::Var(v) => {
                cur = assigned_src(high, *v).unwrap_or_else(|| {
                    panic!("нет Assign у {}: {}", high.vars[v.index()].name, dump_expr(high, sls))
                });
            }
            other => panic!("ожидали IntSub за SF, а не {other:?}: {}", dump_expr(high, sls)),
        }
    };
    match &mut high.exprs[sls.index()] {
        ExprKind::Op { args, .. } => args[0] = sub,
        _ => unreachable!(),
    }
}

fn find_sls(high: &HighFunc) -> Option<ExprId> {
    let mut found = None;
    for b in &high.blocks {
        for s in &b.stmts {
            let root = match s {
                Stmt::Assign { src, .. } => Some(*src),
                Stmt::Store { addr, val, .. } => {
                    walk_find_sls(high, *addr, &mut found);
                    Some(*val)
                }
                Stmt::Branch { cond: Some(c), .. } => Some(*c),
                Stmt::Return { val: Some(v), .. } => Some(*v),
                _ => None,
            };
            if let Some(id) = root {
                walk_find_sls(high, id, &mut found);
            }
        }
    }
    found
}

fn walk_find_sls(high: &HighFunc, id: ExprId, found: &mut Option<ExprId>) {
    if found.is_some() {
        return;
    }
    match high.expr(id) {
        ExprKind::Op { code: OpCode::IntSLess, .. } => *found = Some(id),
        ExprKind::Op { args, .. } => {
            for &a in args {
                walk_find_sls(high, a, found);
            }
        }
        ExprKind::Load { addr, .. } => walk_find_sls(high, *addr, found),
        _ => {}
    }
}

/// Правило 6: `x * Const(1<<n) → IntLeft(x, n)` для точной степени 2.
#[test]
fn mul_by_power_of_two_becomes_shift_and_matches_ssa() {
    let ssa = build(64, |a| {
        a.lea(rax, ptr(rcx * 8))?;
        a.ret()
    });
    let mut high = from_ssa(&ssa);
    let src = assigned_rax_src(&high);
    assert!(contains_op(&high, src, OpCode::IntMult), "до: {}", dump_expr(&high, src));
    simplify_ok(&mut high);
    let src = assigned_rax_src(&high);
    match high.expr(src) {
        ExprKind::Op { code: OpCode::IntLeft, args, .. } if args.len() == 2 => {
            assert!(
                matches!(high.expr(args[1]), ExprKind::Const { value: 3, .. }),
                "сдвиг на 3: {}",
                dump_expr(&high, src)
            );
        }
        _ => panic!("x*8 → IntLeft(x, 3): {}", dump_expr(&high, src)),
    }
    agree_on_eight(&ssa, &high);
}
