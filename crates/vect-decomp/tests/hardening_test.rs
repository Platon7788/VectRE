//! Враждебный вход (quality hardening 2026-09-23, поток C): длинные цепочки,
//! глубокие деревья и DAG не роняют процесс переполнением стека и не
//! зависают, а отвечают `Partial`.
//!
//! Тяжёлые прогоны идут в отдельном потоке с малым стеком: так тест ловит
//! рекурсию по глубине входа, а не полагается на щедрый стек главного
//! потока тестов.

mod common;

use common::build;
use iced_x86::code_asm::*;
use smallvec::smallvec;
use vect_decomp::high::{ExprKind, HighBlock, HighFunc, Stmt, TypeHint, VarOrigin};
use vect_decomp::{
    Abi, Budget, Frame, Meter, Profile, Region, Signature, Structured, build_high, build_structure,
    emit_c, simplify,
};
use vect_ir::{BlockId, OpCode};

/// Стек рабочего потока: меньше, чем у главного потока Windows (1 МБ).
const SMALL_STACK: usize = 512 * 1024;

fn on_small_stack<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    std::thread::Builder::new()
        .stack_size(SMALL_STACK)
        .spawn(f)
        .expect("spawn")
        .join()
        .expect("no stack overflow / panic on the small stack")
}

fn budget() -> Budget {
    Budget::deterministic(Profile::Default)
}

fn tree_depth(high: &HighFunc, root: vect_decomp::ExprId) -> usize {
    let mut best = 0;
    let mut stack = vec![(root, 1usize)];
    while let Some((e, d)) = stack.pop() {
        best = best.max(d);
        match high.expr(e) {
            ExprKind::Op { args, .. } => stack.extend(args.iter().map(|&a| (a, d + 1))),
            ExprKind::Load { addr, .. } => stack.push((*addr, d + 1)),
            _ => {}
        }
    }
    best
}

/// DEC-1: 6000 однократных `add`/`xor` подряд — без предела свёртки это
/// дерево в 6000 уровней, и печать/`simplify` падают переполнением стека.
#[test]
fn a_long_single_use_chain_does_not_overflow_the_stack() {
    const N: usize = 6000;
    let ssa = build(64, |a| {
        a.mov(rax, rcx)?;
        for i in 0..N {
            if i % 2 == 0 {
                a.add(rax, rdx)?;
            } else {
                a.xor(rax, r8)?;
            }
        }
        a.ret()
    });
    let (depth, text_len) = on_small_stack(move || {
        let abi = Abi::for_bits(64);
        let mut p =
            build_high(&ssa, &Frame::empty(), &abi, &Signature::bottom(&abi), &[], budget());
        let mut meter = Meter::new(budget());
        let _ = simplify(&mut p.value, &mut meter);
        let high = p.value;
        let depth = high
            .blocks
            .iter()
            .flat_map(|b| &b.stmts)
            .filter_map(|s| match s {
                Stmt::Assign { src, .. } => Some(tree_depth(&high, *src)),
                _ => None,
            })
            .max()
            .unwrap_or(0);
        let st = build_structure(&high, Some(&ssa), None, budget());
        let c = emit_c(&high, &st.value, &Signature::bottom(&abi), ssa.entry_addr, 64, None);
        (depth, c.text.len())
    });
    assert!(depth <= 80, "folded tree depth {depth} exceeds the fold cap");
    assert!(text_len > 0);
}

/// DEC-1: дерево глубже предела печати (собранное не построителем) — заглушка
/// и диагностика, не переполнение стека.
#[test]
fn a_hand_built_deep_tree_prints_a_stub_and_a_diagnostic() {
    let d = on_small_stack(|| {
        let mut h = HighFunc::empty();
        let a0 =
            h.intern_var("a0".into(), TypeHint::Unknown { size: 8 }, VarOrigin::Param { index: 0 });
        let mut e = h.intern(ExprKind::Var(a0));
        for _ in 0..100_000 {
            let one = h.intern(ExprKind::Const { value: 1, size: 8 });
            e = h.intern(ExprKind::Op { code: OpCode::IntAdd, args: smallvec![e, one], size: 8 });
        }
        let id = BlockId::after([]);
        h.entry = Some(id);
        h.blocks.push(HighBlock {
            id,
            start: 0x1000,
            end: 0x1010,
            succs: vec![],
            preds: vec![],
            stmts: vec![Stmt::Return { val: Some(e), addr: 0x1000 }],
        });
        let mut st = Structured::empty();
        let root = st.intern(Region::Return { val: Some(e) });
        st.root = Some(root);
        let abi = Abi::for_bits(64);
        emit_c(&h, &st, &Signature::bottom(&abi), 0x1000, 64, None)
    });
    assert!(d.text.contains("за пределом печати"), "{}", &d.text[..d.text.len().min(400)]);
    assert!(
        d.diagnostics.iter().any(|x| x.kind == vect_decomp::DiagnosticKind::BudgetExhausted),
        "{:?}",
        d.diagnostics
    );
}

/// DEC-19: `*(p - 8)` (CONTAINING_RECORD) и `*(p + 0xFFFFFFF8)` на 32 битах —
/// не поле `f0` структуры по `p`. Раньше `saturating_sub` сводил `p - 8` к
/// смещению 0, а беззнаковая константа давала поле на 4 ГБ.
#[test]
fn negative_offsets_from_a_param_are_not_struct_fields() {
    fn store_with(
        addr_of: impl Fn(&mut HighFunc, vect_decomp::ExprId) -> vect_decomp::ExprId,
    ) -> vect_types::TypeStore {
        let mut h = HighFunc::empty();
        let a0 =
            h.intern_var("a0".into(), TypeHint::Unknown { size: 8 }, VarOrigin::Param { index: 0 });
        let p = h.intern(ExprKind::Var(a0));
        let addr = addr_of(&mut h, p);
        let load =
            h.intern(ExprKind::Load { addr, size: 4, class: vect_decomp::AliasClass::Unknown });
        let id = BlockId::after([]);
        h.entry = Some(id);
        h.blocks.push(HighBlock {
            id,
            start: 0x1000,
            end: 0x1010,
            succs: vec![],
            preds: vec![],
            stmts: vec![Stmt::Return { val: Some(load), addr: 0x1000 }],
        });
        vect_decomp::infer(&h)
    }
    let fields = |store: &vect_types::TypeStore| -> Vec<u32> {
        store
            .iter()
            .flat_map(|(_, ty)| match ty {
                vect_types::Type::Struct { fields, .. } => {
                    fields.iter().map(|f| f.offset).collect::<Vec<_>>()
                }
                _ => Vec::new(),
            })
            .collect()
    };
    let minus8 = store_with(|h, p| {
        let c = h.intern(ExprKind::Const { value: 8, size: 8 });
        h.intern(ExprKind::Op { code: OpCode::IntSub, args: smallvec![p, c], size: 8 })
    });
    assert!(fields(&minus8).is_empty(), "p - 8 became a field: {:?}", fields(&minus8));
    let plus_neg = store_with(|h, p| {
        let c = h.intern(ExprKind::Const { value: 0xFFFF_FFF8, size: 4 });
        h.intern(ExprKind::Op { code: OpCode::IntAdd, args: smallvec![p, c], size: 4 })
    });
    assert!(fields(&plus_neg).is_empty(), "p + (-8) became a field: {:?}", fields(&plus_neg));
    let plus8 = store_with(|h, p| {
        let c = h.intern(ExprKind::Const { value: 8, size: 8 });
        h.intern(ExprKind::Op { code: OpCode::IntAdd, args: smallvec![p, c], size: 8 })
    });
    assert_eq!(fields(&plus8), vec![8], "p + 8 is field f8");
    let back = store_with(|h, p| {
        let c16 = h.intern(ExprKind::Const { value: 16, size: 8 });
        let up = h.intern(ExprKind::Op { code: OpCode::IntAdd, args: smallvec![p, c16], size: 8 });
        let c8 = h.intern(ExprKind::Const { value: 8, size: 8 });
        h.intern(ExprKind::Op { code: OpCode::IntSub, args: smallvec![up, c8], size: 8 })
    });
    assert_eq!(fields(&back), vec![8], "(p + 16) - 8 is field f8");
}

/// DEC-1: DAG `x = x*x` по кругу (VM `dup; mul`) — печать не раздувается
/// экспоненциально: предел узлов выражения.
#[test]
fn a_shared_subtree_dag_prints_within_the_node_cap() {
    let d = on_small_stack(|| {
        let mut h = HighFunc::empty();
        let a0 =
            h.intern_var("a0".into(), TypeHint::Unknown { size: 8 }, VarOrigin::Param { index: 0 });
        let mut e = h.intern(ExprKind::Var(a0));
        for _ in 0..60 {
            e = h.intern(ExprKind::Op { code: OpCode::IntMult, args: smallvec![e, e], size: 8 });
        }
        let mut st = Structured::empty();
        let root = st.intern(Region::Return { val: Some(e) });
        st.root = Some(root);
        let abi = Abi::for_bits(64);
        emit_c(&h, &st, &Signature::bottom(&abi), 0x1000, 64, None)
    });
    assert!(d.text.len() < 8 << 20, "text {} bytes", d.text.len());
    assert!(!d.diagnostics.is_empty());
}
