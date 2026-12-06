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
use vect_decomp::out_of_ssa::out_of_ssa;
use vect_decomp::{
    Abi, Budget, DiagnosticKind, Frame, Meter, Profile, Region, Signature, Structured, build_high,
    build_structure, emit_c, simplify, stmt_coverage,
};
use vect_ir::{BlockId, OpCode};

/// Стек рабочего потока: меньше, чем у главного потока Windows (1 МБ).
const SMALL_STACK: usize = 512 * 1024;

fn on_small_stack<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    on_stack(SMALL_STACK, f)
}

fn on_stack<T: Send + 'static>(size: usize, f: impl FnOnce() -> T + Send + 'static) -> T {
    std::thread::Builder::new()
        .stack_size(size)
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
        // A pure C-expression fixture: no machine RET block/ABI binding.
        let mut st = Structured::empty();
        let root = st.intern(Region::Return { val: Some(e) });
        st.root = Some(root);
        let abi = Abi::for_bits(64);
        let mut sig = Signature::bottom(&abi);
        sig.ret = Some(vect_decomp::Return {
            kind: vect_decomp::ValueKind::Int,
            size: 8,
            confidence: vect_decomp::Confidence::Confirmed,
        });
        emit_c(&h, &st, &sig, 0x1000, 64, None)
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
        let mut sig = Signature::bottom(&abi);
        sig.ret = Some(vect_decomp::Return {
            kind: vect_decomp::ValueKind::Int,
            size: 8,
            confidence: vect_decomp::Confidence::Confirmed,
        });
        emit_c(&h, &st, &sig, 0x1000, 64, None)
    });
    assert!(d.text.len() < 8 << 20, "text {} bytes", d.text.len());
    assert!(!d.diagnostics.is_empty());
}

/// DEC-13: `while (1) { leaf; continue; }` — условие константа, в теле ни
/// `If`, ни вызова. Раньше итерация не тратила топлива, и оракул висел;
/// теперь — `OutOfFuel`.
#[test]
fn an_idle_infinite_loop_runs_out_of_fuel_instead_of_hanging() {
    use vect_analysis::oracle2::seed_machine;
    use vect_decomp::eval_structure;
    use vect_vir_interp::InterpError;
    use vect_vir_interp::states::states;

    let mut h = HighFunc::empty();
    let v = h.intern_var("v0".into(), TypeHint::Unknown { size: 8 }, VarOrigin::Scratch);
    let one = h.intern(ExprKind::Const { value: 1, size: 8 });
    let id = BlockId::after([]);
    h.entry = Some(id);
    h.blocks.push(HighBlock {
        id,
        start: 0x1000,
        end: 0x1010,
        succs: vec![id],
        preds: vec![id],
        stmts: vec![Stmt::Assign { dst: v, src: one, addr: 0x1000 }],
    });
    let mut st = Structured::empty();
    let leaf = st.intern(Region::Leaf(id));
    let cont = st.intern(Region::Continue);
    let body = st.intern(Region::Seq(vec![leaf, cont]));
    let root = st.intern(Region::While { cond: one, body });
    st.root = Some(root);
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut m = seed_machine(&states()[0], 64, None);
        let _ = tx.send(eval_structure(&mut m, &st, &h, 0x1000, 0x2000));
    });
    let got = rx
        .recv_timeout(std::time::Duration::from_secs(60))
        .expect("eval_structure must terminate (fuel), not hang");
    assert!(matches!(got, Err(InterpError::OutOfFuel { .. })), "{got:?}");
}

/// Цепочка из `n` блоков: `v = k; goto next`, последний — `return`.
fn block_chain(n: usize) -> HighFunc {
    let mut h = HighFunc::empty();
    let v = h.intern_var("v0".into(), TypeHint::Unknown { size: 8 }, VarOrigin::Scratch);
    let mut ids = Vec::with_capacity(n);
    let mut id = BlockId::after([]);
    for _ in 0..n {
        ids.push(id);
        id = id.next();
    }
    h.entry = Some(ids[0]);
    for (i, &id) in ids.iter().enumerate() {
        let start = 0x10_0000 + 0x10 * i as u64;
        let k = h.intern(ExprKind::Const { value: i as u64, size: 8 });
        let mut stmts = vec![Stmt::Assign { dst: v, src: k, addr: start }];
        let succs = if i + 1 < n {
            stmts.push(Stmt::Branch {
                cond: None,
                taken: ids[i + 1],
                fall: None,
                leave: None,
                addr: start + 8,
            });
            vec![ids[i + 1]]
        } else {
            stmts.push(Stmt::Return { val: None, addr: start + 8 });
            vec![]
        };
        let preds = if i > 0 { vec![ids[i - 1]] } else { vec![] };
        h.blocks.push(HighBlock { id, start, end: start + 0x10, succs, preds, stmts });
    }
    h
}

/// Two ordinary blocks consume one operation each; the last block returns directly.
#[test]
fn region_operation_budget_stops_at_the_first_unbuilt_block() {
    let high = block_chain(3);
    let at_limit = build_structure(&high, None, None, Budget { ops: 2, ..budget() });
    assert!(at_limit.done, "{:?}", at_limit.diagnostics);
    assert!(at_limit.diagnostics.is_empty());
    stmt_coverage(&high, &at_limit.value).expect("all assignments are structured at the limit");

    let exhausted = build_structure(&high, None, None, Budget { ops: 1, ..budget() });
    assert!(!exhausted.done);
    let [diag] = exhausted.diagnostics.as_slice() else {
        panic!("expected exactly one budget diagnostic: {:?}", exhausted.diagnostics);
    };
    assert_eq!(diag.kind, DiagnosticKind::BudgetExhausted);
    assert_eq!(diag.addr, high.blocks[1].start);

    // Check the visible tree: leftover blocks can be interned without being reachable.
    let tree = &exhausted.value;
    let mut pending = vec![tree.root.expect("the first block was structured")];
    let mut visible = Vec::new();
    while let Some(id) = pending.pop() {
        match tree.region(id) {
            Region::Seq(parts) => pending.extend(parts.iter().rev().copied()),
            region => visible.push(region),
        }
    }
    assert_eq!(
        visible,
        [
            &Region::Leaf(high.blocks[0].id),
            &Region::Opaque {
                blocks: vec![high.blocks[1].id],
                reason: DiagnosticKind::BudgetExhausted,
            },
        ],
    );
}

/// DEC-7 / DEC-3: 20 000 блоков подряд — Havlak DFS без рекурсии,
/// построитель идёт по цепочке батутом (не стеком Rust), печать и оценка не
/// падают. Раньше на 513-м блоке хвост молча становился Opaque.
#[test]
fn a_very_long_block_chain_structures_fully_without_recursion() {
    let (done, opaque, leaves) = on_small_stack(|| {
        let h = block_chain(20_000);
        let p = build_structure(&h, None, None, budget());
        let abi = Abi::for_bits(64);
        let c = emit_c(&h, &p.value, &Signature::bottom(&abi), 0x10_0000, 64, None);
        let opaque = p.value.regions.iter().any(|r| matches!(r, Region::Opaque { .. }));
        // Листья, а не байты текста: присваивания одной переменной мертвы
        // (печать их убирает), и длину текста давали метки `L_n:` — их без
        // `goto` больше не печатают (RV-H H2).
        let leaves = p.value.regions.iter().filter(|r| matches!(r, Region::Leaf(_))).count();
        assert!(c.text.ends_with("}\n"), "printing ran to the end");
        (p.done, opaque, leaves)
    });
    assert!(done, "a chain is not nesting: the whole tree is built");
    assert!(!opaque, "no Opaque tail");
    assert_eq!(leaves, 20_000, "every block of the chain is a leaf of the tree");
}

/// Вложенность `if` в 3000 уровней: построитель упирается в предел и честно
/// говорит об этом (`done == false`, `BudgetExhausted`), а не падает.
#[test]
fn a_very_deep_if_nest_is_partial_not_a_crash() {
    // Настоящая вложенность рекурсивна (руки `if` — не хвост): предел
    // [`MAX_STRUCTURE_DEPTH`] рассчитан на стек рабочего потока в release;
    // debug-кадры в разы толще, поэтому здесь 8 МБ, как у главного потока.
    let (done, has_diag) = on_stack(8 << 20, || {
        let h = if_nest(3000);
        let p = build_structure(&h, None, None, budget());
        let abi = Abi::for_bits(64);
        let _ = emit_c(&h, &p.value, &Signature::bottom(&abi), 0x10_0000, 64, None);
        let has = p.diagnostics.iter().any(|d| {
            d.kind == vect_decomp::DiagnosticKind::BudgetExhausted
                && d.message.contains("вложенность")
        });
        (p.done, has)
    });
    assert!(!done, "a truncated tree must not claim done");
    assert!(has_diag, "the depth cap must be named in diagnostics");
}

/// `n` вложенных `if`: блок i — `if (a0 == i) goto i+1; else goto exit`.
fn if_nest(n: usize) -> HighFunc {
    let mut h = HighFunc::empty();
    let a0 =
        h.intern_var("a0".into(), TypeHint::Unknown { size: 8 }, VarOrigin::Param { index: 0 });
    let v = h.intern_var("v0".into(), TypeHint::Unknown { size: 8 }, VarOrigin::Scratch);
    let pa = h.intern(ExprKind::Var(a0));
    let mut ids = Vec::with_capacity(n + 1);
    let mut id = BlockId::after([]);
    for _ in 0..=n {
        ids.push(id);
        id = id.next();
    }
    let exit = ids[n];
    h.entry = Some(ids[0]);
    for i in 0..n {
        let start = 0x10_0000 + 0x10 * i as u64;
        let k = h.intern(ExprKind::Const { value: i as u64, size: 8 });
        let c = h.intern(ExprKind::Op { code: OpCode::IntEqual, args: smallvec![pa, k], size: 1 });
        let next = if i + 1 < n { ids[i + 1] } else { exit };
        let stmts = vec![
            Stmt::Assign { dst: v, src: k, addr: start },
            Stmt::Branch {
                cond: Some(c),
                taken: next,
                fall: Some(exit),
                leave: None,
                addr: start + 8,
            },
        ];
        let succs = if next == exit { vec![exit] } else { vec![next, exit] };
        let preds = if i > 0 { vec![ids[i - 1]] } else { vec![] };
        h.blocks.push(HighBlock { id: ids[i], start, end: start + 0x10, succs, preds, stmts });
    }
    let start = 0x10_0000 + 0x10 * n as u64;
    // Общий выход — не малый хвост (больше 16 операторов): руки в него не
    // ранний `return`, а точка слияния, и каждое `if` вкладывается в
    // предыдущее. С пустым выходом развилки — ранние выходы, и дерево —
    // плоская цепочка `if (…) return;` (RV-H H2).
    let mut stmts: Vec<Stmt> =
        (0..20).map(|j| Stmt::Assign { dst: v, src: pa, addr: start + j }).collect();
    stmts.push(Stmt::Return { val: None, addr: start + 20 });
    h.blocks.push(HighBlock {
        id: exit,
        start,
        end: start + 0x10,
        succs: vec![],
        preds: ids[..n].to_vec(),
        stmts,
    });
    h
}

/// Короткая цепочка (под пределом) — полный ответ, без диагностик.
#[test]
fn a_short_block_chain_is_complete() {
    let h = block_chain(100);
    let p = build_structure(&h, None, None, budget());
    assert!(p.done, "{:?}", p.diagnostics);
}

/// DEC-4: блок с косвенным вызовом (IAT, виртуальный) — обычный лист, а не
/// `__opaque_X()`: вызов печатается `((void (*)(uint64_t))fp)(a)`, дерево полное.
#[test]
fn an_indirect_call_is_a_leaf_not_an_opaque_region() {
    let mut h = HighFunc::empty();
    let a0 =
        h.intern_var("a0".into(), TypeHint::Unknown { size: 8 }, VarOrigin::Param { index: 0 });
    let fp = h.intern(ExprKind::Var(a0));
    let slot = h.intern(ExprKind::Const { value: 0x1_4000_2000, size: 8 });
    let target = h.intern(ExprKind::Load {
        addr: slot,
        size: 8,
        class: vect_decomp::AliasClass::Global { addr: 0x1_4000_2000 },
    });
    let id = BlockId::after([]);
    h.entry = Some(id);
    h.blocks.push(HighBlock {
        id,
        start: 0x1000,
        end: 0x1010,
        succs: vec![],
        preds: vec![],
        stmts: vec![
            Stmt::Call {
                target: vect_decomp::CallTarget::Indirect(target),
                args: vec![fp],
                ret: None,
                addr: 0x1000,
            },
            Stmt::Return { val: None, addr: 0x1008 },
        ],
    });
    let p = build_structure(&h, None, None, budget());
    assert!(p.done, "{:?}", p.diagnostics);
    assert!(!p.value.regions.iter().any(|r| matches!(r, Region::Opaque { .. })));
    let abi = Abi::for_bits(64);
    let c = emit_c(&h, &p.value, &Signature::bottom(&abi), 0x1000, 64, None);
    assert!(!c.text.contains("__opaque"), "{}", c.text);
    assert!(c.text.contains("((void (*)(uint64_t))(*(uint64_t *)0x140002000))(a0);"), "{}", c.text);
}

/// DEC-4: `call [slot]` через ячейку IAT — имя импорта из карты `imports`
/// `emit_c_named`, и прямо (`Load` в цели), и через переменную с
/// единственным определением (`v = *(slot); call v`). Переменная, что только
/// несёт цель, не печатается; адрес не из карты — прежняя форма.
#[test]
fn an_indirect_call_through_an_iat_slot_prints_the_import_name() {
    let mut h = HighFunc::empty();
    let a0 =
        h.intern_var("a0".into(), TypeHint::Unknown { size: 8 }, VarOrigin::Param { index: 0 });
    let v1 = h.intern_var("v1".into(), TypeHint::Unknown { size: 8 }, VarOrigin::Scratch);
    let arg = h.intern(ExprKind::Var(a0));
    let load = |h: &mut HighFunc, addr: u64| {
        let slot = h.intern(ExprKind::Const { value: addr, size: 8 });
        h.intern(ExprKind::Load {
            addr: slot,
            size: 8,
            class: vect_decomp::AliasClass::Global { addr },
        })
    };
    let direct = load(&mut h, 0x1_4000_2000);
    let via_var_src = load(&mut h, 0x1_4000_2008);
    let other = load(&mut h, 0x1_4000_3000);
    let via_var = h.intern(ExprKind::Var(v1));
    let id = BlockId::after([]);
    h.entry = Some(id);
    let call = |target, addr| Stmt::Call {
        target: vect_decomp::CallTarget::Indirect(target),
        args: vec![arg],
        ret: None,
        addr,
    };
    h.blocks.push(HighBlock {
        id,
        start: 0x1000,
        end: 0x1020,
        succs: vec![],
        preds: vec![],
        stmts: vec![
            call(direct, 0x1000),
            Stmt::Assign { dst: v1, src: via_var_src, addr: 0x1004 },
            call(via_var, 0x1008),
            call(other, 0x100c),
            Stmt::Return { val: None, addr: 0x1010 },
        ],
    });
    let p = build_structure(&h, None, None, budget());
    let abi = Abi::for_bits(64);
    let imports: std::collections::BTreeMap<u64, String> =
        [(0x1_4000_2000, "CreateFileW".to_owned()), (0x1_4000_2008, "CloseHandle".to_owned())]
            .into();
    let sig = Signature::bottom(&abi);
    let c = vect_decomp::emit_c_named(&h, &p.value, &sig, 0x1000, 64, None, None, Some(&imports));
    assert!(c.text.contains("    CreateFileW(a0);"), "{}", c.text);
    // The variable only carried the named target: neither declared nor
    // assigned (the named call is the slot read).
    assert!(!c.text.contains("v1"), "{}", c.text);
    assert!(c.text.contains("    CloseHandle(a0);"), "{}", c.text);
    assert!(c.text.contains("((void (*)(uint64_t))(*(uint64_t *)0x140003000))(a0);"), "{}", c.text);

    // Без карты — прежний текст.
    let plain = emit_c(&h, &p.value, &sig, 0x1000, 64, None);
    assert!(!plain.text.contains("CreateFileW"), "{}", plain.text);
    assert!(plain.text.contains("((void (*)(uint64_t))v1)(a0);"), "{}", plain.text);
}

/// DEC-16: функция без единой ненулевой константы (`L: jmp L`) — `while (1)`
/// с настоящей истиной, а не чужое условие вместо неё: `build_high` кладёт
/// `Const 1` в арену.
#[test]
fn an_infinite_loop_without_constants_gets_a_true_condition() {
    let ssa = build(64, |a| {
        let mut l = a.create_label();
        a.set_label(&mut l)?;
        a.jmp(l)
    });
    let abi = Abi::for_bits(64);
    let p = build_high(&ssa, &Frame::empty(), &abi, &Signature::bottom(&abi), &[], budget());
    let st = build_structure(&p.value, Some(&ssa), None, budget());
    let cond = st.value.regions.iter().find_map(|r| match r {
        Region::While { cond, .. } => Some(*cond),
        _ => None,
    });
    let cond = cond.expect("while");
    assert!(
        matches!(p.value.expr(cond), ExprKind::Const { value, .. } if *value != 0),
        "{:?}",
        p.value.expr(cond)
    );
}

/// Цепочка из `n` блоков, в каждом своя переменная: `v_i = v_{i-1} + 1`.
fn var_chain(n: usize) -> (HighFunc, Structured) {
    let mut h = HighFunc::empty();
    let hint = TypeHint::Unknown { size: 8 };
    let a0 = h.intern_var("a0".into(), hint, VarOrigin::Param { index: 0 });
    let one = h.intern(ExprKind::Const { value: 1, size: 8 });
    let mut ids = Vec::with_capacity(n);
    let mut id = BlockId::after([]);
    for _ in 0..n {
        ids.push(id);
        id = id.next();
    }
    h.entry = Some(ids[0]);
    let mut st = Structured::empty();
    let mut leaves = Vec::with_capacity(n);
    let mut prev = a0;
    for (i, &id) in ids.iter().enumerate() {
        let start = 0x10_0000 + 0x10 * i as u64;
        let v = h.intern_var(format!("v{i}"), hint, VarOrigin::Scratch);
        let pv = h.intern(ExprKind::Var(prev));
        let sum =
            h.intern(ExprKind::Op { code: OpCode::IntAdd, args: smallvec![pv, one], size: 8 });
        let mut stmts = vec![Stmt::Assign { dst: v, src: sum, addr: start }];
        let succs = if i + 1 < n {
            stmts.push(Stmt::Branch {
                cond: None,
                taken: ids[i + 1],
                fall: None,
                leave: None,
                addr: start + 8,
            });
            vec![ids[i + 1]]
        } else {
            let last = h.intern(ExprKind::Var(v));
            stmts.push(Stmt::Return { val: Some(last), addr: start + 8 });
            vec![]
        };
        let preds = if i > 0 { vec![ids[i - 1]] } else { vec![] };
        h.blocks.push(HighBlock { id, start, end: start + 0x10, succs, preds, stmts });
        leaves.push(st.intern(Region::Leaf(id)));
        prev = v;
    }
    let root = st.intern(Region::Seq(leaves));
    st.root = Some(root);
    (h, st)
}

/// RV-E (10): блоков × переменных выше предела плотной живости (16 500 ×
/// 16 501 > 2^28 бит; каждый массив битсетов был бы ~34 МиБ, а на 50 000 ×
/// 200 000 — 1,25 ГБ) — выход из SSA не строит живость, а отвечает копиями
/// как есть и диагностикой `BudgetExhausted`. Цепочка на 1000 блоков — под
/// пределом, как раньше.
#[test]
fn out_of_ssa_over_the_liveness_limit_degrades_with_a_diagnostic() {
    use vect_decomp::out_of_ssa::LIVENESS_BITS;
    let abi = Abi::for_bits(64);
    let (h, st) = var_chain(16_500);
    assert!((h.blocks.len() as u64 + 1) * h.vars.len() as u64 > LIVENESS_BITS);
    let o = on_small_stack(move || out_of_ssa(&h, &st, &Abi::for_bits(64), None, 0x10_0000));
    assert!(o.stats.liveness_skipped && o.stats.coalescing_skipped, "{:?}", o.stats);
    assert_eq!(o.diagnostics.len(), 1, "{:?}", o.diagnostics);
    assert_eq!(o.diagnostics[0].kind, vect_decomp::DiagnosticKind::BudgetExhausted);
    assert_eq!(o.high.blocks.len(), 16_500);

    let (h, st) = var_chain(1000);
    let o = out_of_ssa(&h, &st, &abi, None, 0x10_0000);
    assert!(!o.stats.liveness_skipped, "{:?}", o.stats);
    assert!(o.diagnostics.is_empty(), "{:?}", o.diagnostics);
}

/// Слияние `k` рёбер в один блок с φ (`switch` на `k` рук): каждая рука
/// пишет свой `x_i`, блок слияния возвращает `p = φ(x_1..x_k)`.
fn fan_in(k: usize) -> (HighFunc, Structured) {
    let mut h = HighFunc::empty();
    let hint = TypeHint::Unknown { size: 8 };
    let slot = Abi::for_bits(64).int_args[0].offset;
    let p = h.intern_var("p".into(), hint, VarOrigin::LiveOut { slot });
    h.phi[p.index()] = true;
    let pv = h.intern(ExprKind::Var(p));
    let mut ids = Vec::with_capacity(k + 2);
    let mut id = BlockId::after([]);
    for _ in 0..k + 2 {
        ids.push(id);
        id = id.next();
    }
    let (entry, join) = (ids[0], ids[k + 1]);
    h.entry = Some(entry);
    let mut st = Structured::empty();
    let mut leaves = vec![st.intern(Region::Leaf(entry))];
    h.blocks.push(HighBlock {
        id: entry,
        start: 0x10_0000,
        end: 0x10_0010,
        succs: ids[1..=k].to_vec(),
        preds: vec![],
        stmts: vec![],
    });
    for (i, &arm) in ids.iter().enumerate().take(k + 1).skip(1) {
        let start = 0x10_0000 + 0x10 * i as u64;
        let x = h.intern_var(format!("x{i}"), hint, VarOrigin::LiveOut { slot });
        let c = h.intern(ExprKind::Const { value: i as u64, size: 8 });
        h.blocks.push(HighBlock {
            id: arm,
            start,
            end: start + 0x10,
            succs: vec![join],
            preds: vec![entry],
            stmts: vec![
                Stmt::Assign { dst: x, src: c, addr: start },
                Stmt::Branch { cond: None, taken: join, fall: None, leave: None, addr: start + 8 },
            ],
        });
        h.phi_args.push((p, arm, x));
        leaves.push(st.intern(Region::Leaf(arm)));
    }
    let start = 0x10_0000 + 0x10 * (k + 1) as u64;
    h.blocks.push(HighBlock {
        id: join,
        start,
        end: start + 0x10,
        succs: vec![],
        preds: ids[1..=k].to_vec(),
        stmts: vec![Stmt::Return { val: Some(pv), addr: start }],
    });
    h.phi_blocks.push((p, join));
    leaves.push(st.intern(Region::Leaf(join)));
    let root = st.intern(Region::Seq(leaves));
    st.root = Some(root);
    (h, st)
}

/// RV-E: слияние на 60 000 рёбер. Предшественники, аргументы φ по ребру —
/// без поиска по списку (раньше квадратично: 60 000² на каждое), φ
/// переведена копиями на рёбрах; блоков × переменных выше предела живости —
/// ответ упрощён и назван.
#[test]
fn a_sixty_thousand_way_join_lowers_its_phi_by_edges() {
    let (h, st) = fan_in(60_000);
    let o = out_of_ssa(&h, &st, &Abi::for_bits(64), None, 0x10_0000);
    assert_eq!(o.stats.by_edges, 1, "{:?}", o.stats);
    assert_eq!(o.stats.copies_inserted, 60_001, "{:?}", o.stats);
    assert!(o.stats.liveness_skipped, "{:?}", o.stats);
    assert_eq!(o.stats.unplaced, 0, "{:?}", o.stats);
}

/// Регистр возврата пишут `k` рук, слияние φ не имеет (High без связи с
/// SSA), за ним — `t` блоков, прозрачных для слота: у каждого на выходе все
/// `k` определений (k × t записей). Модель слота держит память в пределе.
fn wide_defs_then_tail(k: usize, t: usize) -> (HighFunc, Structured) {
    let mut h = HighFunc::empty();
    let hint = TypeHint::Unknown { size: 8 };
    let ret = Abi::for_bits(64).ret_int.offset;
    let scratch = h.intern_var("s".into(), hint, VarOrigin::Scratch);
    let n = 1 + k + t;
    let mut ids = Vec::with_capacity(n);
    let mut id = BlockId::after([]);
    for _ in 0..n {
        ids.push(id);
        id = id.next();
    }
    h.entry = Some(ids[0]);
    let mut st = Structured::empty();
    let mut leaves = Vec::with_capacity(n);
    let join = ids[k + 1];
    for (i, &bid) in ids.iter().enumerate() {
        let start = 0x10_0000 + 0x10 * i as u64;
        let c = h.intern(ExprKind::Const { value: i as u64, size: 8 });
        let (stmts, succs) = if i == 0 {
            (vec![], ids[1..=k].to_vec())
        } else if i <= k {
            let x = h.intern_var(format!("r{i}"), hint, VarOrigin::LiveOut { slot: ret });
            let jump =
                Stmt::Branch { cond: None, taken: join, fall: None, leave: None, addr: start };
            (vec![Stmt::Assign { dst: x, src: c, addr: start }, jump], vec![join])
        } else if i + 1 < n {
            let next = ids[i + 1];
            let jump =
                Stmt::Branch { cond: None, taken: next, fall: None, leave: None, addr: start };
            (vec![Stmt::Assign { dst: scratch, src: c, addr: start }, jump], vec![next])
        } else {
            (vec![Stmt::Return { val: None, addr: start }], vec![])
        };
        h.blocks.push(HighBlock { id: bid, start, end: start + 0x10, succs, preds: vec![], stmts });
        leaves.push(st.intern(Region::Leaf(bid)));
    }
    let root = st.intern(Region::Seq(leaves));
    st.root = Some(root);
    (h, st)
}

/// RV-E: 3000 определений × 2000 прозрачных блоков = 6 млн записей > 2^22 —
/// модель слота не строится (раньше: ~100 МБ и поиск повтора по списку на
/// каждом блоке), возврат не переведён, это названо. Малый случай — как был.
#[test]
fn the_slot_model_over_the_reaching_defs_limit_degrades_with_a_diagnostic() {
    let abi = Abi::for_bits(64);
    let (h, st) = wide_defs_then_tail(3000, 2000);
    let o = out_of_ssa(&h, &st, &abi, Some(abi.ret_int), 0x10_0000);
    assert!(o.stats.slot_model_skipped, "{:?}", o.stats);
    assert!(o.returns.is_empty());
    assert!(
        o.diagnostics.iter().any(|d| d.kind == vect_decomp::DiagnosticKind::BudgetExhausted
            && d.message.contains("достигающих")),
        "{:?}",
        o.diagnostics
    );

    let (h, st) = wide_defs_then_tail(30, 20);
    let o = out_of_ssa(&h, &st, &abi, Some(abi.ret_int), 0x10_0000);
    assert!(!o.stats.slot_model_skipped, "{:?}", o.stats);
    assert_eq!(o.returns.len(), 1);
}
