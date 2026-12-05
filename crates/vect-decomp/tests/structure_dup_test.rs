//! Политика копий хвостов (RV-F4 → RV-H H2).
//!
//! Развилка без общего продолжения строила продолжение в каждой руке
//! заново; цепочка таких развилок удваивала хвост на каждом уровне
//! (kernel32 `0x1800066c0` — 3,3 ГБ C, затем 88 МБ под бюджетом «первым
//! пришёл» 0d89d21). Теперь: рука в малый хвост до выхода — ранний выход,
//! и развилка сходится на продолжении; повторный вход копирует только малый
//! хвост (без цикла, ≤ 16 операторов, ≤ 2 вызовов, до выхода), остальное —
//! `goto` на метку **первого** разбора; копии ограничены страховкой
//! (`max(операторы, 2048)`); печать C ограничена по байтам.
//!
//! Рядом — то, без чего `goto` на первую копию и точки слияния с ранними
//! выходами неверны: рука в точку слияния пуста (общий `return` один),
//! `goto` внутрь цикла и руки `switch` исполняется как в C, печать
//! `switch` не проваливается туда, куда дерево не идёт.

mod common;
use common::ORIGIN;
use vect_analysis::oracle2::seed_machine;
use vect_decomp::high::{ExprId, ExprKind, HighBlock, HighFunc, Stmt, TypeHint, VarId, VarOrigin};
use vect_decomp::{
    Abi, Budget, DiagnosticKind, Profile, Region, Signature, Structured, build_structure,
    copy_stats, emit_c, emit_c_capped, eval_high, eval_structure,
};
use vect_ir::{BlockId, CfgBuilder, OpCode, Varnode};
use vect_vir_interp::states::states;

const EAX: Varnode = Varnode { space: vect_ir::Space::Register, offset: 0, size: 4 };
/// Уровней развилок: без политики 2^24 копий последнего блока.
const LEVELS: u64 = 24;

struct Chain {
    high: HighFunc,
    eax: VarId,
    cfg: CfgBuilder,
}

impl Chain {
    fn new() -> (Self, ExprId, ExprId) {
        let mut high = HighFunc::empty();
        let eax = high.intern_var(
            "eax".into(),
            TypeHint::Unsigned { size: 4 },
            VarOrigin::LiveOut { slot: 0 },
        );
        let mut reg = |name: &str, slot| {
            let v = high.intern_var(
                name.into(),
                TypeHint::Unsigned { size: 4 },
                VarOrigin::LiveOut { slot },
            );
            high.intern(ExprKind::Var(v))
        };
        let (ecx, edx) = (reg("ecx", 8), reg("edx", 16));
        (Self { high, eax, cfg: CfgBuilder::new(ORIGIN) }, ecx, edx)
    }

    fn cmp(&mut self, e: ExprId, v: u64) -> ExprId {
        let k = self.high.intern(ExprKind::Const { value: v, size: 4 });
        self.high.intern(ExprKind::Op {
            code: OpCode::IntEqual,
            args: [e, k].into_iter().collect(),
            size: 1,
        })
    }

    fn block(&mut self, k: u64) -> BlockId {
        self.cfg.add_block(ORIGIN + k * 0x10, ORIGIN + (k + 1) * 0x10)
    }

    fn push(&mut self, id: BlockId, k: u64, succs: Vec<BlockId>, stmts: Vec<Stmt>) {
        let start = ORIGIN + k * 0x10;
        self.high.blocks.push(HighBlock {
            id,
            start,
            end: start + 0x10,
            succs,
            preds: Vec::new(),
            stmts,
        });
    }

    fn add_eax(&mut self, v: u64, at: u64) -> Stmt {
        let eax = self.high.intern(ExprKind::Var(self.eax));
        let k = self.high.intern(ExprKind::Const { value: v, size: 4 });
        let src = self.high.intern(ExprKind::Op {
            code: OpCode::IntAdd,
            args: [eax, k].into_iter().collect(),
            size: 4,
        });
        Stmt::Assign { dst: self.eax, src, addr: at }
    }

    /// `n` операторов `eax += c`, затем `return` — блок `k`.
    fn tail(&mut self, n: u64, c: u64, k: u64) -> Vec<Stmt> {
        let at = ORIGIN + k * 0x10;
        let mut v: Vec<Stmt> = (0..n).map(|j| self.add_eax(c + j, at)).collect();
        v.push(Stmt::Return { val: None, addr: at + 0xf });
        v
    }

    fn finish(mut self) -> HighFunc {
        let edges: Vec<(BlockId, BlockId)> =
            self.high.blocks.iter().flat_map(|b| b.succs.iter().map(move |&s| (b.id, s))).collect();
        for (from, to) in edges {
            if let Some(b) = self.high.blocks.iter_mut().find(|b| b.id == to) {
                b.preds.push(from);
            }
        }
        self.high
    }
}

fn branch(cond: Option<ExprId>, taken: BlockId, fall: Option<BlockId>, addr: u64) -> Stmt {
    Stmt::Branch { cond, taken, fall, leave: None, addr }
}

/// ```text
/// X_i: ecx == 0 ? X_{i+1} : Y_i      Y_i: eax += i; edx == 0 ? X_{i+1} : R
/// X_N: eax += 1000; return           R:   r_stmts × eax += …; return
/// ```
/// Выход функции — постдоминатор `X_i` (из `Y_i` можно вернуться через
/// `R`), так что без ранних выходов `X_{i+1}` строится в обеих руках.
fn chain(r_stmts: u64) -> (HighFunc, BlockId, BlockId) {
    let (mut f, ecx, edx) = Chain::new();
    let xs: Vec<BlockId> = (0..=LEVELS).map(|i| f.block(2 * i)).collect();
    let ys: Vec<BlockId> = (0..LEVELS).map(|i| f.block(2 * i + 1)).collect();
    let r = f.block(2 * LEVELS + 1);
    let cx = f.cmp(ecx, 0);
    let cd = f.cmp(edx, 0);
    f.high.entry = Some(xs[0]);
    for i in 0..LEVELS as usize {
        let (x, y, next) = (xs[i], ys[i], xs[i + 1]);
        let (kx, ky) = (2 * i as u64, 2 * i as u64 + 1);
        f.push(x, kx, vec![next, y], vec![branch(Some(cx), next, Some(y), ORIGIN + kx * 0x10)]);
        let add = f.add_eax(i as u64 + 1, ORIGIN + ky * 0x10);
        f.push(
            y,
            ky,
            vec![next, r],
            vec![add, branch(Some(cd), next, Some(r), ORIGIN + ky * 0x10 + 4)],
        );
    }
    let last = xs[LEVELS as usize];
    let tail = f.tail(1, 1000, 2 * LEVELS);
    f.push(last, 2 * LEVELS, Vec::new(), tail);
    let tail = f.tail(r_stmts, 500, 2 * LEVELS + 1);
    f.push(r, 2 * LEVELS + 1, Vec::new(), tail);
    (f.finish(), last, r)
}

/// Сколько раз дерево печатает лист блока `b` (общие узлы DAG — в каждом
/// месте): по регионам снизу вверх, без обхода дерева.
fn printed_leaves(st: &Structured, b: BlockId) -> u64 {
    let mut n = vec![0u64; st.regions.len()];
    // Дети интернируются раньше родителей.
    for (i, r) in st.regions.iter().enumerate() {
        n[i] = match r {
            Region::Leaf(x) => u64::from(*x == b),
            Region::Seq(xs) => xs.iter().map(|x| n[x.index()]).sum(),
            Region::If { then, els, .. } => n[then.index()] + els.map_or(0, |e| n[e.index()]),
            Region::While { body, .. }
            | Region::DoWhile { body, .. }
            | Region::For { body, .. } => n[body.index()],
            Region::Switch { cases, default, .. } => {
                cases.iter().map(|c| n[c.1.index()]).sum::<u64>()
                    + default.map_or(0, |d| n[d.index()])
            }
            _ => 0,
        };
    }
    st.root.map_or(0, |r| n[r.index()])
}

/// Дерево исполняется как High на всех четырёх сочетаниях `ecx`/`edx`.
fn agrees(high: &HighFunc, st: &Structured, end: u64) {
    for (ecx, edx) in [(0u64, 0u64), (1, 0), (1, 1), (0, 1)] {
        let mut s = states()[0].clone();
        s.gp[1] = ecx;
        s.gp[2] = edx;
        let mut m_high = seed_machine(&s, 64, None);
        let mut m_tree = seed_machine(&s, 64, None);
        let a = eval_high(&mut m_high, high, ORIGIN, end);
        let b = eval_structure(&mut m_tree, st, high, ORIGIN, end);
        assert_eq!(a, b, "ecx={ecx} edx={edx}: High {a:?}, tree {b:?}");
        assert_eq!(m_high.read(&EAX).unwrap(), m_tree.read(&EAX).unwrap(), "ecx={ecx} edx={edx}");
    }
}

/// Малый общий выход `R` (`return` без операторов): рука в него — ранний
/// выход, развилки сходятся на `X_{i+1}`, и копий почти нет — ни одного
/// `goto`, а не 2^24 копий (до RV-F4) или сотни тысяч операторов (0d89d21).
#[test]
fn early_returns_give_the_chain_a_join_instead_of_copies() {
    let (high, last, _) = chain(0);
    let p = build_structure(&high, None, None, Budget::deterministic(Profile::Default));
    assert!(p.done, "{:?}", p.diagnostics);
    let st = &p.value;
    let stats = copy_stats(&high, st);
    assert_eq!(stats.gotos, 0, "early returns need no goto");
    // Малы только последние уровни (цена дерева `X_{N-3}` — 15 операторов):
    // их хвост копируется в обе руки своей развилки, не выше.
    assert!(stats.copied() <= 32, "{stats:?}: only small tails are copied");
    assert!(printed_leaves(st, last) <= 16, "X_N printed {} times", printed_leaves(st, last));
    agrees(&high, st, ORIGIN + (2 * LEVELS + 2) * 0x10);
}

/// Большой общий выход `R` (20 операторов): он не малый хвост, ранних
/// выходов нет, `X_{i+1}` достижим из обеих рук. Повторный вход в большой
/// хвост — `goto`, а не копия: `R` печатается один раз, копий — только
/// малых хвостов, дерево исполняется как High.
#[test]
fn a_large_shared_tail_is_printed_once_and_reached_by_goto() {
    let (high, _, r) = chain(20);
    let p = build_structure(&high, None, None, Budget::deterministic(Profile::Default));
    assert!(p.done, "{:?}", p.diagnostics);
    let st = &p.value;
    let stats = copy_stats(&high, st);
    assert_eq!(printed_leaves(st, r), 1, "the large tail is not copied");
    assert!(stats.gotos > 0, "re-entering a large tail is a goto");
    assert!(stats.copied() <= 64, "{stats:?}: copies are small tails only");
    agrees(&high, st, ORIGIN + (2 * LEVELS + 2) * 0x10);
}

/// `B_i: ecx == i ? T : B_{i+1}`, `T` — 15 операторов и `return` (малый
/// хвост). Каждая рука в `T` — ранний выход с копией `T`; копии кончаются
/// на страховке (2048 операторов), дальше — `goto` на метку **первой**
/// копии: метка не переезжает на каждую новую копию (прежний
/// `labels.insert` в `Fin::Block`).
#[test]
fn copies_stop_at_the_backstop_and_goto_the_first_copy() {
    const N: u64 = 300;
    let (mut f, ecx, _) = Chain::new();
    let bs: Vec<BlockId> = (0..=N).map(|i| f.block(i)).collect();
    let t = f.block(N + 1);
    f.high.entry = Some(bs[0]);
    for i in 0..N as usize {
        let c = f.cmp(ecx, i as u64 + 7);
        let at = ORIGIN + i as u64 * 0x10;
        f.push(bs[i], i as u64, vec![t, bs[i + 1]], vec![branch(Some(c), t, Some(bs[i + 1]), at)]);
    }
    let tail = f.tail(1, 2, N);
    f.push(bs[N as usize], N, Vec::new(), tail);
    let tail = f.tail(15, 0x100, N + 1);
    f.push(t, N + 1, Vec::new(), tail);
    let high = f.finish();
    let p = build_structure(&high, None, None, Budget::deterministic(Profile::Default));
    assert!(p.done, "{:?}", p.diagnostics);
    let st = &p.value;
    let stats = copy_stats(&high, st);
    assert!(stats.gotos > 0, "past the backstop a copy becomes a goto");
    assert!(stats.copied() <= 2048, "{stats:?}: the backstop bounds copies");
    assert!(printed_leaves(st, t) > 100, "small tails are copied up to the backstop");
    // Метка `T` стоит на первой копии: первая строка за меткой встречается
    // в тексте впервые сразу за ней.
    let abi = Abi::for_bits(64);
    let c = emit_c(&high, st, &Signature::bottom(&abi), ORIGIN, 64, None);
    let label = format!("L_{}:\n", t.index());
    let at = c.text.find(&label).unwrap_or_else(|| panic!("no {label:?} in\n{}", c.text));
    let next = c.text[at + label.len()..].lines().next().unwrap().trim().to_owned();
    let first = c.text.find(&next).unwrap();
    assert!(first > at, "{label:?} is not on the first copy of T ({next:?} printed before it)");
    for (i, ecx) in [(0usize, 7u64), (1, 8), (2, 250), (3, 306), (4, 5000)] {
        let mut s = states()[i].clone();
        s.gp[1] = ecx;
        let mut m_high = seed_machine(&s, 64, None);
        let mut m_tree = seed_machine(&s, 64, None);
        let end = ORIGIN + (N + 2) * 0x10;
        let a = eval_high(&mut m_high, &high, ORIGIN, end);
        let b = eval_structure(&mut m_tree, st, &high, ORIGIN, end);
        assert_eq!(a, b, "ecx={ecx}");
        assert_eq!(m_high.read(&EAX).unwrap(), m_tree.read(&EAX).unwrap(), "ecx={ecx}");
    }
}

/// Предел байт печати: текст обрывается явной отметкой, диагностика
/// `BudgetExhausted` (снимает `done` у `decompile`), спанов за пределом нет.
#[test]
fn printed_c_stops_at_the_byte_cap_with_a_marker() {
    let (high, _, _) = chain(20);
    let p = build_structure(&high, None, None, Budget::deterministic(Profile::Default));
    let abi = Abi::for_bits(64);
    let sig = Signature::bottom(&abi);
    let full = emit_c(&high, &p.value, &sig, ORIGIN, 64, None);
    assert!(full.diagnostics.iter().all(|d| d.kind != DiagnosticKind::BudgetExhausted));
    let cap = full.text.len() / 3;
    let c = emit_c_capped(&high, &p.value, &sig, ORIGIN, 64, None, None, None, cap);
    assert!(c.text.len() < cap + 200, "{} bytes past a cap of {cap}", c.text.len());
    assert!(c.text.contains("печать C прервана"), "no truncation marker:\n{}", c.text);
    assert!(c.text.ends_with("}\n"));
    assert!(c.text.starts_with(&full.text[..cap / 2]), "the kept part is the same text");
    assert!(
        c.diagnostics.iter().any(|d| d.kind == DiagnosticKind::BudgetExhausted),
        "{:?}",
        c.diagnostics
    );
    let lines = c.text.lines().count() as u32;
    assert!(c.spans.iter().all(|s| s.line <= lines), "a span past the kept text");
}

/// Общий `return` двух рук — точка слияния: рука до него пуста, `return`
/// печатается один раз. Прежде рука в точку слияния, которая сама выход,
/// строила его копию, а за `if` он строился ещё раз (`if (c) { …; return; }
/// else { …; return; } return;`).
#[test]
fn a_shared_return_is_the_join_and_is_printed_once() {
    let (mut f, ecx, _) = Chain::new();
    let [x, t, e, r] = [0, 1, 2, 3].map(|k| f.block(k));
    f.high.entry = Some(x);
    let c = f.cmp(ecx, 0);
    f.push(x, 0, vec![t, e], vec![branch(Some(c), t, Some(e), ORIGIN)]);
    let s = f.add_eax(0x111, ORIGIN + 0x10);
    f.push(t, 1, vec![r], vec![s, branch(None, r, None, ORIGIN + 0x18)]);
    let s = f.add_eax(0x222, ORIGIN + 0x20);
    f.push(e, 2, vec![r], vec![s, branch(None, r, None, ORIGIN + 0x28)]);
    let tail = f.tail(1, 0x333, 3);
    f.push(r, 3, Vec::new(), tail);
    let high = f.finish();
    let p = build_structure(&high, None, None, Budget::deterministic(Profile::Default));
    assert!(p.done, "{:?}", p.diagnostics);
    assert_eq!(copy_stats(&high, &p.value).copied(), 0, "{:?}", p.value);
    let abi = Abi::for_bits(64);
    let text = emit_c(&high, &p.value, &Signature::bottom(&abi), ORIGIN, 64, None).text;
    // It is the end of a `void` function, where C needs none; an arm with a copy would show one.
    assert_eq!(text.matches("return").count(), 0, "{text}");
    for ecx in [0u64, 1] {
        let mut s = states()[0].clone();
        s.gp[1] = ecx;
        let (mut m_high, mut m_tree) = (seed_machine(&s, 64, None), seed_machine(&s, 64, None));
        let end = ORIGIN + 0x40;
        let a = eval_high(&mut m_high, &high, ORIGIN, end);
        let b = eval_structure(&mut m_tree, &p.value, &high, ORIGIN, end);
        assert_eq!(a, b, "ecx={ecx}");
        assert_eq!(m_high.read(&EAX).unwrap(), m_tree.read(&EAX).unwrap(), "ecx={ecx}");
    }
}

/// Блоки `a: eax += 0x111`, `b: eax += 0x222`, `c: eax += 0x333`, `r: return`
/// — для деревьев, собранных руками.
fn four_leaves() -> (HighFunc, [BlockId; 4], ExprId, VarId) {
    let (mut f, ecx, _) = Chain::new();
    let ids = [0, 1, 2, 3].map(|k| f.block(k));
    f.high.entry = Some(ids[0]);
    for (k, v) in [(0u64, 0x111u64), (1, 0x222), (2, 0x333)] {
        let at = ORIGIN + k * 0x10;
        let s = f.add_eax(v, at);
        // Запись в память: печать её не выбросит (`eax` функции без
        // возврата мёртв), а тест видит, какие листья напечатаны.
        let g = 0x1_4000_9000 + k * 4;
        let addr = f.high.intern(ExprKind::Const { value: g, size: 8 });
        let val = f.high.intern(ExprKind::Const { value: v, size: 4 });
        let class = vect_decomp::high::AliasClass::Global { addr: g };
        let w = Stmt::Store { addr, val, size: 4, class, addr_insn: at + 4 };
        f.push(ids[k as usize], k, vec![ids[3]], vec![s, w, branch(None, ids[3], None, at + 8)]);
    }
    f.push(ids[3], 3, Vec::new(), vec![Stmt::Return { val: None, addr: ORIGIN + 0x30 }]);
    let eax = f.eax;
    (f.finish(), ids, ecx, eax)
}

/// `eax` дерева на состоянии с `eax = 0`, `ecx = ecx`.
fn tree_eax(high: &HighFunc, st: &Structured, ecx: u64) -> u64 {
    let mut s = states()[0].clone();
    s.gp[0] = 0;
    s.gp[1] = ecx;
    let mut m = seed_machine(&s, 64, None);
    eval_structure(&mut m, st, high, ORIGIN, ORIGIN + 0x40).expect("tree runs");
    m.read(&EAX).unwrap()
}

/// `goto` в тело цикла — как в C: тело доигрывается с метки, дальше цикл
/// идёт своим порядком. Прежде тело исполнялось с метки один раз, и цикл
/// обрывался.
#[test]
fn a_goto_into_a_loop_body_keeps_iterating_the_loop() {
    let (mut high, [a, _, _, r], _, eax) = four_leaves();
    let eax = high.intern(ExprKind::Var(eax));
    let lim = high.intern(ExprKind::Const { value: 0x111 * 5, size: 4 });
    let cond = high.intern(ExprKind::Op {
        code: OpCode::IntLess,
        args: [eax, lim].into_iter().collect(),
        size: 1,
    });
    let mut st = Structured::empty();
    let la = st.intern(Region::Leaf(a));
    let body = st.intern(Region::Seq(vec![la]));
    let lp = st.intern(Region::While { cond, body });
    let go = st.intern(Region::Goto(vect_decomp::Label(7)));
    let lr = st.intern(Region::Leaf(r));
    let ret = st.intern(Region::Return { val: None });
    let root = st.intern(Region::Seq(vec![go, lp, lr, ret]));
    st.labels.insert(vect_decomp::Label(7), la);
    st.root = Some(root);
    // Метка: eax = 0x111, дальше цикл до 0x111 * 5.
    assert_eq!(tree_eax(&high, &st, 0), 0x111 * 5);
}

/// `goto` в руку `switch`: `break` руки — выход из `switch`, дальше код за
/// ним. Прежде `break` уходил из дерева целиком.
#[test]
fn a_goto_into_a_switch_arm_breaks_out_of_the_switch_only() {
    let (high, [a, b, _, r], ecx, _) = four_leaves();
    let mut st = Structured::empty();
    let la = st.intern(Region::Leaf(a));
    let brk = st.intern(Region::Break);
    let arm = st.intern(Region::Seq(vec![la, brk]));
    let sw = st.intern(Region::Switch {
        val: ecx,
        cases: vec![(vect_decomp::SwitchArm::Dense(7), arm)],
        default: None,
        dispatch: None,
    });
    let go = st.intern(Region::Goto(vect_decomp::Label(7)));
    let lb = st.intern(Region::Leaf(b));
    let lr = st.intern(Region::Leaf(r));
    let ret = st.intern(Region::Return { val: None });
    let root = st.intern(Region::Seq(vec![go, sw, lb, lr, ret]));
    st.labels.insert(vect_decomp::Label(7), la);
    st.root = Some(root);
    assert_eq!(tree_eax(&high, &st, 0), 0x111 + 0x222);
}

/// Печать `switch` верна дереву: рука, которая кончается обычным путём, —
/// с `break;` (дерево в следующую руку не проваливается), а рука, чей
/// регион кончается регионом следующей, печатает только своё — в
/// следующую её ведёт проваливание C, без второй копии.
#[test]
fn switch_arms_print_a_break_or_a_real_fallthrough() {
    let (high, [a, b, c, r], ecx, _) = four_leaves();
    let mut st = Structured::empty();
    let la = st.intern(Region::Leaf(a));
    let lb = st.intern(Region::Leaf(b));
    let lc = st.intern(Region::Leaf(c));
    let a_then_b = st.intern(Region::Seq(vec![la, lb]));
    let sw = st.intern(Region::Switch {
        val: ecx,
        cases: vec![
            (vect_decomp::SwitchArm::Dense(1), a_then_b),
            (vect_decomp::SwitchArm::Dense(2), lb),
        ],
        default: Some(lc),
        dispatch: None,
    });
    let lr = st.intern(Region::Leaf(r));
    let ret = st.intern(Region::Return { val: None });
    st.root = Some(st.intern(Region::Seq(vec![sw, lr, ret])));
    let abi = Abi::for_bits(64);
    let text = emit_c(&high, &st, &Signature::bottom(&abi), ORIGIN, 64, None).text;
    // 0x222 = 546: тело `b` один раз; `break` — после `case 2`, до `default`.
    assert_eq!(text.matches("546").count(), 1, "{text}");
    let (case2, brk, dflt) = (
        text.find("case 2:").unwrap(),
        text.find("break;").unwrap(),
        text.find("default:").unwrap(),
    );
    assert!(case2 < brk && brk < dflt, "{text}");
    assert_eq!(text.matches("break;").count(), 1, "{text}");
    // Дерево: ecx=1 — a и b; ecx=2 — b; иначе — c.
    assert_eq!(tree_eax(&high, &st, 1), 0x111 + 0x222);
    assert_eq!(tree_eax(&high, &st, 2), 0x222);
    assert_eq!(tree_eax(&high, &st, 3), 0x333);
}
