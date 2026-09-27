//! RV-G (ревью, находка 24): развилки на пути к вызову, который не
//! возвращается (`abort()`, `luaG_runerror`), сходятся — без `goto`.
//!
//! Постдоминаторы строятся к виртуальному выходу, и тупики (блок без
//! преемников и без `Return` — CFG режет его на вызове `noreturn`) к нему
//! не ведут: `if (bad) error(); rest` сходится на `rest`. Но блоки, из
//! которых выхода нет вовсе («обречённые»), так постдоминаторов не
//! получали, и каждая развилка перед `abort()` строилась без точки
//! слияния: вторая рука доходила до уже построенного хвоста — `goto`. Для
//! обречённого подграфа тупики ведут в свой виртуальный выход (как у
//! Ghidra/SAILR: `noreturn` — выход для постдоминирования).

mod common;
use common::ORIGIN;
use vect_analysis::oracle2::seed_machine;
use vect_decomp::high::{
    CallTarget, ExprId, ExprKind, HighBlock, HighFunc, Stmt, TypeHint, VarId, VarOrigin,
};
use vect_decomp::{
    Budget, Profile, Region, RegionId, Structured, build_structure, eval_high, eval_structure,
    stmt_coverage,
};
use vect_ir::{BlockId, CfgBuilder, OpCode, Varnode};
use vect_vir_interp::states::states;

const EAX: Varnode = Varnode { space: vect_ir::Space::Register, offset: 0, size: 4 };
const ABORT: u64 = 0x1_4000_9000;
const END: u64 = ORIGIN + 0x60;

struct Fixture {
    high: HighFunc,
    eax: VarId,
    ecx: ExprId,
    edx: ExprId,
    cfg: CfgBuilder,
}

fn fixture() -> Fixture {
    let mut high = HighFunc::empty();
    let eax = high.intern_var(
        "eax".into(),
        TypeHint::Unsigned { size: 4 },
        VarOrigin::LiveOut { slot: 0 },
    );
    let ecx_v = high.intern_var(
        "ecx".into(),
        TypeHint::Unsigned { size: 4 },
        VarOrigin::LiveOut { slot: 8 },
    );
    let edx_v = high.intern_var(
        "edx".into(),
        TypeHint::Unsigned { size: 4 },
        VarOrigin::LiveOut { slot: 16 },
    );
    let ecx = high.intern(ExprKind::Var(ecx_v));
    let edx = high.intern(ExprKind::Var(edx_v));
    Fixture { high, eax, ecx, edx, cfg: CfgBuilder::new(ORIGIN) }
}

impl Fixture {
    fn is_zero(&mut self, e: ExprId) -> ExprId {
        let zero = self.high.intern(ExprKind::Const { value: 0, size: 4 });
        self.high.intern(ExprKind::Op {
            code: OpCode::IntEqual,
            args: [e, zero].into_iter().collect(),
            size: 1,
        })
    }

    fn set_eax(&mut self, v: u64, at: u64) -> Stmt {
        let src = self.high.intern(ExprKind::Const { value: v, size: 4 });
        Stmt::Assign { dst: self.eax, src, addr: at }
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

    /// `preds` из `succs` — как у High из SSA.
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

fn abort_call(addr: u64) -> Stmt {
    Stmt::Call { target: CallTarget::Direct(ABORT), args: Vec::new(), ret: None, addr }
}

/// `if (a) { if (b) eax = 1; else eax = 2; abort(); } return;` — развилка
/// `b` целиком обречена (обе руки сходятся на `abort()`).
///
/// ```text
/// E: a == 0 ? OK : A        A: b == 0 ? B : C
/// B: eax = 1 → D            C: eax = 2 → D
/// D: abort()  (тупик)       OK: return
/// ```
fn error_path_before_abort() -> (HighFunc, BlockId, ExprId) {
    let mut f = fixture();
    let (e, a, b, c, d, ok) =
        (f.block(0), f.block(1), f.block(2), f.block(3), f.block(4), f.block(5));
    let ca = f.is_zero(f.ecx);
    let cb = f.is_zero(f.edx);
    let s1 = f.set_eax(1, ORIGIN + 0x20);
    let s2 = f.set_eax(2, ORIGIN + 0x30);
    f.high.entry = Some(e);
    f.push(e, 0, vec![ok, a], vec![branch(Some(ca), ok, Some(a), ORIGIN)]);
    f.push(a, 1, vec![b, c], vec![branch(Some(cb), b, Some(c), ORIGIN + 0x10)]);
    f.push(b, 2, vec![d], vec![s1, branch(None, d, None, ORIGIN + 0x24)]);
    f.push(c, 3, vec![d], vec![s2, branch(None, d, None, ORIGIN + 0x34)]);
    f.push(d, 4, Vec::new(), vec![abort_call(ORIGIN + 0x40)]);
    f.push(ok, 5, Vec::new(), vec![Stmt::Return { val: None, addr: ORIGIN + 0x50 }]);
    (f.finish(), d, cb)
}

/// Функция, которая не возвращается вовсе: `if (b) eax = 1; else eax = 2;
/// abort();` — выхода нет, обречён каждый блок.
fn function_that_never_returns() -> (HighFunc, BlockId, ExprId) {
    let mut f = fixture();
    let (a, b, c, d) = (f.block(1), f.block(2), f.block(3), f.block(4));
    let cb = f.is_zero(f.edx);
    let s1 = f.set_eax(1, ORIGIN + 0x20);
    let s2 = f.set_eax(2, ORIGIN + 0x30);
    f.high.entry = Some(a);
    f.push(a, 1, vec![b, c], vec![branch(Some(cb), b, Some(c), ORIGIN + 0x10)]);
    f.push(b, 2, vec![d], vec![s1, branch(None, d, None, ORIGIN + 0x24)]);
    f.push(c, 3, vec![d], vec![s2, branch(None, d, None, ORIGIN + 0x34)]);
    f.push(d, 4, Vec::new(), vec![abort_call(ORIGIN + 0x40)]);
    (f.finish(), d, cb)
}

fn count(st: &Structured, pred: impl Fn(&Region) -> bool) -> usize {
    let Some(root) = st.root else { return 0 };
    count_in(st, root, pred)
}

/// Узлы поддерева `root`, для которых `pred` (общие узлы — столько раз,
/// сколько их напечатает C).
fn count_in(st: &Structured, root: RegionId, pred: impl Fn(&Region) -> bool) -> usize {
    let mut stack = vec![root];
    let mut n = 0;
    while let Some(id) = stack.pop() {
        let r = st.region(id);
        n += usize::from(pred(r));
        match r {
            Region::Seq(xs) => stack.extend(xs.iter().copied()),
            Region::If { then, els, .. } => {
                stack.push(*then);
                stack.extend(*els);
            }
            Region::While { body, .. }
            | Region::DoWhile { body, .. }
            | Region::For { body, .. } => stack.push(*body),
            Region::Switch { cases, default, .. } => {
                stack.extend(cases.iter().map(|c| c.1));
                stack.extend(*default);
            }
            _ => {}
        }
    }
    n
}

/// `if/else` с условием `cond` в дереве.
fn find_if_else(st: &Structured, cond: ExprId) -> Option<RegionId> {
    let mut stack = vec![st.root?];
    while let Some(id) = stack.pop() {
        match st.region(id) {
            Region::If { cond: c, els: Some(_), .. } if *c == cond => return Some(id),
            Region::Seq(xs) => stack.extend(xs.iter().copied()),
            Region::If { then, els, .. } => {
                stack.push(*then);
                stack.extend(*els);
            }
            _ => {}
        }
    }
    None
}

/// Дерево: без `goto`, `abort()` — один лист, после `if/else` развилки
/// `cond` и не внутри неё, и дерево исполняется как High (оракул 2″) на
/// обеих ветках обеих развилок.
fn joins_without_goto(high: &HighFunc, abort_block: BlockId, cond: ExprId, entry: u64) {
    let p = build_structure(high, None, None, Budget::deterministic(Profile::Default));
    assert!(p.done, "{:?}", p.diagnostics);
    stmt_coverage(high, &p.value).unwrap();
    let st = &p.value;
    assert_eq!(count(st, |r| matches!(r, Region::Goto(_))), 0, "goto: {st:#?}");
    assert_eq!(
        count(st, |r| matches!(r, Region::Leaf(b) if *b == abort_block)),
        1,
        "abort() — один лист после if/else: {st:#?}"
    );
    let iff = find_if_else(st, cond).unwrap_or_else(|| panic!("if/else перед abort(): {st:#?}"));
    assert_eq!(
        count_in(st, iff, |r| matches!(r, Region::Leaf(b) if *b == abort_block)),
        0,
        "abort() — после if/else, не в руках: {st:#?}"
    );
    for (ecx, edx) in [(0u64, 0u64), (1, 0), (1, 1), (0, 1)] {
        let mut s = states()[0].clone();
        s.gp[1] = ecx;
        s.gp[2] = edx;
        let mut m_high = seed_machine(&s, 64, None);
        let mut m_tree = seed_machine(&s, 64, None);
        let a = eval_high(&mut m_high, high, entry, END);
        let b = eval_structure(&mut m_tree, st, high, entry, END);
        assert_eq!(a, b, "ecx={ecx} edx={edx}: High {a:?}, дерево {b:?}");
        assert_eq!(m_high.read(&EAX).unwrap(), m_tree.read(&EAX).unwrap(), "ecx={ecx} edx={edx}");
    }
}

#[test]
fn a_branch_on_the_error_path_before_abort_joins_without_goto() {
    let (high, d, cond) = error_path_before_abort();
    joins_without_goto(&high, d, cond, ORIGIN);
}

#[test]
fn a_function_that_never_returns_still_joins_its_branches() {
    let (high, d, cond) = function_that_never_returns();
    joins_without_goto(&high, d, cond, ORIGIN + 0x10);
}
