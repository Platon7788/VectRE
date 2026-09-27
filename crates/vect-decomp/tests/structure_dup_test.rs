//! RV-F4: копии хвостов ограничены — сверх бюджета `goto` на первую копию.
//!
//! Развилка без общего продолжения (одна рука может выйти из функции)
//! строит продолжение в каждой руке заново. Цепочка таких развилок
//! удваивала хвост на каждом уровне: kernel32 `0x1800066c0` печатал 3,3 ГБ
//! C (UI держал такие тексты в снимках — 6 ГиБ после 100 кликов), пока не
//! кончался бюджет операций. Теперь повторный разбор уже разобранного
//! блока ограничен (`dup_budget`: операторов функции + 2^17), дальше —
//! `goto` на метку первого разбора; дерево исполняется как High.

mod common;
use common::ORIGIN;
use vect_analysis::oracle2::seed_machine;
use vect_decomp::high::{ExprId, ExprKind, HighBlock, HighFunc, Stmt, TypeHint, VarId, VarOrigin};
use vect_decomp::{
    Budget, Profile, Region, RegionId, Structured, build_structure, eval_high, eval_structure,
};
use vect_ir::{BlockId, CfgBuilder, OpCode, Varnode};
use vect_vir_interp::states::states;

const EAX: Varnode = Varnode { space: vect_ir::Space::Register, offset: 0, size: 4 };
/// Уровней развилок: без предела 2^24 копий последнего блока — больше
/// бюджета операций (разбор не доходил до конца).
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

    fn is_zero(&mut self, e: ExprId) -> ExprId {
        let zero = self.high.intern(ExprKind::Const { value: 0, size: 4 });
        self.high.intern(ExprKind::Op {
            code: OpCode::IntEqual,
            args: [e, zero].into_iter().collect(),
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
/// X_N: eax += 1000; return           R:   return
/// ```
/// Постдоминатор `X_i` — выход (из `Y_i` можно вернуться), и `X_{i+1}`
/// строится в обеих руках.
fn chain() -> (HighFunc, BlockId) {
    let (mut f, ecx, edx) = Chain::new();
    let xs: Vec<BlockId> = (0..=LEVELS).map(|i| f.block(2 * i)).collect();
    let ys: Vec<BlockId> = (0..LEVELS).map(|i| f.block(2 * i + 1)).collect();
    let r = f.block(2 * LEVELS + 1);
    let cx = f.is_zero(ecx);
    let cd = f.is_zero(edx);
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
    let add = f.add_eax(1000, ORIGIN + 2 * LEVELS * 0x10);
    f.push(
        last,
        2 * LEVELS,
        Vec::new(),
        vec![add, Stmt::Return { val: None, addr: ORIGIN + 2 * LEVELS * 0x10 + 4 }],
    );
    f.push(
        r,
        2 * LEVELS + 1,
        Vec::new(),
        vec![Stmt::Return { val: None, addr: ORIGIN + (2 * LEVELS + 1) * 0x10 }],
    );
    (f.finish(), last)
}

/// Узлы дерева, для которых `pred`, — столько раз, сколько их напечатает C
/// (общие узлы DAG — в каждом месте).
fn count(st: &Structured, pred: impl Fn(&Region) -> bool) -> usize {
    let mut stack: Vec<RegionId> = st.root.into_iter().collect();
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

#[test]
fn a_chain_of_branches_without_joins_copies_tails_within_a_budget() {
    let (high, last) = chain();
    let p = build_structure(&high, None, None, Budget::deterministic(Profile::Default));
    assert!(p.done, "structuring ran out of budget: {:?}", p.diagnostics);
    let st = &p.value;
    let leaves = count(st, |r| matches!(r, Region::Leaf(_)));
    let copies = count(st, |r| matches!(r, Region::Leaf(b) if *b == last));
    let gotos = count(st, |r| matches!(r, Region::Goto(_)));
    // Операторов High ~3 на уровень; копий — в пределах бюджета (2^17 +
    // операторы функции), а не 2^24.
    assert!(leaves < 300_000, "{leaves} leaves printed, {copies} copies of the last block");
    assert!(gotos > 0, "past the budget a copy becomes a goto");
    // Дерево исполняется как High: все четыре пути развилок.
    let end = ORIGIN + (2 * LEVELS + 2) * 0x10;
    for (ecx, edx) in [(0u64, 0u64), (1, 0), (1, 1), (0, 1)] {
        let mut s = states()[0].clone();
        s.gp[1] = ecx;
        s.gp[2] = edx;
        let mut m_high = seed_machine(&s, 64, None);
        let mut m_tree = seed_machine(&s, 64, None);
        let a = eval_high(&mut m_high, &high, ORIGIN, end);
        let b = eval_structure(&mut m_tree, st, &high, ORIGIN, end);
        assert_eq!(a, b, "ecx={ecx} edx={edx}: High {a:?}, tree {b:?}");
        assert_eq!(m_high.read(&EAX).unwrap(), m_tree.read(&EAX).unwrap(), "ecx={ecx} edx={edx}");
    }
}
