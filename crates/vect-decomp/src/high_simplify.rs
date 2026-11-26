//! Упрощение деревьев High через e-graph (`egg` 0.11).
//!
//! В граф входят только чистые [`ExprKind::Op`] / `Const` / `Var`. `Load` — непрозрачный
//! лист; `Call` — оператор блока и в граф не попадает. После `Runner` лучший терм
//! записывается обратно, затем [`Meter::spend_egraph`] — превышение лимита не откатывает
//! упрощение.
//!
//! Правило, которое выбрасывает операнд (`x * 0`, `(x + y) - y`, младшая часть
//! `Piece`), срабатывает только над операндом без `Load` (отказ страницы) и
//! интринсиков ([`effects`]). Деление, которое может отказать
//! ([`crate::high::HighFunc::may_trap`]), отказ не теряет ([`traps`]):
//! деление, которое корень оператора вычислял безусловно, а упрощённый —
//! нет, встаёт перед оператором присваиванием (выход из SSA уберёт его, если
//! равное деление осталось); корень, потерявший условное деление, не
//! упрощается.

use std::fmt::{self, Display, Formatter};
use std::str::FromStr;
use std::time::Duration;

use egg::{
    Applier, CostFunction, EGraph, Extractor, Id, Language, PatternAst, RecExpr, Rewrite, Runner,
    SimpleScheduler, StopReason, Subst, Symbol, Var, rewrite,
};
use rustc_hash::{FxHashMap, FxHashSet};
use smallvec::SmallVec;
use vect_ir::OpCode;

use crate::budget::{Exhausted, Meter};
use crate::high::{CallTarget, ExprId, ExprKind, HighFunc, Stmt, TypeHint, VarId};

mod effects;
mod traps;

egg::define_language! {
    enum HighLang {
        Const(ConstVal),
        Var(VarRef),
        Opaque(OpaqueRef),
        Width(u16),
        "+" = Add([Id; 3]),
        "-" = Sub([Id; 3]),
        "*" = Mul([Id; 3]),
        "^" = Xor([Id; 3]),
        "&" = And([Id; 3]),
        "<<" = Shl([Id; 3]),
        "zext" = ZExt([Id; 2]),
        "subpiece" = SubPiece([Id; 3]),
        "sls" = SLess([Id; 3]),
        Other(Symbol, Vec<Id>),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct ConstVal {
    value: u64,
    size: u16,
}

impl Display for ConstVal {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.value, self.size)
    }
}

impl FromStr for ConstVal {
    type Err = ();
    fn from_str(s: &str) -> Result<Self, ()> {
        let (value, size) = s.split_once(':').ok_or(())?;
        Ok(ConstVal { value: value.parse().map_err(|_| ())?, size: size.parse().map_err(|_| ())? })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct VarRef {
    id: u32,
    size: u16,
}

impl Display for VarRef {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "v{}:{}", self.id, self.size)
    }
}

impl FromStr for VarRef {
    type Err = ();
    fn from_str(s: &str) -> Result<Self, ()> {
        let rest = s.strip_prefix('v').ok_or(())?;
        let (id, size) = rest.split_once(':').ok_or(())?;
        Ok(VarRef { id: id.parse().map_err(|_| ())?, size: size.parse().map_err(|_| ())? })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct OpaqueRef {
    id: u32,
    size: u16,
}

impl Display for OpaqueRef {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "o{}:{}", self.id, self.size)
    }
}

impl FromStr for OpaqueRef {
    type Err = ();
    fn from_str(s: &str) -> Result<Self, ()> {
        let rest = s.strip_prefix('o').ok_or(())?;
        let (id, size) = rest.split_once(':').ok_or(())?;
        Ok(OpaqueRef { id: id.parse().map_err(|_| ())?, size: size.parse().map_err(|_| ())? })
    }
}

/// Упростить чистые деревья `high` в бюджете `meter`.
///
/// # Errors
///
/// [`Exhausted::Egraph`], если после прогона `total_size` превысил лимит;
/// [`Exhausted::Wall`], если `egg::Runner` остановился по времени при
/// `Budget.wall == Some(d)`. Лучший терм к этому моменту уже записан —
/// частичное упрощение, не откат.
pub fn simplify(high: &mut HighFunc, meter: &mut Meter) -> Result<(), Exhausted> {
    simplify_with(high, meter, &rules())
}

/// Ложное правило `x+0 → 0`: оракул 2′ обязан поймать расхождение.
#[doc(hidden)]
pub fn simplify_wrong_add0_to_zero(
    high: &mut HighFunc,
    meter: &mut Meter,
) -> Result<(), Exhausted> {
    simplify_with(high, meter, &wrong_add0_rules())
}

fn simplify_with(
    high: &mut HighFunc,
    meter: &mut Meter,
    rules: &[Rewrite<HighLang, ()>],
) -> Result<(), Exhausted> {
    if meter.budget().egraph_nodes == 0 {
        return Ok(());
    }
    let roots = collect_roots(high);
    if roots.is_empty() {
        return Ok(());
    }
    // Символ `Other` → опкод: обратный путь не разбирает строку (DEC-20),
    // незнакомый символ — не паника, а отказ переписать этот корень.
    let mut ops: FxHashMap<Symbol, OpCode> = FxHashMap::default();
    for &code in RULE_OPS {
        ops.insert(op_symbol(code), code);
    }
    let wall = meter.budget().wall.unwrap_or(Duration::MAX);
    let limit = meter.budget().egraph_nodes as usize;
    let mut runner = Runner::<HighLang, ()>::default()
        .with_node_limit(limit)
        .with_iter_limit(meter.budget().iterations as usize)
        .with_time_limit(wall)
        .with_scheduler(SimpleScheduler);
    for &root in &roots {
        runner = runner.with_expr(&to_recexpr(high, root, &mut ops));
        // MEM-1b: граф уже больше предела узлов — `egg` остановится до
        // первой переписи (`check_limits` в начале итерации), переписывать
        // нечего, а извлечение и обратная запись лишь скопировали бы все
        // деревья функции (вход h3 на краю бюджета SSA: +400 МиБ за вызов).
        // Ответ тот же — исчерпание бюджета e-графа, деревья как были.
        let size = runner.egraph.total_size();
        if size > limit {
            return meter.spend_egraph(u32::try_from(size).unwrap_or(u32::MAX));
        }
    }
    let runner = runner.run(rules);
    let extractor = Extractor::new(&runner.egraph, HighCost);
    let extracted: Vec<RecExpr<HighLang>> =
        runner.roots.iter().map(|&id| extractor.find_best(id).1).collect();
    let mut map = FxHashMap::default();
    let mut lost = Vec::new();
    for ((root, best), &class) in roots.iter().copied().zip(extracted).zip(&runner.roots) {
        // Терм, который не опускается обратно в High (не должно случаться:
        // экстрактор строит его из наших же узлов), оставляет корень как был.
        let Some(e) = intern_recexpr(high, &best, &ops) else { continue };
        if let Some(l) = traps::lost(high, &runner.egraph, &extractor, &mut ops, root, class) {
            map.insert(root, e);
            lost.push((root, l));
        }
    }
    drop(extractor);
    let placed = traps::placements(high, &mut map, &lost);
    remap(high, &map);
    traps::repair(high, &placed);
    if matches!(runner.stop_reason, Some(StopReason::TimeLimit(_))) {
        return Err(Exhausted::Wall(meter.budget().wall.unwrap_or(Duration::MAX)));
    }
    meter.spend_egraph(u32::try_from(runner.egraph.total_size()).unwrap_or(u32::MAX))
}

fn rules() -> Vec<Rewrite<HighLang, ()>> {
    vec![
        rewrite!("add-0"; "(+ ?w ?x ?c)" => "?x" if is_zero("?c")),
        rewrite!("add-0-comm"; "(+ ?w ?c ?x)" => "?x" if is_zero("?c")),
        rewrite!("sub-0"; "(- ?w ?x ?c)" => "?x" if is_zero("?c")),
        rewrite!("mul-1"; "(* ?w ?x ?c)" => "?x" if is_one("?c")),
        rewrite!("mul-1-comm"; "(* ?w ?c ?x)" => "?x" if is_one("?c")),
        // Правило, выбрасывающее операнд, — только над операндом без `Load`
        // и интринсиков ([`effects::pure`]): отказ страницы — наблюдаемый
        // исход. Выброшенное деление вычисляется заново ([`traps`]).
        rewrite!("mul-0"; "(* ?w ?x ?c)" => "?c" if is_zero("?c") if effects::pure("?x")),
        rewrite!("mul-0-comm"; "(* ?w ?c ?x)" => "?c" if is_zero("?c") if effects::pure("?x")),
        // `or r, -1` (MSVC's short `mov r, -1`) and `and r, 0` write the
        // constant and read nothing: kept, the C read the register — a
        // callee's clobber after a `void` call (`call lua_xmove; or eax,
        // -1`) printed as a read of an undefined value.
        rewrite!("and-0"; "(& ?w ?x ?c)" => "?c" if is_zero("?c") if effects::pure("?x")),
        rewrite!("and-0-comm"; "(& ?w ?c ?x)" => "?c" if is_zero("?c") if effects::pure("?x")),
        rewrite!("or-ones"; "(IntOr ?w ?x ?c)" => "?c" if is_ones("?c") if effects::pure("?x")),
        rewrite!("or-ones-comm"; "(IntOr ?w ?c ?x)" => "?c" if is_ones("?c") if effects::pure("?x")),
        rewrite!("add-sub"; "(- ?w (+ ?wa ?x ?y) ?y)" => "?x" if effects::pure("?y")),
        rewrite!("add-sub-comm"; "(- ?w (+ ?wa ?y ?x) ?y)" => "?x" if effects::pure("?y")),
        rewrite!("subpiece-zext"; "(subpiece ?w (zext ?wz ?x) ?off)" => "?x"
            if is_zero("?off")
            if width_matches("?w", "?x")),
        // Младшие `w` байт произведения зависят только от младших `w` байт
        // множителей: `imul r64` x64 поднят как 128-битное произведение
        // расширенных до 16 байт операндов, из которого берут младшие 8
        // (`SubPiece(IntMult(IntSExt(a), IntSExt(b)), 0)` — это `a * b`).
        rewrite!("subpiece-mul-sext"; "(subpiece ?w (* ?wm (IntSExt ?wa ?a) (IntSExt ?wb ?b)) ?off)" => "(* ?w ?a ?b)"
            if is_zero("?off")
            if width_matches("?w", "?a")
            if width_matches("?w", "?b")),
        rewrite!("subpiece-mul-zext"; "(subpiece ?w (* ?wm (zext ?wa ?a) (zext ?wb ?b)) ?off)" => "(* ?w ?a ?b)"
            if is_zero("?off")
            if width_matches("?w", "?a")
            if width_matches("?w", "?b")),
        // Младшая часть `Piece(hi, lo)` шириной `lo` — это `lo` (`addsd`
        // пишет младшую дорожку xmm, `movsd [m], xmm` её же и читает).
        rewrite!("subpiece-piece-low"; "(subpiece ?w (Piece ?wp ?hi ?lo) ?off)" => "?lo"
            if is_zero("?off")
            if width_matches("?w", "?lo")
            if effects::pure("?hi")),
        // Нет `IntSLess(x-y, 0) → IntSLess(x, y)`: это SF wrapping-sub, не SETL (SF⊕OF).
        rewrite!("mul-pow2"; "(* ?w ?x ?c)" => { MulPow2 { w: v("?w"), x: v("?x"), c: v("?c") } }
            if is_pow2("?c")),
        rewrite!("mul-pow2-comm"; "(* ?w ?c ?x)" => { MulPow2 { w: v("?w"), x: v("?x"), c: v("?c") } }
            if is_pow2("?c")),
        rewrite!("mba"; "(+ ?w (^ ?wx ?x ?y) (<< ?ws (& ?wa ?x ?y) ?one))" => "(+ ?w ?x ?y)"
            if is_one("?one")),
        rewrite!("mba-add-comm"; "(+ ?w (<< ?ws (& ?wa ?x ?y) ?one) (^ ?wx ?x ?y))" => "(+ ?w ?x ?y)"
            if is_one("?one")),
        rewrite!("mba-xor-comm"; "(+ ?w (^ ?wx ?y ?x) (<< ?ws (& ?wa ?x ?y) ?one))" => "(+ ?w ?x ?y)"
            if is_one("?one")),
        rewrite!("mba-and-comm"; "(+ ?w (^ ?wx ?x ?y) (<< ?ws (& ?wa ?y ?x) ?one))" => "(+ ?w ?x ?y)"
            if is_one("?one")),
        // `test eax, eax` → `(eax & eax) == 0`: идемпотентность `&` и `|`.
        rewrite!("and-self"; "(& ?w ?x ?x)" => "?x"),
        rewrite!("or-self"; "(IntOr ?w ?x ?x)" => "?x"),
        // Отрицание сравнения — обратное сравнение (`!(a == b)` → `a != b`,
        // `!(a < b)` → `b <= a`: для целых без NaN это тождества).
        rewrite!("not-eq"; "(BoolNot ?w (IntEqual ?wc ?a ?b))" => "(IntNotEqual ?wc ?a ?b)"),
        rewrite!("not-ne"; "(BoolNot ?w (IntNotEqual ?wc ?a ?b))" => "(IntEqual ?wc ?a ?b)"),
        rewrite!("not-lt"; "(BoolNot ?w (IntLess ?wc ?a ?b))" => "(IntLessEqual ?wc ?b ?a)"),
        rewrite!("not-le"; "(BoolNot ?w (IntLessEqual ?wc ?a ?b))" => "(IntLess ?wc ?b ?a)"),
        rewrite!("not-slt"; "(BoolNot ?w (sls ?wc ?a ?b))" => "(IntSLessEqual ?wc ?b ?a)"),
        rewrite!("not-sle"; "(BoolNot ?w (IntSLessEqual ?wc ?a ?b))" => "(sls ?wc ?b ?a)"),
        // Сравнение булева результата сравнения с нулём (`setcc` + `test`):
        // `(c != 0)` — это `c`, `(c == 0)` — его отрицание.
        rewrite!("ne0-eq"; "(IntNotEqual ?w (IntEqual ?wc ?a ?b) ?z)" => "(IntEqual ?wc ?a ?b)" if is_zero("?z")),
        rewrite!("ne0-ne"; "(IntNotEqual ?w (IntNotEqual ?wc ?a ?b) ?z)" => "(IntNotEqual ?wc ?a ?b)" if is_zero("?z")),
        rewrite!("ne0-lt"; "(IntNotEqual ?w (IntLess ?wc ?a ?b) ?z)" => "(IntLess ?wc ?a ?b)" if is_zero("?z")),
        rewrite!("ne0-le"; "(IntNotEqual ?w (IntLessEqual ?wc ?a ?b) ?z)" => "(IntLessEqual ?wc ?a ?b)" if is_zero("?z")),
        rewrite!("ne0-slt"; "(IntNotEqual ?w (sls ?wc ?a ?b) ?z)" => "(sls ?wc ?a ?b)" if is_zero("?z")),
        rewrite!("ne0-sle"; "(IntNotEqual ?w (IntSLessEqual ?wc ?a ?b) ?z)" => "(IntSLessEqual ?wc ?a ?b)" if is_zero("?z")),
        rewrite!("eq0-eq"; "(IntEqual ?w (IntEqual ?wc ?a ?b) ?z)" => "(IntNotEqual ?wc ?a ?b)" if is_zero("?z")),
        rewrite!("eq0-ne"; "(IntEqual ?w (IntNotEqual ?wc ?a ?b) ?z)" => "(IntEqual ?wc ?a ?b)" if is_zero("?z")),
        rewrite!("eq0-lt"; "(IntEqual ?w (IntLess ?wc ?a ?b) ?z)" => "(IntLessEqual ?wc ?b ?a)" if is_zero("?z")),
        rewrite!("eq0-le"; "(IntEqual ?w (IntLessEqual ?wc ?a ?b) ?z)" => "(IntLess ?wc ?b ?a)" if is_zero("?z")),
        rewrite!("eq0-slt"; "(IntEqual ?w (sls ?wc ?a ?b) ?z)" => "(IntSLessEqual ?wc ?b ?a)" if is_zero("?z")),
        rewrite!("eq0-sle"; "(IntEqual ?w (IntSLessEqual ?wc ?a ?b) ?z)" => "(sls ?wc ?b ?a)" if is_zero("?z")),
    ]
}

/// Опкоды, которые правила [`rules`] пишут, а вход может не содержать:
/// обратный путь (`op_parts`) знает символ, только если он есть в `ops`.
const RULE_OPS: &[OpCode] = &[
    OpCode::IntOr,
    OpCode::BoolNot,
    OpCode::IntEqual,
    OpCode::IntNotEqual,
    OpCode::IntLess,
    OpCode::IntLessEqual,
    OpCode::IntSLessEqual,
];

fn wrong_add0_rules() -> Vec<Rewrite<HighLang, ()>> {
    vec![rewrite!("wrong-add-0"; "(+ ?w ?x ?c)" => "?c" if is_zero("?c"))]
}

fn v(s: &'static str) -> Var {
    s.parse().unwrap()
}

fn is_zero(var: &'static str) -> impl Fn(&mut EGraph<HighLang, ()>, Id, &Subst) -> bool {
    class_const(var, |c| c == 0)
}

fn is_one(var: &'static str) -> impl Fn(&mut EGraph<HighLang, ()>, Id, &Subst) -> bool {
    class_const(var, |c| c == 1)
}

/// Every bit of the constant's width set (`-1` of its size).
fn is_ones(var: &'static str) -> impl Fn(&mut EGraph<HighLang, ()>, Id, &Subst) -> bool {
    let var = v(var);
    move |egraph, _, subst| {
        egraph[subst[var]].iter().any(|n| match n {
            HighLang::Const(c) => {
                let mask =
                    if c.size >= 8 { u64::MAX } else { (1u64 << (u32::from(c.size) * 8)) - 1 };
                c.size > 0 && c.value & mask == mask
            }
            _ => false,
        })
    }
}

fn is_pow2(var: &'static str) -> impl Fn(&mut EGraph<HighLang, ()>, Id, &Subst) -> bool {
    class_const(var, pow2_shift)
}

fn class_const(
    var: &'static str,
    pred: fn(u64) -> bool,
) -> impl Fn(&mut EGraph<HighLang, ()>, Id, &Subst) -> bool {
    let var = v(var);
    move |egraph, _, subst| {
        egraph[subst[var]].iter().any(|n| matches!(n, HighLang::Const(c) if pred(c.value)))
    }
}

fn pow2_shift(value: u64) -> bool {
    value > 1 && value.is_power_of_two() && value.trailing_zeros() <= 63
}

fn width_matches(
    w: &'static str,
    x: &'static str,
) -> impl Fn(&mut EGraph<HighLang, ()>, Id, &Subst) -> bool {
    let w = v(w);
    let x = v(x);
    move |egraph, _, subst| size_of(egraph, subst[w]) == size_of(egraph, subst[x])
}

fn size_of(egraph: &EGraph<HighLang, ()>, id: Id) -> Option<u16> {
    egraph[id].iter().find_map(|n| match n {
        HighLang::Width(s) => Some(*s),
        HighLang::Const(c) => Some(c.size),
        HighLang::Var(v) => Some(v.size),
        HighLang::Opaque(o) => Some(o.size),
        HighLang::Add([w, ..])
        | HighLang::Sub([w, ..])
        | HighLang::Mul([w, ..])
        | HighLang::Xor([w, ..])
        | HighLang::And([w, ..])
        | HighLang::Shl([w, ..])
        | HighLang::ZExt([w, _])
        | HighLang::SubPiece([w, ..])
        | HighLang::SLess([w, ..]) => size_of(egraph, *w),
        HighLang::Other(_, ids) => ids.first().and_then(|&w| size_of(egraph, w)),
    })
}

/// `IntMult` дороже сдвига: иначе `x*8` и `x<<3` имеют один `AstSize` и экстрактор
/// оставляет исходное умножение.
struct HighCost;

impl CostFunction<HighLang> for HighCost {
    type Cost = usize;
    fn cost<C>(&mut self, enode: &HighLang, mut costs: C) -> Self::Cost
    where
        C: FnMut(Id) -> Self::Cost,
    {
        let op = match enode {
            HighLang::Mul(_) => 5,
            _ => 1,
        };
        enode.fold(op, |sum, id| sum.saturating_add(costs(id)))
    }
}

#[derive(Debug, Clone)]
struct MulPow2 {
    w: Var,
    x: Var,
    c: Var,
}

impl Applier<HighLang, ()> for MulPow2 {
    fn apply_one(
        &self,
        egraph: &mut EGraph<HighLang, ()>,
        eclass: Id,
        subst: &Subst,
        _searcher_ast: Option<&PatternAst<HighLang>>,
        _rule_name: Symbol,
    ) -> Vec<Id> {
        let Some((n, size)) = egraph[subst[self.c]].iter().find_map(|node| match node {
            HighLang::Const(c) if pow2_shift(c.value) => {
                Some((u64::from(c.value.trailing_zeros()), c.size))
            }
            _ => None,
        }) else {
            return vec![];
        };
        let w = subst[self.w];
        let x = subst[self.x];
        let nconst = egraph.add(HighLang::Const(ConstVal { value: n, size }));
        let shl = egraph.add(HighLang::Shl([w, x, nconst]));
        if egraph.union(eclass, shl) { vec![shl] } else { vec![] }
    }
}

fn collect_roots(high: &HighFunc) -> Vec<ExprId> {
    let mut roots = Vec::new();
    let mut seen = FxHashSet::default();
    let push = |id: ExprId, roots: &mut Vec<ExprId>, seen: &mut FxHashSet<ExprId>| {
        if seen.insert(id) {
            roots.push(id);
        }
    };
    for b in &high.blocks {
        for s in &b.stmts {
            match s {
                Stmt::Assign { src, .. } => push(*src, &mut roots, &mut seen),
                Stmt::Store { addr, val, .. } => {
                    push(*addr, &mut roots, &mut seen);
                    push(*val, &mut roots, &mut seen);
                }
                Stmt::Call { target, args, .. } => {
                    if let CallTarget::Indirect(e) = target {
                        push(*e, &mut roots, &mut seen);
                    }
                    for &a in args {
                        push(a, &mut roots, &mut seen);
                    }
                }
                Stmt::Branch { cond: Some(c), .. } => push(*c, &mut roots, &mut seen),
                Stmt::Return { val: Some(v), .. } => push(*v, &mut roots, &mut seen),
                Stmt::JumpInd { target, .. } => push(*target, &mut roots, &mut seen),
                _ => {}
            }
        }
    }
    let mut stack = roots.clone();
    let mut walked = FxHashSet::default();
    while let Some(id) = stack.pop() {
        if !walked.insert(id) {
            continue;
        }
        match high.expr(id) {
            ExprKind::Load { addr, .. } => {
                push(*addr, &mut roots, &mut seen);
                stack.push(*addr);
            }
            ExprKind::Op { args, .. } => stack.extend(args.iter().copied()),
            _ => {}
        }
    }
    roots
}

fn to_recexpr(
    high: &HighFunc,
    root: ExprId,
    ops: &mut FxHashMap<Symbol, OpCode>,
) -> RecExpr<HighLang> {
    let mut rec = RecExpr::default();
    let mut memo = FxHashMap::default();
    add_expr(high, root, &mut rec, &mut memo, ops);
    rec
}

/// Кадр обхода: войти в узел или, после детей, сложить его в `RecExpr`.
enum Walk<N, W> {
    Enter(N),
    Exit(N, W),
}

/// Дерево `id` в `rec` — постфиксом, стеком вместо рекурсии (глубина дерева —
/// вход). Порядок `rec.add` тот же, что у рекурсивного обхода: `Width` до
/// детей, дети слева направо, узел последним.
fn add_expr(
    high: &HighFunc,
    id: ExprId,
    rec: &mut RecExpr<HighLang>,
    memo: &mut FxHashMap<ExprId, Id>,
    ops: &mut FxHashMap<Symbol, OpCode>,
) -> Id {
    let mut stack = vec![Walk::Enter(id)];
    while let Some(step) = stack.pop() {
        match step {
            Walk::Enter(e) => {
                if memo.contains_key(&e) {
                    continue;
                }
                let node = match high.expr(e) {
                    ExprKind::Const { value, size } => {
                        HighLang::Const(ConstVal { value: *value, size: *size })
                    }
                    ExprKind::Var(v) => HighLang::Var(VarRef {
                        id: v.0,
                        size: high.vars.get(v.index()).map_or(0, |x| var_size(&x.hint)),
                    }),
                    ExprKind::Load { size, .. } => {
                        HighLang::Opaque(OpaqueRef { id: e.0, size: *size })
                    }
                    ExprKind::Op { size, args, .. } => {
                        let w = rec.add(HighLang::Width(*size));
                        stack.push(Walk::Exit(e, w));
                        stack.extend(args.iter().rev().map(|&a| Walk::Enter(a)));
                        continue;
                    }
                };
                let i = rec.add(node);
                memo.insert(e, i);
            }
            Walk::Exit(e, w) => {
                let ExprKind::Op { code, args, .. } = high.expr(e) else { continue };
                let cs: Vec<Id> = args.iter().map(|a| memo[a]).collect();
                let i = rec.add(enode(*code, w, &cs, ops));
                memo.insert(e, i);
            }
        }
    }
    memo[&id]
}

fn enode(code: OpCode, w: Id, args: &[Id], ops: &mut FxHashMap<Symbol, OpCode>) -> HighLang {
    match (code, args) {
        (OpCode::IntAdd, [a, b]) => HighLang::Add([w, *a, *b]),
        (OpCode::IntSub, [a, b]) => HighLang::Sub([w, *a, *b]),
        (OpCode::IntMult, [a, b]) => HighLang::Mul([w, *a, *b]),
        (OpCode::IntXor, [a, b]) => HighLang::Xor([w, *a, *b]),
        (OpCode::IntAnd, [a, b]) => HighLang::And([w, *a, *b]),
        (OpCode::IntLeft, [a, b]) => HighLang::Shl([w, *a, *b]),
        (OpCode::IntZExt, [a]) => HighLang::ZExt([w, *a]),
        (OpCode::SubPiece, [a, b]) => HighLang::SubPiece([w, *a, *b]),
        (OpCode::IntSLess, [a, b]) => HighLang::SLess([w, *a, *b]),
        (code, _) => {
            let mut ch = Vec::with_capacity(args.len() + 1);
            ch.push(w);
            ch.extend_from_slice(args);
            let sym = op_symbol(code);
            ops.insert(sym, code);
            HighLang::Other(sym, ch)
        }
    }
}

/// Опкод, ширина и дети узла операции `node`; `None` — узел не операция
/// (лист) или сложен не нами (нет ширины первым ребёнком, символ не из
/// `ops`).
fn op_parts<'r>(
    rec: &'r RecExpr<HighLang>,
    node: &'r HighLang,
    ops: &FxHashMap<Symbol, OpCode>,
) -> Option<(OpCode, u16, &'r [Id])> {
    let (code, ids): (OpCode, &[Id]) = match node {
        HighLang::Add(ids) => (OpCode::IntAdd, ids),
        HighLang::Sub(ids) => (OpCode::IntSub, ids),
        HighLang::Mul(ids) => (OpCode::IntMult, ids),
        HighLang::Xor(ids) => (OpCode::IntXor, ids),
        HighLang::And(ids) => (OpCode::IntAnd, ids),
        HighLang::Shl(ids) => (OpCode::IntLeft, ids),
        HighLang::ZExt(ids) => (OpCode::IntZExt, ids),
        HighLang::SubPiece(ids) => (OpCode::SubPiece, ids),
        HighLang::SLess(ids) => (OpCode::IntSLess, ids),
        HighLang::Other(sym, ids) => (*ops.get(sym)?, ids.as_slice()),
        HighLang::Const(_) | HighLang::Var(_) | HighLang::Opaque(_) | HighLang::Width(_) => {
            return None;
        }
    };
    let (w, args) = ids.split_first()?;
    match rec[*w] {
        HighLang::Width(size) => Some((code, size, args)),
        _ => None,
    }
}

/// Лучший терм обратно в арену High. Стеком, не рекурсией; порядок
/// `high.intern` — постфикс, как у рекурсивного обхода. `None` — терм не из
/// наших узлов (ширина-выражение, чужой символ): корень остаётся прежним.
fn intern_recexpr(
    high: &mut HighFunc,
    rec: &RecExpr<HighLang>,
    ops: &FxHashMap<Symbol, OpCode>,
) -> Option<ExprId> {
    let root = rec.root();
    let mut memo: FxHashMap<Id, ExprId> = FxHashMap::default();
    let mut stack = vec![Walk::Enter(root)];
    while let Some(step) = stack.pop() {
        match step {
            Walk::Enter(id) => {
                if memo.contains_key(&id) {
                    continue;
                }
                let e = match &rec[id] {
                    HighLang::Width(_) => return None,
                    HighLang::Const(c) => {
                        high.intern(ExprKind::Const { value: c.value, size: c.size })
                    }
                    HighLang::Var(v) => high.intern(ExprKind::Var(VarId(v.id))),
                    HighLang::Opaque(o) => ExprId(o.id),
                    node => {
                        let (_, _, args) = op_parts(rec, node, ops)?;
                        stack.push(Walk::Exit(id, ()));
                        stack.extend(args.iter().rev().map(|&a| Walk::Enter(a)));
                        continue;
                    }
                };
                memo.insert(id, e);
            }
            Walk::Exit(id, ()) => {
                let (code, size, args) = op_parts(rec, &rec[id], ops)?;
                let args: SmallVec<[ExprId; 2]> =
                    args.iter().map(|a| memo.get(a).copied()).collect::<Option<_>>()?;
                let e = high.intern(ExprKind::Op { code, args, size });
                memo.insert(id, e);
            }
        }
    }
    memo.get(&root).copied()
}

fn remap(high: &mut HighFunc, map: &FxHashMap<ExprId, ExprId>) {
    let rewrite = |id: &mut ExprId| {
        if let Some(&n) = map.get(id) {
            *id = n;
        }
    };
    for e in &mut high.exprs {
        match e {
            ExprKind::Load { addr, .. } => rewrite(addr),
            ExprKind::Op { args, .. } => {
                for a in args.iter_mut() {
                    rewrite(a);
                }
            }
            _ => {}
        }
    }
    for b in &mut high.blocks {
        for s in &mut b.stmts {
            match s {
                Stmt::Assign { src, .. } => rewrite(src),
                Stmt::Store { addr, val, .. } => {
                    rewrite(addr);
                    rewrite(val);
                }
                Stmt::Call { target, args, .. } => {
                    if let CallTarget::Indirect(e) = target {
                        rewrite(e);
                    }
                    for a in args {
                        rewrite(a);
                    }
                }
                Stmt::Branch { cond: Some(c), .. } => rewrite(c),
                Stmt::Return { val: Some(v), .. } => rewrite(v),
                Stmt::JumpInd { target, .. } => rewrite(target),
                _ => {}
            }
        }
    }
}

fn var_size(hint: &TypeHint) -> u16 {
    match *hint {
        TypeHint::Unsigned { size }
        | TypeHint::Signed { size }
        | TypeHint::Pointer { size }
        | TypeHint::Unknown { size } => size,
    }
}

fn op_symbol(code: OpCode) -> Symbol {
    match code {
        OpCode::Intrinsic(id) => format!("Intrinsic({})", id.0).into(),
        other => format!("{other:?}").into(),
    }
}
