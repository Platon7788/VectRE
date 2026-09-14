//! Упрощение деревьев High через e-graph (`egg` 0.11).
//!
//! В граф входят только чистые [`ExprKind::Op`] / `Const` / `Var`. `Load` — непрозрачный
//! лист; `Call` — оператор блока и в граф не попадает. После `Runner` лучший терм
//! записывается обратно, затем [`Meter::spend_egraph`] — превышение лимита не откатывает
//! упрощение.

use std::fmt::{self, Display, Formatter};
use std::str::FromStr;
use std::time::Duration;

use egg::{
    Applier, CostFunction, EGraph, Extractor, Id, Language, PatternAst, RecExpr, Rewrite, Runner,
    SimpleScheduler, StopReason, Subst, Symbol, Var, rewrite,
};
use rustc_hash::{FxHashMap, FxHashSet};
use smallvec::SmallVec;
use vect_ir::{IntrinsicId, OpCode};

use crate::budget::{Exhausted, Meter};
use crate::high::{CallTarget, ExprId, ExprKind, HighFunc, Stmt, TypeHint, VarId};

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
    let recs: Vec<RecExpr<HighLang>> = roots.iter().map(|&r| to_recexpr(high, r)).collect();
    let wall = meter.budget().wall.unwrap_or(Duration::MAX);
    let mut runner = Runner::<HighLang, ()>::default()
        .with_node_limit(meter.budget().egraph_nodes as usize)
        .with_iter_limit(meter.budget().iterations as usize)
        .with_time_limit(wall)
        .with_scheduler(SimpleScheduler);
    for rec in &recs {
        runner = runner.with_expr(rec);
    }
    let runner = runner.run(rules);
    let extracted: Vec<RecExpr<HighLang>> = {
        let extractor = Extractor::new(&runner.egraph, HighCost);
        runner.roots.iter().map(|&id| extractor.find_best(id).1).collect()
    };
    let mut map = FxHashMap::default();
    for (root, best) in roots.iter().copied().zip(extracted) {
        map.insert(root, intern_recexpr(high, &best));
    }
    remap(high, &map);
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
        rewrite!("mul-0"; "(* ?w ?x ?c)" => "?c" if is_zero("?c")),
        rewrite!("mul-0-comm"; "(* ?w ?c ?x)" => "?c" if is_zero("?c")),
        rewrite!("add-sub"; "(- ?w (+ ?wa ?x ?y) ?y)" => "?x"),
        rewrite!("add-sub-comm"; "(- ?w (+ ?wa ?y ?x) ?y)" => "?x"),
        rewrite!("subpiece-zext"; "(subpiece ?w (zext ?wz ?x) ?off)" => "?x"
            if is_zero("?off")
            if width_matches("?w", "?x")),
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
    ]
}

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

fn to_recexpr(high: &HighFunc, root: ExprId) -> RecExpr<HighLang> {
    let mut rec = RecExpr::default();
    let mut memo = FxHashMap::default();
    add_expr(high, root, &mut rec, &mut memo);
    rec
}

fn add_expr(
    high: &HighFunc,
    id: ExprId,
    rec: &mut RecExpr<HighLang>,
    memo: &mut FxHashMap<ExprId, Id>,
) -> Id {
    if let Some(&i) = memo.get(&id) {
        return i;
    }
    let node = match high.expr(id) {
        ExprKind::Const { value, size } => HighLang::Const(ConstVal { value: *value, size: *size }),
        ExprKind::Var(v) => {
            HighLang::Var(VarRef { id: v.0, size: var_size(&high.vars[v.index()].hint) })
        }
        ExprKind::Load { size, .. } => HighLang::Opaque(OpaqueRef { id: id.0, size: *size }),
        ExprKind::Op { code, args, size } => {
            let w = rec.add(HighLang::Width(*size));
            let cs: Vec<Id> = args.iter().map(|&a| add_expr(high, a, rec, memo)).collect();
            let i = rec.add(enode(*code, w, &cs));
            memo.insert(id, i);
            return i;
        }
    };
    let i = rec.add(node);
    memo.insert(id, i);
    i
}

fn enode(code: OpCode, w: Id, args: &[Id]) -> HighLang {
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
            HighLang::Other(op_symbol(code), ch)
        }
    }
}

fn intern_recexpr(high: &mut HighFunc, rec: &RecExpr<HighLang>) -> ExprId {
    let root = rec.root();
    intern_id(high, rec, root, &mut FxHashMap::default())
}

fn intern_id(
    high: &mut HighFunc,
    rec: &RecExpr<HighLang>,
    id: Id,
    memo: &mut FxHashMap<Id, ExprId>,
) -> ExprId {
    if let Some(&e) = memo.get(&id) {
        return e;
    }
    let e = match &rec[id] {
        HighLang::Width(_) => panic!("узел Width не является выражением High"),
        HighLang::Const(c) => high.intern(ExprKind::Const { value: c.value, size: c.size }),
        HighLang::Var(v) => high.intern(ExprKind::Var(VarId(v.id))),
        HighLang::Opaque(o) => ExprId(o.id),
        HighLang::Add([w, a, b]) => intern_op(high, rec, OpCode::IntAdd, *w, &[*a, *b], memo),
        HighLang::Sub([w, a, b]) => intern_op(high, rec, OpCode::IntSub, *w, &[*a, *b], memo),
        HighLang::Mul([w, a, b]) => intern_op(high, rec, OpCode::IntMult, *w, &[*a, *b], memo),
        HighLang::Xor([w, a, b]) => intern_op(high, rec, OpCode::IntXor, *w, &[*a, *b], memo),
        HighLang::And([w, a, b]) => intern_op(high, rec, OpCode::IntAnd, *w, &[*a, *b], memo),
        HighLang::Shl([w, a, b]) => intern_op(high, rec, OpCode::IntLeft, *w, &[*a, *b], memo),
        HighLang::ZExt([w, a]) => intern_op(high, rec, OpCode::IntZExt, *w, &[*a], memo),
        HighLang::SubPiece([w, a, b]) => {
            intern_op(high, rec, OpCode::SubPiece, *w, &[*a, *b], memo)
        }
        HighLang::SLess([w, a, b]) => intern_op(high, rec, OpCode::IntSLess, *w, &[*a, *b], memo),
        HighLang::Other(sym, ids) => {
            let code = opcode_from_symbol(&sym.to_string());
            let (w, args) = ids.split_first().expect("Other несёт ширину");
            intern_op(high, rec, code, *w, args, memo)
        }
    };
    memo.insert(id, e);
    e
}

fn intern_op(
    high: &mut HighFunc,
    rec: &RecExpr<HighLang>,
    code: OpCode,
    w: Id,
    args: &[Id],
    memo: &mut FxHashMap<Id, ExprId>,
) -> ExprId {
    let size = match rec[w] {
        HighLang::Width(s) => s,
        _ => panic!("первый ребёнок операции — Width"),
    };
    let args: SmallVec<[ExprId; 2]> = args.iter().map(|&a| intern_id(high, rec, a, memo)).collect();
    high.intern(ExprKind::Op { code, args, size })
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

fn opcode_from_symbol(s: &str) -> OpCode {
    if let Some(n) = s.strip_prefix("Intrinsic(").and_then(|t| t.strip_suffix(')'))
        && let Ok(n) = n.parse()
    {
        return OpCode::Intrinsic(IntrinsicId(n));
    }
    match s {
        "Copy" => OpCode::Copy,
        "IntAdd" => OpCode::IntAdd,
        "IntSub" => OpCode::IntSub,
        "IntMult" => OpCode::IntMult,
        "IntNegate" => OpCode::IntNegate,
        "IntNot" => OpCode::IntNot,
        "IntAnd" => OpCode::IntAnd,
        "IntOr" => OpCode::IntOr,
        "IntXor" => OpCode::IntXor,
        "IntLeft" => OpCode::IntLeft,
        "IntRight" => OpCode::IntRight,
        "IntSRight" => OpCode::IntSRight,
        "IntDiv" => OpCode::IntDiv,
        "IntSDiv" => OpCode::IntSDiv,
        "IntRem" => OpCode::IntRem,
        "IntSRem" => OpCode::IntSRem,
        "IntEqual" => OpCode::IntEqual,
        "IntNotEqual" => OpCode::IntNotEqual,
        "IntLess" => OpCode::IntLess,
        "IntSLess" => OpCode::IntSLess,
        "IntLessEqual" => OpCode::IntLessEqual,
        "IntSLessEqual" => OpCode::IntSLessEqual,
        "IntCarry" => OpCode::IntCarry,
        "IntSCarry" => OpCode::IntSCarry,
        "IntSBorrow" => OpCode::IntSBorrow,
        "IntZExt" => OpCode::IntZExt,
        "IntSExt" => OpCode::IntSExt,
        "SubPiece" => OpCode::SubPiece,
        "Piece" => OpCode::Piece,
        "BoolAnd" => OpCode::BoolAnd,
        "BoolOr" => OpCode::BoolOr,
        "BoolNot" => OpCode::BoolNot,
        "Load" => OpCode::Load,
        "Store" => OpCode::Store,
        "Branch" => OpCode::Branch,
        "CBranch" => OpCode::CBranch,
        "BranchInd" => OpCode::BranchInd,
        "Call" => OpCode::Call,
        "CallInd" => OpCode::CallInd,
        "Return" => OpCode::Return,
        other => panic!("неизвестный опкод e-graph: {other}"),
    }
}
