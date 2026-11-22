//! Divisions a simplified root no longer evaluates.
//!
//! An e-graph rule that drops an operand (`x * 0`, `(x + y) - y`, the low
//! part of a `Piece`) drops a division in it too. x86 keeps registers in
//! eight-byte slots, so the upper lane of a register often holds a value
//! (a quotient or remainder) whose division the code evaluates elsewhere as
//! well; reading the low lane drops it. The division still traps on the
//! machine, so it must stay evaluated: a division the old root evaluates
//! unconditionally and the new one does not — not even as its simplified
//! form or its twin (a class dividing the same operand classes with the
//! same signedness) — goes before each statement that
//! evaluates that root unconditionally, as `v = x / y` (out of SSA drops it
//! again when an equal division stays, `out_of_ssa`'s `dce`). A root that
//! would lose a division it evaluates only under `&&`/`||`, or that some
//! statement evaluates only there, is not simplified.
use super::*;
use crate::high::VarOrigin;
use crate::high::division::divisions;

/// Upper bound on the nodes [`placements`] walks.
const MAX_WALK: usize = 1 << 20;

/// The expressions statement `s` holds directly.
fn stmt_exprs(s: &Stmt) -> Vec<ExprId> {
    match s {
        Stmt::Assign { src, .. } => vec![*src],
        Stmt::Store { addr, val, .. } => vec![*addr, *val],
        Stmt::Call { target, args, .. } => {
            let mut v = args.clone();
            if let CallTarget::Indirect(e) = target {
                v.push(*e);
            }
            v
        }
        Stmt::Branch { cond, .. } => cond.iter().copied().collect(),
        Stmt::Return { val, .. } => val.iter().copied().collect(),
        Stmt::JumpInd { target, .. } => vec![*target],
    }
}

/// The divisions that may trap which root `old` evaluates unconditionally
/// and its extracted best term (of class `root`) does not; `None`: the term
/// must not replace `old` (it loses a conditional one, or a bound was hit).
/// A division stays when the term reaches, through best nodes, a class whose
/// best node divides with the same signedness the classes of its operands —
/// its own class or its twin's (quotient and remainder of one `div`).
pub(super) fn lost(
    high: &HighFunc,
    egraph: &EGraph<HighLang, ()>,
    extractor: &Extractor<'_, HighCost, HighLang, ()>,
    ops: &mut FxHashMap<Symbol, OpCode>,
    old: ExprId,
    root: Id,
) -> Option<Vec<ExprId>> {
    let (mut all, mut unconditional) = (Vec::new(), Vec::new());
    divisions(high, old, true, &mut all)?;
    if all.is_empty() {
        return Some(Vec::new());
    }
    divisions(high, old, false, &mut unconditional)?;
    let (kept_all, kept_unconditional) = reached_divisions(egraph, extractor, root)?;
    let mut out = Vec::new();
    for d in all {
        let ExprKind::Op { code, args, .. } = high.expr(d) else { return None };
        let [x, y] = args[..] else { return None };
        let key = (
            code.division_signedness()?,
            egraph.find(egraph.lookup_expr(&to_recexpr(high, x, ops))?),
            egraph.find(egraph.lookup_expr(&to_recexpr(high, y, ops))?),
        );
        let conditional = !unconditional.contains(&d);
        if (if conditional { &kept_all } else { &kept_unconditional }).contains(&key) {
            continue;
        }
        if conditional {
            return None;
        }
        out.push(d);
    }
    Some(out)
}

/// A division as the e-graph sees it: signedness and operand classes.
type DivisionKey = (bool, Id, Id);

/// The divisions that may trap which the best term of class `root`
/// evaluates: at all, and unconditionally (not under the right side of
/// `&&`/`||`); `None` past the bound.
fn reached_divisions(
    egraph: &EGraph<HighLang, ()>,
    extractor: &Extractor<'_, HighCost, HighLang, ()>,
    root: Id,
) -> Option<(FxHashSet<DivisionKey>, FxHashSet<DivisionKey>)> {
    let (mut all, mut unconditional) = (FxHashSet::default(), FxHashSet::default());
    let mut stack = vec![(egraph.find(root), true)];
    let mut seen: FxHashSet<(Id, bool)> = FxHashSet::default();
    while let Some((class, always)) = stack.pop() {
        if seen.len() > MAX_WALK {
            return None;
        }
        if !seen.insert((class, always)) {
            continue;
        }
        let node = extractor.find_best_node(class);
        if let HighLang::Other(sym, ids) = node {
            if let Some(key) = division_key(egraph, sym.as_str(), ids) {
                all.insert(key);
                if always {
                    unconditional.insert(key);
                }
            }
            if matches!(sym.as_str(), "BoolAnd" | "BoolOr") {
                // ids: width, left, right — the right may not run.
                for (i, &c) in ids.iter().enumerate() {
                    stack.push((egraph.find(c), always && i <= 1));
                }
                continue;
            }
        }
        stack.extend(node.children().iter().map(|&c| (egraph.find(c), always)));
    }
    Some((all, unconditional))
}

/// The key of node `Other(sym, [w, x, y])` when it is a division that may
/// trap ([`op_symbol`] names the opcode; a constant divisor in `y`'s class
/// decides).
fn division_key(egraph: &EGraph<HighLang, ()>, sym: &str, ids: &[Id]) -> Option<DivisionKey> {
    let code = match sym {
        "IntDiv" => OpCode::IntDiv,
        "IntSDiv" => OpCode::IntSDiv,
        "IntRem" => OpCode::IntRem,
        "IntSRem" => OpCode::IntSRem,
        _ => return None,
    };
    let [_, x, y] = ids[..] else { return None };
    let divisor = egraph[y].iter().find_map(|n| match n {
        HighLang::Const(c) => Some((c.value, c.size)),
        _ => None,
    });
    code.division_may_trap(divisor)
        .then(|| (code.division_signedness().unwrap_or(false), egraph.find(x), egraph.find(y)))
}

/// Where the divisions `lost` by their roots go: before each statement
/// that evaluates the root unconditionally (block, statement, division).
/// A root some statement evaluates only conditionally — or past the
/// bound — leaves `map` and stays as it was. Runs before [`remap`]: the
/// statements still hold the old roots.
pub(super) fn placements(
    high: &HighFunc,
    map: &mut FxHashMap<ExprId, ExprId>,
    lost: &[(ExprId, Vec<ExprId>)],
) -> Vec<(usize, usize, ExprId)> {
    let roots: FxHashMap<ExprId, &[ExprId]> =
        lost.iter().filter(|(_, l)| !l.is_empty()).map(|(r, l)| (*r, l.as_slice())).collect();
    if roots.is_empty() {
        return Vec::new();
    }
    let mut out: Vec<(usize, usize, ExprId, ExprId)> = Vec::new();
    let mut refused: FxHashSet<ExprId> = FxHashSet::default();
    let mut walked = 0usize;
    for (bi, b) in high.blocks.iter().enumerate() {
        for (si, s) in b.stmts.iter().enumerate() {
            // (node, evaluated unconditionally); a node seen both ways is
            // walked twice.
            let mut stack: Vec<(ExprId, bool)> =
                stmt_exprs(s).into_iter().map(|e| (e, true)).collect();
            let mut seen: FxHashSet<(ExprId, bool)> = FxHashSet::default();
            while let Some((e, always)) = stack.pop() {
                walked += 1;
                if walked > MAX_WALK {
                    for r in roots.keys() {
                        map.remove(r);
                    }
                    return Vec::new();
                }
                if !seen.insert((e, always)) {
                    continue;
                }
                if let Some(l) = roots.get(&e) {
                    if always {
                        for &d in l.iter() {
                            if !out.iter().any(|p| (p.0, p.1, p.3) == (bi, si, d)) {
                                out.push((bi, si, e, d));
                            }
                        }
                    } else {
                        refused.insert(e);
                    }
                }
                match high.expr(e) {
                    ExprKind::Load { addr, .. } => stack.push((*addr, always)),
                    ExprKind::Op { code: OpCode::BoolAnd | OpCode::BoolOr, args, .. } => {
                        for (i, &a) in args.iter().enumerate() {
                            stack.push((a, always && i == 0));
                        }
                    }
                    ExprKind::Op { args, .. } => stack.extend(args.iter().map(|&a| (a, always))),
                    ExprKind::Const { .. } | ExprKind::Var(_) => {}
                }
            }
        }
    }
    for r in &refused {
        map.remove(r);
    }
    out.into_iter().filter(|p| !refused.contains(&p.2)).map(|p| (p.0, p.1, p.3)).collect()
}

/// Each placed division goes before its statement (a terminator's, before
/// the block's terminators) as an assignment to a fresh variable.
pub(super) fn repair(high: &mut HighFunc, placed: &[(usize, usize, ExprId)]) {
    if placed.is_empty() {
        return;
    }
    for bi in 0..high.blocks.len() {
        if !placed.iter().any(|p| p.0 == bi) {
            continue;
        }
        let stmts = std::mem::take(&mut high.blocks[bi].stmts);
        // A terminator's division goes before the block's terminators: the
        // transfers stay the block's tail.
        let mut tail = stmts.len();
        while tail > 0 && stmts[tail - 1].is_terminator() {
            tail -= 1;
        }
        let at = |si: usize| if si >= tail { tail } else { si };
        let mut out = Vec::with_capacity(stmts.len() + 1);
        for (si, s) in stmts.into_iter().enumerate() {
            let addr = match &s {
                Stmt::Assign { addr, .. }
                | Stmt::Call { addr, .. }
                | Stmt::Branch { addr, .. }
                | Stmt::Return { addr, .. }
                | Stmt::JumpInd { addr, .. } => *addr,
                Stmt::Store { addr_insn, .. } => *addr_insn,
            };
            for &(_, _, d) in placed.iter().filter(|p| p.0 == bi && at(p.1) == si) {
                let ExprKind::Op { size, .. } = *high.expr(d) else { continue };
                let id = high.vars.len();
                let dst = high.intern_var(
                    format!("v{id}_div"),
                    TypeHint::Unknown { size },
                    VarOrigin::Scratch,
                );
                out.push(Stmt::Assign { dst, src: d, addr });
            }
            out.push(s);
        }
        high.blocks[bi].stmts = out;
    }
}
