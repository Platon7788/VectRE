//! Variable reachability and renumbering over statements (keep_reachable_vars).
use super::*;

pub(super) fn mark_stmt_vars(
    high: &HighFunc,
    s: &Stmt,
    used: &mut HashSet<VarId>,
    walked: &mut HashSet<ExprId>,
) {
    match s {
        Stmt::Assign { dst, .. } => {
            used.insert(*dst);
        }
        Stmt::Call { ret: Some(r), .. } => {
            used.insert(*r);
        }
        _ => {}
    }
    for e in stmt_exprs(s) {
        mark_expr_vars(high, e, used, walked);
    }
}

/// Переменные дерева `id` — обход стеком, не рекурсией: глубина дерева —
/// вход, а не константа кода. `walked` — уже обойдённые узлы (деревья
/// делят поддеревья после деобфускации).
pub(super) fn mark_expr_vars(
    high: &HighFunc,
    id: ExprId,
    used: &mut HashSet<VarId>,
    walked: &mut HashSet<ExprId>,
) {
    let mut stack = vec![id];
    while let Some(e) = stack.pop() {
        if !walked.insert(e) {
            continue;
        }
        match *high.expr(e) {
            ExprKind::Const { .. } => {}
            ExprKind::Var(v) => {
                used.insert(v);
            }
            ExprKind::Op { ref args, .. } => stack.extend(args.iter().copied()),
            ExprKind::Load { addr, .. } => stack.push(addr),
        }
    }
}

pub(super) fn stmt_exprs(s: &Stmt) -> Vec<ExprId> {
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
        Stmt::Branch { cond: Some(c), .. } => vec![*c],
        Stmt::Return { val: Some(v), .. } => vec![*v],
        Stmt::JumpInd { target, .. } => vec![*target],
        Stmt::Branch { cond: None, .. } | Stmt::Return { val: None, .. } => Vec::new(),
    }
}

pub(super) fn remap_expr_vars(
    high: &mut HighFunc,
    id: ExprId,
    map: &[Option<VarId>],
    seen: &mut HashSet<ExprId>,
) {
    let mut stack = vec![id];
    while let Some(e) = stack.pop() {
        if !seen.insert(e) {
            continue;
        }
        match &mut high.exprs[e.index()] {
            ExprKind::Op { args, .. } => stack.extend(args.iter().copied()),
            ExprKind::Load { addr, .. } => stack.push(*addr),
            ExprKind::Var(v) => {
                if let Some(n) = map.get(v.index()).copied().flatten() {
                    *v = n;
                }
            }
            ExprKind::Const { .. } => {}
        }
    }
}

pub(super) fn remap_stmt_vars(s: &mut Stmt, map: &[Option<VarId>]) {
    let map_var = |v: &mut VarId| {
        if let Some(n) = map.get(v.index()).copied().flatten() {
            *v = n;
        }
    };
    match s {
        Stmt::Assign { dst, .. } => map_var(dst),
        Stmt::Call { ret: Some(dst), .. } => map_var(dst),
        _ => {}
    }
}
