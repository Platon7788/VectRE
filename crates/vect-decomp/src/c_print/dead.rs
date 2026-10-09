//! Присваивания, которые напечатанный C не читает (CS-0, C-01).
//!
//! Выход из SSA оставляет присваивание, если его значение читает High, —
//! модель C исполняет High целиком. Печать же выводит не всё выражение
//! High: у `piece` — младшую половину, у `subpiece` старше слова на x86 —
//! только произведение или расширение. Присваивание, чьё значение читают
//! только такие невыведенные места, в C мертво; напечатанное, оно читало бы
//! то, чего C не определяет (reborn `0x10001A32`: `v26 = v24` — копия входа
//! `eax`, прочитанная лишь старшей половиной). Такие присваивания печать
//! пропускает, если их источник не читает память (чистый): удалить мёртвое
//! чтение памяти печать не вправе.
use super::*;

/// Переменные, которые печать выражения `e` называет, и те, чьё последнее
/// присваивание она берёт: старшее слово произведения на x86 печатается
/// `__vect_umulh` по операндам присваивания переменной-произведения
/// ([`emit_subpiece`]) — без него печать дала бы `0`.
fn mark(high: &HighFunc, e: ExprId, abi: &Abi, out: &mut HashSet<VarId>) {
    mark_expr_print_vars(high, e, abi, out);
    if abi.bits != 32 {
        return;
    }
    let mut stack = vec![e];
    let mut seen = HashSet::new();
    while let Some(x) = stack.pop() {
        if !seen.insert(x) || stack.len() > 1 << 16 {
            continue;
        }
        match high.expr(x) {
            ExprKind::Op { code: OpCode::SubPiece, args, .. } => {
                if let (Some(&a), Some(&k)) = (args.first(), args.get(1))
                    && as_const(high, k).is_some_and(|b| b >= 4)
                    && let ExprKind::Var(v) = high.expr(a)
                {
                    out.insert(*v);
                }
                stack.extend(args.iter().copied());
            }
            ExprKind::Op { args, .. } => stack.extend(args.iter().copied()),
            ExprKind::Load { addr, .. } => stack.push(*addr),
            ExprKind::Const { .. } | ExprKind::Var(_) => {}
        }
    }
}

/// Переменные, чистые присваивания которых напечатанный C не читает
/// (неподвижная точка: присваивание живо, если его назначение читает живое
/// присваивание или не-присваивание).
pub(super) fn find(
    high: &HighFunc,
    st: &Structured,
    abi: &Abi,
    fu: &FrameUse,
    prologue: &[Stmt],
    returns: &[VarId],
) -> HashSet<VarId> {
    let mut reads: HashSet<VarId> = returns.iter().copied().collect();
    // (назначение, переменные источника, чистый ли источник)
    let mut assigns: Vec<(VarId, HashSet<VarId>, bool)> = Vec::new();
    let mut stmt = |s: &Stmt, reads: &mut HashSet<VarId>| {
        if fu.elides_store(high, s, abi) {
            return;
        }
        match s {
            Stmt::Assign { dst, src, .. } => {
                if is_sp_fp_id(high, *dst, abi) || fu.saves.is_restore(high, *dst, *src, abi) {
                    return;
                }
                let mut vars = HashSet::new();
                mark(high, *src, abi, &mut vars);
                assigns.push((*dst, vars, identities::pure(high, *src)));
            }
            Stmt::Store { addr, val, class, .. } => {
                if frame_slot(high, *addr, *class, abi).is_none() {
                    mark(high, *addr, abi, reads);
                }
                mark(high, *val, abi, reads);
            }
            Stmt::Call { target, args, .. } => {
                if let CallTarget::Indirect(e) = target {
                    mark(high, *e, abi, reads);
                }
                for &a in args {
                    mark(high, a, abi, reads);
                }
            }
            Stmt::Branch { .. } | Stmt::Return { .. } | Stmt::JumpInd { .. } => {}
        }
    };
    for s in prologue {
        stmt(s, &mut reads);
    }
    if let Some(root) = st.root {
        for id in regions_preorder(st, root) {
            match *st.region(id) {
                Region::If { cond, .. }
                | Region::While { cond, .. }
                | Region::DoWhile { cond, .. } => mark(high, cond, abi, &mut reads),
                Region::For { init, cond, step, .. } => {
                    for e in init.into_iter().chain([cond]).chain(step) {
                        mark(high, e, abi, &mut reads);
                    }
                }
                Region::Switch { val, dispatch, .. } => {
                    mark(high, val, abi, &mut reads);
                    if let Some(b) = dispatch.and_then(|d| high.block(d)) {
                        for s in b.stmts.iter().filter(|s| matches!(s, Stmt::Assign { .. })) {
                            stmt(s, &mut reads);
                        }
                    }
                }
                Region::Return { val: Some(e) } | Region::JumpInd { target: e } => {
                    mark(high, e, abi, &mut reads)
                }
                Region::Leaf(bid) => {
                    if let Some(b) = high.block(bid) {
                        for s in &b.stmts {
                            stmt(s, &mut reads);
                        }
                    }
                }
                _ => {}
            }
        }
    }
    // Нечистые присваивания печатаются всегда — их источник читается.
    for (_, vars, pure) in &assigns {
        if !pure {
            reads.extend(vars.iter().copied());
        }
    }
    loop {
        let before = reads.len();
        for (dst, vars, pure) in &assigns {
            if *pure && reads.contains(dst) {
                reads.extend(vars.iter().copied());
            }
        }
        if reads.len() == before {
            break;
        }
    }
    assigns
        .iter()
        .filter(|(dst, _, pure)| *pure && !reads.contains(dst))
        .map(|(dst, _, _)| *dst)
        .collect()
}
