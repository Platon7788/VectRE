//! Variables mentioned by emitted regions and statements.
use super::*;

/// Переменные, которые печать ещё назовёт: дерево регионов (не опустошённые
/// блоки вне него — мусор диспетчера).
pub(super) fn reachable_print_vars(
    high: &HighFunc,
    st: &Structured,
    abi: &Abi,
    saves: &saves::Saves,
) -> HashSet<VarId> {
    let mut used = HashSet::new();
    let Some(root) = st.root else {
        return used;
    };
    for id in regions_preorder(st, root) {
        match *st.region(id) {
            Region::If { cond, .. } | Region::While { cond, .. } | Region::DoWhile { cond, .. } => {
                mark_expr_print_vars(high, cond, abi, &mut used);
            }
            Region::For { init, cond, step, .. } => {
                if let Some(e) = init {
                    mark_expr_print_vars(high, e, abi, &mut used);
                }
                mark_expr_print_vars(high, cond, abi, &mut used);
                if let Some(e) = step {
                    mark_expr_print_vars(high, e, abi, &mut used);
                }
            }
            Region::Switch { val, dispatch, .. } => {
                mark_expr_print_vars(high, val, abi, &mut used);
                // Присваивания блока таблицы, которые печать может вывести
                // перед `switch` ([`emit_dispatch_copies`]).
                if let Some(b) = dispatch.and_then(|d| high.block(d)) {
                    for s in b.stmts.iter().filter(|s| matches!(s, Stmt::Assign { .. })) {
                        mark_stmt_print_vars(high, s, abi, saves, &mut used);
                    }
                }
            }
            Region::Return { val: Some(e) } | Region::JumpInd { target: e } => {
                mark_expr_print_vars(high, e, abi, &mut used)
            }
            Region::Leaf(bid) => {
                if let Some(b) = high.block(bid) {
                    for s in &b.stmts {
                        mark_stmt_print_vars(high, s, abi, saves, &mut used);
                    }
                }
            }
            Region::Seq(_)
            | Region::Opaque { .. }
            | Region::Break
            | Region::Continue
            | Region::Goto(_)
            | Region::Return { val: None } => {}
        }
    }
    used
}

pub(super) fn mark_stmt_print_vars(
    high: &HighFunc,
    s: &Stmt,
    abi: &Abi,
    saves: &saves::Saves,
    used: &mut HashSet<VarId>,
) {
    // Сохранение и восстановление callee-saved печать не выводит.
    if saves.is_save(high, s, abi)
        || matches!(s, Stmt::Assign { dst, src, .. } if saves.is_restore(high, *dst, *src, abi))
    {
        return;
    }
    match s {
        Stmt::Assign { dst, src, .. } => {
            // Assign на SP/FP (или из них) печать пропускает целиком — ни dst,
            // ни переменные источника (`v4 = rsp - 24`) не объявляем, если
            // имя больше нигде не живёт. SP/FP в деревьях — mark_expr.
            if !(is_sp_fp_id(high, *dst, abi) || expr_is_sp_fp(high, *src, abi)) {
                used.insert(*dst);
                mark_expr_print_vars(high, *src, abi, used);
            }
        }
        Stmt::Store { addr, val, class, .. } => {
            // Запись значения из SP/FP печать тоже пропускает.
            if expr_is_sp_fp(high, *val, abi) {
                return;
            }
            if frame_slot(high, *addr, *class, abi).is_none() {
                mark_expr_print_vars(high, *addr, abi, used);
            }
            mark_expr_print_vars(high, *val, abi, used);
        }
        Stmt::Call { target, args, ret, .. } => {
            if let CallTarget::Indirect(e) = target {
                mark_expr_print_vars(high, *e, abi, used);
            }
            for &a in args {
                mark_expr_print_vars(high, a, abi, used);
            }
            if let Some(r) = ret {
                used.insert(*r);
            }
        }
        Stmt::Branch { cond: Some(c), .. } => mark_expr_print_vars(high, *c, abi, used),
        Stmt::Return { val: Some(v), .. } | Stmt::JumpInd { target: v, .. } => {
            mark_expr_print_vars(high, *v, abi, used)
        }
        Stmt::Branch { cond: None, .. } | Stmt::Return { val: None, .. } => {}
    }
}

/// Переменные, которые печать выведет в тексте выражения `id` — ровно по
/// правилам [`emit_piece`] и [`emit_subpiece`]: у `piece` печатается только
/// младшая половина; на 32 битах `subpiece` старше слова — произведение
/// (`__vect_umulh` по операндам) или знаковое расширение, иначе `0`. Лишняя
/// отметка — объявление без чтения (без `= 0` оно видно); недостающая —
/// C2065, поэтому правила те же, что у печати.
pub(super) fn mark_expr_print_vars(
    high: &HighFunc,
    id: ExprId,
    abi: &Abi,
    used: &mut HashSet<VarId>,
) {
    let mut stack = vec![id];
    let mut seen = HashSet::new();
    while let Some(e) = stack.pop() {
        if !seen.insert(e) {
            continue;
        }
        match *high.expr(e) {
            ExprKind::Op { code, ref args, .. } if identities::zero(high, code, args) => {}
            ExprKind::Const { .. } => {}
            ExprKind::Var(v) => {
                used.insert(v);
            }
            ExprKind::Op { code: OpCode::Piece, ref args, .. } => {
                stack.extend(args.get(1).or(args.first()).copied());
            }
            ExprKind::Op { code: OpCode::SubPiece, ref args, .. }
                if abi.bits == 32
                    && args
                        .get(1)
                        .and_then(|&k| as_const(high, k))
                        .is_some_and(|b| b.saturating_mul(8) >= 32) =>
            {
                // Произведение через переменную печать берёт из последнего
                // присваивания этой переменной — его операнды отмечены там.
                if let Some(&a) = args.first() {
                    match high.expr(a) {
                        ExprKind::Op { code: OpCode::IntMult, args: m, .. } => {
                            stack.extend(m.iter().copied());
                        }
                        ExprKind::Op { code: OpCode::IntSExt, args: m, .. } => {
                            stack.extend(m.first().copied());
                        }
                        _ => {}
                    }
                }
            }
            ExprKind::Op { ref args, .. } => stack.extend(args.iter().copied()),
            ExprKind::Load { addr, class, .. } => {
                if frame_slot(high, addr, class, abi).is_none() {
                    stack.push(addr);
                }
            }
        }
    }
}
