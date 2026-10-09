//! Frame slots in C: SP/FP-relative addresses, slot names and declarations.
use super::*;

pub(super) fn emit_frame_slots(p: &mut Printer, high: &HighFunc, st: &Structured, sig: &Signature) {
    let named: Vec<i64> = high
        .vars
        .iter()
        .filter_map(|v| match v.origin {
            VarOrigin::Frame { offset } if p.used_vars.contains(&v.id) => Some(offset),
            _ => None,
        })
        .collect();
    for (offset, size) in collect_slots(high, st, &p.abi) {
        if offset == 0 || named.contains(&offset) {
            continue;
        }
        p.write("    ");
        p.write(tname(&p.abi, false, size));
        p.write(" ");
        p.write(&slot_c_name(offset));
        if let Some(i) = param_index_at(offset, &p.abi, sig) {
            p.write(" = a");
            p.write(&i.to_string());
        }
        p.write(";\n");
    }
}

pub(super) fn slot_c_name(offset: i64) -> String {
    if offset < 0 { format!("s_m{}", offset.unsigned_abs()) } else { format!("s{offset}") }
}

pub(super) fn is_sp_fp_var(v: &Var, abi: &Abi) -> bool {
    match v.origin {
        VarOrigin::LiveOut { slot } => slot == abi.sp.offset || slot == abi.fp.offset,
        _ => false,
    }
}

pub(crate) fn is_sp_fp_id(high: &HighFunc, id: VarId, abi: &Abi) -> bool {
    high.vars.get(id.index()).is_some_and(|v| is_sp_fp_var(v, abi))
}

/// Предел шагов по цепочке `Copy`/расширений/`base + const`: цепочку задаёт
/// вход, и петля в арене (её не строит никто, но арена — не доказательство)
/// не должна вешать печать.
pub(super) const MAX_CHAIN: usize = 4096;

pub(super) fn as_const(high: &HighFunc, id: ExprId) -> Option<u64> {
    let mut e = id;
    for _ in 0..MAX_CHAIN {
        e = match high.expr(e) {
            ExprKind::Const { value, .. } => return Some(*value),
            ExprKind::Op {
                code: OpCode::Copy | OpCode::IntZExt | OpCode::IntSExt | OpCode::SubPiece,
                args,
                ..
            } => *args.first()?,
            _ => return None,
        };
    }
    None
}

/// Смещение адреса от SP/FP: цепочка `Copy`/расширений и `± const`. Одна
/// ветка на уровень — константная сторона `IntAdd` не может быть стековой
/// (`as_const` видит только `Const` за расширениями), так что обход линеен.
pub(super) fn stack_offset(high: &HighFunc, addr: ExprId, abi: &Abi) -> Option<i64> {
    let mut e = addr;
    let mut acc = 0i64;
    for _ in 0..MAX_CHAIN {
        e = match high.expr(e) {
            ExprKind::Var(v) if is_sp_fp_id(high, *v, abi) => return Some(acc),
            ExprKind::Op {
                code: OpCode::Copy | OpCode::IntZExt | OpCode::IntSExt | OpCode::SubPiece,
                args,
                ..
            } => *args.first()?,
            ExprKind::Op { code: OpCode::IntAdd, args, .. } if args.len() == 2 => {
                if let Some(c) = as_const(high, args[1]) {
                    acc = acc.wrapping_add(c as i64);
                    args[0]
                } else {
                    acc = acc.wrapping_add(as_const(high, args[0])? as i64);
                    args[1]
                }
            }
            ExprKind::Op { code: OpCode::IntSub, args, .. } if args.len() == 2 => {
                acc = acc.wrapping_sub(as_const(high, args[1])? as i64);
                args[0]
            }
            _ => return None,
        };
    }
    None
}

pub(super) fn frame_slot(
    high: &HighFunc,
    addr: ExprId,
    class: AliasClass,
    abi: &Abi,
) -> Option<i64> {
    match class {
        AliasClass::Frame { offset } => Some(offset),
        _ => stack_offset(high, addr, abi),
    }
}

pub(super) fn collect_slots(high: &HighFunc, st: &Structured, abi: &Abi) -> BTreeMap<i64, u16> {
    let mut m = BTreeMap::new();
    let Some(root) = st.root else {
        return m;
    };
    for id in regions_preorder(st, root) {
        match *st.region(id) {
            Region::If { cond, .. } | Region::While { cond, .. } | Region::DoWhile { cond, .. } => {
                collect_slot_expr(high, abi, cond, &mut m);
            }
            Region::For { init, cond, step, .. } => {
                if let Some(e) = init {
                    collect_slot_expr(high, abi, e, &mut m);
                }
                collect_slot_expr(high, abi, cond, &mut m);
                if let Some(e) = step {
                    collect_slot_expr(high, abi, e, &mut m);
                }
            }
            Region::Switch { val, .. } => collect_slot_expr(high, abi, val, &mut m),
            Region::Return { val: Some(e) } | Region::JumpInd { target: e } => {
                collect_slot_expr(high, abi, e, &mut m)
            }
            Region::Leaf(bid) => {
                if let Some(b) = high.block(bid) {
                    for s in &b.stmts {
                        collect_slots_stmt(high, abi, s, &mut m);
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
    m
}

pub(super) fn collect_slots_stmt(high: &HighFunc, abi: &Abi, s: &Stmt, m: &mut BTreeMap<i64, u16>) {
    match s {
        Stmt::Assign { dst, src, .. } => {
            if is_sp_fp_id(high, *dst, abi) || expr_is_sp_fp(high, *src, abi) {
                return;
            }
            collect_slot_expr(high, abi, *src, m);
        }
        Stmt::Store { addr, val, size, class, .. } => {
            if expr_is_sp_fp(high, *val, abi) {
                return;
            }
            collect_slot_expr(high, abi, *addr, m);
            collect_slot_expr(high, abi, *val, m);
            if let Some(o) = frame_slot(high, *addr, *class, abi) {
                m.entry(o).and_modify(|s| *s = (*s).max(*size)).or_insert(*size);
            }
        }
        Stmt::Call { target, args, .. } => {
            if let CallTarget::Indirect(e) = target {
                collect_slot_expr(high, abi, *e, m);
            }
            for &a in args {
                collect_slot_expr(high, abi, a, m);
            }
        }
        Stmt::Branch { cond: Some(c), .. } => collect_slot_expr(high, abi, *c, m),
        Stmt::Return { val: Some(v), .. } | Stmt::JumpInd { target: v, .. } => {
            collect_slot_expr(high, abi, *v, m)
        }
        Stmt::Branch { cond: None, .. } | Stmt::Return { val: None, .. } => {}
    }
}

/// Слоты кадра в дереве `id`: стеком, не рекурсией, и каждый узел — один
/// раз (после деобфускации дерево может делить поддеревья).
pub(super) fn collect_slot_expr(
    high: &HighFunc,
    abi: &Abi,
    id: ExprId,
    slots: &mut BTreeMap<i64, u16>,
) {
    let mut stack = vec![id];
    let mut seen = HashSet::new();
    while let Some(e) = stack.pop() {
        if !seen.insert(e) {
            continue;
        }
        match *high.expr(e) {
            ExprKind::Const { .. } | ExprKind::Var(_) => {}
            ExprKind::Op { ref args, .. } => stack.extend(args.iter().copied()),
            ExprKind::Load { addr, size, class } => {
                stack.push(addr);
                if let Some(o) = frame_slot(high, addr, class, abi) {
                    slots.entry(o).and_modify(|s| *s = (*s).max(size)).or_insert(size);
                }
            }
        }
    }
}

pub(super) fn param_index_at(offset: i64, abi: &Abi, sig: &Signature) -> Option<usize> {
    use crate::signature::ParamLoc;
    if let Some(p) = sig.params.iter().find(|p| p.loc == ParamLoc::Stack { offset }) {
        return Some(p.index);
    }
    // Win64 home slots retain their register parameter positions.
    let i = (abi.bits == 64 && (8..40).contains(&offset))
        .then(|| abi.stack_arg_index(sig.convention, offset))
        .flatten()?;
    sig.params.iter().find(|p| p.index == i && matches!(p.loc, ParamLoc::Reg(_))).map(|p| p.index)
}

/// Выведено ли значение из SP/FP копиями, расширениями и `±`. Стеком и с
/// множеством обойдённых: `any` по детям рекурсией экспоненциален на DAG.
pub(crate) fn expr_is_sp_fp(high: &HighFunc, id: ExprId, abi: &Abi) -> bool {
    let mut stack = vec![id];
    let mut seen = HashSet::new();
    while let Some(e) = stack.pop() {
        if !seen.insert(e) {
            continue;
        }
        match high.expr(e) {
            ExprKind::Var(v) => {
                if is_sp_fp_id(high, *v, abi) {
                    return true;
                }
            }
            ExprKind::Op {
                code:
                    OpCode::Copy
                    | OpCode::IntZExt
                    | OpCode::IntSExt
                    | OpCode::SubPiece
                    | OpCode::Piece
                    | OpCode::IntAdd
                    | OpCode::IntSub,
                args,
                ..
            } => stack.extend(args.iter().copied()),
            _ => {}
        }
    }
    false
}
