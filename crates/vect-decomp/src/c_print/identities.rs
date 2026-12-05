//! Bit-vector identities over pure reads/casts; never removes a memory read.
use super::*;

/// Значение операции, которое не зависит от переменного операнда: `x - x`,
/// `x ^ x` ([`zero`]), `x | ~0` (`or eax, -1` — идиома «−1», MSVC) и
/// `x & 0`. Переменный операнд — без чтений памяти ([`pure`]): печать его не
/// выводит, и чтение неопределённого значения там — не чтение (CS-0, C-01:
/// lua x86-O2 `0x4076B0` читал индекс таблицы `switch` ради `| -1`).
pub(super) fn absorbed(high: &HighFunc, code: OpCode, args: &[ExprId], size: u16) -> Option<u64> {
    if zero(high, code, args) {
        return Some(0);
    }
    let [a, b] = args else { return None };
    let ones = const_in_width(u64::MAX, size);
    let is = |e: ExprId, v: u64| matches!(high.expr(e), ExprKind::Const { value, size: s } if const_in_width(*value, *s) == v);
    let (value, other) = match code {
        OpCode::IntOr if size <= 8 && is(*b, ones) => (ones, *a),
        OpCode::IntOr if size <= 8 && is(*a, ones) => (ones, *b),
        OpCode::IntAnd if is(*b, 0) => (0, *a),
        OpCode::IntAnd if is(*a, 0) => (0, *b),
        _ => return None,
    };
    pure(high, other).then_some(value)
}

/// Выражение без чтений памяти, интринсиков и делений, которые могут
/// отказать ([`HighFunc::may_trap`]): его можно не печатать.
pub(super) fn pure(high: &HighFunc, id: ExprId) -> bool {
    let mut stack = vec![id];
    let mut seen = HashSet::new();
    while let Some(e) = stack.pop() {
        if seen.len() > 4096 {
            return false;
        }
        if !seen.insert(e) {
            continue;
        }
        match high.expr(e) {
            ExprKind::Const { .. } | ExprKind::Var(_) => {}
            ExprKind::Load { .. } => return false,
            ExprKind::Op { code: OpCode::Intrinsic(id), args, .. }
                if vect_lift::x86::is_value(*id) =>
            {
                stack.extend(args.iter().copied());
            }
            ExprKind::Op { code, args, size } => {
                if matches!(code, OpCode::Intrinsic(_))
                    || high.may_trap_expr(e)
                    || semantic::needs_boundary(high, *code, args, *size)
                {
                    return false;
                }
                stack.extend(args.iter().copied());
            }
        }
    }
    true
}

pub(super) fn zero(high: &HighFunc, code: OpCode, args: &[ExprId]) -> bool {
    if !matches!(code, OpCode::IntXor | OpCode::IntSub) || args.len() != 2 {
        return false;
    }
    let mut work = vec![(args[0], args[1], false)];
    let mut done = HashSet::new();
    let mut active = HashSet::new();
    for _ in 0..4096 {
        let Some((a, b, finish)) = work.pop() else { return true };
        if finish {
            active.remove(&(a, b));
            done.insert((a, b));
            continue;
        }
        if done.contains(&(a, b)) {
            continue;
        }
        if !active.insert((a, b)) {
            return false;
        }
        work.push((a, b, true));
        match (high.expr(a), high.expr(b)) {
            (ExprKind::Var(a), ExprKind::Var(b)) if a == b => {}
            (ExprKind::Const { value: a, size: sa }, ExprKind::Const { value: b, size: sb })
                if sa == sb && const_in_width(*a, *sa) == const_in_width(*b, *sb) => {}
            (
                ExprKind::Op { code: ca, args: aa, size: sa },
                ExprKind::Op { code: cb, args: ab, size: sb },
            ) if ca == cb
                && sa == sb
                && aa.len() == ab.len()
                && matches!(
                    ca,
                    OpCode::Copy | OpCode::SubPiece | OpCode::IntZExt | OpCode::IntSExt
                )
                && !semantic::needs_boundary(high, *ca, aa, *sa) =>
            {
                work.extend(aa.iter().copied().zip(ab.iter().copied()).map(|(a, b)| (a, b, false)));
            }
            _ => return false,
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn memory_reads_cycles_and_over_budget_proofs_are_never_eliminated() {
        let mut h = HighFunc::empty();
        let c = h.intern(ExprKind::Const { value: 0x300000, size: 8 });
        let load = h.intern(ExprKind::Load { addr: c, size: 8, class: AliasClass::Unknown });
        assert!(!zero(&h, OpCode::IntXor, &[load, load]));
        let cycle = h.intern(ExprKind::Const { value: 0, size: 8 });
        h.exprs[cycle.index()] =
            ExprKind::Op { code: OpCode::Copy, args: vec![cycle].into(), size: 8 };
        assert!(!zero(&h, OpCode::IntSub, &[cycle, cycle]));
        let mut deep = c;
        for _ in 0..4096 {
            deep = h.intern(ExprKind::Op { code: OpCode::Copy, args: vec![deep].into(), size: 8 });
        }
        assert!(!zero(&h, OpCode::IntXor, &[deep, deep]));
        assert!(zero(&h, OpCode::IntXor, &[c, c]));
    }

    /// `x | ~0` и `x & 0` не зависят от `x`, только если `x` не читает память.
    #[test]
    fn or_all_ones_and_and_zero_absorb_a_pure_operand_only() {
        let mut h = HighFunc::empty();
        let v = h.intern_var("v76".into(), TypeHint::Unknown { size: 4 }, VarOrigin::Scratch);
        let x = h.intern(ExprKind::Var(v));
        let ones = h.intern(ExprKind::Const { value: 0xFFFF_FFFF, size: 4 });
        let nil = h.intern(ExprKind::Const { value: 0, size: 4 });
        assert_eq!(absorbed(&h, OpCode::IntOr, &[x, ones], 4), Some(0xFFFF_FFFF));
        assert_eq!(absorbed(&h, OpCode::IntAnd, &[nil, x], 4), Some(0));
        assert_eq!(absorbed(&h, OpCode::IntOr, &[x, ones], 8), None);
        let load = h.intern(ExprKind::Load { addr: x, size: 4, class: AliasClass::Unknown });
        assert_eq!(absorbed(&h, OpCode::IntOr, &[load, ones], 4), None);
    }
}
