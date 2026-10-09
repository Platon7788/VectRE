//! Bit-vector identities over pure reads/casts; never removes a memory read.
use super::*;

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
                ) =>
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
}
