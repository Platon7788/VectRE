//! x86 `double` returns in `ST0`: what counts as reading it after a call and
//! as writing it before a return.
//!
//! The lifter moves values between the x87 stack positions on every push and
//! pop (`vect-lift` `x86::x87`): `fld` copies `ST0` into `ST1`, `fstp` copies
//! `ST1` back into `ST0`. Such copies neither read a callee's result nor
//! compute a return — a void call followed by `fld x` is no `double` callee,
//! and `fld x; fstp y` before `ret` leaves a moved stack value in `ST0`, not
//! a result.
use rustc_hash::FxHashMap;
use vect_ir::{OpCode, Operand, Origin, SsaFunc, ValueId};

/// For each value: whether a real operation (anything but `Copy`) reads it,
/// directly or through `Copy` and φ.
pub(super) fn demanded(ssa: &SsaFunc) -> Vec<bool> {
    let n = ssa.values.len();
    let mut out = vec![false; n];
    // Moves: output -> inputs (a `Copy`'s source, a φ's arguments).
    let mut moved_from: FxHashMap<ValueId, Vec<ValueId>> = FxHashMap::default();
    let mut work = Vec::new();
    for b in &ssa.blocks {
        for phi in &b.phis {
            moved_from.entry(phi.output).or_default().extend(phi.args.iter().map(|&(_, a)| a));
        }
        for op in &b.ops {
            let inputs = op.inputs.iter().filter_map(|i| match i {
                Operand::Value(v) => Some(*v),
                Operand::Const { .. } => None,
            });
            match (op.code, op.output) {
                (OpCode::Copy, Some(o)) => moved_from.entry(o).or_default().extend(inputs),
                _ => {
                    for v in inputs {
                        if !out[v.index()] {
                            out[v.index()] = true;
                            work.push(v);
                        }
                    }
                }
            }
        }
    }
    while let Some(v) = work.pop() {
        for &src in moved_from.get(&v).map(Vec::as_slice).unwrap_or_default() {
            if !out[src.index()] {
                out[src.index()] = true;
                work.push(src);
            }
        }
    }
    out
}

/// Whether `v` only moves values the function did not make: through `Copy`
/// and φ, every root is an entry value, a call's result or what a call may
/// have left below it (`vect_lift::x86::x87_call`).
pub(super) fn moved_only(ssa: &SsaFunc, defs: &[Option<(usize, usize)>], v: ValueId) -> bool {
    let phis: FxHashMap<ValueId, Vec<ValueId>> = ssa
        .blocks
        .iter()
        .flat_map(|b| &b.phis)
        .map(|p| (p.output, p.args.iter().map(|&(_, a)| a).collect()))
        .collect();
    let mut seen = vec![false; ssa.values.len()];
    let mut work = vec![v];
    while let Some(x) = work.pop() {
        if std::mem::replace(&mut seen[x.index()], true) {
            continue;
        }
        match ssa.values[x.index()].origin {
            Origin::Entry | Origin::Call { .. } => continue,
            Origin::Phi => {
                work.extend(phis.get(&x).into_iter().flatten().copied());
                continue;
            }
            Origin::Op => {}
        }
        let Some((b, i)) = defs.get(x.index()).copied().flatten() else { return false };
        let op = &ssa.blocks[b].ops[i];
        match (op.code, op.inputs.as_slice()) {
            (OpCode::Copy, [Operand::Value(src)]) => work.push(*src),
            (OpCode::Intrinsic(id), _) if vect_lift::x86::is_x87_call(id) => {}
            _ => return false,
        }
    }
    true
}
