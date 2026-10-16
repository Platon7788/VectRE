//! Связь переменных High с SSA для выхода из SSA и для `eval_high`: блоки
//! φ, значения слотов на входе, результаты вызовов, аргументы φ по рёбрам и
//! значения регистров у `Return`.

use std::collections::HashSet;

use vect_ir::{BlockId, Location, OpCode, Origin, Space, SsaFunc, ValueId};

use super::facts::is_gp_or_xmm;
use super::{HighBlock, Stmt, VarId};

/// Блоки φ-переменных, переменные значений регистров на входе и
/// переменные результатов вызовов.
pub(super) type Provenance = (Vec<(VarId, BlockId)>, Vec<(VarId, u64)>, Vec<(VarId, u64)>);

/// Блоки φ-переменных и переменные значений регистров на входе — по SSA,
/// для выхода из SSA ([`HighFunc::phi_blocks`](super::HighFunc::phi_blocks), [`HighFunc::entry_values`](super::HighFunc::entry_values)).
pub(super) fn var_provenance(ssa: &SsaFunc, var_of: &[Option<VarId>]) -> Provenance {
    let mut phi_blocks = Vec::new();
    for b in &ssa.blocks {
        for phi in &b.phis {
            if let Some(v) = var_of.get(phi.output.index()).copied().flatten() {
                phi_blocks.push((v, b.id));
            }
        }
    }
    let mut entry_values = Vec::new();
    for (i, def) in ssa.values.iter().enumerate() {
        if def.origin != Origin::Entry {
            continue;
        }
        let Location::Slot(vn) = def.location else { continue };
        if vn.space != Space::Register {
            continue;
        }
        if let Some(v) = var_of.get(i).copied().flatten() {
            entry_values.push((v, vn.offset));
        }
    }
    let mut call_values = Vec::new();
    for (i, def) in ssa.values.iter().enumerate() {
        if let Origin::Call { at } = def.origin
            && let Some(v) = var_of.get(i).copied().flatten()
        {
            call_values.push((v, at));
        }
    }
    call_values.sort_unstable_by_key(|&(v, at)| (at, v.0));
    call_values.dedup();
    (phi_blocks, entry_values, call_values)
}

/// Аргументы φ и значения регистров у `Return`.
pub(super) type SsaEdges = (Vec<(VarId, BlockId, VarId)>, Vec<(BlockId, u64, VarId)>);

/// Аргументы φ по рёбрам и значения регистров GPR/xmm на выходе блоков с
/// `Return` — из SSA, переменными High ([`HighFunc::phi_args`](super::HighFunc::phi_args),
/// [`HighFunc::ret_values`](super::HighFunc::ret_values)). Переменная годится, если у неё есть
/// определение в High: присваивание (оператор или результат вызова), либо
/// она сама — φ, вход или значение после вызова (их определяет машина). φ,
/// у которой хоть один аргумент не годится, не пишется вовсе: выход из SSA
/// переведёт её по модели слота.
pub(super) fn ssa_edges(ssa: &SsaFunc, var_of: &[Option<VarId>], blocks: &[HighBlock]) -> SsaEdges {
    let mut assigned: HashSet<VarId> = HashSet::new();
    for b in blocks {
        for s in &b.stmts {
            match s {
                Stmt::Assign { dst, .. } => {
                    assigned.insert(*dst);
                }
                Stmt::Call { ret: Some(r), .. } => {
                    assigned.insert(*r);
                }
                _ => {}
            }
        }
    }
    let var = |v: ValueId| -> Option<VarId> {
        let id = var_of.get(v.index()).copied().flatten()?;
        let by_machine = matches!(
            ssa.values[v.index()].origin,
            Origin::Phi | Origin::Entry | Origin::Call { .. }
        );
        (by_machine || assigned.contains(&id)).then_some(id)
    };
    let mut phi_args = Vec::new();
    for b in &ssa.blocks {
        for phi in &b.phis {
            let Some(p) = var_of.get(phi.output.index()).copied().flatten() else { continue };
            let args: Option<Vec<(BlockId, VarId)>> =
                phi.args.iter().map(|&(pred, a)| Some((pred, var(a)?))).collect();
            if let Some(args) = args {
                phi_args.extend(args.into_iter().map(|(pred, a)| (p, pred, a)));
            }
        }
    }
    let mut ret_values = Vec::new();
    for b in &ssa.blocks {
        if !b.ops.iter().any(|op| op.code == OpCode::Return) {
            continue;
        }
        for &(vn, v) in &b.live_out_candidates {
            if vn.space != Space::Register || !is_gp_or_xmm(vn.offset) {
                continue;
            }
            if let Some(x) = var(v) {
                ret_values.push((b.id, vn.offset, x));
            }
        }
    }
    (phi_args, ret_values)
}
