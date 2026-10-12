//! Native x86 segment-base inputs with proven low32 consumers.
use super::*;
use crate::abi::{FS_BASE, GS_BASE};

pub(super) fn project(high: &mut HighFunc, st: &Structured, budget: &mut u32) {
    let mut assigned = HashSet::new();
    for stmt in high.blocks.iter().flat_map(|b| &b.stmts) {
        if *budget == 0 {
            return;
        }
        *budget -= 1;
        if let Stmt::Assign { dst, .. } | Stmt::Call { ret: Some(dst), .. } = stmt {
            assigned.insert(*dst);
        }
    }
    let mut entries = HashSet::new();
    for &(var, slot) in &high.entry_values {
        if *budget == 0 {
            return;
        }
        *budget -= 1;
        if slot == FS_BASE.offset || slot == GS_BASE.offset {
            entries.insert(var);
        }
    }
    let mut candidates = Vec::new();
    for var in &high.vars {
        if *budget == 0 {
            return;
        }
        *budget -= 1;
        let VarOrigin::LiveOut { slot } = var.origin else { continue };
        if (slot == FS_BASE.offset || slot == GS_BASE.offset)
            && entries.contains(&var.id)
            && high.phi.get(var.id.index()) != Some(&true)
            && !assigned.contains(&var.id)
        {
            candidates.push(var.id);
        }
    }
    for var in candidates {
        if low_consumers(high, st, var, budget) {
            high.vars[var.index()].hint = TypeHint::Unknown { size: 4 };
        }
    }
}

fn low_consumers(high: &HighFunc, st: &Structured, var: VarId, budget: &mut u32) -> bool {
    let mut reads = HashSet::new();
    for (index, expr) in high.exprs.iter().enumerate() {
        if *budget == 0 {
            return false;
        }
        *budget -= 1;
        if matches!(expr, ExprKind::Var(v) if *v == var) {
            reads.insert(ExprId(index as u32));
        }
    }
    let mut consumed = HashSet::new();
    for expr in &high.exprs {
        if *budget == 0 {
            return false;
        }
        *budget -= 1;
        match expr {
            ExprKind::Op { code, args, size } if args.iter().any(|a| reads.contains(a)) => {
                // Native effective_address adds the base in pointer width4.
                // Low32 addition needs no discarded upper bits. Comparisons,
                // right shifts, extensions and wide consumers are excluded.
                let low = !semantic::needs_boundary(high, *code, args, *size)
                    && match code {
                        OpCode::IntAdd => *size == 4,
                        OpCode::Copy => matches!(size, 1 | 2 | 4),
                        OpCode::SubPiece => semantic::subpiece_offset(high, args)
                            .is_some_and(|offset| offset + u64::from(*size) <= 4),
                        _ => false,
                    };
                if !low {
                    return false;
                }
                consumed.extend(args.iter().filter(|a| reads.contains(a)).copied());
            }
            ExprKind::Load { addr, .. } if reads.contains(addr) => return false,
            _ => {}
        }
    }
    // A bare read in High or a structure-only expression has no proven low
    // demand. Unreachable arena reads conservatively prevent normalization.
    if reads.is_empty() || reads != consumed {
        return false;
    }
    for stmt in high.blocks.iter().flat_map(|b| &b.stmts) {
        if *budget == 0 {
            return false;
        }
        *budget -= 1;
        let bare = match stmt {
            Stmt::Assign { src, .. } => reads.contains(src),
            Stmt::Store { addr, val, .. } => reads.contains(addr) || reads.contains(val),
            Stmt::Call { target, args, .. } => {
                matches!(target, crate::high::CallTarget::Indirect(e) if reads.contains(e))
                    || args.iter().any(|a| reads.contains(a))
            }
            Stmt::Return { val: Some(e), .. } => reads.contains(e),
            Stmt::Branch { cond: Some(e), .. } => reads.contains(e),
            Stmt::JumpInd { target, .. } => reads.contains(target),
            _ => false,
        };
        if bare {
            return false;
        }
    }
    for region in &st.regions {
        if *budget == 0 {
            return false;
        }
        *budget -= 1;
        let bare = match region {
            Region::If { cond, .. } | Region::While { cond, .. } | Region::DoWhile { cond, .. } => {
                reads.contains(cond)
            }
            Region::For { init, cond, step, .. } => {
                reads.contains(cond)
                    || init.is_some_and(|e| reads.contains(&e))
                    || step.is_some_and(|e| reads.contains(&e))
            }
            Region::Switch { val, .. } => reads.contains(val),
            Region::Return { val: Some(e) } => reads.contains(e),
            Region::JumpInd { target } => reads.contains(target),
            _ => false,
        };
        if bare {
            return false;
        }
    }
    true
}
