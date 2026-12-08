//! Validate the certificate again at the actual printing layer. A changed
//! lowering can keep a load or coalesce values; neither is permission to
//! change the normal C path.

use rustc_hash::FxHashSet;

use super::{CBookkeeping, CBookkeepingAccess as Access, CExceptionNotes};
use crate::c_print::{ExprId, OpCode, Region, Structured, VarId};
use crate::high::{AliasClass, ExprKind, HighFunc, Stmt};
use crate::out_of_ssa::OutOfSsa;

const MAX_KEYS: usize = 128;
const MAX_STMTS: usize = 768;
const MAX_EXPR_STEPS: usize = 8192;

pub(in crate::c_print) fn project(
    lowered: &mut OutOfSsa,
    st: &Structured,
    notes: &CExceptionNotes,
) {
    let bookkeeping = match notes {
        CExceptionNotes::Cleanup { bookkeeping, .. } => bookkeeping,
        CExceptionNotes::Proven(proven) => &proven.bookkeeping,
        _ => return,
    };
    if let Some(remove) = removable(lowered, st, bookkeeping) {
        for index in remove.into_iter().rev() {
            lowered.high.blocks[0].stmts.remove(index);
        }
    }
}

fn removable(lowered: &OutOfSsa, st: &Structured, keys: &[CBookkeeping]) -> Option<Vec<usize>> {
    let high = &lowered.high;
    let [block] = high.blocks.as_slice() else { return None };
    if keys.is_empty()
        || keys.len() > MAX_KEYS
        || block.stmts.len().checked_add(lowered.prologue.len())? > MAX_STMTS
        || st.regions.len() > MAX_STMTS
        || keys.iter().enumerate().any(|(n, k)| keys[..n].iter().any(|p| p.pc == k.pc))
    {
        return None;
    }
    let mut matched = vec![0u8; keys.len()];
    let mut remove = Vec::with_capacity(keys.len());
    for (index, s) in block.stmts.iter().enumerate() {
        let Some((pc, access)) = print_access(high, s) else { continue };
        if let Some(at) = keys.iter().position(|m| m.pc == pc && m.access == access) {
            matched[at] = matched[at].saturating_add(1);
            remove.push(index);
        }
    }
    // Load assignments can be folded into stores. Stores must all match
    // uniquely; never make a partial registration projection.
    if keys.iter().zip(matched).any(|(m, count)| match m.access {
        Access::FrameLoad(_) | Access::HeadLoad => count > 1,
        Access::FrameStore(_) | Access::HeadStore => count != 1,
    }) {
        return None;
    }
    let mut reads =
        Reader { high, keys, removed_defs: FxHashSet::default(), budget: MAX_EXPR_STEPS };
    for s in &lowered.prologue {
        if !reads.stmt(s) {
            return None;
        }
    }
    for (index, s) in block.stmts.iter().enumerate() {
        if remove.binary_search(&index).is_ok() {
            if let Stmt::Assign { dst, .. } = s {
                reads.removed_defs.insert(*dst);
            }
        } else if !reads.stmt(s) {
            return None;
        }
    }
    if lowered.returns.values().any(|v| reads.removed_defs.contains(v)) {
        return None;
    }
    for region in &st.regions {
        match region {
            Region::Seq(_) | Region::Leaf(_) | Region::Return { val: None } => {}
            Region::Return { val: Some(e) } if reads.expr(*e) => {}
            _ => return None, // Only the straight-line normal-path profile.
        }
    }
    Some(remove)
}

struct Reader<'a> {
    high: &'a HighFunc,
    keys: &'a [CBookkeeping],
    removed_defs: FxHashSet<VarId>,
    budget: usize,
}

impl Reader<'_> {
    fn stmt(&mut self, s: &Stmt) -> bool {
        match *s {
            Stmt::Assign { src, dst, .. } => {
                if !self.expr(src) {
                    return false;
                }
                // Out-of-SSA may legitimately reuse the register after its
                // removed value. Only a use before this assignment fails.
                self.removed_defs.remove(&dst);
                true
            }
            Stmt::Store { addr, val, size, class, .. } => {
                self.disjoint(class, size, addr) && self.expr(addr) && self.expr(val)
            }
            Stmt::Return { val, .. } => val.is_none_or(|e| self.expr(e)),
            _ => false,
        }
    }

    fn expr(&mut self, root: ExprId) -> bool {
        let mut pending = vec![root];
        let mut seen = FxHashSet::default();
        while let Some(e) = pending.pop() {
            if self.budget == 0 {
                return false;
            }
            self.budget -= 1;
            if !seen.insert(e) {
                continue;
            }
            match self.high.expr(e) {
                ExprKind::Var(v) if self.removed_defs.contains(v) => return false,
                ExprKind::Load { addr, size, class } => {
                    if !self.disjoint(*class, *size, *addr) {
                        return false;
                    }
                    pending.push(*addr);
                }
                ExprKind::Op { args, .. } => pending.extend(args),
                _ => {}
            }
        }
        true
    }

    fn disjoint(&self, class: AliasClass, size: u16, addr: ExprId) -> bool {
        match class {
            AliasClass::Global { .. } => true,
            AliasClass::Frame { offset } => self.keys.iter().all(|k| match k.access {
                Access::FrameStore(book) => {
                    offset >= book.saturating_add(4)
                        || book >= offset.saturating_add(i64::from(size))
                }
                _ => true,
            }),
            // Some direct image operands retain an Unknown alias class after
            // lowering. A literal address is not an entry FS value or a
            // frame-derived pointer; the raw witness already checked its range.
            AliasClass::Unknown => matches!(self.high.expr(addr), ExprKind::Const { value, .. }
                if *value != 0 && value.checked_add(u64::from(size)).is_some()),
        }
    }
}

fn print_access(high: &HighFunc, stmt: &Stmt) -> Option<(u64, Access)> {
    match *stmt {
        Stmt::Store { addr, size: 4, class, addr_insn, .. } => match class {
            AliasClass::Frame { offset } => Some((addr_insn, Access::FrameStore(offset))),
            AliasClass::Unknown if exact_head(high, addr, 4) => {
                Some((addr_insn, Access::HeadStore))
            }
            _ => None,
        },
        Stmt::Assign { src, addr, .. } => match *high.expr(src) {
            ExprKind::Load { size: 4, class: AliasClass::Frame { offset }, .. } => {
                Some((addr, Access::FrameLoad(offset)))
            }
            ExprKind::Load { addr: e, size: 4, class: AliasClass::Unknown }
                if exact_head(high, e, 4) =>
            {
                Some((addr, Access::HeadLoad))
            }
            _ => None,
        },
        _ => None,
    }
}

fn exact_head(high: &HighFunc, e: ExprId, depth: u8) -> bool {
    if depth == 0 {
        return false;
    }
    let descend = |next| exact_head(high, next, depth - 1);
    let is_const =
        |e, want| matches!(high.expr(e), ExprKind::Const { value, .. } if *value == want);
    match high.expr(e) {
        ExprKind::Var(v) => high.entry_values.contains(&(*v, crate::abi::FS_BASE.offset)),
        ExprKind::Op { code, args, size, .. } => match (*code, args.as_slice()) {
            (OpCode::Copy, [v]) => descend(*v),
            (OpCode::SubPiece, [v, n]) if *size == 4 && is_const(*n, 0) => descend(*v),
            (OpCode::IntAdd, [a, b]) => {
                (is_const(*a, 0) && descend(*b)) || (is_const(*b, 0) && descend(*a))
            }
            (OpCode::IntAnd, [a, b]) => {
                let mask = u64::from(u32::MAX);
                (is_const(*a, mask) && descend(*b)) || (is_const(*b, mask) && descend(*a))
            }
            _ => false,
        },
        _ => false,
    }
}
