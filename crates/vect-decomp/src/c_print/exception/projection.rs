//! Validate the certificate again at the actual printing layer. A changed
//! lowering can keep a load or coalesce values; neither is permission to
//! change the normal C path.
//!
//! EH-FLOW E4b: the keys may span several blocks (a proven function's
//! registration, its restores on every exit and its state stores). The
//! projection is all or nothing: every store key matches exactly one
//! statement, no kept statement or region reads a removed load's value on
//! any path (a may-reach dataflow over the lowered blocks), and no kept
//! access overlaps a removed store's bytes.

use rustc_hash::FxHashSet;

use super::{CBookkeeping, CBookkeepingAccess as Access, CExceptionNotes};
use crate::c_print::{ExprId, OpCode, Region, Structured, VarId};
use crate::high::{AliasClass, CallTarget, ExprKind, HighFunc, Stmt};
use crate::out_of_ssa::OutOfSsa;

const MAX_KEYS: usize = 512;
const MAX_STMTS: usize = 8192;
const MAX_EXPR_STEPS: usize = 1 << 17;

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
    let Some(remove) = removable(lowered, st, bookkeeping) else { return };
    for &(block, index) in remove.iter().rev() {
        lowered.high.blocks[block].stmts.remove(index);
        // Insertion points after the removed statement move up with it.
        for site in &mut lowered.undef_sites {
            if site.block.is_some_and(|b| b.index() == block) && site.at > index {
                site.at -= 1;
            }
        }
    }
}

/// The statements to remove, `(block, index)` in ascending order, or `None`
/// when any check fails.
fn removable(
    lowered: &OutOfSsa,
    st: &Structured,
    keys: &[CBookkeeping],
) -> Option<Vec<(usize, usize)>> {
    let high = &lowered.high;
    let total = high.blocks.iter().map(|b| b.stmts.len()).sum::<usize>();
    if keys.is_empty()
        || keys.len() > MAX_KEYS
        || total.checked_add(lowered.prologue.len())? > MAX_STMTS
        || st.regions.len() > MAX_STMTS
        || keys.iter().enumerate().any(|(n, k)| keys[..n].iter().any(|p| p.pc == k.pc))
        || high.blocks.iter().enumerate().any(|(n, b)| b.id.index() != n)
    {
        return None;
    }
    let mut matched = vec![0u8; keys.len()];
    let mut remove = Vec::with_capacity(keys.len());
    for (b, block) in high.blocks.iter().enumerate() {
        for (index, s) in block.stmts.iter().enumerate() {
            let Some((pc, access)) = print_access(high, s) else { continue };
            if let Some(at) = keys.iter().position(|m| m.pc == pc && m.access == access) {
                matched[at] = matched[at].saturating_add(1);
                remove.push((b, index));
            }
        }
    }
    // Load assignments can be folded into stores. Stores must all match
    // uniquely; never make a partial registration projection.
    if keys.iter().zip(matched).any(|(m, count)| match m.access {
        Access::FrameLoad(_) | Access::HeadLoad => count > 1,
        Access::FrameStore(_) | Access::FrameStoreByte(_) | Access::HeadStore => count != 1,
    }) {
        return None;
    }
    let mut reads = Reader { high, keys, budget: MAX_EXPR_STEPS };
    let mut none = FxHashSet::default();
    for s in &lowered.prologue {
        if !reads.stmt(s, &mut none) {
            return None;
        }
    }
    let out = poisoned(high, &remove, &mut reads)?;
    if lowered.returns.iter().any(|(b, v)| out.get(b.index()).is_some_and(|o| o.contains(v))) {
        return None;
    }
    // A region's expressions are evaluated at a block's end: none may read
    // a value that a removed load may have left at any block's end.
    let mut any: FxHashSet<VarId> = FxHashSet::default();
    for o in &out {
        any.extend(o);
    }
    for region in &st.regions {
        let exprs: Vec<ExprId> = match region {
            Region::Seq(_)
            | Region::Leaf(_)
            | Region::Break
            | Region::Continue
            | Region::Goto(_)
            | Region::Return { val: None } => Vec::new(),
            Region::If { cond, .. } | Region::While { cond, .. } | Region::DoWhile { cond, .. } => {
                vec![*cond]
            }
            Region::For { init, cond, step, .. } => {
                init.iter().chain([cond]).chain(step).copied().collect()
            }
            Region::Switch { val, .. } | Region::Return { val: Some(val) } => vec![*val],
            Region::JumpInd { target } => vec![*target],
            Region::Opaque { .. } => return None,
        };
        if !exprs.into_iter().all(|e| reads.expr(e, &any)) {
            return None;
        }
    }
    Some(remove)
}

/// The variables that may hold a removed load's value at each block's end
/// (a forward may-reach dataflow: a removed assignment adds its variable,
/// any kept definition removes it), or `None` when a kept statement reads
/// one, or reads or writes a removed store's bytes.
fn poisoned(
    high: &HighFunc,
    remove: &[(usize, usize)],
    reads: &mut Reader<'_>,
) -> Option<Vec<FxHashSet<VarId>>> {
    let n = high.blocks.len();
    let entry = high.entry?.index();
    let mut out: Vec<Option<FxHashSet<VarId>>> = vec![None; n];
    let mut work: Vec<usize> = vec![entry];
    while let Some(b) = work.pop() {
        let block = &high.blocks[b];
        let mut set: FxHashSet<VarId> = FxHashSet::default();
        for p in &block.preds {
            set.extend(out.get(p.index())?.iter().flatten());
        }
        for (index, s) in block.stmts.iter().enumerate() {
            if remove.binary_search(&(b, index)).is_ok() {
                if let Stmt::Assign { dst, .. } = s {
                    set.insert(*dst);
                }
            } else if !reads.stmt(s, &mut set) {
                return None;
            }
        }
        if out[b].as_ref() != Some(&set) {
            out[b] = Some(set);
            work.extend(block.succs.iter().map(|s| s.index()));
        }
    }
    // A block the entry does not reach was not checked: no projection.
    if out.iter().zip(&high.blocks).any(|(o, b)| o.is_none() && !b.stmts.is_empty()) {
        return None;
    }
    Some(out.into_iter().map(Option::unwrap_or_default).collect())
}

struct Reader<'a> {
    high: &'a HighFunc,
    keys: &'a [CBookkeeping],
    budget: usize,
}

impl Reader<'_> {
    /// Check the kept statement `s` with `poisoned` before it; update it
    /// with what `s` defines.
    fn stmt(&mut self, s: &Stmt, poisoned: &mut FxHashSet<VarId>) -> bool {
        match s {
            Stmt::Assign { src, dst, .. } => {
                if !self.expr(*src, poisoned) {
                    return false;
                }
                // Out-of-SSA may legitimately reuse the register after its
                // removed value. Only a use the value may reach fails.
                poisoned.remove(dst);
                true
            }
            Stmt::Store { addr, val, size, class, .. } => {
                self.disjoint(*class, *size, *addr)
                    && self.expr(*addr, poisoned)
                    && self.expr(*val, poisoned)
            }
            Stmt::Call { target, args, ret, .. } => {
                if let CallTarget::Indirect(e) = target
                    && !self.expr(*e, poisoned)
                {
                    return false;
                }
                if !args.iter().all(|&a| self.expr(a, poisoned)) {
                    return false;
                }
                if let Some(r) = ret {
                    poisoned.remove(r);
                }
                true
            }
            Stmt::Branch { cond, .. } => cond.is_none_or(|e| self.expr(e, poisoned)),
            Stmt::Return { val, .. } => val.is_none_or(|e| self.expr(e, poisoned)),
            Stmt::JumpInd { target, .. } => self.expr(*target, poisoned),
        }
    }

    fn expr(&mut self, root: ExprId, poisoned: &FxHashSet<VarId>) -> bool {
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
                ExprKind::Var(v) if poisoned.contains(v) => return false,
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
            AliasClass::Frame { offset } => self.keys.iter().all(|k| {
                let (book, width) = match k.access {
                    Access::FrameStore(book) => (book, 4),
                    Access::FrameStoreByte(book) => (book, 1),
                    _ => return true,
                };
                offset >= book.saturating_add(width)
                    || book >= offset.saturating_add(i64::from(size))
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
        Stmt::Store { size: 1, class: AliasClass::Frame { offset }, addr_insn, .. } => {
            Some((addr_insn, Access::FrameStoreByte(offset)))
        }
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
