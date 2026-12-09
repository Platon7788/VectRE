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
//!
//! An access through a pointer that is neither a frame offset nor a literal
//! address cancels the projection, unless it comes from an instruction the
//! state proof found unable to touch the record (`CEhProven::disjoint`) and
//! every hidden frame access lies in the record: a store by its
//! instruction (`addr_insn`), a load by the instruction the builder made it
//! from (`HighFunc::load_insns`). A load no instruction is known for, or
//! one from an instruction not claimed, keeps the strict cancel.
//!
//! A proven note whose bookkeeping stays visible says why in its table
//! ([`Cancel`]).

use rustc_hash::FxHashSet;

use super::{CBookkeeping, CBookkeepingAccess as Access, CExceptionNotes};
use crate::c_print::{ExprId, OpCode, Region, Structured, VarId};
use crate::high::{AliasClass, CallTarget, ExprKind, HighFunc, Stmt};
use crate::out_of_ssa::OutOfSsa;

const MAX_KEYS: usize = 512;
const MAX_STMTS: usize = 8192;
const MAX_EXPR_STEPS: usize = 1 << 17;

/// Why the bookkeeping stays visible (EH-FLOW E4b).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::c_print) enum Cancel {
    /// The note names no bookkeeping (E2 named a gap).
    NoKeys,
    /// Over a size limit or the expression budget.
    Budget,
    /// Two keys at one instruction, or blocks out of order.
    Layout,
    /// A key matches no statement, or a store key more than one.
    Unmatched { pc: u64 },
    /// A kept statement reads a removed load's value.
    Poisoned,
    /// A returned value is a removed load's.
    Returned,
    /// A kept frame access overlaps a hidden store's bytes.
    FrameOverlap,
    /// An access through a pointer whose load no instruction is known for.
    NoInstruction,
    /// An access through a pointer whose instruction E2 does not claim.
    Unclaimed { pc: u64 },
    /// An access through a pointer while no claim is trusted (a key outside
    /// the record, or a cleanup certificate).
    Untrusted,
    /// The function has a region the printer cannot read.
    Opaque,
    /// A non-empty block the entry does not reach.
    Unreached,
}

impl Cancel {
    /// The reason, for the table and for counts.
    pub(in crate::c_print) fn text(self) -> String {
        match self {
            Self::NoKeys => "no bookkeeping named".to_owned(),
            Self::Budget => "over a size limit".to_owned(),
            Self::Layout => "keys out of layout".to_owned(),
            Self::Unmatched { pc } => format!("unmatched key at {pc:#x}"),
            Self::Poisoned => "a kept statement reads a hidden load".to_owned(),
            Self::Returned => "a return reads a hidden load".to_owned(),
            Self::FrameOverlap => "a frame access overlaps a hidden store".to_owned(),
            Self::NoInstruction => "a pointer load with no instruction".to_owned(),
            Self::Unclaimed { pc } => format!("pointer access at {pc:#x} not proven disjoint"),
            Self::Untrusted => "pointer access with no trusted claim".to_owned(),
            Self::Opaque => "an opaque region".to_owned(),
            Self::Unreached => "an unreached block".to_owned(),
        }
    }
}

type Check = Result<(), Cancel>;

/// Hide the note's bookkeeping in `lowered`, or say why not.
pub(in crate::c_print) fn project(
    lowered: &mut OutOfSsa,
    st: &Structured,
    notes: &CExceptionNotes,
) -> Option<Cancel> {
    let (bookkeeping, record, disjoint): (_, _, &[u64]) = match notes {
        CExceptionNotes::Cleanup { bookkeeping, .. } => (bookkeeping, None, &[]),
        CExceptionNotes::Proven(proven) => {
            (&proven.bookkeeping, proven.record, proven.disjoint.as_slice())
        }
        _ => return None,
    };
    let claims = Claims { record, disjoint };
    let remove = match removable(lowered, st, bookkeeping, &claims) {
        Ok(remove) => remove,
        Err(why) => return Some(why),
    };
    for &(block, index) in remove.iter().rev() {
        lowered.high.blocks[block].stmts.remove(index);
        // Insertion points after the removed statement move up with it.
        for site in &mut lowered.undef_sites {
            if site.block.is_some_and(|b| b.index() == block) && site.at > index {
                site.at -= 1;
            }
        }
    }
    None
}

/// What the state proof claims beyond the keys: the record's bytes and the
/// instructions that cannot touch them.
struct Claims<'a> {
    record: Option<(i64, i64)>,
    disjoint: &'a [u64],
}

impl Claims<'_> {
    /// The instructions to trust, when every frame key lies in the record;
    /// none otherwise.
    fn trusted(&self, keys: &[CBookkeeping]) -> &[u64] {
        let Some((lo, hi)) = self.record else { return &[] };
        let inside = |at: i64, width: i64| lo <= at && at.saturating_add(width) <= hi;
        let all = keys.iter().all(|k| match k.access {
            Access::FrameStore(at) | Access::FrameLoad(at) => inside(at, 4),
            Access::FrameStoreByte(at) => inside(at, 1),
            Access::HeadStore | Access::HeadLoad => true,
        });
        if all { self.disjoint } else { &[] }
    }
}

/// The statements to remove, `(block, index)` in ascending order, or why
/// not when any check fails.
fn removable(
    lowered: &OutOfSsa,
    st: &Structured,
    keys: &[CBookkeeping],
    claims: &Claims<'_>,
) -> Result<Vec<(usize, usize)>, Cancel> {
    let high = &lowered.high;
    let total = high.blocks.iter().map(|b| b.stmts.len()).sum::<usize>();
    if keys.is_empty() {
        return Err(Cancel::NoKeys);
    }
    if keys.len() > MAX_KEYS
        || total.saturating_add(lowered.prologue.len()) > MAX_STMTS
        || st.regions.len() > MAX_STMTS
    {
        return Err(Cancel::Budget);
    }
    if keys.iter().enumerate().any(|(n, k)| keys[..n].iter().any(|p| p.pc == k.pc))
        || high.blocks.iter().enumerate().any(|(n, b)| b.id.index() != n)
    {
        return Err(Cancel::Layout);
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
    if let Some((m, _)) = keys.iter().zip(matched).find(|&(m, count)| match m.access {
        Access::FrameLoad(_) | Access::HeadLoad => count > 1,
        Access::FrameStore(_) | Access::FrameStoreByte(_) | Access::HeadStore => count != 1,
    }) {
        return Err(Cancel::Unmatched { pc: m.pc });
    }
    let trusted = claims.trusted(keys);
    let mut reads = Reader { high, keys, trusted, budget: MAX_EXPR_STEPS };
    let mut none = FxHashSet::default();
    for s in &lowered.prologue {
        reads.stmt(s, &mut none)?;
    }
    let out = poisoned(high, &remove, &mut reads)?;
    if lowered.returns.iter().any(|(b, v)| out.get(b.index()).is_some_and(|o| o.contains(v))) {
        return Err(Cancel::Returned);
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
            Region::Opaque { .. } => return Err(Cancel::Opaque),
        };
        for e in exprs {
            reads.expr(e, &any)?;
        }
    }
    Ok(remove)
}

/// The variables that may hold a removed load's value at each block's end
/// (a forward may-reach dataflow: a removed assignment adds its variable,
/// any kept definition removes it), or why not when a kept statement reads
/// one, or reads or writes a removed store's bytes.
fn poisoned(
    high: &HighFunc,
    remove: &[(usize, usize)],
    reads: &mut Reader<'_>,
) -> Result<Vec<FxHashSet<VarId>>, Cancel> {
    let n = high.blocks.len();
    let entry = high.entry.ok_or(Cancel::Unreached)?.index();
    let mut out: Vec<Option<FxHashSet<VarId>>> = vec![None; n];
    let mut work: Vec<usize> = vec![entry];
    while let Some(b) = work.pop() {
        let block = &high.blocks[b];
        let mut set: FxHashSet<VarId> = FxHashSet::default();
        for p in &block.preds {
            set.extend(out.get(p.index()).ok_or(Cancel::Layout)?.iter().flatten());
        }
        for (index, s) in block.stmts.iter().enumerate() {
            if remove.binary_search(&(b, index)).is_ok() {
                if let Stmt::Assign { dst, .. } = s {
                    set.insert(*dst);
                }
            } else {
                reads.stmt(s, &mut set)?;
            }
        }
        if out[b].as_ref() != Some(&set) {
            out[b] = Some(set);
            work.extend(block.succs.iter().map(|s| s.index()));
        }
    }
    // A block the entry does not reach was not checked: no projection.
    if out.iter().zip(&high.blocks).any(|(o, b)| o.is_none() && !b.stmts.is_empty()) {
        return Err(Cancel::Unreached);
    }
    Ok(out.into_iter().map(Option::unwrap_or_default).collect())
}

struct Reader<'a> {
    high: &'a HighFunc,
    keys: &'a [CBookkeeping],
    /// Instructions whose accesses cannot touch the record, ascending.
    trusted: &'a [u64],
    budget: usize,
}

/// Where a checked access comes from.
#[derive(Clone, Copy)]
enum Site {
    /// A store, by its instruction.
    Store(u64),
    /// A load, by its expression.
    Load(ExprId),
}

impl Reader<'_> {
    /// Check the kept statement `s` with `poisoned` before it; update it
    /// with what `s` defines.
    fn stmt(&mut self, s: &Stmt, poisoned: &mut FxHashSet<VarId>) -> Check {
        match s {
            Stmt::Assign { src, dst, .. } => {
                self.expr(*src, poisoned)?;
                // Out-of-SSA may legitimately reuse the register after its
                // removed value. Only a use the value may reach fails.
                poisoned.remove(dst);
            }
            Stmt::Store { addr, val, size, class, addr_insn } => {
                self.disjoint(*class, *size, *addr, Site::Store(*addr_insn))?;
                self.expr(*addr, poisoned)?;
                self.expr(*val, poisoned)?;
            }
            Stmt::Call { target, args, ret, .. } => {
                if let CallTarget::Indirect(e) = target {
                    self.expr(*e, poisoned)?;
                }
                for &a in args {
                    self.expr(a, poisoned)?;
                }
                if let Some(r) = ret {
                    poisoned.remove(r);
                }
            }
            Stmt::Branch { cond: Some(e), .. }
            | Stmt::Return { val: Some(e), .. }
            | Stmt::JumpInd { target: e, .. } => self.expr(*e, poisoned)?,
            Stmt::Branch { cond: None, .. } | Stmt::Return { val: None, .. } => {}
        }
        Ok(())
    }

    fn expr(&mut self, root: ExprId, poisoned: &FxHashSet<VarId>) -> Check {
        let mut pending = vec![root];
        let mut seen = FxHashSet::default();
        while let Some(e) = pending.pop() {
            if self.budget == 0 {
                return Err(Cancel::Budget);
            }
            self.budget -= 1;
            if !seen.insert(e) {
                continue;
            }
            match self.high.expr(e) {
                ExprKind::Var(v) if poisoned.contains(v) => return Err(Cancel::Poisoned),
                ExprKind::Load { addr, size, class } => {
                    self.disjoint(*class, *size, *addr, Site::Load(e))?;
                    pending.push(*addr);
                }
                ExprKind::Op { args, .. } => pending.extend(args),
                _ => {}
            }
        }
        Ok(())
    }

    fn disjoint(&self, class: AliasClass, size: u16, addr: ExprId, site: Site) -> Check {
        match class {
            AliasClass::Global { .. } => Ok(()),
            AliasClass::Frame { offset } => {
                let apart = self.keys.iter().all(|k| {
                    let (book, width) = match k.access {
                        Access::FrameStore(book) => (book, 4),
                        Access::FrameStoreByte(book) => (book, 1),
                        _ => return true,
                    };
                    offset >= book.saturating_add(width)
                        || book >= offset.saturating_add(i64::from(size))
                });
                if apart { Ok(()) } else { Err(Cancel::FrameOverlap) }
            }
            // Some direct image operands retain an Unknown alias class after
            // lowering. A literal address is not an entry FS value or a
            // frame-derived pointer; the raw witness already checked its range.
            AliasClass::Unknown => {
                if matches!(self.high.expr(addr), ExprKind::Const { value, .. }
                    if *value != 0 && value.checked_add(u64::from(size)).is_some())
                {
                    return Ok(());
                }
                self.claimed(site)
            }
        }
    }

    /// Whether the instruction of the access at `site` is one the state
    /// proof found unable to touch the record (E4b).
    fn claimed(&self, site: Site) -> Check {
        let pc = match site {
            Site::Store(pc) => pc,
            Site::Load(e) => {
                let loads = &self.high.load_insns;
                let at = loads
                    .binary_search_by_key(&e.index(), |(l, _)| l.index())
                    .map_err(|_| Cancel::NoInstruction)?;
                loads[at].1
            }
        };
        if self.trusted.is_empty() {
            Err(Cancel::Untrusted)
        } else if self.trusted.binary_search(&pc).is_ok() {
            Ok(())
        } else {
            Err(Cancel::Unclaimed { pc })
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::high::{TypeHint, VarOrigin};

    /// The state store at `[record + 8]` and the publish; the record at
    /// -16..-4 from `ESP` at entry.
    fn keys() -> Vec<CBookkeeping> {
        vec![
            CBookkeeping { pc: 0x10, access: Access::FrameStore(-8) },
            CBookkeeping { pc: 0x11, access: Access::HeadStore },
        ]
    }

    /// A High with one pointer `p`, a load through it made from the
    /// instruction 0x20, and one no instruction is known for.
    fn high() -> (HighFunc, ExprId, ExprId, ExprId) {
        let mut h = HighFunc::empty();
        let p = h.intern_var("p".to_owned(), TypeHint::Pointer { size: 4 }, VarOrigin::Scratch);
        let addr = h.intern(ExprKind::Var(p));
        let made = h.intern(ExprKind::Load { addr, size: 4, class: AliasClass::Unknown });
        let later = h.intern(ExprKind::Load { addr, size: 4, class: AliasClass::Unknown });
        h.load_insns.push((made, 0x20));
        (h, addr, made, later)
    }

    #[test]
    fn a_claimed_instruction_may_go_through_a_pointer() {
        let (h, addr, made, later) = high();
        let keys = keys();
        let claims = Claims { record: Some((-16, -4)), disjoint: &[0x20, 0x21] };
        let r = Reader { high: &h, keys: &keys, trusted: claims.trusted(&keys), budget: 64 };
        assert!(r.disjoint(AliasClass::Unknown, 4, addr, Site::Store(0x21)).is_ok());
        assert!(r.disjoint(AliasClass::Unknown, 4, addr, Site::Load(made)).is_ok());
        // A write through a pointer the proof does not clear of the record
        // (an index on a stack address, some stack address): cancel.
        assert_eq!(
            r.disjoint(AliasClass::Unknown, 4, addr, Site::Store(0x22)),
            Err(Cancel::Unclaimed { pc: 0x22 })
        );
        // A load no instruction is known for: cancel.
        assert_eq!(
            r.disjoint(AliasClass::Unknown, 4, addr, Site::Load(later)),
            Err(Cancel::NoInstruction)
        );
        // A frame access over the hidden state store: cancel, claimed or not.
        let state = AliasClass::Frame { offset: -8 };
        assert_eq!(r.disjoint(state, 4, addr, Site::Store(0x21)), Err(Cancel::FrameOverlap));
    }

    #[test]
    fn nothing_is_trusted_without_the_record_around_every_key() {
        let (h, addr, made, _) = high();
        let mut keys = keys();
        let unknown = Claims { record: None, disjoint: &[0x20] };
        let r = Reader { high: &h, keys: &keys, trusted: unknown.trusted(&keys), budget: 64 };
        assert_eq!(
            r.disjoint(AliasClass::Unknown, 4, addr, Site::Load(made)),
            Err(Cancel::Untrusted)
        );
        // A frame key outside the record the claims are about.
        keys.push(CBookkeeping { pc: 0x12, access: Access::FrameStore(-24) });
        let claims = Claims { record: Some((-16, -4)), disjoint: &[0x20] };
        assert!(claims.trusted(&keys).is_empty());
        // A cleanup note's certificate claims nothing.
        assert!(Claims { record: None, disjoint: &[] }.trusted(&keys).is_empty());
    }
}
