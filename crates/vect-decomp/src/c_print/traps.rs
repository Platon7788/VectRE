//! Division traps an expression raises, and when a dropped division's trap
//! is raised anyway.
//!
//! x86 `div`/`idiv` traps (`#DE`); its C division is undefined exactly then
//! ([`super::lanes`] narrows only such divisions). Printing may drop an
//! operand whose only effect is a division ([`droppable`]) when the same
//! division — same operands, same signedness, so the same trap — is
//! evaluated anyway: by the kept value, or by an earlier statement of the
//! same block ([`Earlier`]), which out of SSA then keeps. One `div` yields
//! quotient and remainder; the lifter keeps x86 registers in eight-byte
//! slots, so `mov eax, edx` leaves the quotient in the upper lane of
//! `eax`'s slot (which no x86 code reads) while the remainder is the value.
//! Which divisions may trap is [`crate::high::division`]'s.
use super::*;

pub(super) use crate::high::division::{SAME_DEPTH, reads_memory, same};
use crate::high::division::{divisions, reads_var, same_trap, trapping};

/// Upper bound on visited nodes per walk.
const MAX_NODES: usize = 4096;

/// How many divisions [`Earlier`] tracks at once in a block.
const MAX_EARLIER: usize = 256;

/// Divisions evaluated by the statements before a statement of a block:
/// those of every `Assign` and `Store` since the block's start or its last
/// `Call`, with operands that read no memory and no variable assigned
/// since. A store between the statements may change memory; a call may
/// change it too, and what a variable of a volatile register slot that
/// High never assigns reads after it; a reassigned variable holds another
/// value. Out of SSA keeps a statement whose division may trap unless an
/// equal division stays evaluated (`out_of_ssa`'s `dce`), so whether the
/// statement's variable is read does not matter: its trap is raised. An
/// assignment of the stack or frame pointer is not printed (out of SSA's
/// `evaluates` skips it too): it evaluates nothing.
///
/// A cursor, not a table: [`Self::before`] walks the block forward from
/// the last query, so queries in increasing order cost one pass over the
/// block and at most [`MAX_EARLIER`] divisions of memory.
pub(super) struct Earlier<'a> {
    abi: &'a Abi,
    /// The block the cursor is in, and the next statement it has not seen.
    block: usize,
    next: usize,
    alive: Vec<ExprId>,
}

impl<'a> Earlier<'a> {
    pub(super) fn new(abi: &'a Abi) -> Self {
        Earlier { abi, block: usize::MAX, next: 0, alive: Vec::new() }
    }

    /// The divisions statement `stmt` of block `block` sees. A query before
    /// the previous one (another block, or an earlier statement) restarts
    /// the walk at the block's start.
    pub(super) fn before(&mut self, high: &HighFunc, block: usize, stmt: usize) -> &[ExprId] {
        if block != self.block || stmt < self.next {
            self.block = block;
            self.next = 0;
            self.alive.clear();
        }
        let stmts = &high.blocks[block].stmts;
        while self.next < stmt.min(stmts.len()) {
            self.step(high, &stmts[self.next]);
            self.next += 1;
        }
        &self.alive
    }

    /// Statement `s` executes: it evaluates its divisions, a call forgets
    /// them all, and an assignment those over its variable.
    fn step(&mut self, high: &HighFunc, s: &Stmt) {
        let alive = &mut self.alive;
        let (roots, dst): (Vec<ExprId>, Option<VarId>) = match s {
            Stmt::Assign { dst, .. } if frame_slots::is_sp_fp_id(high, *dst, self.abi) => {
                (Vec::new(), Some(*dst))
            }
            Stmt::Assign { dst, src, .. } => (vec![*src], Some(*dst)),
            Stmt::Store { addr, val, .. } => (vec![*addr, *val], None),
            Stmt::Call { ret, .. } => {
                alive.clear();
                (Vec::new(), *ret)
            }
            _ => (Vec::new(), None),
        };
        for e in roots {
            let mut found = Vec::new();
            if divisions(high, e, false, &mut found).is_some() {
                for d in found {
                    let ExprKind::Op { args, .. } = high.expr(d) else { continue };
                    if alive.len() < MAX_EARLIER
                        && !alive.contains(&d)
                        && !args.iter().any(|&a| reads_memory(high, a, SAME_DEPTH))
                    {
                        alive.push(d);
                    }
                }
            }
        }
        if let Some(v) = dst {
            alive.retain(|&d| !reads_var(high, d, v, SAME_DEPTH));
        }
    }
}

/// `dropped` may disappear from an expression that keeps `kept`: it is
/// [`identities::pure`], or its only effects are divisions whose trap is
/// raised anyway — by a division of `kept` or of `earlier` (an earlier
/// statement's, [`Earlier`]) with the same operands ([`same`]) and the
/// same signedness. The dropped division's operands are then evaluated
/// too, so they are not walked.
pub(super) fn droppable(
    high: &HighFunc,
    dropped: ExprId,
    kept: ExprId,
    earlier: &[ExprId],
) -> bool {
    let mut traps: Vec<ExprId> = Vec::new();
    let mut stack = vec![dropped];
    let mut seen = HashSet::new();
    while let Some(e) = stack.pop() {
        if seen.len() > MAX_NODES {
            return false;
        }
        if !seen.insert(e) {
            continue;
        }
        match high.expr(e) {
            ExprKind::Const { .. } | ExprKind::Var(_) => {}
            ExprKind::Load { .. } => return false,
            ExprKind::Op { code, args, size } => {
                if semantic::needs_boundary(high, *code, args, *size) {
                    return false;
                }
                if trapping(high, e).is_some() {
                    traps.push(e);
                } else if matches!(code, OpCode::Intrinsic(_))
                    && !crate::precision::computes_float(*code)
                {
                    return false;
                } else {
                    stack.extend(args.iter().copied());
                }
            }
        }
    }
    if traps.is_empty() {
        return true;
    }
    let mut raised = earlier.to_vec();
    if divisions(high, kept, false, &mut raised).is_none() {
        return false;
    }
    traps.iter().all(|&t| raised.iter().any(|&r| same_trap(high, t, r)))
}

/// An assignment of the stack or frame pointer is not printed
/// (`emit_assign`, [`Earlier`]): a division that may trap evaluated only
/// there would vanish from the C. Each one it evaluates unconditionally
/// goes before it as `vN_div = d` — at the same point, so over the same
/// values — and out of SSA drops that again when an equal division stays
/// evaluated (its `dce`). One under `&&`/`||` stays where it is, and
/// printing refuses ([`stack_assign_hides_trap`]). Runs before out of SSA.
pub(super) fn pin_stack_divisions(high: &mut HighFunc, abi: &Abi) {
    for bi in 0..high.blocks.len() {
        let pinned: Vec<(usize, Vec<ExprId>)> = high.blocks[bi]
            .stmts
            .iter()
            .enumerate()
            .filter_map(|(si, s)| {
                let Stmt::Assign { dst, src, .. } = s else { return None };
                if !frame_slots::is_sp_fp_id(high, *dst, abi) {
                    return None;
                }
                let mut found = Vec::new();
                divisions(high, *src, false, &mut found)?;
                (!found.is_empty()).then_some((si, found))
            })
            .collect();
        if pinned.is_empty() {
            continue;
        }
        let stmts = std::mem::take(&mut high.blocks[bi].stmts);
        let mut out = Vec::with_capacity(stmts.len() + pinned.len());
        for (si, s) in stmts.into_iter().enumerate() {
            if let (Some((_, found)), Stmt::Assign { addr, .. }) =
                (pinned.iter().find(|p| p.0 == si), &s)
            {
                for &d in found {
                    let ExprKind::Op { size, .. } = *high.expr(d) else { continue };
                    let id = high.vars.len();
                    let dst = high.intern_var(
                        format!("v{id}_div"),
                        TypeHint::Unknown { size },
                        VarOrigin::Scratch,
                    );
                    out.push(Stmt::Assign { dst, src: d, addr: *addr });
                }
            }
            out.push(s);
        }
        high.blocks[bi].stmts = out;
    }
}

/// `src`, assigned to the stack or frame pointer (not printed), evaluates a
/// division that may trap only under `&&`/`||` — [`pin_stack_divisions`]
/// cannot move it out — or is too large to tell.
pub(super) fn stack_assign_hides_trap(high: &HighFunc, src: ExprId) -> bool {
    let (mut all, mut unconditional) = (Vec::new(), Vec::new());
    if divisions(high, src, true, &mut all).is_none()
        || divisions(high, src, false, &mut unconditional).is_none()
    {
        return true;
    }
    all.iter().any(|d| !unconditional.contains(d))
}
