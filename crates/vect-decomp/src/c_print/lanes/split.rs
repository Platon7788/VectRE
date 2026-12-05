//! A 16-byte value that is only moved is two 8-byte halves.
//!
//! MSVC copies structures and inlines `memcpy` through SSE: `movups xmm0,
//! [src]; movups [dst], xmm0` lifts to a 16-byte load and store. C has no
//! 16-byte integer (the checker evaluates values as host `u64`), so the
//! printer refused the whole function. A group of 16-byte variables joined
//! by copies and φs (along live edges, as [`mod@super::group`] joins them)
//! splits into a low and a high half when every definition of a member is a
//! 16-byte load, a 16-byte constant (the arena holds a `u64`: the upper half
//! is zero), a zero extension of at most eight bytes, `Piece(hi8, lo8)`, a
//! copy of a member or a φ whose arguments cover every incoming edge, and
//! every read of a member is a whole 16-byte store, a copy or φ argument
//! into a member, or a slice within one half. The member becomes its low
//! half; a new variable is the high half. Anything else — an entry value or
//! parameter, a call result, an argument, a returned value, arithmetic, a
//! read by an impure assignment nobody reads — keeps the group whole. A load
//! `v = [A]:16` becomes `lo = [A]:8; hi = [A+8]:8`, a store `[B] = v` two
//! 8-byte stores ([`mod@rewrite`]). A store of a load with no variable, `[B]
//! = [A]:16`, loads both halves first unless the first store provably
//! misses the second half of the source.
//!
//! A group whose value stored into the frame is a 16-byte zero that
//! [`super::super::zero16`] proves there (walked the same way, block by
//! block) is left to the `memset` the printer writes for it.
//!
//! The high half of a register variable is `LiveOut { slot + 8 }`, the
//! register's upper bytes: the evaluator writes the halves through to the
//! same machine bytes as the whole register before. Out of SSA lowers a φ
//! of a member by copies on its SSA edges ([`HighFunc::phi_args`], which the
//! high half mirrors); its slot model (the slot's last write) would not see
//! a call clobber or a whole-register write as a write of `slot + 8`. So a
//! group with a register on which out of SSA lowered some φ by the slot
//! model is kept whole: [`super::lower`] runs out of SSA, reads
//! [`crate::out_of_ssa::OutOfSsa::slot_phi_slots`] against the
//! [`SplitGroup::slots`] and projects again without such groups.
use super::super::zero16::Zero16;
use super::group::{UnionFind, live_vars, region_roots, uncovered_phis, uses};
use super::*;
use vect_lift::x86::regfile::XMM_BASE;

mod rewrite;

/// The width of the values split here.
const WIDE: u16 = 16;
/// The width of each half.
const HALF: u16 = 8;

/// A group of variables split into halves.
pub(super) struct SplitGroup {
    /// The members (each now its low half).
    pub(super) members: Vec<VarId>,
    /// The register slots of the members and their high halves.
    pub(super) slots: Vec<u64>,
}

/// Split the moved 16-byte groups, except those holding a variable in
/// `keep`, and the stores of 16-byte loads.
pub(super) fn split_moves(
    high: &mut HighFunc,
    st: &Structured,
    ret: Option<u64>,
    abi: &Abi,
    keep: &HashSet<VarId>,
) -> Vec<SplitGroup> {
    let Some(plan) = plan(high, st, ret, abi, keep) else { return Vec::new() };
    if !plan.groups.is_empty() || !plan.inline_stores.is_empty() {
        rewrite::rewrite(high, &plan);
    }
    plan.groups
}

struct Plan {
    /// `members[v]`: the variable splits.
    members: Vec<bool>,
    /// The split groups.
    groups: Vec<SplitGroup>,
    /// Stores `[B] = [A]:16` (block, statement) to split.
    inline_stores: HashSet<(usize, usize)>,
}

fn is_wide_var(high: &HighFunc, e: ExprId, wide: &[bool]) -> Option<VarId> {
    match high.expr(e) {
        ExprKind::Var(v) if wide.get(v.index()).copied().unwrap_or(false) => Some(*v),
        _ => None,
    }
}

/// No load and no intrinsic under `e`: evaluating it twice gives the same
/// value whatever was stored between (as `out_of_ssa`'s `expr_pure`).
fn pure(high: &HighFunc, e: ExprId) -> bool {
    let mut stack = vec![e];
    let mut seen = HashSet::new();
    while let Some(e) = stack.pop() {
        if seen.len() >= MAX_NODES {
            return false;
        }
        if !seen.insert(e) {
            continue;
        }
        match high.expr(e) {
            ExprKind::Load { .. } => return false,
            ExprKind::Op { code: code @ OpCode::Intrinsic(_), .. }
                if !crate::precision::computes_float(*code) =>
            {
                return false;
            }
            _ => stack.extend(children(high, e)),
        }
    }
    true
}

fn plan(
    high: &HighFunc,
    st: &Structured,
    ret: Option<u64>,
    abi: &Abi,
    keep: &HashSet<VarId>,
) -> Option<Plan> {
    let n = high.vars.len();
    let wide: Vec<bool> = (0..n).map(|i| expr_var_size(high, VarId(i as u32)) == WIDE).collect();
    let inline_stores = inline_stores(high);
    if !wide.iter().any(|&w| w) {
        return Some(Plan { members: wide, groups: Vec::new(), inline_stores });
    }
    let u = uses(high, st);
    let returned: Vec<VarId> = high
        .ret_values
        .iter()
        .filter(|&&(_, slot, _)| Some(slot) == ret)
        .map(|&(_, _, v)| v)
        .collect();
    let live = live_vars(high, &u.roots, &u.assigns, &returned)?;
    let cand: Vec<bool> = (0..n).map(|i| wide[i] && live[i]).collect();
    let mut bad = vec![false; n];
    let mut defined = vec![false; n];
    let mark = |bad: &mut Vec<bool>, v: VarId| {
        if let Some(b) = bad.get_mut(v.index()) {
            *b = true;
        }
    };
    for i in (0..n).filter(|&i| cand[i]) {
        // A register member's high half is `slot + 8`: the upper bytes of an
        // xmm register, never the next register.
        let ok = match high.vars[i].origin {
            VarOrigin::LiveOut { slot } => xmm_slot(slot),
            VarOrigin::Scratch => true,
            _ => false,
        };
        if !ok {
            bad[i] = true;
        }
    }
    for &(v, _) in high.entry_values.iter().chain(&high.call_values) {
        mark(&mut bad, v);
    }
    for &v in returned.iter().chain(keep) {
        mark(&mut bad, v);
    }
    for s in high.blocks.iter().flat_map(|b| &b.stmts) {
        if let Stmt::Call { ret: Some(r), .. } = s {
            mark(&mut bad, *r);
        }
    }
    // Registers whose φs or returned value out of SSA takes from the slot's
    // last write: a member there would be read whole by a non-member.
    let mut slot_model: HashSet<u64> = HashSet::new();
    for v in uncovered_phis(high) {
        mark(&mut bad, v);
        if let Some(VarOrigin::LiveOut { slot }) = high.vars.get(v.index()).map(|x| x.origin) {
            slot_model.insert(slot);
        }
    }
    if let Some(r) = ret {
        let listed: HashSet<BlockId> =
            high.ret_values.iter().filter(|x| x.1 == r).map(|x| x.0).collect();
        let slot_return = high.blocks.iter().any(|b| {
            b.stmts.iter().any(|s| matches!(s, Stmt::Return { .. })) && !listed.contains(&b.id)
        });
        if slot_return {
            slot_model.insert(r);
        }
    }
    let phi_block: HashSet<VarId> = high.phi_blocks.iter().map(|&(v, _)| v).collect();
    for i in (0..n).filter(|&i| cand[i]) {
        match high.vars[i].origin {
            VarOrigin::LiveOut { slot } if slot_model.contains(&slot) => bad[i] = true,
            _ => {}
        }
        if high.phi.get(i).copied().unwrap_or(false) {
            defined[i] = true;
            // A φ's high half needs a register slot for out of SSA.
            if !phi_block.contains(&VarId(i as u32))
                || !matches!(high.vars[i].origin, VarOrigin::LiveOut { .. })
            {
                bad[i] = true;
            }
        }
    }
    let mut uf = UnionFind::new(n);
    for &(p, _, a) in &high.phi_args {
        let (pi, ai) = (p.index(), a.index());
        if pi >= n || ai >= n || !live[pi] {
            continue;
        }
        if wide[pi] && wide[ai] {
            uf.union(pi, ai);
        } else if wide[pi] || wide[ai] {
            bad[pi] = true;
            bad[ai] = true;
        }
    }
    // Definitions.
    for &(_, _, dst, src) in &u.assigns {
        let d = dst.index();
        if d >= n || !cand[d] {
            continue;
        }
        defined[d] = true;
        match high.expr(src) {
            ExprKind::Var(x) if wide.get(x.index()).copied().unwrap_or(false) => {
                uf.union(d, x.index());
            }
            ExprKind::Load { addr, size: WIDE, .. } if matches!(expr_size(high, *addr), 4 | 8) => {}
            ExprKind::Const { size: WIDE, .. } => {}
            ExprKind::Op { code: OpCode::IntZExt, args, size: WIDE }
                if args.len() == 1 && expr_size(high, args[0]) <= HALF => {}
            ExprKind::Op { code: OpCode::Piece, args, size: WIDE }
                if args.len() == 2
                    && expr_size(high, args[0]) == HALF
                    && expr_size(high, args[1]) == HALF => {}
            _ => bad[d] = true,
        }
    }
    for i in (0..n).filter(|&i| cand[i] && !defined[i]) {
        bad[i] = true;
    }
    // Reads, with their statement: a whole store or a copy into a member is
    // a move; under a `SubPiece` within one half, a slice; anything else
    // keeps the variable whole. An assignment nobody reads is removed by
    // out of SSA if it is pure; an impure one stays and is judged. A pure
    // one reading a member whole stays only if out of SSA's slot model
    // reads its register: that slot joins the group's (`dead_slots`).
    let mut zero_frame_store = vec![false; n];
    let mut dead_slots: Vec<(VarId, u64)> = Vec::new();
    let mut roots: Vec<ExprId> = Vec::new();
    for b in &high.blocks {
        // The 16-byte zeros `zero16` proves at a frame store: its `memset`.
        let mut zero16 = Zero16::default();
        for s in &b.stmts {
            if let Stmt::Store { addr, val, size: WIDE, class, .. } = s
                && let Some(v) = is_wide_var(high, *val, &wide)
                && zero16.knows(high, *val)
                && frame_slot(high, *addr, *class, abi).is_some()
            {
                zero_frame_store[v.index()] = true;
            }
            zero16.observe(high, s);
            match s {
                Stmt::Assign { dst, src, .. } => {
                    if matches!(high.expr(*src), ExprKind::Var(x) if x == dst) {
                        continue;
                    }
                    if !live.get(dst.index()).copied().unwrap_or(false) {
                        if !pure(high, *src) {
                            roots.push(*src);
                        } else if let VarOrigin::LiveOut { slot } = high.vars[dst.index()].origin {
                            let read = whole_reads(high, &[*src], &wide)?;
                            dead_slots.extend(read.into_iter().map(|v| (v, slot)));
                        }
                        continue;
                    }
                    if cand.get(dst.index()).copied().unwrap_or(false)
                        && is_wide_var(high, *src, &wide).is_some()
                    {
                        continue;
                    }
                    roots.push(*src);
                }
                Stmt::Store { addr, val, size, .. } => {
                    roots.push(*addr);
                    match is_wide_var(high, *val, &wide) {
                        Some(_) if *size == WIDE => {}
                        _ => roots.push(*val),
                    }
                }
                Stmt::Call { target, args, .. } => {
                    if let CallTarget::Indirect(e) | CallTarget::TailInd(e) = target {
                        roots.push(*e);
                    }
                    roots.extend(args.iter().copied());
                }
                Stmt::Branch { cond, .. } => roots.extend(*cond),
                Stmt::Return { val, .. } => roots.extend(*val),
                Stmt::JumpInd { target, .. } => roots.push(*target),
            }
        }
    }
    roots.extend(region_roots(st).into_iter().map(|(e, _)| e));
    for v in whole_reads(high, &roots, &wide)? {
        bad[v.index()] = true;
    }
    // Per group.
    let mut group_bad = vec![false; n];
    for i in (0..n).filter(|&i| wide[i]) {
        let g = uf.find(i);
        group_bad[g] |= bad[i] || !cand[i] || zero_frame_store[i];
    }
    let mut members = vec![false; n];
    let mut by_root: HashMap<usize, SplitGroup> = HashMap::new();
    for i in 0..n {
        let g = uf.find(i);
        if !cand[i] || group_bad[g] {
            continue;
        }
        members[i] = true;
        let group = by_root
            .entry(g)
            .or_insert_with(|| SplitGroup { members: Vec::new(), slots: Vec::new() });
        group.members.push(VarId(i as u32));
        if let VarOrigin::LiveOut { slot } = high.vars[i].origin {
            group.slots.extend([slot, slot + u64::from(HALF)]);
        }
        group.slots.extend(dead_slots.iter().filter(|x| x.0.index() == i).map(|x| x.1));
    }
    let mut groups: Vec<SplitGroup> = by_root.into_values().collect();
    groups.sort_by_key(|g| g.members.first().map(|v| v.index()));
    Some(Plan { members, groups, inline_stores })
}

/// A register slot of the xmm layout: `xmm{n}` at `XMM_BASE + 16 n`.
fn xmm_slot(slot: u64) -> bool {
    slot.checked_sub(XMM_BASE).is_some_and(|k| k % u64::from(WIDE) == 0 && k < 16 * 16)
}

/// The 16-byte variables `roots` read other than through a slice within
/// one half ([`half_slice`]): a bare root, an operand of anything else.
fn whole_reads(high: &HighFunc, roots: &[ExprId], wide: &[bool]) -> Option<Vec<VarId>> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut stack: Vec<ExprId> = Vec::new();
    for &r in roots {
        match is_wide_var(high, r, wide) {
            Some(v) => out.push(v),
            None => stack.push(r),
        }
    }
    while let Some(e) = stack.pop() {
        if seen.len() >= MAX_NODES {
            return None;
        }
        if !seen.insert(e) {
            continue;
        }
        let slice = half_slice(high, e).is_some();
        for (i, c) in children(high, e).into_iter().enumerate() {
            match is_wide_var(high, c, wide) {
                Some(_) if slice && i == 0 => {}
                Some(v) => out.push(v),
                None => stack.push(c),
            }
        }
    }
    Some(out)
}

/// `SubPiece(v, k)` of `w` bytes within one half of a 16-byte `v`: the
/// variable, whether it is the high half, and the offset in that half.
fn half_slice(high: &HighFunc, e: ExprId) -> Option<(ExprId, bool, u64, u16)> {
    let ExprKind::Op { code: OpCode::SubPiece, args, size } = high.expr(e) else { return None };
    if args.len() != 2 || expr_size(high, args[0]) != WIDE {
        return None;
    }
    let off = semantic::subpiece_offset(high, args)?;
    let end = off.checked_add(u64::from(*size))?;
    let half = u64::from(HALF);
    if end <= half {
        Some((args[0], false, off, *size))
    } else if off >= half && end <= 2 * half {
        Some((args[0], true, off - half, *size))
    } else {
        None
    }
}

/// Stores `[B] = [A]:16` whose addresses are words.
fn inline_stores(high: &HighFunc) -> HashSet<(usize, usize)> {
    let mut out = HashSet::new();
    for (bi, b) in high.blocks.iter().enumerate() {
        for (si, s) in b.stmts.iter().enumerate() {
            if let Stmt::Store { addr, val, size: WIDE, .. } = s
                && let ExprKind::Load { addr: src, size: WIDE, .. } = high.expr(*val)
                && matches!(expr_size(high, *addr), 4 | 8)
                && expr_size(high, *src) == expr_size(high, *addr)
            {
                out.insert((bi, si));
            }
        }
    }
    out
}
