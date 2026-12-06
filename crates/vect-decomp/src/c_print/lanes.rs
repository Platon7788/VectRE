//! A vector register that only carries a narrow scalar is that scalar.
//!
//! `movq xmm0, [src]; movq [dst], xmm0` (an 8-byte copy through SSE — MSVC
//! moves `lua_Integer` and `TValue` halves this way, on x86 and x64) lifts to
//! `xmm0 = IntZExt(load8)` (16 bytes) and `store8(SubPiece(xmm0, 0))`; scalar
//! `double` arithmetic keeps a 16-byte register whose upper lane rides along.
//! C has no 16-byte integer, so the printer refused the whole function. A
//! group of vector variables nobody reads above their low bytes narrows to
//! those bytes ([`mod@group`]); each definition becomes its low slice
//! ([`mod@slice`]: a lane-wise operation on the operands' low bytes, the scalar
//! convert of a packed one). A double-width division of extended values
//! (128-by-64 on x64, 64-by-32 on x86) is the single-width division
//! ([`mod@divide`]). A narrowed definition exposes its
//! operands' low slices, so the narrowing repeats until nothing changes.
//! What stays 16 bytes and is only moved — loaded, stored, copied, merged —
//! splits into two 8-byte halves ([`mod@split`]).
use super::*;
use byte_demand::project_partial_gp;
use divide::narrow_divisions;
use group::narrow_groups;
use slice::{SLICE_DEPTH, push_low_slices, slice_of, sliceable};
use smallvec::SmallVec;
use split::{SplitGroup, split_moves};

mod byte_demand;
mod defs;
mod divide;
mod group;
mod slice;
mod split;

/// Upper bound on visited expression nodes (bounded like the other passes).
const MAX_NODES: usize = 1 << 18;

/// Rounds of narrowing: a narrowed variable defined by a bitwise operation
/// exposes its operands' low slices, and their variables narrow next round
/// (`v77 = v67 & mask` — then the call result `v67`).
const MAX_ROUNDS: usize = 4;

/// The projections of the printer's High ([`fp`], [`project`],
/// [`return_bits::project_gp32`], [`wide_return`]) and out of SSA on the
/// result; `true`: the x86 `EDX:EAX` return is composed. A group split into
/// halves ([`mod@split`]) whose register out of SSA lowered a φ of by the
/// slot model is kept whole, and everything runs again: after two such
/// rounds, every split group with a register is kept whole, so the loop
/// ends by the fourth round.
pub(super) fn lower(
    high: &HighFunc,
    st: &Structured,
    sig: &Signature,
    abi: &Abi,
    addr: u64,
) -> (out_of_ssa::OutOfSsa, bool) {
    let ret = ret_slot(sig, abi);
    let mut keep: HashSet<VarId> = HashSet::new();
    let mut slot_reads = BTreeSet::new();
    let mut retry_bytes = false;
    let mut allow_bytes = true;
    let mut round = 0;
    loop {
        let mut projected = high.clone();
        fp::normalize(&mut projected);
        let groups = project(&mut projected, st, ret.map(|r| r.offset), abi, &keep);
        // Prove demand while the original eight-byte backing widths still
        // describe the structural slices. Do not change any Var's width here.
        let mut changed_bytes = false;
        if abi.bits == 32 {
            changed_bytes =
                allow_bytes && project_partial_gp(&mut projected, st, sig, abi, ret, &slot_reads);
            return_bits::project_gp32(&mut projected, st, abi);
        }
        let wide_ret = wide_return::compose(&mut projected, sig, abi);
        traps::pin_stack_divisions(&mut projected, abi);
        let lowered = out_of_ssa::out_of_ssa(&projected, st, abi, ret, addr);
        // A complete syntactic phi can still fall back to last-slot reads
        // when an edge copy has no legal placement in this Structured tree.
        if changed_bytes && lowered.slot_phi_slots.iter().any(|s| !slot_reads.contains(s)) {
            if retry_bytes {
                allow_bytes = false;
            } else {
                slot_reads.extend(lowered.slot_phi_slots);
                retry_bytes = true;
            }
            continue;
        }
        let slots: HashSet<u64> = lowered.slot_phi_slots.iter().copied().collect();
        let fell = |g: &&SplitGroup| g.slots.iter().any(|s| slots.contains(s));
        if !groups.iter().any(|g| fell(&g)) {
            return (lowered, wide_ret);
        }
        let drop: Vec<&SplitGroup> = if round < 2 {
            groups.iter().filter(fell).collect()
        } else {
            groups.iter().filter(|g| !g.slots.is_empty()).collect()
        };
        keep.extend(drop.into_iter().flat_map(|g| g.members.iter().copied()));
        round += 1;
    }
}

/// `ret`: the slot of the returned value (`ret_values` lists every register
/// at a return; only this one is read). Groups holding a variable in `keep`
/// stay 16 bytes; the result lists the groups split into halves.
fn project(
    high: &mut HighFunc,
    st: &Structured,
    ret: Option<u64>,
    abi: &Abi,
    keep: &HashSet<VarId>,
) -> Vec<SplitGroup> {
    for _ in 0..MAX_ROUNDS {
        narrow_divisions(high, abi.bits);
        push_low_slices(high);
        fold_constant_slices(high);
        low_lane_arguments(high);
        if !narrow_groups(high, st, ret) {
            break;
        }
    }
    split_moves(high, st, ret, abi, keep)
}

/// The operands of `e`: arguments of an operation, the address of a load.
fn children(high: &HighFunc, e: ExprId) -> SmallVec<[ExprId; 4]> {
    match high.expr(e) {
        ExprKind::Op { args, .. } => args.iter().copied().collect(),
        ExprKind::Load { addr, .. } => [*addr].into_iter().collect(),
        ExprKind::Var(_) | ExprKind::Const { .. } => SmallVec::new(),
    }
}

fn expr_var_size(high: &HighFunc, v: VarId) -> u16 {
    match high.vars.get(v.index()).map(|x| x.hint) {
        Some(
            TypeHint::Unsigned { size }
            | TypeHint::Signed { size }
            | TypeHint::Pointer { size }
            | TypeHint::Unknown { size },
        ) => size,
        None => 0,
    }
}

/// A call argument or a returned value built as `Piece(hi, lo)` —
/// `mulsd xmm0, x` keeps `xmm0`'s upper lane and replaces the low one — is
/// its low lane `lo`: a vector register carries a scalar there.
fn low_lane_arguments(high: &mut HighFunc) {
    let low = |high: &HighFunc, e: ExprId| match high.expr(e) {
        ExprKind::Op { code: OpCode::Piece, args, size: 16 }
            if args.len() == 2 && matches!(expr_size(high, args[1]), 4 | 8) =>
        {
            Some(args[1])
        }
        _ => None,
    };
    let mut edits: Vec<(usize, usize, Option<usize>, ExprId)> = Vec::new();
    for (bi, b) in high.blocks.iter().enumerate() {
        for (si, s) in b.stmts.iter().enumerate() {
            match s {
                Stmt::Call { args, .. } => {
                    for (ai, &a) in args.iter().enumerate() {
                        if let Some(lo) = low(high, a) {
                            edits.push((bi, si, Some(ai), lo));
                        }
                    }
                }
                Stmt::Return { val: Some(v), .. } => {
                    if let Some(lo) = low(high, *v) {
                        edits.push((bi, si, None, lo));
                    }
                }
                _ => {}
            }
        }
    }
    for (bi, si, ai, lo) in edits {
        match (&mut high.blocks[bi].stmts[si], ai) {
            (Stmt::Call { args, .. }, Some(ai)) => args[ai] = lo,
            (Stmt::Return { val, .. }, None) => *val = Some(lo),
            _ => {}
        }
    }
}

/// `SubPiece(c, k)` of a constant wider than eight bytes (`xorps xmm0, xmm0`
/// is a 16-byte zero): the constant arena holds the value as a `u64`, so the
/// bytes above the eighth are zero and the slice is that constant's bytes.
///
/// `c` may also be a variable whose only definition is one assignment of
/// such a constant (not a φ, not a call's result): x86 `xorps xmm0, xmm0;
/// movlpd [esp+4], xmm0` keeps `xmm0` a variable when it also reaches a
/// join, and its low lane is still the constant everywhere.
fn fold_constant_slices(high: &mut HighFunc) {
    let constant = constant_vars(high);
    for i in 0..high.exprs.len() {
        let ExprKind::Op { code: OpCode::SubPiece, args, size } = &high.exprs[i] else { continue };
        let (&[c, k], size) = (&args[..], *size) else { continue };
        let wide_value = match high.exprs[c.index()] {
            ExprKind::Const { value, size } => Some((value, size)),
            ExprKind::Var(v) => constant.get(v.index()).copied().flatten(),
            _ => None,
        };
        let (Some((value, wide)), ExprKind::Const { value: off, .. }) =
            (wide_value, high.exprs[k.index()].clone())
        else {
            continue;
        };
        if wide <= 8 || size > 8 {
            continue;
        }
        let shifted = if off >= 8 { 0 } else { value >> (off * 8) };
        let mask = if size >= 8 { u64::MAX } else { (1u64 << (size * 8)) - 1 };
        high.exprs[i] = ExprKind::Const { value: shifted & mask, size };
    }
}

/// For each variable defined exactly once, by an assignment of a constant
/// wider than eight bytes, and in no other way: that constant.
fn constant_vars(high: &HighFunc) -> Vec<Option<(u64, u16)>> {
    let mut defs = vec![0u32; high.vars.len()];
    let mut value = vec![None; high.vars.len()];
    for s in high.blocks.iter().flat_map(|b| &b.stmts) {
        match s {
            Stmt::Assign { dst, src, .. } => {
                let Some(n) = defs.get_mut(dst.index()) else { continue };
                *n += 1;
                if let ExprKind::Const { value: c, size } = high.exprs[src.index()]
                    && size > 8
                {
                    value[dst.index()] = Some((c, size));
                }
            }
            Stmt::Call { ret: Some(r), .. } => {
                if let Some(n) = defs.get_mut(r.index()) {
                    *n += 2;
                }
            }
            _ => {}
        }
    }
    value
        .into_iter()
        .enumerate()
        .map(|(v, c)| c.filter(|_| defs[v] == 1 && !high.phi.get(v).copied().unwrap_or(false)))
        .collect()
}
