//! Which versions of a register reach the function's exits, behind φs and
//! the calls keeping it ([`exit_versions`]): the `eax`/`rax` and `edx`
//! leaves a caller hands on ([`ExitLo`], [`ExitPairs`] for
//! [`super::sites`]), and the calls whose result is such a leaf
//! ([`kept_candidates`], [`exit_call_leaves`]).

use super::*;

/// How many `Return`s [`ExitPairs`] follows one by one, no more: past it,
/// the leaves of all of them in one set (`edx` handed on wherever the
/// call's `eax` is).
const EXIT_PAIRS_MAX: usize = 16;

/// Per `Return` of the function: the `edx` versions reaching it and their
/// leaves behind φs (`hi`), and the same of `eax` (`lo`, behind the calls
/// keeping it too, as [`exit_lo`]) — [`super::sites`].
pub(crate) struct ExitPairs {
    pub(super) hi: Vec<ImageHashSet<ValueId>>,
    pub(super) lo: Vec<ImageHashSet<ValueId>>,
}

pub(super) fn exit_pairs(ctx: &SiteCtx, ssa: &SsaFunc, hi: Varnode, lo: Varnode) -> ExitPairs {
    let returns: Vec<(usize, usize)> = ssa
        .blocks
        .iter()
        .enumerate()
        .flat_map(|(bi, b)| {
            b.ops
                .iter()
                .enumerate()
                .filter(|(_, op)| op.code == OpCode::Return)
                .map(move |(oi, _)| (bi, oi))
        })
        .collect();
    if returns.len() > EXIT_PAIRS_MAX {
        return ExitPairs {
            hi: vec![exit_versions(ctx, ssa, hi, |op| op.code == OpCode::Return, false)],
            lo: vec![exit_lo(ctx, ssa, lo).versions.clone()],
        };
    }
    let phi_args = super::neighbours::phi_args(ssa);
    let at = |reg: Varnode, through_kept: bool| -> Vec<ImageHashSet<ValueId>> {
        returns
            .iter()
            .map(|&(bi, oi)| {
                let start = reaching(ssa, &ctx.calls, &ctx.entries, bi, oi, reg);
                leaves_from(ctx, ssa, &phi_args, reg, start.to_vec(), through_kept)
            })
            .collect()
    };
    ExitPairs { hi: at(hi, false), lo: at(lo, true) }
}

/// The `eax`/`rax` versions reaching the function's `Return`s and their
/// leaves behind φs ([`super::sites`]).
pub(crate) struct ExitLo {
    pub(super) versions: ImageHashSet<ValueId>,
}

pub(super) fn exit_lo<'a>(ctx: &'a SiteCtx, ssa: &SsaFunc, lo: Varnode) -> &'a ExitLo {
    ctx.exit_lo.get_or_init(|| ExitLo {
        versions: exit_versions(ctx, ssa, lo, |op| op.code == OpCode::Return, true),
    })
}

/// The versions of `reg` reaching the ops `is_exit` picks, and their leaves
/// behind φs and, `through_kept` (`eax`/`rax`), behind the calls keeping it
/// or not proven to clobber it (they pass the value before them).
fn exit_versions(
    ctx: &SiteCtx,
    ssa: &SsaFunc,
    reg: Varnode,
    is_exit: impl Fn(&SsaOp) -> bool,
    through_kept: bool,
) -> ImageHashSet<ValueId> {
    let phi_args = super::neighbours::phi_args(ssa);
    let mut work: Vec<ValueId> = Vec::new();
    for (bi, b) in ssa.blocks.iter().enumerate() {
        for (oi, op) in b.ops.iter().enumerate() {
            if is_exit(op) {
                work.extend(reaching(ssa, &ctx.calls, &ctx.entries, bi, oi, reg));
            }
        }
    }
    leaves_from(ctx, ssa, &phi_args, reg, work, through_kept)
}

/// The versions of `reg` in `work` and their leaves behind φs and,
/// `through_kept`, behind the calls keeping it ([`exit_versions`]).
fn leaves_from(
    ctx: &SiteCtx,
    ssa: &SsaFunc,
    phi_args: &ImageHashMap<ValueId, &[(BlockId, ValueId)]>,
    reg: Varnode,
    mut work: Vec<ValueId>,
    through_kept: bool,
) -> ImageHashSet<ValueId> {
    let mut versions = ImageHashSet::default();
    while let Some(v) = work.pop() {
        if !versions.insert(v) {
            continue;
        }
        match ssa.values[v.index()].origin {
            Origin::Phi => {
                work.extend(phi_args.get(&v).into_iter().flat_map(|a| a.iter().map(|&(_, x)| x)));
            }
            // A call keeping `eax` (or not proven to clobber it) passes
            // the value before it.
            Origin::Call { at }
                if through_kept
                    && (ctx.kept_ret.binary_search(&at).is_ok()
                        || ctx.unproven_ret.binary_search(&at).is_ok()) =>
            {
                if let Some(&(bi, oi)) = ctx.call_ops.get(&at) {
                    work.extend(reaching(ssa, &ctx.calls, &ctx.entries, bi, oi, reg));
                }
            }
            Origin::Op | Origin::Call { .. } | Origin::Entry => {}
        }
    }
    versions
}

/// The calls whose `eax`/`rax` result is a leaf at one of the function's
/// `Return`s (behind φs) while `eax` before them is not the entry value —
/// the only calls whose keeping `eax` ([`ReturnHints::kept`]) can change
/// what reaches an exit: `mov eax, 1` or `return f(x)` before the /GS
/// cookie check. By address, ascending. The base asks the callees'
/// summaries about these alone (a chain `call next; ret` asks none).
pub fn kept_candidates(ssa: &SsaFunc, abi: &Abi) -> Vec<u64> {
    let ctx = SiteCtx::new(ssa);
    let lo = abi.ret_int;
    let mut out: Vec<u64> = exit_lo(&ctx, ssa, lo)
        .versions
        .iter()
        .filter_map(|&v| match ssa.values[v.index()].origin {
            Origin::Call { at } => Some(at),
            _ => None,
        })
        .filter(|at| {
            ctx.call_ops.get(at).is_some_and(|&(bi, oi)| {
                reaching(ssa, &ctx.calls, &ctx.entries, bi, oi, lo)
                    .iter()
                    .any(|&v| !matches!(ssa.values[v.index()].origin, Origin::Entry))
            })
        })
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

/// The calls whose `eax`/`rax` result is a leaf at one of the function's
/// exits (behind φs, and behind the calls `kept` and `unproven` that pass
/// the value before them, [`ReturnHints::kept`]), and on x64 those whose
/// `xmm0` result is — the only calls whose callee's `void` or declared
/// result can say anything about this function's return
/// ([`ReturnHints::void_grounded`], [`ReturnHints::declared`]). The exits
/// are those the return is inferred at: the `Return`s and the direct tail
/// jumps (`tails`, the frame's: `call [__imp_X]; jmp epilogue`), beside
/// the `Return`s too. An indirect tail's `eax` is no leaf (its target's
/// result is, by the jump's own declaration). By address, ascending.
pub fn exit_call_leaves(
    ssa: &SsaFunc,
    abi: &Abi,
    kept: &[u64],
    unproven: &[u64],
    tails: &[u64],
) -> Vec<u64> {
    let mut ctx = SiteCtx::new(ssa);
    ctx.kept_ret = kept.to_vec();
    ctx.unproven_ret = unproven.to_vec();
    let is_exit = |op: &SsaOp| match op.code {
        OpCode::Return => true,
        OpCode::Branch | OpCode::CBranch => tails.contains(&op.addr),
        _ => false,
    };
    let mut versions = exit_versions(&ctx, ssa, abi.ret_int, is_exit, true);
    if let Some(xmm) = abi.ret_float.filter(|_| abi.bits == 64) {
        versions.extend(exit_versions(&ctx, ssa, xmm, is_exit, false));
    }
    let mut out: Vec<u64> = versions
        .iter()
        .filter_map(|&v| match ssa.values[v.index()].origin {
            Origin::Call { at } => Some(at),
            _ => None,
        })
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

/// Whether `v` (an `eax` version) reaches one of the function's `Return`s,
/// directly or through φs.
pub(crate) fn reaches_exit(ctx: &SiteCtx, ssa: &SsaFunc, lo: Varnode, v: ValueId) -> bool {
    exit_lo(ctx, ssa, lo).versions.contains(&v)
}
