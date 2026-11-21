//! x64 `xmm0` after a call, for the demand on the callee's float return
//! ([`CallerSite::ret_xmm`]): read by an operation, passed straight into a
//! later call as its first float argument, handed to the caller's own exit,
//! or none of these.

use super::*;

/// The caller's `xmm0` versions that reach its exits and those that reach
/// a call or a tail jump as a possible first float argument — each with its
/// leaves behind φs.
pub(crate) struct XmmFlow {
    exit: ImageHashSet<ValueId>,
    passed: ImageHashSet<ValueId>,
}

/// What the caller does with the `xmm0` of the call at `at`; `read` —
/// whether an operation reads its low bytes. x86 (`ST0`) — always
/// [`HighHalf::Unused`].
///
/// Win64 `xmm0` is the float return and the first float argument at once:
/// `use(half(x))` hands `half`'s `double` to `use` without an instruction
/// between the calls, and an SSA call takes no register input — nothing
/// "reads" it. A later call (or tail jump) the version reaches, whose first
/// integer argument (`rcx`) the caller did not write and whose callee is
/// not known to take none ([`SiteHints::no_float_first`]), may take it:
/// counted as read ([`HighHalf::Read`]) — a demand that keeps the `double`,
/// never a confirmation of it. Handed to the caller's exit — forwarded.
pub(super) fn ret_xmm(
    ctx: &SiteCtx,
    ssa: &SsaFunc,
    frame: &Frame,
    abi: &Abi,
    at: u64,
    read: bool,
) -> HighHalf {
    let Some(xmm) = abi.ret_float.filter(|_| abi.bits == 64) else { return HighHalf::Unused };
    if read {
        return HighHalf::Read;
    }
    let flow = ctx.xmm_flow.get_or_init(|| xmm_flow(ctx, ssa, frame, abi, xmm));
    let results = || {
        ctx.calls
            .get(&at)
            .into_iter()
            .flatten()
            .filter(move |&&v| ssa.values[v.index()].location == Location::Slot(xmm))
    };
    if results().any(|v| flow.passed.contains(v)) {
        HighHalf::Read
    } else if results().any(|v| flow.exit.contains(v)) {
        HighHalf::Forwarded
    } else {
        HighHalf::Unused
    }
}

fn xmm_flow(ctx: &SiteCtx, ssa: &SsaFunc, frame: &Frame, abi: &Abi, xmm: Varnode) -> XmmFlow {
    let phi_args = super::neighbours::phi_args(ssa);
    let mut exit = Vec::new();
    let mut passed = Vec::new();
    for (at, versions) in xmm_points(ctx, ssa, frame, abi, xmm) {
        match at {
            None => exit.extend(versions),
            // A call or tail whose callee takes no float first argument
            // (declared so, or never reading `xmm0`) takes no `xmm0`.
            Some(at) if ctx.no_float_first.binary_search(&at).is_ok() => {}
            Some(_) => passed.extend(versions),
        }
    }
    XmmFlow { exit: leaves(ssa, &phi_args, exit), passed: leaves(ssa, &phi_args, passed) }
}

/// The `xmm0` versions at each `Return` (`None`) and at each call or tail
/// jump that may take one as its first float argument — the caller did not
/// write `rcx` there (position 0 is `rcx` or `xmm0`, never both: an `rcx`
/// the caller wrote makes it an integer argument).
fn xmm_points(
    ctx: &SiteCtx,
    ssa: &SsaFunc,
    frame: &Frame,
    abi: &Abi,
    xmm: Varnode,
) -> Vec<(Option<u64>, Vec<ValueId>)> {
    let tails: ImageHashSet<u64> = frame.tails.iter().map(|&(at, _)| at).collect();
    let rcx = abi.int_args.first().copied();
    let mut out = Vec::new();
    for (bi, b) in ssa.blocks.iter().enumerate() {
        for (oi, op) in b.ops.iter().enumerate() {
            let at_versions = |slot| reaching(ssa, &ctx.calls, &ctx.entries, bi, oi, slot);
            let into_call = match op.code {
                OpCode::Return => {
                    out.push((None, at_versions(xmm).to_vec()));
                    false
                }
                OpCode::Call | OpCode::CallInd | OpCode::BranchInd => true,
                OpCode::Branch | OpCode::CBranch => tails.contains(&op.addr),
                _ => false,
            };
            if !into_call {
                continue;
            }
            let int_first = rcx.is_some_and(|r| {
                at_versions(r)
                    .iter()
                    .any(|&v| matches!(ssa.values[v.index()].origin, Origin::Op | Origin::Phi))
            });
            if !int_first {
                out.push((Some(op.addr), at_versions(xmm).to_vec()));
            }
        }
    }
    out
}

/// The values behind `roots` through φs, the roots and φs included.
fn leaves(
    ssa: &SsaFunc,
    phi_args: &ImageHashMap<ValueId, &[(BlockId, ValueId)]>,
    roots: Vec<ValueId>,
) -> ImageHashSet<ValueId> {
    let (mut out, mut stack) = (ImageHashSet::default(), roots);
    while let Some(v) = stack.pop() {
        if out.insert(v) && ssa.values[v.index()].origin == Origin::Phi {
            stack.extend(phi_args.get(&v).into_iter().flat_map(|a| a.iter().map(|&(_, x)| x)));
        }
    }
    out
}

/// x64: the calls and tail jumps whose callee's reading `xmm0` can matter
/// ([`SiteHints::no_float_first`]): the caller leaves another call's `xmm0`
/// there with `rcx` unwritten — the only places where `xmm0` may be passed
/// on as a result ([`CallerSite::ret_xmm`]). By address, ascending. The base
/// asks the callees' summaries about these alone (a chain `call next; ret`
/// asks none).
pub fn xmm_pass_candidates(ssa: &SsaFunc, frame: &Frame, abi: &Abi) -> Vec<u64> {
    let Some(xmm) = abi.ret_float.filter(|_| abi.bits == 64) else { return Vec::new() };
    let ctx = SiteCtx::new(ssa);
    let phi_args = super::neighbours::phi_args(ssa);
    let mut out: Vec<u64> = xmm_points(&ctx, ssa, frame, abi, xmm)
        .into_iter()
        .filter_map(|(at, versions)| {
            let at = at?;
            leaves(ssa, &phi_args, versions)
                .iter()
                .any(|&v| matches!(ssa.values[v.index()].origin, Origin::Call { .. }))
                .then_some(at)
        })
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}
