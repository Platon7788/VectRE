//! x86: what a caller reading `edx` after the call says of the callee's
//! high half ([`edx_at_exits`]). Compiled code reads no register a call
//! clobbers, so such a reader saw either the high half of the result or its
//! own `edx`, kept across a call the compiler knows keeps it on every path
//! (`/LTCG`: `push edx; call getgclist; mov esi, eax; ..; mov al,
//! [edx+5]`). Where the function may leave its caller's own `edx` at every
//! exit — the entry value, or what a found callee or tail target not known
//! to return `edx:eax` left there — the two cannot be told apart: `mov
//! eax, ecx; ret` is `unsigned __int64 __fastcall make64(unsigned lo,
//! unsigned hi)` (the high half `hi` passed through in `edx`) as well as an
//! `int` an `/LTCG` caller keeps a pointer in `edx` across. One exit
//! computing `edx` itself, or tailing into a target the compiler cannot
//! know keeps it, and no caller keeps `edx` across the call: its reader
//! reads the high half.

use super::exit_paths::is_entry_of;
use super::*;

/// What an exit is for the `edx` there ([`edx_at_exits`]).
pub(super) enum ExitEdx {
    /// A `Return`, or a jump out of the found functions (a shared
    /// epilogue): the `edx` reaching it is the caller's.
    Here,
    /// A tail into a found function not known to return `edx:eax`: it may
    /// keep `edx`, and the compiler may know it does.
    MayKeep,
    /// A tail into a target the compiler cannot know keeps `edx` (an
    /// indirect one): a caller reading `edx` after the call reads no value
    /// of its own.
    Foreign,
    /// A tail into a target returning `edx:eax`: the function returns a high
    /// half there.
    Wide,
    /// A tail that says nothing of `edx`: into a target that never returns,
    /// or into the own component at the fixpoint's bottom.
    Ignore,
}

/// [`edx_at_exits`].
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct EdxAtExits {
    /// Every `Return` leaves the entry `edx`, and no tail beside them is
    /// one where the function returns a high half or into a target the
    /// compiler cannot know keeps `edx`: the function keeps `edx` — no
    /// reader of `edx` widens it.
    pub(super) kept: bool,
    /// Every exit may leave the caller's own `edx` ([`kept`](Self::kept)
    /// included): a reader of `edx` proves no width either way.
    pub(super) unsure: bool,
}

/// x86: whether the function keeps `edx` (`hi`) and whether it may leave
/// its caller's own `edx` at every exit ([`EdxAtExits`]), over the exits
/// (`exits`: the `Return`s and the tails beside them, or the tails alone),
/// each as `exit` says it is, the `edx` at `Here` ones followed behind φs.
/// A leaf is the caller's own when it is the entry value, or a call result
/// `call_may_keep` says may be the value before the call (a found callee
/// not known to return `edx:eax`).
#[allow(clippy::too_many_arguments)]
pub(super) fn edx_at_exits(
    ssa: &SsaFunc,
    calls: &ImageHashMap<u64, Vec<ValueId>>,
    entries: &ImageHashMap<Varnode, ValueId>,
    phi_args: &ImageHashMap<ValueId, &[(BlockId, ValueId)]>,
    exits: &Exits,
    hi: Varnode,
    exit: impl Fn(usize, usize) -> ExitEdx,
    call_may_keep: impl Fn(u64) -> bool,
) -> EdxAtExits {
    let mut work: Vec<ValueId> = Vec::new();
    let (mut here, mut may_keep, mut returns_high) = (false, false, false);
    for &(b, i) in exits.points.iter().chain(&exits.side) {
        match exit(b, i) {
            ExitEdx::Here => {
                here = true;
                work.extend(reaching(ssa, calls, entries, b, i, hi));
            }
            ExitEdx::MayKeep => may_keep = true,
            ExitEdx::Foreign | ExitEdx::Wide => returns_high = true,
            ExitEdx::Ignore => {}
        }
    }
    // Every leaf the entry value (`entry_only`); every leaf the entry
    // value or a call that may keep `edx` (`own_only`).
    let (mut entry_only, mut own_only) = (here && !work.is_empty(), true);
    let mut seen = ImageHashSet::default();
    while let Some(v) = work.pop() {
        if !seen.insert(v) {
            continue;
        }
        match ssa.values[v.index()].origin {
            Origin::Phi => {
                work.extend(phi_args.get(&v).into_iter().flat_map(|a| a.iter().map(|&(_, x)| x)));
            }
            Origin::Entry if is_entry_of(ssa, v, hi) => {}
            Origin::Call { at } => {
                entry_only = false;
                own_only &= call_may_keep(at);
            }
            _ => {
                entry_only = false;
                own_only = false;
            }
        }
    }
    let kept = entry_only && !returns_high && !exits.assumed && !exits.points.is_empty();
    let unsure = kept || ((here || may_keep) && own_only && !returns_high);
    EdxAtExits { kept, unsure }
}
