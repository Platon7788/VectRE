//! x86: what a caller reading `edx` after the call says of the callee's
//! high half ([`edx_at_exits`]). Compiled code reads no register a call
//! clobbers, so such a reader saw either the high half of the result or its
//! own `edx`, kept across a call the compiler knows keeps it on every path
//! (`/LTCG`: `push edx; call getgclist; mov esi, eax; ..; mov al,
//! [edx+5]`). Where the function may leave its caller's own `edx` at every
//! exit — the entry value, the value restored from its save slot (`push
//! edx; ..; pop edx`), or what a found callee or tail target not confirmed
//! to return `edx:eax` left there (one still at the fixpoint's bottom
//! included) — the two cannot be told apart: `mov eax, ecx; ret` is
//! `unsigned __int64 __fastcall make64(unsigned lo, unsigned hi)` (the high
//! half `hi` passed through in `edx`) as well as an `int` an `/LTCG` caller
//! keeps a pointer in `edx` across. One exit computing `edx` itself, or
//! tailing into a target the compiler cannot know keeps it, and no caller
//! keeps `edx` across the call: its reader reads the high half. A callee's
//! `edx:eax` is such proof only where its return is `Confirmed`: a
//! `Hypothesis` eight bytes may be the same doubt one level down
//! ([`super::proof`]). An exit's `edx` is computed by the function only
//! where value numbering proves it is not the entry `edx`
//! ([`super::edx_vn`]): brought back through another register (`mov esi,
//! edx; ..; mov edx, esi`) it is the entry value, and depending on it in a
//! way the numbering cannot follow (a save slot the frame cannot place) it
//! may be.

use super::edx_calls::CallKind;
use super::edx_vn::{EdxVn, VnLeaf};
use super::exit_paths::is_entry_of;
use super::*;

/// What an exit is for the `edx` there ([`edx_at_exits`]).
pub(super) enum ExitEdx {
    /// A `Return`, or a jump out of the found functions (a shared
    /// epilogue): the `edx` reaching it is the caller's.
    Here,
    /// A tail into a found function not confirmed to return `edx:eax`, or
    /// into the own component at the fixpoint's bottom: it may keep `edx`,
    /// and the compiler may know it does.
    MayKeep,
    /// A tail into a target confirmed to return `edx:eax` (the fact: its
    /// target's return): the function returns a high half there.
    Wide(RetFact),
    /// A tail that says nothing of `edx`: into a target that never returns.
    Ignore,
}

/// What a call leaf of `edx` at an exit is ([`edx_at_exits`]).
pub(super) enum CallEdx {
    /// A found callee not confirmed to return `edx:eax`, or one of the own
    /// component at the fixpoint's bottom: the value may be the one before
    /// the call — the caller's own.
    MayKeep,
    /// A callee confirmed to return `edx:eax`, or an import (the compiler
    /// cannot know it keeps `edx`) — not one given an input that may be the
    /// caller's ([`super::edx_calls`]): the fact.
    NotOwn(RetFact),
}

/// A call as [`edx_at_exits`] sees it: what its `edx` is
/// ([`CallEdx`]), what its results may be ([`CallKind`]), and whether an
/// import's declaration makes its `edx` the high half of its result
/// (`declared`: `__int64 _time64(__time64_t *)` — whatever it is handed).
pub(super) struct EdxCall {
    pub(super) edx: CallEdx,
    pub(super) kind: CallKind,
    pub(super) declared: bool,
}

/// The function as [`edx_at_exits`] reads it: its SSA, the defining
/// operation of each value (`defs`), the calls' results by address
/// (`calls`), the entry values by slot, the φs' arguments, its exits, ABI
/// and frame.
pub(super) struct EdxScope<'a> {
    pub(super) ssa: &'a SsaFunc,
    pub(super) defs: &'a [Option<(usize, usize)>],
    pub(super) calls: &'a ImageHashMap<u64, Vec<ValueId>>,
    pub(super) entries: &'a ImageHashMap<Varnode, ValueId>,
    pub(super) phi_args: &'a ImageHashMap<ValueId, &'a [(BlockId, ValueId)]>,
    pub(super) exits: &'a Exits,
    pub(super) abi: &'a Abi,
    pub(super) frame: &'a Frame,
}

/// [`edx_at_exits`].
#[derive(Clone, Debug, Default)]
pub(super) struct EdxAtExits {
    /// Every `Return` leaves the entry `edx`, and no tail beside them is
    /// one where the function returns a high half or into a target the
    /// compiler cannot know keeps `edx`: the function keeps `edx` — no
    /// reader of `edx` widens it.
    pub(super) kept: bool,
    /// Every exit may leave the caller's own `edx` ([`kept`](Self::kept)
    /// included): a reader of `edx` proves no width either way.
    pub(super) unsure: bool,
    /// The exits and leaves counted as leaving no `edx` of the caller's
    /// ([`ProofRole::EdxNotOwn`]), each with whether that is proven.
    pub(super) not_own: Vec<RetFact>,
}

/// x86: whether the function keeps `edx` (`abi.ret_hi`) and whether it may leave
/// its caller's own `edx` at every exit ([`EdxAtExits`]), over the exits
/// (`scope.exits`: the `Return`s and the tails beside them, or the tails alone),
/// each as `exit` says it is, the `edx` at `Here` ones followed behind φs.
/// A leaf is the caller's own when it is the entry value (behind copies,
/// rebuilds, φs and stack round trips at placed offsets: [`EdxVn`]), or a
/// call result `call` says may be the value before the call
/// ([`CallEdx::MayKeep`]); it may be the caller's own when it depends on
/// either otherwise, or on anything not positively the function's own — a
/// register's entry value, a load but of an own frame slot, a found
/// callee's result ([`VnLeaf::MayKeep`], [`super::edx_vn`]). Only a value the numbering proves
/// computed ([`VnLeaf::Fresh`]) is an own write leaving no `edx` of the
/// caller's. Without an exit known to leave no `edx` of the caller's,
/// every exit may leave it: no evidence is no proof.
pub(super) fn edx_at_exits(
    scope: &EdxScope<'_>,
    exit: impl Fn(usize, usize) -> ExitEdx,
    call: impl Fn(u64) -> EdxCall,
) -> EdxAtExits {
    let EdxScope { ssa, defs, calls, entries, phi_args, exits, abi, frame } = *scope;
    let hi = abi.ret_hi.expect("x86: edx");
    let mut work: Vec<ValueId> = Vec::new();
    let (mut here, mut returns_high) = (false, false);
    let mut not_own: Vec<RetFact> = Vec::new();
    for &(b, i) in exits.points.iter().chain(&exits.side) {
        match exit(b, i) {
            ExitEdx::Here => {
                here = true;
                work.extend(reaching(ssa, calls, entries, b, i, hi));
            }
            ExitEdx::MayKeep | ExitEdx::Ignore => {}
            ExitEdx::Wide(fact) => {
                returns_high = true;
                not_own.push(fact);
            }
        }
    }
    // Every leaf the entry value (`entry_only`); every leaf the caller's
    // own or possibly so — the entry value, a call that may keep `edx`, a
    // value depending on either (`own_only`).
    let (mut entry_only, mut own_only) = (here && !work.is_empty(), true);
    let mut seen = ImageHashSet::default();
    let vn = std::cell::OnceCell::new();
    let numbering = || EdxVn::new(ssa, frame, abi, calls, |at| call(at).kind);
    // An import's `edx` is its own unless it may have been handed one of
    // the caller's values — `edx` at the call among them, which an import
    // not touching it hands back — or its declaration says `edx:eax`.
    let leaf_call = |at: u64, own_only: &mut bool, not_own: &mut Vec<RetFact>| {
        let c = call(at);
        match c.edx {
            CallEdx::NotOwn(_)
                if matches!(c.kind, CallKind::Import(_))
                    && !c.declared
                    && vn.get_or_init(numbering).import_tainted(at) => {}
            CallEdx::MayKeep => {}
            CallEdx::NotOwn(fact) => {
                *own_only = false;
                not_own.push(fact);
            }
        }
    };
    while let Some(v) = work.pop() {
        if !seen.insert(v) {
            continue;
        }
        let leaf = match ssa.values[v.index()].origin {
            Origin::Phi => {
                work.extend(phi_args.get(&v).into_iter().flat_map(|a| a.iter().map(|&(_, x)| x)));
                continue;
            }
            Origin::Entry if is_entry_of(ssa, v, hi) => VnLeaf::Entry,
            Origin::Call { at } => VnLeaf::Call(at),
            Origin::Op => vn.get_or_init(numbering).leaf(ssa, v),
            // Not reached: the versions reaching an exit and a φ's
            // arguments are of the `edx` slot, whose entry value is the arm
            // above. Kept as the sound default — nothing the numbering
            // names may be the caller's.
            Origin::Entry => VnLeaf::MayKeep,
        };
        match leaf {
            VnLeaf::Entry => {}
            VnLeaf::Call(at) => {
                entry_only = false;
                leaf_call(at, &mut own_only, &mut not_own);
            }
            VnLeaf::MayKeep => entry_only = false,
            VnLeaf::Fresh => {
                entry_only = false;
                own_only = false;
                let at = def_op(ssa, defs, v).map_or(0, |op| op.addr);
                not_own.push(RetFact::own(at, ProofRole::EdxNotOwn, true));
            }
        }
    }
    let kept = entry_only && !returns_high && !exits.assumed && !exits.points.is_empty();
    let unsure = kept || (own_only && !returns_high);
    EdxAtExits { kept, unsure, not_own }
}
