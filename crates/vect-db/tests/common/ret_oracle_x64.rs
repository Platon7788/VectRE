//! An oracle of its own for what x64 readers take of a call's `rax`
//! ([`width`]), independent of `CallerSite::ret_dword` / `ret_full` and of
//! `read_width`: a forward walk over the caller's SSA from the call's
//! `rax`, tracking which bytes of it each value carries and at which
//! place, and a walk up the callers handing the value on. Every use not
//! proven to take a part of `rax` is unseen — a value nobody consumes, one
//! live in an argument register at a call or a tail or in `rax` at a tail,
//! one an intrinsic takes; a caller whose SSA is refused or that has no
//! site; a forwarder nobody calls. Bytes past the low dword live in `rax`
//! at the caller's own exit (behind φs and calls that may keep it) are the
//! caller's callers' to take: the walk goes up through that caller, its
//! own uses counted apart.

use std::collections::{HashMap, HashSet};

use vect_db::queries::{Function, functions, vir_ssa};
use vect_db::{Database, ImageInput, call_facts, call_graph, jump_callers};
use vect_decomp::Abi;
use vect_ir::{Location, OpCode, Operand, Origin, SsaFunc, ValueId, Varnode};

use super::oracle_ssa::reaching;

/// What one reading site takes of the call's `rax`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Take {
    /// Some byte past the low dword.
    Full,
    /// The low dword at most, every use seen.
    Low,
    /// Some use not seen.
    Open,
}

/// One call site of a callee in a caller, as the oracle sees it.
#[derive(Clone, Copy, Debug)]
pub struct SiteView {
    /// An operation reads the call's `rax` (its low bytes; not a rebuild of
    /// the slot alone).
    pub read: bool,
    /// Bytes of the call's `rax` past the low dword reach the caller's
    /// exit (through copies, φs, rebuilds, the calls that may keep it).
    pub handed: bool,
    /// What the caller's own uses take, the exit aside.
    pub take: Take,
}

/// What the readers of `f`'s `rax` take, over the walk up the callers
/// handing it on ([`width`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Width {
    Full,
    Low,
    /// No proof: why.
    Unseen(String),
    NoReader,
}

const VISITS: usize = 4096;

fn rax() -> Varnode {
    Abi::for_bits(64).ret_int
}

/// [`Width`] of `f`.
pub fn width(db: &Database, img: ImageInput, f: u64, cache: &mut SiteCache) -> Width {
    let graph = call_graph(db, img);
    let jumps = jump_callers(db, img);
    let (mut seen, mut work) = (HashSet::new(), vec![f]);
    let (mut readers, mut unseen, mut full) = (0usize, None::<String>, false);
    while let Some(entry) = work.pop() {
        if !seen.insert(entry) {
            continue;
        }
        if seen.len() > VISITS {
            unseen.get_or_insert_with(|| "walk too long".into());
            break;
        }
        let callers = graph.callers.get(&entry).cloned().unwrap_or_default();
        let jumpers = jumps.get(&entry).cloned().unwrap_or_default();
        if entry != f && callers.is_empty() && jumpers.is_empty() {
            unseen.get_or_insert_with(|| format!("forwarder {entry:#x} without callers"));
        }
        work.extend(jumpers);
        for caller in callers {
            let views = cache.sites(db, img, caller, entry);
            let Some(views) = views else {
                unseen.get_or_insert_with(|| format!("caller {caller:#x}: SSA refused"));
                continue;
            };
            if views.is_empty() {
                unseen.get_or_insert_with(|| format!("caller {caller:#x}: no site"));
            }
            for (at, v) in views {
                if v.read {
                    readers += 1;
                    match v.take {
                        Take::Full => full = true,
                        Take::Open => {
                            unseen.get_or_insert_with(|| format!("site {at:#x}: unseen use"));
                        }
                        Take::Low => {}
                    }
                }
                if v.handed {
                    work.push(caller);
                }
            }
        }
    }
    if full {
        Width::Full
    } else if let Some(why) = unseen {
        Width::Unseen(why)
    } else if readers == 0 {
        Width::NoReader
    } else {
        Width::Low
    }
}

/// The sites of a callee in one caller, by call address; `None`: the
/// caller's SSA refused.
type Sites = Option<Vec<(u64, SiteView)>>;

/// The sites of each caller, computed once per (caller, callee).
#[derive(Default)]
pub struct SiteCache {
    sites: HashMap<(u64, u64), Sites>,
}

impl SiteCache {
    /// The sites of `entry` in `caller`, by call address; `None`: the
    /// caller's SSA refused.
    pub fn sites(
        &mut self,
        db: &Database,
        img: ImageInput,
        caller: u64,
        entry: u64,
    ) -> Option<Vec<(u64, SiteView)>> {
        self.sites
            .entry((caller, entry))
            .or_insert_with(|| {
                let ssa = vir_ssa(db, img, Function::new(db, caller)).as_ref().ok()?;
                let ats: Vec<u64> = ssa
                    .blocks
                    .iter()
                    .flat_map(|b| &b.ops)
                    .filter(|o| {
                        o.code == OpCode::Call
                            && matches!(o.inputs.first(), Some(Operand::Const { value, .. }) if *value == entry)
                    })
                    .map(|o| o.addr)
                    .collect();
                let through = through_calls(db, img, caller);
                let clobbering = clobbering_tails(db, img, caller);
                let hidden = Hidden::of(ssa, &through, &clobbering);
                Some(ats.into_iter().map(|at| (at, site_view(ssa, &hidden, at))).collect())
            })
            .clone()
    }
}

/// The direct calls of `caller` that may pass `rax` before them on
/// ([`may_pass`]).
fn through_calls(db: &Database, img: ImageInput, caller: u64) -> HashSet<u64> {
    let facts = call_facts(db, img, Function::new(db, caller));
    let list = facts.calls.as_ref().map(Vec::as_slice).unwrap_or(&[]);
    may_pass(db, img, list)
}

/// The direct tails of `caller` into a found target that writes `rax`
/// before anything may read it ([`rax_live_in`] false): `rax` left at one
/// is no one's.
fn clobbering_tails(db: &Database, img: ImageInput, caller: u64) -> HashSet<u64> {
    let facts = call_facts(db, img, Function::new(db, caller));
    let found = functions(db, img);
    let mut memo = HashMap::new();
    facts
        .tails
        .iter()
        .filter(|(_, target)| {
            found.binary_search(target).is_ok() && !rax_live_in(db, img, *target, 4, &mut memo)
        })
        .map(|&(at, _)| at)
        .collect()
}

/// Whether the entry value of `rax` may be read in the found `f` or reach
/// past it, by the oracle's own walk of its SSA: an operation or φ takes
/// it, it reaches a `Return` or a jump out (or none of `rax` is known
/// there), or it reaches a call of a found callee in which it is live in
/// turn (`depth` callees deep; deeper, it is). An import or an indirect
/// call reads no `rax` it could know (`al` of a variadic call is set right
/// before it). A refused SSA: live.
fn rax_live_in(
    db: &Database,
    img: ImageInput,
    f: u64,
    depth: u32,
    memo: &mut HashMap<u64, bool>,
) -> bool {
    if let Some(&live) = memo.get(&f) {
        return live;
    }
    memo.insert(f, true);
    let live = (|| {
        let Ok(ssa) = vir_ssa(db, img, Function::new(db, f)) else { return true };
        let entry = |v: &ValueId| {
            matches!(ssa.values[v.index()].origin, Origin::Entry)
                && ssa.values[v.index()].location == Location::Slot(rax())
        };
        let used = ssa.blocks.iter().any(|b| {
            b.ops
                .iter()
                .any(|o| o.inputs.iter().any(|i| matches!(i, Operand::Value(v) if entry(v))))
                || b.phis.iter().any(|p| p.args.iter().any(|(_, a)| entry(a)))
        });
        if used {
            return true;
        }
        let starts: HashSet<u64> = ssa.blocks.iter().map(|b| b.start).collect();
        let found = functions(db, img);
        for (bi, b) in ssa.blocks.iter().enumerate() {
            for (i, op) in b.ops.iter().enumerate() {
                let reach = || reaching(ssa, bi, i, rax());
                let out = match op.code {
                    OpCode::Return => true,
                    OpCode::BranchInd => b.succs.is_empty(),
                    OpCode::Branch | OpCode::CBranch => {
                        matches!(op.inputs.first(), Some(Operand::Const { value, .. }) if !starts.contains(value))
                    }
                    _ => false,
                };
                if out {
                    let r = reach();
                    if r.is_empty() || r.iter().any(entry) {
                        return true;
                    }
                }
                if let (OpCode::Call, Some(Operand::Const { value: t, .. })) =
                    (op.code, op.inputs.first())
                    && found.binary_search(t).is_ok()
                    && reach().iter().any(entry)
                    && (depth == 0 || rax_live_in(db, img, *t, depth - 1, memo))
                {
                    return true;
                }
            }
        }
        false
    })();
    memo.insert(f, live);
    live
}

/// Of the jumps or calls `list` (address, target), those into a found
/// target that may pass `rax` before them on — by the oracle's own walk of
/// the target ([`rax_live_in`]: the entry `rax` read, reaching an exit or
/// a found callee where it is live, or the SSA refused). No summary of the
/// analyses is read.
fn may_pass(db: &Database, img: ImageInput, list: &[(u64, u64)]) -> HashSet<u64> {
    let found = functions(db, img);
    let mut memo = HashMap::new();
    list.iter()
        .filter(|&&(_, target)| {
            found.binary_search(&target).is_ok() && rax_live_in(db, img, target, 4, &mut memo)
        })
        .map(|&(at, _)| at)
        .collect()
}

/// Where SSA shows no consumer: the `rax` versions at the exits (`exit`:
/// behind φs and the calls in `through`; `direct`: behind φs alone), the
/// argument registers at every call, tail and indirect jump out, and `rax`
/// at the tails and indirect jumps out (their target may keep it), but a
/// tail into a target proven to write it (`clobbering`).
pub struct Hidden {
    exit: HashSet<ValueId>,
    direct: HashSet<ValueId>,
    args: HashSet<ValueId>,
}

impl Hidden {
    pub fn of(ssa: &SsaFunc, through: &HashSet<u64>, clobbering: &HashSet<u64>) -> Hidden {
        let starts: HashSet<u64> = ssa.blocks.iter().map(|b| b.start).collect();
        let phi: HashMap<ValueId, Vec<ValueId>> = ssa
            .blocks
            .iter()
            .flat_map(|b| &b.phis)
            .map(|p| (p.output, p.args.iter().map(|&(_, a)| a).collect()))
            .collect();
        let call_at: HashMap<u64, (usize, usize)> = ssa
            .blocks
            .iter()
            .enumerate()
            .flat_map(|(bi, b)| {
                b.ops
                    .iter()
                    .enumerate()
                    .filter(|(_, o)| matches!(o.code, OpCode::Call | OpCode::CallInd))
                    .map(move |(i, o)| (o.addr, (bi, i)))
            })
            .collect();
        let mut starts_exit = Vec::new();
        let mut args = HashSet::new();
        let int_args = Abi::for_bits(64).int_args;
        for (bi, b) in ssa.blocks.iter().enumerate() {
            for (i, op) in b.ops.iter().enumerate() {
                let out = match op.code {
                    OpCode::Return => {
                        starts_exit.extend(reaching(ssa, bi, i, rax()));
                        false
                    }
                    OpCode::Call | OpCode::CallInd => true,
                    OpCode::BranchInd => b.succs.is_empty(),
                    OpCode::Branch | OpCode::CBranch => {
                        matches!(op.inputs.first(), Some(Operand::Const { value, .. }) if !starts.contains(value))
                    }
                    _ => false,
                };
                if out {
                    for &r in int_args {
                        args.extend(reaching(ssa, bi, i, r));
                    }
                    let call = matches!(op.code, OpCode::Call | OpCode::CallInd);
                    if !call && !clobbering.contains(&op.addr) {
                        args.extend(reaching(ssa, bi, i, rax()));
                    }
                }
            }
            let jumps = b.ops.last().is_some_and(|o| {
                matches!(o.code, OpCode::Return | OpCode::Branch | OpCode::BranchInd)
            });
            if !jumps && !b.succs.is_empty() && !starts.contains(&b.end) {
                for &r in int_args.iter().chain([rax()].iter()) {
                    args.extend(reaching(ssa, bi, b.ops.len(), r));
                }
            }
        }
        let walk = |through_calls: bool| {
            let mut set = HashSet::new();
            let mut work = starts_exit.clone();
            while let Some(v) = work.pop() {
                if !set.insert(v) {
                    continue;
                }
                match ssa.values[v.index()].origin {
                    Origin::Phi => work.extend(phi.get(&v).into_iter().flatten().copied()),
                    Origin::Call { at } if through_calls && through.contains(&at) => {
                        if let Some(&(b, i)) = call_at.get(&at) {
                            work.extend(reaching(ssa, b, i, rax()));
                        }
                    }
                    _ => {}
                }
            }
            set
        };
        Hidden { exit: walk(true), direct: walk(false), args }
    }
}

/// [`SiteView`] of the call at `at`.
pub fn site_view(ssa: &SsaFunc, hidden: &Hidden, at: u64) -> SiteView {
    let results: Vec<ValueId> = ssa
        .call_results()
        .get(&at)
        .into_iter()
        .flatten()
        .copied()
        .filter(|&v| ssa.values[v.index()].location == Location::Slot(rax()))
        .collect();
    let mut users: HashMap<ValueId, Vec<(usize, usize)>> = HashMap::new();
    let ops: Vec<&vect_ir::SsaOp> = ssa.blocks.iter().flat_map(|b| &b.ops).collect();
    for (oi, op) in ops.iter().enumerate() {
        for (i, input) in op.inputs.iter().enumerate() {
            if let Operand::Value(v) = *input {
                users.entry(v).or_default().push((oi, i));
            }
        }
    }
    let mut phi_users: HashMap<ValueId, Vec<ValueId>> = HashMap::new();
    for p in ssa.blocks.iter().flat_map(|b| &b.phis) {
        for &(_, a) in &p.args {
            phi_users.entry(a).or_default().push(p.output);
        }
    }
    let size = |v: ValueId| i32::from(ssa.values[v.index()].size);
    let absorbs = |op: &vect_ir::SsaOp| {
        op.output.is_some_and(|o| {
            let s = ssa.values[o.index()].size;
            let mask = if s >= 8 { u64::MAX } else { (1u64 << (u32::from(s) * 8)) - 1 };
            op.inputs.iter().any(|i| match *i {
                Operand::Const { value, .. } => match op.code {
                    OpCode::IntOr => value & mask == mask,
                    OpCode::IntAnd | OpCode::IntMult => value & mask == 0,
                    _ => false,
                },
                Operand::Value(_) => false,
            })
        })
    };
    let rebuild_outputs: HashSet<ValueId> =
        ops.iter().filter(|o| o.code == OpCode::Piece).filter_map(|o| o.output).collect();
    let copy_of: HashMap<ValueId, ValueId> = ops
        .iter()
        .filter(|o| o.code == OpCode::Copy)
        .filter_map(|o| match (o.output, o.inputs.first()) {
            (Some(out), Some(&Operand::Value(x))) => Some((out, x)),
            _ => None,
        })
        .collect();
    let copies: HashSet<ValueId> =
        ops.iter().filter(|o| o.code == OpCode::Copy).filter_map(|o| o.output).collect();
    let phi_args: HashMap<ValueId, Vec<ValueId>> = ssa
        .blocks
        .iter()
        .flat_map(|b| &b.phis)
        .map(|p| (p.output, p.args.iter().map(|&(_, a)| a).collect()))
        .collect();
    // The caller's own result: the `rax` versions at its `Return`s (behind
    // φs) and what they copy, behind φs of any register too (`mov rax,
    // rsi; ret` of a sum in `rsi`).
    let returned: HashSet<ValueId> = {
        let (mut set, mut work): (HashSet<ValueId>, Vec<ValueId>) =
            (HashSet::new(), hidden.direct.iter().copied().collect());
        while let Some(v) = work.pop() {
            if set.insert(v) {
                work.extend(copy_of.get(&v).copied());
                work.extend(phi_args.get(&v).into_iter().flatten().copied());
            }
        }
        set
    };
    // Read: an operation takes the low bytes of a result (or of a φ of it
    // that is read) — not a cut above byte 0 feeding slot rebuilds alone,
    // not an operation absorbing it.
    let read = {
        let mut read = false;
        let (mut seen, mut work) = (HashSet::new(), results.clone());
        while let Some(v) = work.pop() {
            if !seen.insert(v) {
                continue;
            }
            for &(oi, _) in users.get(&v).into_iter().flatten() {
                let op = ops[oi];
                if absorbs(op) {
                    continue;
                }
                let high_cut = op.code == OpCode::SubPiece
                    && matches!(op.inputs.get(1), Some(Operand::Const { value, .. }) if *value > 0)
                    && op.output.is_some_and(|o| {
                        users
                            .get(&o)
                            .into_iter()
                            .flatten()
                            .all(|&(u, _)| ops[u].code == OpCode::Piece)
                            && !phi_users.contains_key(&o)
                    });
                if !high_cut {
                    read = true;
                }
            }
            work.extend(phi_users.get(&v).into_iter().flatten().copied());
        }
        read
    };
    // The forward walk: (value, place of `rax` byte 0 in it, the `rax`
    // bytes it carries `[lo, hi)`).
    let (mut most, mut open, mut handed) = (0i32, false, false);
    let mut seen = HashSet::new();
    let mut work: Vec<(ValueId, i32, i32, i32)> = results.iter().map(|&v| (v, 0, 0, 8)).collect();
    while let Some((v, sh, lo, hi)) = work.pop() {
        if lo >= hi || !seen.insert((v, sh, lo, hi)) {
            continue;
        }
        let sz = size(v);
        // The `rax` bytes a read of the low `m` bytes of `v` takes.
        let mut take = |m: i32| {
            let top = hi.min(m - sh);
            if top > lo {
                most = most.max(top);
            }
        };
        // Some `rax` byte past the low dword in `v`, its take not seen.
        let past = hi.min(sz - sh) > lo.max(4);
        let unseen = |open: &mut bool| *open |= past;
        // The caller's own result computed at its `Return` (not a copy nor
        // a rebuild handing bytes on): read as wide as it is.
        let own = ssa.values[v.index()].origin == Origin::Op
            && !rebuild_outputs.contains(&v)
            && !copies.contains(&v);
        if returned.contains(&v) && own {
            take(sz);
        }
        let at_exit = hidden.exit.contains(&v);
        if at_exit {
            // The caller's callers take what reaches its exit: bytes past
            // the low dword are theirs to prove, the low ones at most the
            // dword.
            if past {
                handed = true;
            } else {
                take(sz);
            }
        }
        if hidden.args.contains(&v) {
            unseen(&mut open);
        }
        let uses = users.get(&v).map_or(0, Vec::len) + phi_users.get(&v).map_or(0, Vec::len);
        if uses == 0 && !at_exit {
            unseen(&mut open);
        }
        for &p in phi_users.get(&v).into_iter().flatten() {
            work.push((p, sh, lo, hi));
        }
        for &(oi, i) in users.get(&v).into_iter().flatten() {
            let op = ops[oi];
            let shift = matches!(op.code, OpCode::IntLeft | OpCode::IntRight | OpCode::IntSRight);
            if absorbs(op) {
                continue;
            }
            if i == 1 && shift {
                take(1);
                continue;
            }
            let out = op.output;
            match (op.code, out) {
                (OpCode::SubPiece, Some(o)) => {
                    let k = match op.inputs.get(1) {
                        Some(Operand::Const { value, .. }) => *value as i32,
                        _ => 0,
                    };
                    let s = size(o);
                    // `rax` bytes now at `[sh - k, ..)`, only those cut.
                    let nsh = sh - k;
                    work.push((o, nsh, lo.max(-nsh), hi.min(s - nsh)));
                }
                (OpCode::Piece, Some(o)) => {
                    let lo_size = match op.inputs.get(1) {
                        Some(Operand::Value(x)) => size(*x),
                        Some(Operand::Const { size, .. }) => i32::from(*size),
                        None => 0,
                    };
                    let nsh = if i == 1 { sh } else { sh + lo_size };
                    work.push((o, nsh, lo, hi));
                }
                (
                    OpCode::Copy
                    | OpCode::IntAdd
                    | OpCode::IntSub
                    | OpCode::IntMult
                    | OpCode::IntAnd
                    | OpCode::IntOr
                    | OpCode::IntXor
                    | OpCode::IntNegate
                    | OpCode::IntNot
                    | OpCode::IntLeft,
                    Some(o),
                ) => work.push((o, sh, lo, hi)),
                (OpCode::Intrinsic(_), _) => unseen(&mut open),
                _ => take(sz),
            }
        }
    }
    let take = if most > 4 {
        Take::Full
    } else if open {
        Take::Open
    } else {
        Take::Low
    };
    SiteView { read, handed, take }
}
