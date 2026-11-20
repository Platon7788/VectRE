//! `va_start`: an escaped address of the incoming arguments that a callee
//! reads on past the named parameters, into the caller's stack arguments —
//! bytes no C object here holds ([`va_start`]).
use super::*;
use crate::signature::{Confidence, ParamLoc};

/// What a PDB prototype says about the incoming arguments.
#[derive(Clone, Copy, Debug, Default)]
pub(in crate::c_print) struct Declared {
    /// The prototype's `...`; `None` without a prototype.
    pub variadic: Option<bool>,
    /// A lower bound of the end (frame offset) of the last named argument's
    /// incoming stack slot by the prototype, register arguments not counted
    /// ([`super::super::param_proof::named_args_end`]): the bound itself when
    /// `variadic` is `Some(true)`; when `Some(false)`, what a callee-cleanup
    /// purge must reach to agree with the prototype.
    pub named_end: i64,
    /// An upper bound of the same end by a prototype without `...`, an x86
    /// argument a register certainly takes not counted
    /// ([`super::super::param_proof::named_args_upper_end`]), `None` when an
    /// argument's size is unknown; read only when `variadic` is
    /// `Some(false)`.
    pub named_upper: Option<i64>,
}

/// The escaped offset `k` of the incoming arguments (above the return
/// address, outside the aligned region of a realigned frame) whose callee
/// may read on past the named parameters into the caller's stack
/// arguments, which the C does not hold: the printer refuses
/// ([`memory::declarations`]).
///
/// - A prototype with `...` (`Some(true)`): every `k` at or above the end
///   of the last named argument's slot (`va_start(ap, fmt)` hands on
///   `&fmt + 1`) — on Win64 in the home area or above it (`&[entry+40]` after
///   four named arguments), on x86 the cdecl stack (`lea eax, [ebp+0Ch]`).
/// - A prototype without (`Some(false)`): every `k` at or above an upper
///   bound of the named arguments' end ([`Declared::named_upper`], on Win64
///   no lower than the home area's end) — nothing of the function's own lies
///   there, yet a foreign body the CFG merged in (x86 has no `.pdata` to stop
///   at a sibling's `jmp`: `lstop` running on into `luaL_error`) may hand it
///   on. Below it the escape is a named parameter's address
///   (`basicgetobjname(p, &pc, ...)`), its object widened like any other
///   ([`escape_tops`]). No bound (an argument of unknown size): never.
/// - A callee-cleanup purge (`ret N` of a balanced frame,
///   [`HighFunc::balanced_purge`] agreeing with [`Signature::purge`]:
///   stdcall, fastcall, thiscall — a variadic function cannot pop arguments
///   it does not know): the stack arguments end at `ptr + N` — but GCC and
///   clang's i386 struct return (`ret 4`) pops only the hidden return
///   pointer, the named arguments lying above it. So with a prototype
///   without `...` the purge bounds only when it reaches the prototype's
///   own lower bound ([`Declared::named_end`], stack arguments only: a
///   fastcall or thiscall register argument pops nothing), the lower of the
///   two then; below it, the prototype's bound alone. Without a prototype a
///   purge of exactly one slot (`N` = `ptr`, perhaps that hidden pointer)
///   only raises the bound of the evidence ([`named_end`]): every `k` at or
///   above both. Any other purge bounds alone, the evidence
///   notwithstanding: refusing more is the safe side, and nothing the
///   function pops lies above `ptr + N`. An unbalanced frame (two `ret N` of
///   different `N`) has no purge: the inferred bound below.
/// - No prototype otherwise (a plain `ret`: cdecl, GCC's i386 code with no
///   `ret N`): `k` at or above the end of every parameter known named
///   ([`named_end`]) — `f(a) { h(a); g(&a); }` reads `a` before the escape,
///   so `&a` is not refused without a purge either. In the Win64 home area
///   only in the `va_start` shape: every home slot from `k` to the area's
///   end holds its own register's spilled entry value ([`own_spills`]).
///   Even `k` = 8 (the first home slot) stays refusable: `f(fmt)` passing
///   `&fmt` to a callee that walks on past it reads the same caller's
///   arguments.
///
/// Known incompleteness, refused though sound C exists:
/// - one past the end of the last by-value argument (`k` equal to the
///   bound: `g(&a + 1)` as a bound-only pointer) is refused like `va_start`
///   — the two hand on the same address;
/// - without a prototype, a read on a path that never reaches the escape is
///   no evidence ([`named_end`]): `if (a) return b; return g(&b);` is
///   refused at `&b`, indistinguishable from the inlined `va_arg` arm of
///   `if (c) g(va_arg(ap, int)); else vprintf(fmt, ap);`.
///
/// A named parameter's address below that end is accepted (`g(&a)`), its
/// object widened up to the highest byte the function accesses: a callee
/// walking on past it through the caller's arguments (`vlog(&fmt)`, an
/// address of the last named parameter in an old-style variadic function)
/// is not told apart from `g(&a)` without a prototype — an accepted risk.
/// `escaped`: the escape set of the C ([`Escaped`]), for the stores that
/// hand the address on ([`site`]); `defs`: [`single_defs`] of the same High,
/// for the variables carrying the address to a site ([`holds`]).
#[allow(clippy::too_many_arguments)]
pub(super) fn va_start(
    high: &HighFunc,
    abi: &Abi,
    escapes: &BTreeSet<i64>,
    spilled: &BTreeSet<i64>,
    sig: &Signature,
    prologue: &[Stmt],
    declared: Declared,
    escaped: &Escaped,
    defs: &HashMap<VarId, ExprId>,
) -> Option<i64> {
    let ptr = i64::from(abi.ptr);
    let home_end = ptr + abi.shadow;
    let incoming = |k: i64| k >= ptr && !high.aligned_end.is_some_and(|a| k <= a);
    let purge = high.balanced_purge.filter(|&p| p > 0 && p == sig.purge);
    let purged = purge.map(|p| ptr.saturating_add(i64::from(p)));
    // `Some(None)`: never; `Some(Some(end))`: from `end`; `None`: inferred.
    let fixed = match declared.variadic {
        Some(true) => Some(Some(declared.named_end)),
        Some(false) => {
            let upper = declared.named_upper.map(|u| u.max(home_end));
            // A purge below the prototype's own lower bound pops less than
            // the named arguments (GCC's `ret 4` of a struct return): the
            // prototype's bound alone.
            match purged.filter(|&e| e >= declared.named_end) {
                Some(e) => Some(Some(upper.map_or(e, |u| u.min(e)))),
                None => Some(upper),
            }
        }
        None => None,
    };
    escapes.iter().copied().filter(|&k| incoming(k)).find(|&k| match fixed {
        Some(end) => end.is_some_and(|end| k >= end),
        None => {
            let evidence = || named_end(high, abi, sig, prologue, k, escaped, defs);
            match purged {
                // One slot popped (`ret 4`, `ret 8` on Win64) may be GCC's
                // struct return, the hidden pointer only, the named arguments
                // read before the escape above it: the purge raises the bound
                // of the evidence, never lowers it.
                Some(e) if purge == Some(u32::from(abi.ptr)) => k >= e && k >= evidence(),
                // Any other purge pops every named argument: nothing above it
                // is one, whatever a read before the escape suggests.
                Some(e) => k >= e,
                None => {
                    let shape = k >= home_end
                        || (k..home_end)
                            .step_by(usize::from(abi.ptr))
                            .all(|o| spilled.contains(&o));
                    shape && k >= evidence()
                }
            }
        }
    })
}

/// The end of the pointer-sized incoming slot holding the last byte of
/// `[o, o + w)`: a byte read at `+5` names the slot `[4, 8)`, not `[4, 12)`.
fn slot_end(o: i64, w: i64, ptr: i64) -> i64 {
    let end = o.saturating_add(w.max(1));
    end.saturating_add(ptr - 1) / ptr * ptr
}

/// Without a prototype, the end (frame offset) of the parameters known
/// named when the address `k` escapes, each slot to its pointer-sized end
/// ([`slot_end`]):
/// - the incoming slots read where no escape of `k` has run yet and from
///   where one is still to come ([`Sites::before`]). A read that may run
///   after an escape is no evidence: an inlined `va_arg` reads the same
///   slots (`lea rdx, [rsp+16]; call vlog; mov eax, [rsp+16]`), on a path
///   around the call or in the next round of a loop too; nor is one on a
///   path that never reaches an escape (`if (c) g(va_arg(ap, int)); else
///   vprintf(fmt, ap);` at `/O2`, `ap` kept in a register on the first arm);
/// - the stack parameters the signature confirms ([`ParamLoc::Stack`],
///   [`Confidence::Confirmed`]: not a hypothesis from the stack arguments
///   callers push, which for a variadic function are its `...`) — unless the
///   function reads the slot only where an escape may have run: the
///   signature confirms every slot read, after the escape too;
/// - the incoming slots written on every path from the entry to every
///   escape site, before it ([`written_before`]): a local reusing an
///   argument slot (`va_start` never writes the `...` area), so every slot
///   below it is named too.
///
/// A Win64 register parameter is no evidence: callers passing the variadic
/// registers make the signature infer them (`lua_pushfstring(L, fmt, a, b)`
/// gives `r8`, `r9`).
fn named_end(
    high: &HighFunc,
    abi: &Abi,
    sig: &Signature,
    prologue: &[Stmt],
    k: i64,
    escaped: &Escaped,
    defs: &HashMap<VarId, ExprId>,
) -> i64 {
    let ptr = i64::from(abi.ptr);
    let sites = Sites::new(high, abi, k, escaped, defs);
    let mut before = Vec::new();
    for s in prologue {
        slot_reads(high, abi, s, &mut before);
    }
    let mut all = before.clone();
    for (bi, b) in high.blocks.iter().enumerate() {
        for (si, s) in b.stmts.iter().enumerate() {
            slot_reads(high, abi, s, &mut all);
            if sites.before(bi, si) {
                slot_reads(high, abi, s, &mut before);
            }
        }
    }
    before.retain(|&(o, _)| o >= ptr);
    all.retain(|&(o, _)| o >= ptr);
    let overlaps = |set: &[(i64, u16)], o: i64, w: i64| {
        let end = o.saturating_add(w.max(1));
        set.iter().any(|&(a, b)| a < end && o < a.saturating_add(i64::from(b.max(1))))
    };
    let params = sig.params.iter().filter_map(|q| match q.loc {
        ParamLoc::Stack { offset }
            if q.confidence == Confidence::Confirmed
                && (overlaps(&before, offset, i64::from(q.size))
                    || !overlaps(&all, offset, i64::from(q.size))) =>
        {
            Some(slot_end(offset, i64::from(q.size), ptr))
        }
        _ => None,
    });
    let reads = before.iter().map(|&(o, w)| slot_end(o, i64::from(w), ptr));
    let written = written_before(high, abi, prologue, &sites);
    let written = written.into_iter().map(|b| slot_end(b, 1, ptr));
    params.chain(reads).chain(written).fold(ptr, i64::max)
}

/// The escape sites of `k` ([`site`]) and the statements that may run
/// after one.
struct Sites {
    /// Block index → the first site in the block.
    first: Vec<Option<usize>>,
    /// Blocks a site's successors reach — any site's, one the entry does not
    /// reach too (a handler flowing back into the body): every statement may
    /// run after an escape (a path around the site joins, a loop comes round).
    after: Vec<bool>,
    /// Blocks the entry reaches.
    live: Vec<bool>,
    /// Blocks from which some site the entry reaches is reached (a site's
    /// own block too).
    to_site: Vec<bool>,
    /// Block index of the entry.
    entry: Option<usize>,
}

impl Sites {
    fn new(
        high: &HighFunc,
        abi: &Abi,
        k: i64,
        escaped: &Escaped,
        defs: &HashMap<VarId, ExprId>,
    ) -> Sites {
        let n = high.blocks.len();
        let index: HashMap<BlockId, usize> =
            high.blocks.iter().enumerate().map(|(i, b)| (b.id, i)).collect();
        // Frame slots the address is stored into (`ap = &fmt + 1`, an
        // outgoing argument pushed): a call reading one passes the address on.
        let carriers: BTreeSet<i64> = high
            .blocks
            .iter()
            .flat_map(|b| &b.stmts)
            .filter_map(|s| match s {
                Stmt::Store { addr, val, class, .. }
                    if holds(high, abi, *val, k, &BTreeSet::new(), defs) =>
                {
                    frame_slot(high, *addr, *class, abi)
                }
                _ => None,
            })
            .collect();
        let first: Vec<Option<usize>> = high
            .blocks
            .iter()
            .map(|b| b.stmts.iter().position(|s| site(high, abi, s, k, &carriers, escaped, defs)))
            .collect();
        let succs = |bi: usize| {
            high.blocks[bi].succs.iter().filter_map(|s| index.get(s).copied()).collect::<Vec<_>>()
        };
        let mut preds = vec![Vec::new(); n];
        for bi in 0..n {
            for s in succs(bi) {
                preds[s].push(bi);
            }
        }
        let reach = |mut work: Vec<usize>, next: &dyn Fn(usize) -> Vec<usize>| {
            let mut seen = vec![false; n];
            while let Some(bi) = work.pop() {
                if !std::mem::replace(&mut seen[bi], true) {
                    work.extend(next(bi));
                }
            }
            seen
        };
        let entry = high.entry.and_then(|id| index.get(&id).copied());
        let live = reach(entry.into_iter().collect(), &succs);
        // Every site marks what follows it, the ones the entry does not reach
        // too: a block the CFG leaves unreached (an SEH `__except` body) still
        // runs, and where it flows back into the body, a read there may follow
        // its escape. Only a site the entry reaches calls for statements
        // before it: an unreached one is no way the body takes to an escape.
        let sites: Vec<usize> = (0..n).filter(|&bi| first[bi].is_some()).collect();
        let after = reach(sites.iter().copied().flat_map(succs).collect(), &succs);
        let to_site =
            reach(sites.into_iter().filter(|&bi| live[bi]).collect(), &|bi| preds[bi].clone());
        Sites { after, first, live, to_site, entry }
    }

    /// Some site the entry reaches exists. None found at all, or only in
    /// blocks the entry does not reach (the escape is still there): no
    /// statement counts as run before the escape, only the prologue — the
    /// refusal is the safe side.
    fn any(&self) -> bool {
        self.first.iter().zip(&self.live).any(|(f, &l)| l && f.is_some())
    }

    /// Statement `si` of block `bi` runs only before every escape, on a way
    /// to one: the entry reaches the block, no site's successors do, a site
    /// is reached from it, and it is no later than the block's first site (a
    /// call's arguments are read before the call).
    fn before(&self, bi: usize, si: usize) -> bool {
        self.any()
            && self.live[bi]
            && !self.after[bi]
            && self.to_site[bi]
            && self.first[bi].is_none_or(|f| si <= f)
    }
}

/// Incoming bytes (frame offsets above the return address) written on every
/// path from the entry to every escape site, before it: a must-write
/// dataflow over the blocks the entry reaches, the prologue's stores at the
/// entry. Not counted: a Win64 home slot's own register spilled into it
/// ([`own_spill`], the `va_start` spills themselves). No site, or no fixed
/// point within the bound: nothing — the refusal is the safe side.
fn written_before(high: &HighFunc, abi: &Abi, prologue: &[Stmt], sites: &Sites) -> BTreeSet<i64> {
    const MAX_WIDTH: i64 = 64;
    let ptr = i64::from(abi.ptr);
    let Some(entry) = sites.entry.filter(|_| sites.any()) else { return BTreeSet::new() };
    let writes = |s: &Stmt, set: &mut BTreeSet<i64>| {
        let Stmt::Store { addr, size, class, .. } = s else { return };
        let Some(o) = frame_slot(high, *addr, *class, abi) else { return };
        let incoming = o >= ptr && !high.aligned_end.is_some_and(|a| o <= a);
        if incoming && own_spill(high, abi, s).is_none() {
            set.extend(o..o.saturating_add(i64::from(*size).clamp(1, MAX_WIDTH)));
        }
    };
    let n = high.blocks.len();
    let index: HashMap<BlockId, usize> =
        high.blocks.iter().enumerate().map(|(i, b)| (b.id, i)).collect();
    let mut preds = vec![Vec::new(); n];
    for (bi, b) in high.blocks.iter().enumerate().filter(|&(bi, _)| sites.live[bi]) {
        for s in b.succs.iter().filter_map(|s| index.get(s).copied()) {
            preds[s].push(bi);
        }
    }
    let mut at_entry = BTreeSet::new();
    for s in prologue {
        writes(s, &mut at_entry);
    }
    let meet = |acc: Option<BTreeSet<i64>>, x: &BTreeSet<i64>| match acc {
        None => Some(x.clone()),
        Some(a) => Some(a.intersection(x).copied().collect()),
    };
    // `None`: not reached yet (every byte, the meet's identity).
    let mut ins: Vec<Option<BTreeSet<i64>>> = vec![None; n];
    let mut outs: Vec<Option<BTreeSet<i64>>> = vec![None; n];
    let mut converged = false;
    for _ in 0..n.saturating_mul(4).saturating_add(8) {
        let mut changed = false;
        for bi in (0..n).filter(|&bi| sites.live[bi]) {
            let seed = (bi == entry).then(|| at_entry.clone());
            let inn = preds[bi].iter().filter_map(|&p| outs[p].as_ref()).fold(seed, meet);
            let Some(inn) = inn else { continue };
            let mut out = inn.clone();
            for s in &high.blocks[bi].stmts {
                writes(s, &mut out);
            }
            ins[bi] = Some(inn);
            if outs[bi].as_ref() != Some(&out) {
                outs[bi] = Some(out);
                changed = true;
            }
        }
        if !changed {
            converged = true;
            break;
        }
    }
    if !converged {
        return BTreeSet::new();
    }
    let mut common: Option<BTreeSet<i64>> = None;
    for (bi, f) in sites.first.iter().enumerate().filter_map(|(bi, f)| Some((bi, (*f)?))) {
        if !sites.live[bi] {
            continue;
        }
        let mut w = ins[bi].clone().unwrap_or_default();
        for s in &high.blocks[bi].stmts[..f] {
            writes(s, &mut w);
        }
        common = meet(common, &w);
    }
    common.unwrap_or_default()
}

/// The expression roots of a statement.
fn roots(s: &Stmt) -> Vec<ExprId> {
    match s {
        Stmt::Assign { src, .. } => vec![*src],
        Stmt::Store { addr, val, .. } => vec![*addr, *val],
        Stmt::Call { target, args, .. } => {
            let mut r = args.clone();
            if let CallTarget::Indirect(e) = target {
                r.push(*e);
            }
            r
        }
        Stmt::Branch { cond, .. } => cond.iter().copied().collect(),
        Stmt::Return { val, .. } => val.iter().copied().collect(),
        Stmt::JumpInd { target, .. } => vec![*target],
    }
}

/// `s` hands the address `k` to others: a call whose argument or target
/// holds it ([`holds`]), a store of it outside the frame, a return of it.
/// A store into a frame slot (`ap`, an outgoing argument pushed before the
/// others are read) only makes the slot a carrier, read by the call —
/// unless the slot lies in an escaped object ([`Escaped::reaches`]: `s.ap =
/// &fmt + 1; g(&s)`), whose receiver reads the address out of it. An
/// assignment of it to a variable without a single definition (which
/// [`holds`] does not follow: `t` a φ of `&fmt + 1` and another value): the
/// variable's later uses are out of sight, so the assignment itself counts
/// — an earlier site, the safe side.
fn site(
    high: &HighFunc,
    abi: &Abi,
    s: &Stmt,
    k: i64,
    carriers: &BTreeSet<i64>,
    escaped: &Escaped,
    defs: &HashMap<VarId, ExprId>,
) -> bool {
    match s {
        Stmt::Call { .. } | Stmt::Return { .. } => {
            roots(s).into_iter().any(|e| holds(high, abi, e, k, carriers, defs))
        }
        Stmt::Store { addr, val, size, class, .. } => {
            holds(high, abi, *val, k, carriers, defs)
                && frame_slot(high, *addr, *class, abi)
                    .is_none_or(|c| escaped.reaches(c, i64::from(*size)))
        }
        Stmt::Assign { dst, src, .. } => {
            !defs.contains_key(dst)
                && !is_sp_fp_id(high, *dst, abi)
                && holds(high, abi, *src, k, carriers, defs)
        }
        Stmt::Branch { .. } | Stmt::JumpInd { .. } => false,
    }
}

/// The value `e` holds the stack address `k` somewhere in it, or reads a
/// frame slot of `carriers` — not as the address of a load (a read) —
/// through variables assigned once too ([`single_defs`]: `t = &fmt + 1;
/// vprintf(fmt, t)` with `t` kept for another use).
fn holds(
    high: &HighFunc,
    abi: &Abi,
    e: ExprId,
    k: i64,
    carriers: &BTreeSet<i64>,
    defs: &HashMap<VarId, ExprId>,
) -> bool {
    let mut stack = vec![e];
    let mut seen = HashSet::new();
    while let Some(e) = stack.pop() {
        if !seen.insert(e) {
            continue;
        }
        if stack_address(high, e, abi) == Some(k) {
            return true;
        }
        match *high.expr(e) {
            ExprKind::Op { ref args, .. } => stack.extend(args.iter().copied()),
            ExprKind::Load { addr, class, .. } => {
                if frame_slot(high, addr, class, abi).is_some_and(|o| carriers.contains(&o)) {
                    return true;
                }
            }
            ExprKind::Var(v) => stack.extend(defs.get(&v).copied()),
            ExprKind::Const { .. } => {}
        }
    }
    false
}

/// Frame-slot reads in `s` (`(offset, width)`), through every operand.
fn slot_reads(high: &HighFunc, abi: &Abi, s: &Stmt, out: &mut Vec<(i64, u16)>) {
    let mut stack = roots(s);
    let mut seen = HashSet::new();
    while let Some(e) = stack.pop() {
        if !seen.insert(e) {
            continue;
        }
        match *high.expr(e) {
            ExprKind::Load { addr, size, class } => {
                if let Some(o) = frame_slot(high, addr, class, abi) {
                    out.push((o, size));
                }
                stack.push(addr);
            }
            ExprKind::Op { ref args, .. } => stack.extend(args.iter().copied()),
            ExprKind::Var(_) | ExprKind::Const { .. } => {}
        }
    }
}

/// Win64 home slots holding their own register's spilled entry value (`mov
/// [rsp+8], rcx`, the `va_start` spills `mov [rsp+16], rdx`): stores into the
/// slot of the entry value of the integer or float register whose home it is
/// ([`crate::signature`] `varargs` sees the same shape in SSA).
pub(super) fn own_spills(high: &HighFunc, abi: &Abi) -> BTreeSet<i64> {
    high.blocks.iter().flat_map(|b| &b.stmts).filter_map(|s| own_spill(high, abi, s)).collect()
}

/// The home slot `s` spills its own register's entry value into
/// ([`own_spills`]).
fn own_spill(high: &HighFunc, abi: &Abi, s: &Stmt) -> Option<i64> {
    let ptr = i64::from(abi.ptr);
    if abi.shadow == 0 {
        return None;
    }
    let Stmt::Store { addr, val, class, .. } = s else { return None };
    let k = frame_slot(high, *addr, *class, abi)?;
    if !(ptr..ptr + abi.shadow).contains(&k) || k % ptr != 0 {
        return None;
    }
    let i = (k / ptr - 1) as usize;
    let mut e = *val;
    for _ in 0..MAX_CHAIN {
        e = match high.expr(e) {
            ExprKind::Op { code: OpCode::Copy | OpCode::IntZExt, args, .. } => args[0],
            ExprKind::Op { code: OpCode::SubPiece, args, .. }
                if args.get(1).and_then(|&c| as_const(high, c)) == Some(0) =>
            {
                args[0]
            }
            _ => break,
        };
    }
    let ExprKind::Var(v) = *high.expr(e) else { return None };
    let owners = [abi.int_args.get(i), abi.float_args.get(i)];
    owners.iter().flatten().any(|r| high.entry_values.contains(&(v, r.offset))).then_some(k)
}

#[cfg(test)]
mod tests;
