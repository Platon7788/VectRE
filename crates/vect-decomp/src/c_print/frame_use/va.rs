//! `va_start`: an escaped address of the incoming arguments that a callee
//! reads on past the named parameters, into the caller's stack arguments —
//! bytes no C object here holds ([`va_start`]).
use super::*;
use crate::high::HighBlock;
use crate::signature::{Confidence, ParamLoc};

/// What a PDB prototype says about the incoming arguments.
#[derive(Clone, Copy, Debug, Default)]
pub(in crate::c_print) struct Declared {
    /// The prototype's `...`; `None` without a prototype.
    pub variadic: Option<bool>,
    /// A lower bound of the end (frame offset) of the last named argument's
    /// incoming slot by the prototype
    /// ([`super::super::param_proof::named_args_end`]); read only when
    /// `variadic` is `Some(true)`.
    pub named_end: i64,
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
/// - A prototype without (`Some(false)`): never; the escape is a named
///   parameter's address (`basicgetobjname(p, &pc, ...)`), its object widened
///   like any other ([`escape_tops`]).
/// - No prototype: `k` at or above the end of every parameter known named
///   ([`named_end`]). In the Win64 home area only in the `va_start` shape:
///   every home slot from `k` to the area's end holds its own register's
///   spilled entry value ([`own_spills`]). Even `k` = 8 (the first home slot)
///   stays refusable: `f(fmt)` passing `&fmt` to a callee that walks on past
///   it reads the same caller's arguments.
///
/// A named parameter's address below that end is accepted (`g(&a)`), its
/// object widened up to the highest byte the function accesses: a callee
/// walking on past it through the caller's arguments (`vlog(&fmt)`, an
/// address of the last named parameter in an old-style variadic function)
/// is not told apart from `g(&a)` without a prototype — an accepted risk.
pub(super) fn va_start(
    high: &HighFunc,
    abi: &Abi,
    escapes: &BTreeSet<i64>,
    spilled: &BTreeSet<i64>,
    sig: &Signature,
    prologue: &[Stmt],
    declared: Declared,
) -> Option<i64> {
    let ptr = i64::from(abi.ptr);
    let home_end = ptr + abi.shadow;
    let incoming = |k: i64| k >= ptr && !high.aligned_end.is_some_and(|a| k <= a);
    escapes.iter().copied().filter(|&k| incoming(k)).find(|&k| match declared.variadic {
        Some(true) => k >= declared.named_end,
        Some(false) => false,
        None => {
            let shape = k >= home_end
                || (k..home_end).step_by(usize::from(abi.ptr)).all(|o| spilled.contains(&o));
            shape && k >= named_end(high, abi, sig, prologue, k)
        }
    })
}

/// Without a prototype, the end (frame offset) of the parameters known
/// named when the address `k` escapes: the incoming slots the function
/// reads before the escape on some path ([`reads_before`]), and the stack
/// parameters the signature confirms ([`ParamLoc::Stack`],
/// [`Confidence::Confirmed`]: not a hypothesis from the stack arguments
/// callers push, which for a variadic function are its `...`), each slot
/// rounded up to a pointer. A read of a slot only after the escape is no evidence:
/// an inlined `va_arg` reads the same slots (`lea rdx, [rsp+16]; call
/// vlog; mov eax, [rsp+16]`). A Win64 register parameter is no evidence
/// either: callers passing the variadic registers make the signature infer
/// them (`lua_pushfstring(L, fmt, a, b)` gives `r8`, `r9`). On x86 the
/// signature confirms every stack slot the function reads, after the escape
/// too: an inlined `va_arg` after the call is missed there — the accepted
/// risk of [`va_start`].
fn named_end(high: &HighFunc, abi: &Abi, sig: &Signature, prologue: &[Stmt], k: i64) -> i64 {
    let ptr = i64::from(abi.ptr);
    let round = |o: i64, w: i64| o.saturating_add((w.max(ptr) + ptr - 1) / ptr * ptr);
    let params = sig.params.iter().filter_map(|q| match q.loc {
        ParamLoc::Stack { offset } if q.confidence == Confidence::Confirmed => {
            Some(round(offset, i64::from(q.size)))
        }
        _ => None,
    });
    let reads =
        reads_before(high, abi, prologue, k).into_iter().map(|(o, w)| round(o, i64::from(w)));
    params.chain(reads).fold(ptr, i64::max)
}

/// Incoming-slot reads (`(offset, width)`, above the return address) that
/// run before the escape of `k` on some path: in the prologue, in a block
/// the entry reaches without passing an escape site of `k` ([`site`]), or
/// in such a site itself or before it in its block (a call's arguments are
/// read before the call). No site found at all: only the prologue's reads —
/// the refusal is the safe side.
fn reads_before(high: &HighFunc, abi: &Abi, prologue: &[Stmt], k: i64) -> Vec<(i64, u16)> {
    let ptr = i64::from(abi.ptr);
    let mut out = Vec::new();
    for s in prologue {
        slot_reads(high, abi, s, &mut out);
    }
    let Some(entry) = high.entry.and_then(|id| high.blocks.iter().position(|b| b.id == id)) else {
        return out;
    };
    // Frame slots the address is stored into (`ap = &fmt + 1`, an outgoing
    // argument pushed): a call reading one passes the address on.
    let carriers: BTreeSet<i64> = high
        .blocks
        .iter()
        .flat_map(|b| &b.stmts)
        .filter_map(|s| match s {
            Stmt::Store { addr, val, class, .. } if holds(high, abi, *val, k, &BTreeSet::new()) => {
                frame_slot(high, *addr, *class, abi)
            }
            _ => None,
        })
        .collect();
    let sites = |b: &HighBlock| b.stmts.iter().position(|s| site(high, abi, s, k, &carriers));
    if !high.blocks.iter().any(|b| sites(b).is_some()) {
        out.retain(|&(o, _)| o >= ptr);
        return out;
    }
    let mut seen = vec![false; high.blocks.len()];
    let mut work = vec![entry];
    seen[entry] = true;
    while let Some(bi) = work.pop() {
        let b = &high.blocks[bi];
        let site = sites(b);
        let upto = site.map_or(b.stmts.len(), |i| i + 1);
        for s in &b.stmts[..upto] {
            slot_reads(high, abi, s, &mut out);
        }
        if site.is_some() {
            continue;
        }
        for succ in &b.succs {
            if let Some(i) = high.blocks.iter().position(|x| x.id == *succ)
                && !std::mem::replace(&mut seen[i], true)
            {
                work.push(i);
            }
        }
    }
    out.retain(|&(o, _)| o >= ptr);
    out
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
/// others are read) only makes the slot a carrier, read by the call.
fn site(high: &HighFunc, abi: &Abi, s: &Stmt, k: i64, carriers: &BTreeSet<i64>) -> bool {
    match s {
        Stmt::Call { .. } | Stmt::Return { .. } => {
            roots(s).into_iter().any(|e| holds(high, abi, e, k, carriers))
        }
        Stmt::Store { addr, val, class, .. } => {
            frame_slot(high, *addr, *class, abi).is_none() && holds(high, abi, *val, k, carriers)
        }
        Stmt::Assign { .. } | Stmt::Branch { .. } | Stmt::JumpInd { .. } => false,
    }
}

/// The value `e` holds the stack address `k` somewhere in it, or reads a
/// frame slot of `carriers` — not as the address of a load (a read).
fn holds(high: &HighFunc, abi: &Abi, e: ExprId, k: i64, carriers: &BTreeSet<i64>) -> bool {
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
            ExprKind::Var(_) | ExprKind::Const { .. } => {}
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
    let ptr = i64::from(abi.ptr);
    let mut out = BTreeSet::new();
    if abi.shadow == 0 {
        return out;
    }
    for s in high.blocks.iter().flat_map(|b| &b.stmts) {
        let Stmt::Store { addr, val, class, .. } = s else { continue };
        let Some(k) = frame_slot(high, *addr, *class, abi) else { continue };
        if !(ptr..ptr + abi.shadow).contains(&k) || k % ptr != 0 {
            continue;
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
        let ExprKind::Var(v) = *high.expr(e) else { continue };
        let owners = [abi.int_args.get(i), abi.float_args.get(i)];
        if owners.iter().flatten().any(|r| high.entry_values.contains(&(v, r.offset))) {
            out.insert(k);
        }
    }
    out
}
