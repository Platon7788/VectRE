//! Evidence from neighbours: what callees take and what callers place.
//!
//! **Callees.** A register parameter of a callee (or of a tail jump's
//! target) is evidence for the caller's own parameter when the caller's
//! entry value reaches it — untouched along a clean path
//! ([`super::sites::EntryReach`]) or carried through a φ
//! ([`entry_slots_through`]).
//!
//! **Callers.**
//! A caller "placing" a register means it wrote the register by an
//! operation before the call. That is weak evidence: the value may have been
//! computed for the caller's own use and merely still sit in the register
//! (`movzx r8d, byte [rax+8]; and r8d, 3Fh` for a `switch`, then
//! `call index2value` in one of its cases). On Win64 such a leftover became a
//! hypothesis parameter of the callee, and from there of every function
//! passing its untouched `r8` on (`lua_isnumber` → `index2value`).
//!
//! The callee settles it: a register position whose entry value it never
//! reads, in a function that is not variadic, is no parameter when the entry
//! value reaches no opaque point — a call or tail jump whose target's
//! signature is unknown, or an unresolved indirect jump. A known callee
//! taking the register already gives evidence (through
//! [`super::sites::EntryReach`] or a φ carrying the entry value,
//! [`entry_slots_through`]); an opaque point the register was written before
//! (`mov r8, rsp+..; call [reader]`) cannot see the entry value either.
use super::*;

/// What the evidence steps share about where entry values flow.
pub(super) struct Flow<'a> {
    pub calls: &'a ImageHashMap<u64, Vec<ValueId>>,
    pub entries: &'a ImageHashMap<Varnode, ValueId>,
    pub entry_slot: &'a [Option<Varnode>],
    pub phis: ImageHashMap<ValueId, &'a [(BlockId, ValueId)]>,
    pub reach: super::sites::EntryReach,
}

impl Flow<'_> {
    /// Whether the entry value of `r` can be what `r` holds at `(block, op)`:
    /// untouched along some clean path, or carried there through a φ.
    fn entry_reaches(&self, ssa: &SsaFunc, block: usize, op: usize, r: Varnode) -> bool {
        let versions = reaching(ssa, self.calls, self.entries, block, op, r);
        if versions.is_empty() {
            return self.reach.at(ssa, block, op, r).is_some();
        }
        versions
            .into_iter()
            .any(|v| entry_slots_through(&self.phis, self.entry_slot, v).contains(&r))
    }
}

/// Evidence from each callee's register parameters ([`Flow::entry_reaches`]
/// in its two forms, with their confidences).
#[allow(clippy::too_many_arguments)]
pub(super) fn from_callees(
    ssa: &SsaFunc,
    abi: &Abi,
    convention: Convention,
    callees: &[(u64, &Signature)],
    call_ops: &ImageHashMap<u64, (usize, usize)>,
    flow: &Flow,
    meter: &mut Meter,
    evidence: &mut Evidence,
) -> Result<(), Exhausted> {
    for &(at, sig) in callees {
        meter.spend_ops(1)?;
        let Some(&(block, index)) = call_ops.get(&at) else { continue };
        for p in &sig.params {
            let ParamLoc::Reg(r) = p.loc else { continue };
            let versions = reaching(ssa, flow.calls, flow.entries, block, index, r);
            if versions.is_empty() {
                // Версий нет: входное значение доходит до вызова только по
                // путям без портящего вызова ([`super::sites::EntryReach`]) —
                // остаток чужого вызова, которого никто не читал, тоже без
                // версии.
                if let (Some(j), Some(reach)) =
                    (arg_index(abi, convention, r), flow.reach.at(ssa, block, index, r))
                {
                    evidence.add(j, p.kind, p.confidence.min(reach));
                }
                continue;
            }
            for v in versions {
                // Насквозь передан тот регистр, чьё входное значение дошло
                // до вызова, — не обязательно тот же, что у параметра цели.
                for slot in entry_slots_through(&flow.phis, flow.entry_slot, v) {
                    if let Some(j) = arg_index(abi, convention, slot) {
                        evidence.add(j, p.kind, p.confidence);
                    }
                }
            }
        }
    }
    Ok(())
}

/// x86: the registers whose entry values reach `this` of a callee that is a
/// `__thiscall` for sure ([`Flow::entry_reaches`] in its two forms) — the
/// function takes them as surely as one it reads itself, whatever
/// convention its own reads would choose: a function handing its untouched
/// `ecx` to a `__thiscall` callee as `this` is a `__thiscall` itself. Only
/// such a callee: a register another callee only reads (`__chkstk` using
/// `ecx` as scratch) is no parameter it hands on.
pub(super) fn callee_regs(
    ssa: &SsaFunc,
    callees: &[(u64, &Signature)],
    call_ops: &ImageHashMap<u64, (usize, usize)>,
    flow: &Flow,
) -> ImageHashSet<Varnode> {
    let mut out = ImageHashSet::default();
    for &(at, sig) in callees {
        if sig.convention != Convention::Thiscall
            || sig.convention_confidence != Confidence::Confirmed
        {
            continue;
        }
        let Some(&(block, index)) = call_ops.get(&at) else { continue };
        for p in sig.params.iter().filter(|p| p.confidence == Confidence::Confirmed) {
            let ParamLoc::Reg(r) = p.loc else { continue };
            let versions = reaching(ssa, flow.calls, flow.entries, block, index, r);
            if versions.is_empty() {
                if flow.reach.at(ssa, block, index, r).is_some() {
                    out.insert(r);
                }
                continue;
            }
            for v in versions {
                out.extend(entry_slots_through(&flow.phis, flow.entry_slot, v));
            }
        }
    }
    out
}

/// Evidence from each tail jump's stack parameters. At a tail jump with the
/// SP at its entry value (`Rel::Known(0)`) the target reads its stack
/// parameters at this function's own incoming offsets: a parameter there is
/// this function's parameter at the same offset — unless the function
/// writes that slot anywhere (then the target gets the written value, as
/// `lstop` passes its own `"interrupted!"` in its second argument slot), or
/// the target only guesses it (a variadic callee's callers pass its `...`).
pub(super) fn from_tail_stack(
    frame: &Frame,
    abi: &Abi,
    convention: Convention,
    callees: &[(u64, &Signature)],
    evidence: &mut Evidence,
) {
    for &(at, sp) in &frame.tails {
        if sp != Rel::Known(0) {
            continue;
        }
        let Some(&(_, sig)) =
            callees.iter().find(|&&(a, s)| a == at && s.confidence != Confidence::Unknown)
        else {
            continue;
        };
        for p in sig.params.iter().filter(|p| p.confidence != Confidence::Hypothesis) {
            let ParamLoc::Stack { offset } = p.loc else { continue };
            if slot_at(frame, offset).is_some_and(|s| s.writes > 0 || s.opaque()) {
                continue;
            }
            if let Some(index) =
                (0..MAX_PARAMS).find(|&i| abi.stack_arg_offset(convention, i) == Some(offset))
            {
                evidence.add(index, p.kind, p.confidence);
            }
        }
    }
}

/// Add each caller's placements to `evidence`, except register positions the
/// function provably never reads ([`unread_registers`]). Always as
/// [`Confidence::Hypothesis`], never confirmed: for a variadic callee what
/// callers pass is its `...`, and the printer's `va_start` check takes only
/// confirmed stack parameters as named (`c_print::frame_use::va`).
#[allow(clippy::too_many_arguments)]
pub(super) fn add(
    ssa: &SsaFunc,
    frame: &Frame,
    abi: &Abi,
    convention: Convention,
    callees: &[(u64, &Signature)],
    callers: &[CallerSite],
    used: &ImageHashSet<Varnode>,
    va: Option<i64>,
    flow: &Flow,
    evidence: &mut Evidence,
) {
    let unread = unread_registers(ssa, frame, abi, callees, used, va, flow);
    let words = super::unread_stack::unread_stack_words(ssa, frame, abi, va);
    // x86: регистры вызывающего — свидетельство только у fastcall/thiscall
    // (и только свои регистры соглашения), стековые позиции идут после них.
    let regs = if abi.bits == 32 { abi.reg_args(convention).len() } else { 0 };
    // A stack word the function provably never reads ([`super::unread_stack`]).
    let unread_word = |position: usize| {
        words
            .as_ref()
            .is_some_and(|unread| abi.stack_arg_offset(convention, position).is_some_and(unread))
    };
    for c in callers {
        for &(index, kind) in c.placed.iter().filter(|&&p| !unread.contains(&p)) {
            if unread_word(index + regs) {
                continue;
            }
            evidence.add(index + regs, kind, Confidence::Hypothesis);
        }
        for &(index, kind) in c.placed_regs.iter().filter(|&&(i, _)| i < regs) {
            evidence.add(index, kind, Confidence::Hypothesis);
        }
    }
}

/// Win64 register positions with the kind a caller places there (`Int` —
/// `rcx` … `r9`, `Float` — `xmm0` … `xmm3`) whose entry value the function
/// never reads and no opaque point can see (module comment). Per kind: a
/// caller's leftover `r8` says nothing about `xmm2`, which may well reach an
/// unknown call untouched.
fn unread_registers(
    ssa: &SsaFunc,
    frame: &Frame,
    abi: &Abi,
    callees: &[(u64, &Signature)],
    used: &ImageHashSet<Varnode>,
    va: Option<i64>,
    flow: &Flow,
) -> Vec<(usize, ValueKind)> {
    if abi.bits != 64 || va.is_some() || !frame.balanced {
        return Vec::new();
    }
    let known: ImageHashSet<u64> = callees
        .iter()
        .filter(|(_, s)| s.confidence != Confidence::Unknown)
        .map(|&(at, _)| at)
        .collect();
    let tails: ImageHashSet<u64> = frame.tails.iter().map(|&(at, _)| at).collect();
    // Points where registers may leave to code whose use of them is unknown:
    // a call or tail jump to an unknown signature, an indirect jump the CFG
    // did not resolve (a resolved `switch` table has successors).
    let mut opaque: Vec<(usize, usize)> = Vec::new();
    for (bi, b) in ssa.blocks.iter().enumerate() {
        for (oi, op) in b.ops.iter().enumerate() {
            let blind = match op.code {
                OpCode::Call | OpCode::CallInd => !known.contains(&op.addr),
                OpCode::Branch | OpCode::CBranch => {
                    tails.contains(&op.addr) && !known.contains(&op.addr)
                }
                OpCode::BranchInd => b.succs.is_empty(),
                _ => false,
            };
            if blind {
                opaque.push((bi, oi));
            }
        }
    }
    let unread = |r: &Varnode| {
        !used.contains(r) && opaque.iter().all(|&(b, o)| !flow.entry_reaches(ssa, b, o, *r))
    };
    let ints = abi.int_args.iter().enumerate().map(|(i, r)| (i, ValueKind::Int, r));
    let floats = abi.float_args.iter().enumerate().map(|(i, r)| (i, ValueKind::Float, r));
    ints.chain(floats).filter(|&(_, _, r)| unread(r)).map(|(i, k, _)| (i, k)).collect()
}

/// The entry registers a call-site version carries: the version itself if
/// it is an entry value, else the entry values among the arguments of the φ
/// chain that makes it (`v = case ? x : r9; f(.., v)` carries `r9`). A φ
/// whose value only feeds a call is no read in `used`, yet it hands the
/// entry value to the callee.
pub(super) fn entry_slots_through(
    phi_args: &ImageHashMap<ValueId, &[(BlockId, ValueId)]>,
    entry_slot: &[Option<Varnode>],
    v: ValueId,
) -> SmallVec<[Varnode; 2]> {
    let mut out = SmallVec::new();
    let mut stack = vec![v];
    let mut seen: ImageHashSet<ValueId> = ImageHashSet::default();
    while let Some(v) = stack.pop() {
        if seen.len() > 64 || !seen.insert(v) {
            continue;
        }
        if let Some(Some(slot)) = entry_slot.get(v.index()) {
            if !out.contains(slot) {
                out.push(*slot);
            }
        } else if let Some(args) = phi_args.get(&v) {
            stack.extend(args.iter().map(|&(_, a)| a));
        }
    }
    out
}

/// φ outputs and their arguments.
pub(super) fn phi_args(ssa: &SsaFunc) -> ImageHashMap<ValueId, &[(BlockId, ValueId)]> {
    ssa.blocks.iter().flat_map(|b| &b.phis).map(|p| (p.output, p.args.as_slice())).collect()
}

/// `(jump address, target)` of each tail jump ([`Frame::tails`]) to a
/// constant target: `jmp f` in place of `call f; ret` hands `f` the
/// registers as a call does.
pub fn tail_targets(ssa: &SsaFunc, frame: &Frame) -> Vec<(u64, u64)> {
    if frame.tails.is_empty() {
        return Vec::new();
    }
    let tails: ImageHashSet<u64> = frame.tails.iter().map(|&(at, _)| at).collect();
    ssa.blocks
        .iter()
        .flat_map(|b| &b.ops)
        .filter(|op| {
            matches!(op.code, OpCode::Branch | OpCode::CBranch) && tails.contains(&op.addr)
        })
        .filter_map(|op| match op.inputs.first() {
            Some(&Operand::Const { value, .. }) => Some((op.addr, value)),
            _ => None,
        })
        .collect()
}

/// Tail jump ops by address, alongside [`super::sites::call_ops`]: where a
/// tail target's register parameters are read from.
pub(super) fn add_tail_ops(
    ssa: &SsaFunc,
    frame: &Frame,
    ops: &mut ImageHashMap<u64, (usize, usize)>,
) {
    if frame.tails.is_empty() {
        return;
    }
    let tails: ImageHashSet<u64> = frame.tails.iter().map(|&(at, _)| at).collect();
    for (bi, b) in ssa.blocks.iter().enumerate() {
        for (oi, op) in b.ops.iter().enumerate() {
            if matches!(op.code, OpCode::Branch | OpCode::CBranch) && tails.contains(&op.addr) {
                ops.entry(op.addr).or_insert((bi, oi));
            }
        }
    }
}
