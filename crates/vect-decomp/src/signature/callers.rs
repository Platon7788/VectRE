//! Evidence from callers: what each call site placed before calling.
//!
//! A caller "placing" a register means it wrote the register by an
//! operation before the call. That is weak evidence: the value may have been
//! computed for the caller's own use and merely still sit in the register
//! (`movzx r8d, byte [rax+8]; and r8d, 3Fh` for a `switch`, then
//! `call index2value` in one of its cases). On Win64 such a leftover became a
//! hypothesis parameter of the callee, and from there of every function
//! passing its untouched `r8` on (`lua_isnumber` → `index2value`).
//!
//! The callee settles it when it is fully visible: a register position whose
//! entry value it never reads, in a function that is not variadic, makes no
//! call whose target's signature is unknown (a known callee taking the
//! register already gives evidence: through [`super::sites::EntryReach`] or a φ
//! carrying the entry value, [`entry_slots_through`]) and
//! leaves by no tail or indirect jump, is no parameter — nothing it runs can
//! see that value.
use super::*;

/// Add each caller's placements to `evidence`, except register positions the
/// function provably never reads ([`unread_registers`]).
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
    evidence: &mut Evidence,
) {
    let unread = unread_registers(ssa, frame, abi, callees, used, va);
    // x86: регистры вызывающего — свидетельство только у fastcall/thiscall
    // (и только свои регистры соглашения), стековые позиции идут после них.
    let regs = if abi.bits == 32 { abi.reg_args(convention).len() } else { 0 };
    for c in callers {
        for &(index, kind) in c.placed.iter().filter(|&&(i, _)| !unread.contains(&i)) {
            evidence.add(index + regs, kind, Confidence::Hypothesis);
        }
        for &(index, kind) in c.placed_regs.iter().filter(|&&(i, _)| i < regs) {
            evidence.add(index, kind, Confidence::Hypothesis);
        }
    }
}

/// Win64 register positions (`rcx`/`xmm0` … `r9`/`xmm3`) whose entry value
/// the function provably never reads; empty unless the whole function is
/// visible (see the module comment).
fn unread_registers(
    ssa: &SsaFunc,
    frame: &Frame,
    abi: &Abi,
    callees: &[(u64, &Signature)],
    used: &ImageHashSet<Varnode>,
    va: Option<i64>,
) -> Vec<usize> {
    if abi.bits != 64 || va.is_some() || !frame.balanced || !frame.tails.is_empty() {
        return Vec::new();
    }
    let known: ImageHashSet<u64> = callees
        .iter()
        .filter(|(_, s)| s.confidence != Confidence::Unknown)
        .map(|&(at, _)| at)
        .collect();
    let visible = ssa.blocks.iter().flat_map(|b| &b.ops).all(|op| match op.code {
        OpCode::Call | OpCode::CallInd => known.contains(&op.addr),
        OpCode::BranchInd => false,
        _ => true,
    });
    if !visible {
        return Vec::new();
    }
    // An entry value carried into a callee's parameter — directly or
    // through a φ — is that callee's evidence ([`entry_slots_through`]).
    (0..abi.int_args.len())
        .filter(|&i| {
            !used.contains(&abi.int_args[i])
                && abi.float_args.get(i).is_none_or(|r| !used.contains(r))
        })
        .collect()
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
