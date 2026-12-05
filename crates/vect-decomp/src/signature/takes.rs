//! x64: how much of a value its readers are proven to take ([`spans`]) —
//! the evidence of a call's `rax` width ([`super::reads::Span`]). The
//! default is the unseen: a reader counts as taking the low dword alone
//! only where an operation is seen to take no more; a value nobody visibly
//! consumes, one live where SSA shows no consumer (the next call's
//! argument register, `rax` or an argument register at a tail), or one an
//! operation of unknown semantics takes is [`Span::Open`] — no proof of any
//! width. A value handed to the caller's own exit is taken by the caller's
//! own callers: apart from the own readers ([`Takes::handed`]), so a walk
//! up the callers decides it (`vect-db` `read_width`).

use super::exit_leaves::exit_lo;
use super::reads::Span;
use super::*;

/// The low dword: a reader taking no more of `rax` is no evidence of eight
/// bytes.
const DWORD: u16 = 4;

/// What the readers of a value take: the low `bytes` some reader is seen to
/// take (an operation's operand width, or what a value computed from it
/// hands on), whether some reader's take is not seen (`open`), and whether
/// bytes of it past the low dword reach the caller's own exit (`handed`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Take {
    bytes: u16,
    open: bool,
    handed: bool,
}

impl Take {
    fn raise(&mut self, to: Take) -> bool {
        let next = Take {
            bytes: self.bytes.max(to.bytes),
            open: self.open || to.open,
            handed: self.handed || to.handed,
        };
        let up = next != *self;
        *self = next;
        up
    }
}

/// Operations whose low `n` bytes depend on their inputs' low `n` bytes
/// alone: what their value's readers take, their inputs hand on (`lea ecx,
/// [rax+1]` is `SubPiece(IntAdd(rax, 1), 0):4`, four bytes of `rax`).
fn passes(code: OpCode) -> bool {
    matches!(
        code,
        OpCode::Copy
            | OpCode::IntAdd
            | OpCode::IntSub
            | OpCode::IntMult
            | OpCode::IntAnd
            | OpCode::IntOr
            | OpCode::IntXor
            | OpCode::IntNegate
            | OpCode::IntNot
            | OpCode::IntLeft
    )
}

/// [`Span`] of every value of `ssa`, by the take of its readers:
///
/// - a cut (`SubPiece(x, k):s`) takes of `x` the bytes `k..` its own
///   readers take of it, at most `k + s` — `test eax, eax`, `mov ecx, eax`,
///   `test ah, 1` the low dword; a slot rebuild (`Piece(SubPiece(rax, 1),
///   new)` of `mov al, ..`) hands each byte on at its place, so the readers
///   of the new `rax` decide what of the old one is taken;
/// - an operation of [`passes`], a copy and a φ hand on their readers' take;
/// - an operation absorbing its operand (`absorbs`: `or rax, -1`) or
///   ignoring it (`ignores_dest`: a scalar SSE destination lane) takes
///   nothing, a shift count one byte;
/// - an intrinsic takes what is not modelled here: open;
/// - every other operation takes its operand whole (`add rsi, rax` stored,
///   an address, `test rax, rax`), and so does the caller's own result
///   computed by an operation at its `Return` (`returned`: `add rax, 8;
///   ret`);
/// - a value nobody consumes, and one live where SSA shows no consumer
///   (`hidden`), is open;
/// - a value at the caller's own exit (`exits`, [`exit_lo`]) is handed on
///   ([`Takes::handed`]), and so is what it hands on — but not where a cut
///   of the low dword alone reaches it (`mov ax, cx; ret` hands on two
///   bytes of `rcx`: those are taken).
///
/// A take beyond the low dword is [`Span::Full`] (one such reader decides:
/// the caller's compiler knew `rax` written whole), an open one
/// [`Span::Open`], else [`Span::Low`] — by the own readers; the exit is
/// [`Takes::handed`].
pub(super) fn spans(
    ssa: &SsaFunc,
    phis: &ImageHashMap<ValueId, &[(BlockId, ValueId)]>,
    absorbs: impl Fn(&SsaOp) -> bool,
    ignores_dest: impl Fn(&SsaOp) -> bool,
    returned: &[ValueId],
    hidden: &[ValueId],
    exits: &[ValueId],
) -> Takes {
    let n = ssa.values.len();
    let size = |v: ValueId| ssa.values[v.index()].size;
    let shift =
        |code: OpCode| matches!(code, OpCode::IntLeft | OpCode::IntRight | OpCode::IntSRight);
    // Inputs whose take another value's readers decide (`relay`).
    let relays = |op: &SsaOp, i: usize| {
        op.output.is_some()
            && !absorbs(op)
            && (matches!(op.code, OpCode::SubPiece | OpCode::Piece) && i < 2
                || passes(op.code) && !(i == 1 && shift(op.code)))
    };
    let mut take = vec![Take::default(); n];
    let mut used = vec![false; n];
    for op in ssa.blocks.iter().flat_map(|b| &b.ops) {
        for (i, input) in op.inputs.iter().enumerate() {
            let Operand::Value(v) = *input else { continue };
            used[v.index()] = true;
            let t = &mut take[v.index()];
            if absorbs(op) || (i == 0 && ignores_dest(op)) || relays(op, i) {
                continue;
            }
            if i == 1 && shift(op.code) {
                t.raise(Take { bytes: 1, ..Take::default() });
            } else if matches!(op.code, OpCode::Intrinsic(_)) {
                t.raise(Take { open: true, ..Take::default() });
            } else {
                t.raise(Take { bytes: size(v), ..Take::default() });
            }
        }
    }
    for args in phis.values() {
        for &(_, a) in *args {
            used[a.index()] = true;
        }
    }
    // The caller's own exit consumes what reaches it ([`Takes::handed`]).
    for &v in exits {
        used[v.index()] = true;
    }
    for (t, &u) in take.iter_mut().zip(&used) {
        t.open |= !u;
    }
    for &v in hidden {
        take[v.index()].open = true;
    }
    for &v in exits {
        take[v.index()].handed = true;
    }
    for &v in returned {
        take[v.index()].raise(Take { bytes: size(v), ..Take::default() });
    }
    // What a relaying operation's or a φ's value is taken as, its inputs
    // are, until none changes — backwards, readers before what they read,
    // so a straight block settles in one pass.
    loop {
        let mut changed = false;
        for op in ssa.blocks.iter().rev().flat_map(|b| b.ops.iter().rev()) {
            let Some(out) = op.output else { continue };
            let t = take[out.index()];
            if t == Take::default() {
                continue;
            }
            let value = |i: usize| match op.inputs.get(i) {
                Some(Operand::Value(v)) if relays(op, i) => Some(*v),
                _ => None,
            };
            match op.code {
                OpCode::SubPiece => {
                    let (Some(x), Some(&Operand::Const { value: k, .. })) =
                        (value(0), op.inputs.get(1))
                    else {
                        continue;
                    };
                    let (k, s) = (u16::try_from(k).unwrap_or(u16::MAX), size(out));
                    let end = k.saturating_add(s);
                    // Bytes `k..k + taken` of `x`; an unseen reader of the
                    // cut, or the exit's, takes at most all of it.
                    let wide = end > DWORD;
                    let mut to = Take { bytes: 0, open: t.open && wide, handed: t.handed && wide };
                    if t.bytes > 0 {
                        to.bytes = k.saturating_add(t.bytes.min(s));
                    }
                    if (t.open || t.handed) && !wide {
                        to.bytes = to.bytes.max(end);
                    }
                    to.bytes = to.bytes.min(size(x));
                    changed |= take[x.index()].raise(to);
                }
                OpCode::Piece => {
                    // `Piece(hi, lo)`: `lo` the low bytes, `hi` above them.
                    let lo_size = match op.inputs.get(1) {
                        Some(Operand::Value(lo)) => size(*lo),
                        Some(Operand::Const { size, .. }) => *size,
                        None => continue,
                    };
                    if let Some(lo) = value(1) {
                        let to = Take { bytes: t.bytes.min(lo_size), ..t };
                        changed |= take[lo.index()].raise(to);
                    }
                    if let Some(hi) = value(0) {
                        let to = Take { bytes: t.bytes.saturating_sub(lo_size), ..t };
                        changed |= take[hi.index()].raise(to);
                    }
                }
                _ => {
                    for i in 0..op.inputs.len() {
                        if let Some(v) = value(i) {
                            let to = Take { bytes: t.bytes.min(size(v)), ..t };
                            changed |= take[v.index()].raise(to);
                        }
                    }
                }
            }
        }
        for (out, args) in phis {
            let t = take[out.index()];
            if t != Take::default() {
                for &(_, a) in *args {
                    changed |= take[a.index()].raise(t);
                }
            }
        }
        if !changed {
            break;
        }
    }
    let span = take
        .iter()
        .map(|t| {
            if t.bytes > DWORD {
                Span::Full
            } else if t.open {
                Span::Open
            } else {
                Span::Low
            }
        })
        .collect();
    Takes { span, handed: take.iter().map(|t| t.handed).collect() }
}

/// [`spans`]: per value, what its own readers take, and whether bytes of it
/// past the low dword reach the caller's own exit.
pub(super) struct Takes {
    pub(super) span: Vec<Span>,
    pub(super) handed: Vec<bool>,
}

/// x64: the values live where SSA shows no consumer of them — the integer
/// argument registers at every point leaving the function: a call (an SSA
/// call takes no register input), an indirect jump without successors, a
/// jump out of the function's blocks (a tail), the end of a block falling
/// out of them; and `rax` at those but a call — a tail's target may keep
/// it, handing it to the caller's own callers (not one proven to write it:
/// `SiteHints::clobbering_tails`). Their readers are not seen
/// ([`spans`]): Win64 leaves a 32-bit argument's upper half undefined, a
/// 64-bit one is read whole. The caller's own `rax` at its `Return`s is
/// not among them: [`exits`].
pub(super) fn hidden(ctx: &SiteCtx, ssa: &SsaFunc, abi: &Abi) -> Vec<ValueId> {
    let mut out: Vec<ValueId> = Vec::new();
    let starts: ImageHashSet<u64> = ssa.blocks.iter().map(|b| b.start).collect();
    let mut at = |block: BlockId, index: usize, tail: bool| {
        let rax = tail.then_some(abi.ret_int);
        for &r in abi.int_args.iter().chain(&rax) {
            out.extend(reaching_in(ctx, ssa, block, index, r));
        }
    };
    for b in &ssa.blocks {
        for (oi, op) in b.ops.iter().enumerate() {
            let leaves = match op.code {
                OpCode::Call | OpCode::CallInd => true,
                OpCode::BranchInd => b.succs.is_empty(),
                OpCode::Branch | OpCode::CBranch => matches!(
                    op.inputs.first(),
                    Some(Operand::Const { value, .. }) if !starts.contains(value)
                ),
                _ => false,
            };
            if leaves {
                let call = matches!(op.code, OpCode::Call | OpCode::CallInd);
                let clobbers = ctx.clobbering_tails.binary_search(&op.addr).is_ok();
                at(b.id, oi, !call && !clobbers);
            }
        }
        let jumps = b.ops.last().is_some_and(|op| {
            matches!(op.code, OpCode::Return | OpCode::Branch | OpCode::BranchInd)
        });
        if !jumps && !b.succs.is_empty() && !starts.contains(&b.end) {
            at(b.id, b.ops.len(), true);
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

/// x64: the caller's own `rax` at its `Return`s ([`exit_lo`]: behind φs and
/// the calls that keep it) — what the caller's own callers read
/// ([`Takes::handed`]).
pub(super) fn exits(ctx: &SiteCtx, ssa: &SsaFunc, abi: &Abi) -> Vec<ValueId> {
    let mut out: Vec<ValueId> = exit_lo(ctx, ssa, abi.ret_int).versions.iter().copied().collect();
    out.sort_unstable();
    out
}
