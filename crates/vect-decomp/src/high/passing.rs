//! How a function takes its arguments and who frees them — what the calling
//! convention in the printed C has to say.
use vect_ir::{ImageHashMap, OpCode, Operand, Space, SsaFunc, Varnode};

use super::args::ArgPlace;
use crate::abi::Abi;
use crate::frame::{CallSite, Frame, Rel};
use crate::signature::{Confidence, ParamLoc, Signature, SiteCtx, reaching_in, value_read};

/// Arguments come in this order: `ecx`, `edx`, the stack, `eax`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Passing {
    /// How many lead in `ecx` and `edx` (x86).
    pub ecx_edx: u8,
    /// The last one is in `eax` (`rax`), which no convention names.
    pub eax: bool,
    /// Vector registers (x86 `__vectorcall`).
    pub vector: bool,
    /// Bytes of arguments the callee frees (x86 `ret N`).
    pub purge: u32,
    /// x86: nothing shows whether the callee frees its stack arguments.
    pub guessed: bool,
}

impl Passing {
    /// The function's own.
    pub fn of(abi: &Abi, sig: &Signature) -> Passing {
        let regs = sig.params.iter().map(|p| match p.loc {
            ParamLoc::Reg(r) => Some(r),
            ParamLoc::Stack { .. } => None,
        });
        Passing { purge: sig.purge, ..Passing::placed(abi, regs) }
    }

    /// Of a call that puts its arguments in `places`.
    pub(super) fn at_call(
        abi: &Abi,
        sig: Option<&Signature>,
        site: Option<&CallSite>,
        places: &[ArgPlace],
        freed: impl FnOnce(i64) -> bool,
    ) -> Passing {
        let regs = places.iter().map(|p| match p {
            ArgPlace::Reg(r) | ArgPlace::Unknown(Some(r)) => Some(*r),
            ArgPlace::Frame { .. } | ArgPlace::Unknown(None) => None,
        });
        let on_stack = abi.bits == 32 && regs.clone().any(|r| r.is_none());
        let purge = sig.map_or(0, |s| s.purge).max(site.map_or(0, |c| c.purge));
        let known = || {
            let ends = places.iter().filter_map(|p| match p {
                ArgPlace::Frame { offset, size } => offset.checked_add(i64::from(*size)),
                ArgPlace::Reg(_) | ArgPlace::Unknown(_) => None,
            });
            sig.is_some_and(|s| s.convention_confidence != Confidence::Unknown)
                || ends.max().is_some_and(freed)
        };
        let guessed = on_stack && purge == 0 && !known();
        Passing { purge, guessed, ..Passing::placed(abi, regs) }
    }

    fn placed(abi: &Abi, regs: impl Iterator<Item = Option<Varnode>>) -> Passing {
        let mut out = Passing::default();
        for r in regs.flatten().filter(|r| r.space == Space::Register) {
            out.eax |= r.offset == abi.ret_int.offset;
            if abi.bits == 32 {
                out.vector |= r.offset >= 256;
                out.ecx_edx += u8::from(abi.fastcall_args.iter().any(|a| a.offset == r.offset));
            }
        }
        out
    }
}

/// x86: the caller frees the stack up to `end` right after the call at `at` or
/// a later one of its block: one `add esp, N` for several calls.
pub(super) fn freed_by_caller(
    ssa: &SsaFunc,
    frame: &Frame,
    sites: &SiteCtx,
    at: u64,
    end: i64,
) -> bool {
    let Some((bi, oi)) = sites.call_op(at) else { return false };
    let calls = ssa.blocks[bi].ops[oi..].iter().filter(|o| is_call(o.code));
    let mut sites = calls.filter_map(|o| sites.frame_call(frame, o.addr));
    sites.any(|c| {
        let freed = c.sp.and_then(|sp| sp.checked_add(i64::from(c.cleanup_args)));
        c.cleanup_args > 0 && freed.is_some_and(|to| to >= end)
    })
}

fn is_call(code: OpCode) -> bool {
    matches!(code, OpCode::Call | OpCode::CallInd)
}

/// x86: the call at op `oi` of block `bi` pushes an argument of its own and
/// the caller frees it right after: `cdecl`, which takes nothing in registers.
pub(super) fn caller_frees(
    ssa: &SsaFunc,
    frame: &Frame,
    sites: &SiteCtx,
    (bi, oi): (usize, usize),
) -> bool {
    let ops = &ssa.blocks[bi].ops[..oi];
    let at = ssa.blocks[bi].ops[oi].addr;
    let call = sites.frame_call(frame, at).filter(|c| c.purge == 0 && c.cleanup_args > 0);
    let Some(sp) = call.and_then(|c| c.sp) else { return false };
    let mut own = ops.iter().rev().take_while(|o| !is_call(o.code));
    own.any(|o| match (o.code, o.inputs.first()) {
        (OpCode::Store, Some(Operand::Value(to))) => {
            frame.rel.get(to.index()) == Some(&Rel::Known(sp))
        }
        _ => false,
    })
}

/// Register `r` holds at the call a value the caller itself reads (`mov ecx,
/// x; push ecx; call [f]`), and not the object the call's target comes from.
pub(super) fn own_value(
    ssa: &SsaFunc,
    abi: &Abi,
    sites: &SiteCtx,
    (bi, oi): (usize, usize),
    r: Varnode,
) -> bool {
    let held = reaching_in(sites, ssa, ssa.blocks[bi].id, oi, r);
    let ops = &ssa.blocks[bi].ops;
    let mut from = ops[oi].inputs.first();
    for _ in 0..16 {
        let Some(&Operand::Value(v)) = from else { break };
        if held.contains(&v) {
            return false;
        }
        let def = ops[..oi].iter().find(|o| o.output == Some(v));
        from = def.and_then(|o| o.inputs.iter().find(|i| matches!(i, Operand::Value(_))));
    }
    held.iter().all(|&v| value_read(sites, ssa, abi.ret_int, v))
}

/// [`SiteCtx::takes`].
pub(super) fn stack_bytes(
    ssa: &SsaFunc,
    abi: &Abi,
    callees: &[(u64, Signature)],
) -> ImageHashMap<u64, i64> {
    if abi.bits != 32 {
        return ImageHashMap::default();
    }
    let known = callees.iter().filter(|(_, sig)| sig.confidence != Confidence::Unknown);
    let takes = |sig: &Signature| {
        // A parameter only its callers suggest may be the very argument
        // pushed early for a later call.
        let read = &sig.params[..sig.confirmed_count()];
        let ends = read.iter().filter_map(|p| match p.loc {
            ParamLoc::Stack { offset } => Some(offset + i64::from(p.size.max(abi.ptr))),
            ParamLoc::Reg(_) => None,
        });
        ends.max().map_or(0, |end| end - i64::from(abi.ptr))
    };
    let by_entry: ImageHashMap<u64, i64> = known.map(|(at, sig)| (*at, takes(sig))).collect();
    let calls = ssa.blocks.iter().flat_map(|b| &b.ops).filter(|o| o.code == OpCode::Call);
    let bytes = calls.filter_map(|o| match o.inputs.first()? {
        Operand::Const { value, .. } => Some((o.addr, *by_entry.get(value)?)),
        Operand::Value(_) => None,
    });
    bytes.collect()
}

/// Whether the call at `at` leaves the outgoing stack slot at `offset` alone:
/// the slot lies above what the callee takes — a later call's argument,
/// pushed early (`f(a, g())`).
pub(super) fn above_arguments(
    frame: &Frame,
    abi: &Abi,
    sites: &SiteCtx,
    at: u64,
    offset: i64,
) -> bool {
    // A variadic callee's fixed prefix (or a finite inferred body-read
    // window) is not an upper bound on the words that this call can read.
    if sites.variadic_words.contains_key(&at) {
        return false;
    }
    let sp = || sites.frame_call(frame, at)?.sp;
    let taken = || sites.takes.get(&at).zip(sp());
    crate::frame_dead::above_arguments(frame, abi, at, offset)
        || taken().is_some_and(|(&bytes, sp)| offset >= sp + bytes)
}
