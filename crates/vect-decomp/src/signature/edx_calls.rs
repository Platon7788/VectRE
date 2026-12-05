//! x86: what the calls of a function may do to its values beyond their
//! results ([`super::edx_vn`], review 0631c4c0 #3/#4).
//!
//! # A callee writes the frame without an escaped address
//!
//! A callee owns the stack below the SP it is called with — its return
//! address, its locals — and its own stack parameters, which lie in the
//! caller's frame: the argument window of the call
//! (`frame_dead::arguments_window`: what the callee or the caller removes
//! after it, or the arguments the frame places). Both are the caller's
//! frame slots, and the callee writes them without any address of the
//! caller's escaping: `mov [esp+4], eax` in the callee is its parameter,
//! a `push` in it is below the caller's SP. So a slot at or below the call's
//! SP plus its argument window ([`CallWindows::clobbers`]) is the callee's
//! to write — once a path from the call reaches the load past none of the
//! slot's own stores. A call whose SP the frame does not know, or a load in
//! the realigned coordinates (`and esp, -8`, not comparable with the call's
//! SP), may write any slot.
//!
//! # What an opaque call hands back
//!
//! The analysis knows a callee's results only by its signature; without
//! one, what it returns is anything it receives:
//!
//! - a found callee, a direct call to code not found as a function, an
//!   indirect call (`call [vtbl+8]`, `call eax`, a pointer in a global: the
//!   target may be any function of the image, an identity among them) —
//!   [`CallKind::Found`]: any result may be the caller's (it may read any
//!   register, the arguments, memory a pointer reaches, a global);
//! - a call through an import slot ([`CallKind::Import`]): the import is
//!   compiled apart, against its declaration, under the MSVC x86
//!   conventions. Its inputs are its stack arguments (the call's window) —
//!   through a pointer among them, the memory it reaches — and the
//!   registers it may take ([`ImportRegs`]):
//!   - `edx`, always but for an import declared to return `edx:eax` with
//!     no parameter there. The
//!     high half of a 32-bit or `void` import's return is whatever it left
//!     there, and an import that never touches `edx` (`GetLastError`,
//!     `GetCurrentThreadId`: `mov eax, fs:[18h]; mov eax, [eax+24h]; ret`)
//!     leaves the caller's: as a statement about values, "an import's
//!     `edx` is its own" is false (review 850a2460 #3). Only a declared
//!     `__int64` return (`_time64`) writes it — its own high half, whatever
//!     it is handed;
//!   - `ecx`, when the import's declaration (the MSVC-decorated `?..` name,
//!     the C runtime's table: `import_signature`) places a parameter there
//!     — `this` of a `__thiscall`, a `__fastcall` argument — and whenever
//!     no declaration is known: an undecorated name outside the table, an
//!     ordinal, a `@name@N` `__fastcall` (ntoskrnl exports the `__fastcall`
//!     `InterlockedExchange` undecorated).
//!
//!   Its results may be the caller's only when one of those inputs may be
//!   ([`super::edx_vn`]'s taint): a register at the call — its entry value
//!   when the function never names it —, a stored argument, a store
//!   through a pointer or to an escaped frame slot so tainted. The premise
//!   left, written down: process state the caller set before the call by
//!   other means (a global, the thread's last-error value) is no input. It
//!   is an assumption, not a proof: we know of no import handing such
//!   state back in `edx`, and the caller's compiler sees through no import
//!   to rely on one doing so.
//!   The dynamic oracle stubs imports with constants: it sees none of this,
//!   the static one does by its own reading of the import's name.

use super::*;

/// What a call's results may be ([`super::edx_vn`] module doc).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CallKind {
    /// May hand back anything the caller supplies.
    Found,
    /// A call through an import slot, with the registers it may take.
    Import(ImportRegs),
}

/// A call as [`CallWindows`] sees it: its operation (index into the
/// function's operations in block order), the SP at it (before the return
/// address, entry coordinates; `None`: not known) and its argument window.
#[derive(Clone, Copy)]
pub(super) struct CallAt {
    pub(super) op: usize,
    pub(super) sp: Option<i64>,
    pub(super) window: i64,
}

/// A walk of [`CallWindows::clobbers`] past this many blocks answers
/// "may".
const BLOCKS_MAX: usize = 4096;
/// Calls [`CallWindows::clobbers`] weighs one by one; more — any may.
const CALLS_MAX: usize = 256;

/// The calls of a function and the order its operations may run in.
pub(super) struct CallWindows {
    pub(super) calls: Vec<CallAt>,
    /// Per operation: (block, index in it).
    pos: Vec<(usize, usize)>,
    succs: Vec<Vec<usize>>,
}

impl CallWindows {
    /// The calls of `ssa` with their windows by `frame`.
    pub(super) fn new(ssa: &SsaFunc, frame: &Frame, abi: &Abi) -> CallWindows {
        let mut pos = Vec::new();
        let mut calls = Vec::new();
        for (bi, b) in ssa.blocks.iter().enumerate() {
            for (oi, op) in b.ops.iter().enumerate() {
                if matches!(op.code, OpCode::Call | OpCode::CallInd) {
                    let site = frame.calls.iter().find(|c| c.at == op.addr);
                    calls.push(CallAt {
                        op: pos.len(),
                        sp: site.and_then(|c| c.sp),
                        window: site.map_or(0, |c| crate::frame_dead::arguments_window(c, abi)),
                    });
                }
                pos.push((bi, oi));
            }
        }
        let succs =
            ssa.blocks.iter().map(|b| b.succs.iter().map(|s| s.index()).collect()).collect();
        CallWindows { calls, pos, succs }
    }

    /// Whether a path from operation `from` reaches operation `to` passing
    /// none of the operations `stops` (strictly between them). A walk past
    /// [`BLOCKS_MAX`] blocks answers "may".
    fn reaches_avoiding(&self, from: usize, to: usize, stops: &[usize]) -> bool {
        let (fb, fi) = self.pos[from];
        let (tb, ti) = self.pos[to];
        let stop_in = |b: usize, lo: usize, hi: usize| {
            stops.iter().any(|&s| {
                let (sb, si) = self.pos[s];
                sb == b && lo <= si && si < hi
            })
        };
        if fb == tb && fi < ti {
            return !stop_in(fb, fi + 1, ti);
        }
        if stop_in(fb, fi + 1, usize::MAX) {
            return false;
        }
        let mut seen = vec![false; self.succs.len()];
        let mut work: Vec<usize> = self.succs[fb].clone();
        let mut walked = 0;
        while let Some(b) = work.pop() {
            if std::mem::replace(&mut seen[b], true) {
                continue;
            }
            walked += 1;
            if walked > BLOCKS_MAX {
                return true;
            }
            if b == tb && !stop_in(b, 0, ti) {
                return true;
            }
            if !stop_in(b, 0, usize::MAX) {
                work.extend(self.succs[b].iter().copied());
            }
        }
        false
    }

    /// Whether a call may write the slot at `k` (`aligned`: in the
    /// realigned coordinates) that a load (operation `load`) reads, on a
    /// path from the call to the load that none of the slot's own stores
    /// (operations `stores`) overwrites (module doc).
    pub(super) fn clobbers(&self, load: usize, k: i64, aligned: bool, stores: &[usize]) -> bool {
        if self.calls.len() > CALLS_MAX {
            return true;
        }
        self.calls.iter().any(|c| {
            let inside = aligned || c.sp.is_none_or(|sp| k < sp + c.window);
            inside && self.reaches_avoiding(c.op, load, stores)
        })
    }

    /// The call at operation `op`.
    pub(super) fn at(&self, op: usize) -> Option<&CallAt> {
        self.calls.binary_search_by_key(&op, |c| c.op).ok().map(|i| &self.calls[i])
    }

    /// The block and index of operation `op`.
    pub(super) fn pos(&self, op: usize) -> (usize, usize) {
        self.pos[op]
    }
}
