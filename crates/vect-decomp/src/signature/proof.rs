//! What a `Confirmed` return rests on ([`RetFact`]): the facts of other
//! functions, of the callers and of the function's own exits that
//! `exit_paths::infer_return` counted as proof of the width or the kind,
//! each with whether it is proven itself. The rule ([`ret_proof_violations`]):
//! a return is `Confirmed` only where every fact it rests on is proven — a
//! callee's or a tail target's fact only where that return is `Confirmed`
//! itself; a `Hypothesis`, the fixpoint's bottom, an unknown target or a
//! missing consumer proves nothing.

use super::{Confidence, Return, Signature, ValueKind};

/// What a fact was counted as ([`RetFact`]).
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
pub enum ProofRole {
    /// A callee's or tail target's integer width counted as a sure width of
    /// a leaf (`return g(..)`).
    Width,
    /// A callee's or tail target's own byte evidence counted as a byte
    /// ([`Signature::ret_byte_fit`]).
    ByteFit,
    /// x86: an exit's `edx` counted as one no caller keeps across the call —
    /// an own write (not a restore from its save slot), a found callee or
    /// tail target returning `edx:eax`, a target the compiler cannot know
    /// keeps it (an indirect tail or call, an import). One proven such exit
    /// is what lets a caller's reader of `edx` read the high half.
    EdxNotOwn,
    /// x64: a reading caller site taken as evidence of the width it reads:
    /// proven where an operation is known to take the low dword alone or
    /// all of `rax`; a value nobody visibly consumes (a copy into the next
    /// call's argument register) is no evidence.
    ReaderWidth,
    /// x64: a reader known to take all of `rax` (`add rsi, rax`, an
    /// address, the caller's own 64-bit result): eight bytes.
    ReaderFull,
    /// A whole-body `jmp g`: the signature is the target's.
    Thunk,
    /// An import's declaration (a `jmp [__imp_X]` thunk): proven.
    Declared,
}

/// One fact a `Confirmed` return rests on ([`Signature::ret_proof`]).
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
pub struct RetFact {
    /// The call or jump address (a callee's or tail target's fact, also
    /// [`callee`](Self::callee)), the caller's call address (a reader), the
    /// address of the operation writing `edx` (an own write), or `0` for
    /// what the readers behind forwarding callers take
    /// ([`super::ReturnHints::read_width`]).
    pub at: u64,
    pub role: ProofRole,
    /// The fact is a found callee's or tail target's return at `at`.
    pub callee: bool,
    /// The fact is proven: a callee's or target's return `Confirmed`, an own
    /// write that is no restore, a reader's width seen by an operation.
    pub proven: bool,
}

impl RetFact {
    /// A found callee's or tail target's return `r` at `at`, counted as
    /// `role`: proven only where `Confirmed`.
    pub fn callee(at: u64, role: ProofRole, r: Option<Return>) -> RetFact {
        let proven = r.is_some_and(|r| r.confidence == Confidence::Confirmed);
        RetFact { at, role, callee: true, proven }
    }

    /// A fact of the function itself or of its callers.
    pub fn own(at: u64, role: ProofRole, proven: bool) -> RetFact {
        RetFact { at, role, callee: false, proven }
    }
}

/// Where a `Confirmed` return of `sig` (of a `bits`-bit image) rests on a
/// fact not proven, by the rule of the module: every [`ProofRole::Width`] and
/// [`ProofRole::ByteFit`] fact proven; x86 `edx:eax` confirmed only with an
/// exit proven to leave no `edx` of the caller's ([`ProofRole::EdxNotOwn`]);
/// x64 an integer width confirmed only by a reader proven to take all of
/// `rax`, or by readers each proven to read a width, the result no wider
/// than the dword they take; a thunk's return only as its target's
/// confirmed one ([`ProofRole::Thunk`]) or by its import's declaration.
/// Empty when the return is no `Confirmed` one.
pub fn ret_proof_violations(sig: &Signature, bits: u8) -> Vec<String> {
    let mut out = Vec::new();
    let Some(ret) = sig.ret.filter(|r| r.confidence == Confidence::Confirmed) else {
        return out;
    };
    let facts = &sig.ret_proof;
    for f in facts {
        let each = matches!(
            f.role,
            ProofRole::Width | ProofRole::ByteFit | ProofRole::Thunk | ProofRole::Declared
        );
        if each && !f.proven {
            out.push(format!("{:?} at {:#x} is not proven", f.role, f.at));
        }
    }
    // A thunk's return is its target's or its import's declaration.
    if facts.iter().any(|f| matches!(f.role, ProofRole::Thunk | ProofRole::Declared)) {
        return out;
    }
    let int = ret.kind == ValueKind::Int;
    let has = |role: ProofRole| facts.iter().any(|f| f.role == role && f.proven);
    if bits == 32 && int && ret.size > 4 && !has(ProofRole::EdxNotOwn) {
        out.push("edx:eax confirmed with no exit proven to leave no edx of the caller's".into());
    }
    if bits == 64 && int && !has(ProofRole::ReaderFull) {
        let readers: Vec<&RetFact> =
            facts.iter().filter(|f| f.role == ProofRole::ReaderWidth).collect();
        if readers.is_empty() {
            out.push("x64 width confirmed with no reader seen".into());
        } else if let Some(f) = readers.iter().find(|f| !f.proven) {
            out.push(format!("x64 width confirmed by a reader at {:#x} seen to read none", f.at));
        } else if ret.size > 4 {
            out.push("x64 eight bytes confirmed by dword readers alone".into());
        }
    }
    out
}
