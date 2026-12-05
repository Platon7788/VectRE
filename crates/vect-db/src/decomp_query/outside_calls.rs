//! Direct calls and tail jumps into a neighbour module and what the export's
//! name declares (N3): the same evidence for the caller's signature, its
//! High and its C as an import's declaration through its slot.

use vect_decomp::frame::Frame;
use vect_decomp::signature::{ImportRegs, Signature};
use vect_ir::SsaFunc;

use super::signature_query::direct_calls_of;
use crate::queries::Function;
use crate::{Db, ImageInput};

/// A call or tail of `f` into a neighbour's export.
pub(super) struct OutsideCall {
    /// The call or jump.
    pub at: u64,
    pub target: u64,
    /// `Module!Name`.
    pub token: String,
    /// What the name declares; `None` — nothing, or the site contradicts it
    /// ([`crate::queries::neighbour_conflicts`]).
    pub signature: Option<Signature>,
    /// A variadic declaration's fixed stack words ([`crate::Outside::at_least`]).
    pub at_least: Option<usize>,
    pub tail: bool,
}

/// The direct calls of `ssa` and its tails (by `frame`) into a neighbour's
/// export, by address. A site whose stack balance contradicts the declared
/// purge keeps the name and loses the declaration.
pub(super) fn outside_calls(
    db: &dyn Db,
    img: ImageInput,
    f: Function<'_>,
    ssa: &SsaFunc,
    frame: &Frame,
) -> Vec<OutsideCall> {
    if img.parsed(db).neighbours().is_empty() {
        return Vec::new();
    }
    let conflicts = crate::queries::neighbour_conflicts(db, img, f);
    let calls = direct_calls_of(ssa).map(|(at, t)| (at, t, false));
    let tails = vect_decomp::tail_targets(ssa, frame).into_iter().map(|(at, t)| (at, t, true));
    let mut out: Vec<OutsideCall> = calls
        .chain(tails)
        .filter_map(|(at, target, tail)| {
            let o = crate::outside(db, img, target)?;
            o.name()?;
            let signature = o.signature.clone().filter(|_| conflicts.binary_search(&at).is_err());
            let at_least = o.at_least;
            Some(OutsideCall { at, target, token: o.token(), signature, at_least, tail })
        })
        .collect();
    out.sort_by_key(|c| c.at);
    out.dedup_by_key(|c| c.at);
    out
}

/// x86: the registers a callee declared by `sig` may take
/// ([`ImportRegs`]): `ecx` when a parameter sits there, `edx` unless it
/// returns `edx:eax` with no parameter there. Without a declaration, both.
pub(super) fn declared_regs(sig: Option<&Signature>) -> ImportRegs {
    use vect_decomp::abi;
    use vect_decomp::signature::{ParamLoc, ValueKind};
    let Some(sig) = sig else { return ImportRegs::ANY };
    let takes = |r: vect_ir::Varnode| sig.params.iter().any(|p| p.loc == ParamLoc::Reg(r));
    let wide = sig.ret.is_some_and(|r| r.kind == ValueKind::Int && r.size == 8);
    ImportRegs { ecx: takes(abi::RCX), edx: !wide || takes(abi::RDX) }
}

/// x86 [`super::import_slots::import_calls`] with the calls into a
/// neighbour module, each with the registers its declaration may take.
/// Ascending; unchanged off x86 (`bits`).
pub(super) fn with_outside_regs(
    mut imports: Vec<(u64, ImportRegs)>,
    outside: &[OutsideCall],
    bits: u32,
) -> Vec<(u64, ImportRegs)> {
    if bits != 32 {
        return imports;
    }
    imports.extend(
        outside.iter().filter(|c| !c.tail).map(|c| (c.at, declared_regs(c.signature.as_ref()))),
    );
    imports.sort_unstable_by_key(|&(at, _)| at);
    imports.dedup_by_key(|&mut (at, _)| at);
    imports
}

/// A function whose whole body is `jmp X` to a neighbour's export: its
/// signature is what X's name declares (as an import thunk's is the
/// import's, [`super::signature_query::thunk_signature`]).
pub(super) fn outside_thunk(db: &dyn Db, img: ImageInput, ssa: &SsaFunc) -> Option<Signature> {
    use vect_ir::{OpCode, Operand};
    let [b] = ssa.blocks.as_slice() else { return None };
    let [jump] = b.ops.as_slice() else { return None };
    if !b.succs.is_empty() || !b.phis.is_empty() || jump.code != OpCode::Branch {
        return None;
    }
    let Some(&Operand::Const { value, .. }) = jump.inputs.first() else { return None };
    crate::outside(db, img, value)?.signature
}

/// The calls in `high` of a variadic neighbour that pass less than its name
/// declares before its `...`: an argument in a register (an x86 variadic
/// function takes all on the stack) or fewer stack words than the fixed
/// ones. `(call, words passed, words declared)`.
pub(super) fn short_variadic_calls<'a>(
    high: &vect_decomp::high::HighFunc,
    outside: &'a [OutsideCall],
) -> Vec<(&'a OutsideCall, usize, usize)> {
    use vect_decomp::high::Stmt;
    let mut out = Vec::new();
    for c in outside.iter().filter(|c| !c.tail) {
        let Some(n) = c.at_least else { continue };
        let args = high.blocks.iter().flat_map(|b| &b.stmts).find_map(|s| match s {
            Stmt::Call { addr, args, .. } if *addr == c.at => Some(args.len()),
            _ => None,
        });
        let Some(args) = args else { continue };
        let regs = high
            .call_types
            .iter()
            .find(|t| t.addr == c.at)
            .map_or(0, |t| usize::from(t.passing.ecx_edx) + usize::from(t.passing.eax));
        let words = args.saturating_sub(regs);
        if regs > 0 || words < n {
            out.push((c, words, n));
        }
    }
    out
}
