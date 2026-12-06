//! Calls and tails through an import slot (`call [__imp_X]`, `jmp
//! [__imp_X]`) and what the import's name declares.

use vect_decomp::signature::{ImportRegs, Signature};
use vect_ir::{OpCode, Operand, SsaFunc};

use crate::{Db, ImageInput};

/// `call [slot]` through a constant cell: `(call address, slot)` — the slot an
/// import's signature is keyed by ([`crate::import_sig`]).
pub(super) fn slot_calls_of(ssa: &SsaFunc) -> Vec<(u64, u64)> {
    let loads = vect_decomp::high::slot_loads(ssa);
    ssa.blocks
        .iter()
        .flat_map(|b| &b.ops)
        .filter(|op| op.code == OpCode::CallInd)
        .filter_map(|op| match op.inputs.first() {
            Some(Operand::Value(v)) => loads.get(v).map(|&slot| (op.addr, slot)),
            _ => None,
        })
        .collect()
}

/// `jmp [slot]` out of the function (a block without successors: an import
/// tail call): `(jump address, slot)` — for the C printer
/// (`CallTarget::Tail`) and, at an exit, for the return
/// ([`super::signature_query::declared_leaves`]).
pub(super) fn slot_tails_of(ssa: &SsaFunc) -> Vec<(u64, u64)> {
    let loads = vect_decomp::high::slot_loads(ssa);
    ssa.blocks
        .iter()
        .filter(|b| b.succs.is_empty())
        .flat_map(|b| &b.ops)
        .filter(|op| op.code == OpCode::BranchInd)
        .filter_map(|op| match op.inputs.first() {
            Some(Operand::Value(v)) => loads.get(v).map(|&slot| (op.addr, slot)),
            _ => None,
        })
        .collect()
}

/// Those direct calls and jumps at the addresses `of` that go to an import's
/// `jmp [slot]`: `(address, slot)`.
pub(super) fn thunk_transfers_of(
    db: &dyn Db,
    img: ImageInput,
    ssa: &SsaFunc,
    of: &dyn Fn(u64) -> bool,
) -> Vec<(u64, u64)> {
    ssa.blocks
        .iter()
        .flat_map(|b| &b.ops)
        .filter(|op| matches!(op.code, OpCode::Call | OpCode::Branch) && of(op.addr))
        .filter_map(|op| match op.inputs.first() {
            Some(&Operand::Const { value, .. }) => {
                Some((op.addr, crate::guard_query::jump_slot(db, img, value, &|_| true)?))
            }
            _ => None,
        })
        .collect()
}

/// x86: the calls of `ssa` through an import slot, each with the registers
/// the import may take ([`import_regs`]): [`vect_decomp::ReturnHints::imports`].
/// A slot no IAT name is known for is no import here — a call through it
/// may hand back anything. Ascending.
pub(super) fn import_calls(db: &dyn Db, img: ImageInput, ssa: &SsaFunc) -> Vec<(u64, ImportRegs)> {
    if img.parsed(db).bits() != 32 {
        return Vec::new();
    }
    let mut out: Vec<(u64, ImportRegs)> = slot_calls_of(ssa)
        .into_iter()
        .filter_map(|(at, slot)| {
            let token = crate::iat_query::iat_name(db, img, slot).ok()?.token;
            let name = token.rsplit_once('!').map_or(token.as_str(), |(_, n)| n);
            Some((at, import_regs(name)))
        })
        .collect();
    out.sort_unstable_by_key(|&(at, _)| at);
    out.dedup_by_key(|&mut (at, _)| at);
    out
}

/// x86: the registers an import named `name` may take
/// (`vect_decomp::signature::edx_calls`). By its declaration
/// ([`crate::import_sig::import_signature`]: the MSVC-decorated `?..` name,
/// the C runtime's table): `ecx` when a parameter sits there (`this` of a
/// `__thiscall`, a `__fastcall` argument), `edx` unless it returns
/// `edx:eax` with no parameter there. Without one — an undecorated name, an
/// ordinal, a `@name@N` `__fastcall` — both: the convention is not known,
/// and an import not touching `edx` hands the caller's back.
fn import_regs(name: &str) -> ImportRegs {
    super::outside_calls::declared_regs(crate::import_sig::import_signature(name, 32).as_ref())
}

/// The signature of the import a slot names, from its declaration.
pub(super) fn import_slot_signature(db: &dyn Db, img: ImageInput, slot: u64) -> Option<Signature> {
    import_slot_declaration(db, img, slot).flatten()
}

/// Recognize the import by IAT or accepted dump evidence, independently
/// of whether a prototype is available.
pub(super) fn import_slot_declaration(
    db: &dyn Db,
    img: ImageInput,
    slot: u64,
) -> Option<Option<Signature>> {
    let token = crate::iat_query::iat_name(db, img, slot).ok()?.token;
    let name = token.rsplit_once('!').map_or(token.as_str(), |(_, n)| n);
    Some(crate::import_sig::import_signature(name, img.parsed(db).bits()))
}
