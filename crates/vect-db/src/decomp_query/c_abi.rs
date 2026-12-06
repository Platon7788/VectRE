//! Native transfer facts which the C printer cannot reconstruct from expressions.
use std::collections::BTreeMap;

use vect_analysis::CodeSource;
use vect_decomp::c_print::{CAbiEvidence, Pe32DoubleThunk, Symbol};
use vect_decomp::{Confidence, Convention, ParamLoc, Signature, ValueKind};
use vect_ir::{OpCode, SsaFunc};
use vect_types::{CallConv, ThisArg, Type, TypeStore};

use crate::queries::{Function, cfg};
use crate::{Db, ImageInput, PageSource};

pub(super) fn evidence<'db>(
    db: &'db dyn Db,
    img: ImageInput,
    f: Function<'db>,
    ssa: &SsaFunc,
    own: &Signature,
    types: &TypeStore,
) -> CAbiEvidence<'db> {
    let image = img.parsed(db);
    if image.bits() != 32 || image.pe().is_none() || image.is_snapshot() || image.is_dump() {
        return CAbiEvidence::default();
    }
    let pages = PageSource::new(db, img);
    CAbiEvidence {
        thunk: pe32_double_thunk(db, img, f, &pages, own, types),
        raw_double_calls: raw_double_calls(db, img, &pages, ssa),
    }
}

fn pe32_double_thunk<'db>(
    db: &'db dyn Db,
    img: ImageInput,
    f: Function<'db>,
    pages: &PageSource<'db>,
    own: &Signature,
    types: &TypeStore,
) -> Option<Pe32DoubleThunk<'db>> {
    let entry = f.entry(db);
    let slot = absolute_mem(pages, entry, 0x25)?;
    let (target, sig) = declared_double_import(db, img, slot)?;
    let arity = sig.params.len();
    let cfg = cfg(db, img, f);
    let mut blocks = cfg.blocks();
    let (_, block) = blocks.next()?;
    if blocks.next().is_some()
        || block.start != entry
        || block.end != entry.checked_add(6)?
        || !block.succs.is_empty()
    {
        return None;
    }
    let signature_agrees = cdecl_doubles(own)
        && own.params == sig.params
        && own.ret == sig.ret
        && matching_pdb(types, arity);
    Some(Pe32DoubleThunk { slot, target, arity, signature_agrees })
}

fn raw_double_calls(
    db: &dyn Db,
    img: ImageInput,
    pages: &PageSource<'_>,
    ssa: &SsaFunc,
) -> BTreeMap<u64, (Symbol, usize)> {
    let image = img.parsed(db);
    if !image.imports_slice().iter().any(|entry| math_dll(&entry.dll)) {
        return BTreeMap::new();
    }
    ssa.blocks
        .iter()
        .flat_map(|b| &b.ops)
        .filter_map(|op| {
            let (symbol, slot) = match op.code {
                OpCode::CallInd => {
                    let slot = absolute_mem(pages, op.addr, 0x15)?;
                    (Symbol::Import(slot), slot)
                }
                OpCode::Call => {
                    let bytes = CodeSource::bytes_at(pages, op.addr, 5)?;
                    let [0xe8, a, b, c, d] = *bytes else { return None };
                    let target = op
                        .addr
                        .checked_add(5)?
                        .checked_add_signed(i64::from(i32::from_le_bytes([a, b, c, d])))?;
                    if !image.is_executable(target) {
                        return None;
                    }
                    (Symbol::Function(target), absolute_mem(pages, target, 0x25)?)
                }
                _ => return None,
            };
            let (_, sig) = declared_double_import(db, img, slot)?;
            Some((op.addr, (symbol, sig.params.len())))
        })
        .collect()
}

fn absolute_mem(pages: &PageSource<'_>, addr: u64, operand: u8) -> Option<u64> {
    let bytes = CodeSource::bytes_at(pages, addr, 6)?;
    let [0xff, op, a, b, c, d] = *bytes else { return None };
    (op == operand).then_some(u64::from(u32::from_le_bytes([a, b, c, d])))
}

fn math_dll(dll: &str) -> bool {
    dll.eq_ignore_ascii_case("api-ms-win-crt-math-l1-1-0.dll")
}

fn declared_double_import(db: &dyn Db, img: ImageInput, slot: u64) -> Option<(&str, Signature)> {
    let entries = img.parsed(db).imports_slice();
    let i = entries.partition_point(|entry| entry.iat_addr < slot);
    let import = entries.get(i)?;
    if import.iat_addr != slot
        || entries.get(i + 1).is_some_and(|next| next.iat_addr == slot)
        || import.delay
        || import.ordinal.is_some()
        || !math_dll(&import.dll)
    {
        return None;
    }
    let name = import.name.as_deref()?;
    let sig = crate::import_sig::import_signature(name, 32)?;
    cdecl_doubles(&sig).then_some((name, sig))
}

fn cdecl_doubles(sig: &Signature) -> bool {
    sig.convention == Convention::Cdecl
        && sig.convention_confidence == Confidence::Confirmed
        && sig.purge == 0
        && !sig.noreturn
        && matches!(sig.params.len(), 1 | 2)
        && sig.ret.is_some_and(|r| {
            r.kind == ValueKind::Float && r.size == 8 && r.confidence == Confidence::Confirmed
        })
        && sig.params.iter().enumerate().all(|(i, p)| {
            p.index == i
                && p.loc == (ParamLoc::Stack { offset: 4 + 8 * i as i64 })
                && p.kind == ValueKind::Float
                && p.size == 8
                && p.confidence == Confidence::Confirmed
        })
}

fn matching_pdb(types: &TypeStore, arity: usize) -> bool {
    types.function().is_none_or(|p| {
        p.convention == CallConv::NearC
            && !p.variadic
            && !p.cxx_return_udt
            && p.this == ThisArg::None
            && p.params.len() == arity
            && p.params
                .iter()
                .chain(p.ret.iter())
                .all(|&id| matches!(types.get(id), Type::Float { size: 8 }))
            && p.ret.is_some()
    })
}
