//! Helpers of the `va_start` tests (`c_escape_va_test`,
//! `c_escape_va_purge_test`): a function printed from assembly, the refusal.

#![allow(dead_code)]

use crate::common::{budget, build};
use iced_x86::code_asm::*;
use vect_decomp::{
    Abi, Confidence, Decompiled, DiagnosticKind, Return, Signature, ValueKind, analyze_frame,
    build_high, build_structure, emit_c, infer_signature, types_for_func,
};
use vect_types::{Prototype, Type, TypeStore};

/// Which signature the function gets.
#[derive(Clone)]
pub enum Sig {
    /// [`Signature::bottom`] with an integer return: no parameters, no purge.
    Bottom,
    /// The production inference ([`infer_signature`]): confirmed stack
    /// slots, the purge of `ret N`.
    Inferred,
    /// Given by hand.
    Given(Signature),
}

pub fn printed(
    bits: u32,
    proto: Option<&(TypeStore, Prototype)>,
    f: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>,
) -> Decompiled {
    printed_with(bits, proto, Sig::Bottom, f)
}

pub fn printed_with(
    bits: u32,
    proto: Option<&(TypeStore, Prototype)>,
    sig: Sig,
    f: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>,
) -> Decompiled {
    let ssa = build(bits, f);
    let abi = Abi::for_bits(bits);
    let frame = analyze_frame(&ssa, &abi, budget()).value;
    let sig = match sig {
        Sig::Bottom => {
            let mut sig = Signature::bottom(&abi);
            sig.ret = Some(Return {
                kind: ValueKind::Int,
                size: (bits / 8) as u16,
                confidence: Confidence::Confirmed,
            });
            sig
        }
        Sig::Inferred => infer_signature(&ssa, &frame, &abi, &[], &[], budget()).value,
        Sig::Given(sig) => sig,
    };
    let high = build_high(&ssa, &frame, &abi, &sig, &[], budget());
    assert!(high.done, "{:?}", high.diagnostics);
    let st = build_structure(&high.value, Some(&ssa), None, budget());
    let types = proto.map(|(store, proto)| types_for_func(&high.value, store, Some(proto)));
    emit_c(&high.value, &st.value, &sig, ssa.entry_addr, bits, types.as_ref())
}

/// A prototype of `n` pointer-wide integer parameters, `...` after them if
/// `variadic`.
pub fn prototype(bits: u32, n: usize, variadic: bool) -> (TypeStore, Prototype) {
    let mut store = TypeStore::new();
    let int = store.intern(Type::Int { signed: true, size: (bits / 8) as u16 });
    let proto =
        Prototype { params: vec![int; n], variadic, ret: Some(int), ..Prototype::default() };
    (store, proto)
}

/// The refusal ([`vect_decomp`] `memory::declarations`) at offset `k`.
pub fn refused_at(c: &Decompiled, k: i64) -> bool {
    c.diagnostics.iter().any(|d| {
        d.kind == DiagnosticKind::Refusal
            && d.message.contains("уходит, как у va_start")
            && d.message.contains(&format!("(смещение {k})"))
    })
}

pub fn refused(c: &Decompiled) -> bool {
    c.diagnostics.iter().any(|d| d.message.contains("уходит, как у va_start"))
}
