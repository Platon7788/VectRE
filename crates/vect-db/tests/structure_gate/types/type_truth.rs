//! Ground-truth classes from native CodeView records; no prediction or join logic.
use std::collections::BTreeSet;

use vect_symbols::{TpiGraph, TpiProto, TpiRec};

use super::type_score::Class;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct TypeDesc {
    pub(super) class: Class,
    pub(super) bytes: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Unresolved {
    Missing,
    AliasCycle,
    AliasLimit,
    EmptyOrIncomplete,
    Unsupported,
}

impl Unresolved {
    pub(super) fn token(self) -> &'static str {
        match self {
            Self::Missing => "tpi_missing",
            Self::AliasCycle => "tpi_alias_cycle",
            Self::AliasLimit => "tpi_alias_limit",
            Self::EmptyOrIncomplete => "tpi_empty_or_incomplete_type",
            Self::Unsupported => "tpi_unsupported_type",
        }
    }
}

pub(super) fn class(tpi: &TpiGraph, raw_type_index: u32) -> Result<TypeDesc, Unresolved> {
    let node = resolve(tpi, raw_type_index)?;
    let (class, bytes) = match *node {
        TpiRec::Int { signed, size } if size != 0 => {
            let bits = size.checked_mul(8).ok_or(Unresolved::Unsupported)?;
            (Class::Int { signed, bits }, u32::from(size))
        }
        TpiRec::Float { size } if size != 0 => {
            let bits = size.checked_mul(8).ok_or(Unresolved::Unsupported)?;
            (Class::Float(bits), u32::from(size))
        }
        TpiRec::Ptr { size, .. } if size != 0 => (Class::Ptr, u32::from(size)),
        TpiRec::Struct { forward: false, size, .. }
        | TpiRec::Union { forward: false, size, .. }
        | TpiRec::Array { byte_len: size, .. }
            if size != 0 =>
        {
            (Class::Aggregate, size)
        }
        TpiRec::Void | TpiRec::Unknown { .. } => return Err(Unresolved::Unsupported),
        _ => return Err(Unresolved::EmptyOrIncomplete),
    };
    Ok(TypeDesc { class, bytes })
}

/// A conservative ABI prerequisite, not a way to filter out reference rows.
/// Even when this cannot prove a fixed projection the typed arguments are
/// still truth rows; the join must report Unknown instead of losing them.
pub(super) fn ordinary_prototype(proto: &TpiProto, tpi: &TpiGraph, bits: u32) -> bool {
    if proto.variadic || proto.cxx_return_udt || proto.this_adjustment.is_some() {
        return false;
    }
    if !matches!((bits, proto.call), (32, 0x00 | 0x07) | (64, 0x00)) {
        return false;
    }
    // Neither an absent return type nor an aggregate proves that the
    // argument registers/slots are unshifted by a hidden return pointer.
    let Some(ret) = proto.ret else { return false };
    let Ok(node) = resolve(tpi, ret) else { return false };
    match *node {
        TpiRec::Void => true,
        TpiRec::Ptr { size, .. } => size == (bits / 8) as u16,
        TpiRec::Int { size, .. } | TpiRec::Float { size } => matches!(size, 1 | 2 | 4 | 8),
        _ => false,
    }
}

fn resolve(tpi: &TpiGraph, mut index: u32) -> Result<&TpiRec, Unresolved> {
    let mut seen = BTreeSet::new();
    for _ in 0..256 {
        if !seen.insert(index) {
            return Err(Unresolved::AliasCycle);
        }
        let current = tpi.get(index).ok_or(Unresolved::Missing)?;
        match current {
            TpiRec::Alias { underlying } => index = *underlying,
            node => return Ok(node),
        }
    }
    Err(Unresolved::AliasLimit)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn graph(nodes: impl IntoIterator<Item = (u32, TpiRec)>) -> TpiGraph {
        TpiGraph::from_parts(8, nodes.into_iter().collect(), BTreeMap::new())
    }

    #[test]
    fn only_a_resolved_type_proves_class_and_width() {
        let g = graph([
            (1, TpiRec::Alias { underlying: 7 }),
            (7, TpiRec::Int { size: 2, signed: false }),
            (8, TpiRec::Ptr { size: 8, pointee: 999 }),
            (9, TpiRec::Float { size: 10 }),
            (10, TpiRec::Array { byte_len: 24, elem: 7 }),
            (11, TpiRec::Unknown { size: 8 }),
        ]);
        assert_eq!(
            class(&g, 1),
            Ok(TypeDesc { class: Class::Int { signed: false, bits: 16 }, bytes: 2 })
        );
        assert_eq!(class(&g, 8), Ok(TypeDesc { class: Class::Ptr, bytes: 8 }));
        assert_eq!(class(&g, 9), Ok(TypeDesc { class: Class::Float(80), bytes: 10 }));
        assert_eq!(class(&g, 10), Ok(TypeDesc { class: Class::Aggregate, bytes: 24 }));
        assert_eq!(class(&g, 11), Err(Unresolved::Unsupported));
    }

    #[test]
    fn lost_or_recursive_type_does_not_invent_storage() {
        let g = graph([
            (1, TpiRec::Alias { underlying: 2 }),
            (2, TpiRec::Alias { underlying: 1 }),
            (3, TpiRec::Alias { underlying: 777 }),
            (4, TpiRec::Array { byte_len: 0, elem: 2 }),
        ]);
        assert_eq!(class(&g, 1), Err(Unresolved::AliasCycle));
        assert_eq!(class(&g, 3), Err(Unresolved::Missing));
        assert_eq!(class(&g, 4), Err(Unresolved::EmptyOrIncomplete));
    }

    #[test]
    fn aggregate_return_and_incomplete_signature_do_not_prove_abi_position() {
        let g = graph([(1, TpiRec::Void), (2, TpiRec::Array { byte_len: 64, elem: 10 })]);
        let mut p = TpiProto {
            args: vec![10],
            variadic: false,
            ret: Some(1),
            call: 0,
            cxx_return_udt: false,
            this_adjustment: None,
        };
        assert!(ordinary_prototype(&p, &g, 64));
        p.ret = Some(2);
        assert!(!ordinary_prototype(&p, &g, 64));
        p.ret = None;
        assert!(!ordinary_prototype(&p, &g, 64));
        p.ret = Some(1);
        p.this_adjustment = Some(0);
        assert!(!ordinary_prototype(&p, &g, 64));
    }

    #[test]
    fn two_folded_lua_procedures_retain_different_native_classes() {
        let pdb = include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../corpus/build/lua-x86-Od.pdb"
        ));
        // dumpInteger and dumpNumber share RVA 0x10490 but not their prototype.
        let indices = [0x1359, 0x1366];
        let (graph, proto) = vect_symbols::pdb_tpi_for_procedures(pdb, &[], &indices).unwrap();
        let integer = proto[&indices[0]].args[1];
        let floating = proto[&indices[1]].args[1];
        assert_eq!(class(&graph, integer).unwrap().class, Class::Int { signed: true, bits: 64 });
        assert_eq!(class(&graph, floating).unwrap().class, Class::Float(64));
    }
}
