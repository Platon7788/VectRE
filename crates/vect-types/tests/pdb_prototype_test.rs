//! Procedure prototypes from the PDB: the compiler's own truth about
//! parameter types, keyed by the procedure's RVA.

use std::collections::BTreeMap;
use std::path::PathBuf;

use vect_symbols::{TpiField, TpiGraph, TpiProto, TpiRec};
use vect_types::{CallConv, ThisArg, Type, TypeId, TypeStore};

fn corpus_pdb(name: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("corpus")
        .join("build")
        .join(name);
    std::fs::read(&path)
        .unwrap_or_else(|e| panic!("{}: {e} — run `cargo xtask corpus`", path.display()))
}

fn rva_of(bytes: &[u8], name: &str) -> u32 {
    let functions = vect_symbols::pdb_functions(bytes, 0).unwrap();
    let f = functions.iter().find(|f| f.name == name).unwrap_or_else(|| panic!("{name}"));
    u32::try_from(f.addr).unwrap()
}

fn pointee_name(store: &TypeStore, id: TypeId) -> Option<&str> {
    let Type::Ptr { pointee, .. } = store.get(id) else { return None };
    store.get(*pointee).aggregate().map(|a| a.name)
}

/// `static int auxgetstr (lua_State *L, const TValue *t, const char *k)`.
#[test]
fn lua_auxgetstr_prototype_is_lua_state_tvalue_and_char_pointer() {
    for (pdb, ptr) in [("lua-x64-O2.pdb", 8), ("lua-x86-O2.pdb", 4), ("lua-x86-Od.pdb", 4)] {
        let bytes = corpus_pdb(pdb);
        let store = TypeStore::from_pdb(&bytes).unwrap();
        let proto = store.prototype_at(rva_of(&bytes, "auxgetstr")).expect(pdb);
        assert_eq!(proto.params.len(), 3, "{pdb}: {proto:?}");
        assert!(!proto.variadic, "{pdb}");
        assert_eq!(pointee_name(&store, proto.params[0]), Some("lua_State"), "{pdb}");
        assert_eq!(pointee_name(&store, proto.params[1]), Some("TValue"), "{pdb}");
        let Type::Ptr { pointee, size } = store.get(proto.params[2]) else { panic!("{pdb}") };
        assert_eq!(*size, ptr, "{pdb}");
        assert_eq!(store.get(*pointee), &Type::Int { signed: true, size: 1 }, "{pdb}");
        // `static int`, a C function: `__cdecl` (x86) / Win64, `int` in
        // `eax`, no `this`, no hidden return buffer.
        assert_eq!(proto.convention, CallConv::NearC, "{pdb}");
        let ret = proto.ret.expect(pdb);
        assert_eq!(store.get(ret), &Type::Int { signed: true, size: 4 }, "{pdb}");
        assert_eq!(proto.this, ThisArg::None, "{pdb}");
        assert!(!proto.cxx_return_udt, "{pdb}");
    }
}

/// `int lua_pushfstring (lua_State *L, const char *fmt, ...)` ends in `...`.
#[test]
fn a_variadic_prototype_drops_the_ellipsis_and_says_so() {
    let bytes = corpus_pdb("lua-x64-O2.pdb");
    let store = TypeStore::from_pdb(&bytes).unwrap();
    let proto = store.prototype_at(rva_of(&bytes, "lua_pushfstring")).unwrap();
    assert!(proto.variadic, "{proto:?}");
    assert_eq!(proto.params.len(), 2, "{proto:?}");
}

/// x64 `jmp_buf` is `_JBTYPE[16]` with `_JBTYPE` a typedef of a forward
/// `_SETJMP_FLOAT128`: the element count comes from the complete record.
#[test]
fn an_array_of_a_typedef_to_a_forward_struct_has_its_count() {
    let store = TypeStore::from_pdb(&corpus_pdb("lua-x64-O2.pdb")).unwrap();
    let id = store.struct_named("lua_longjmp").unwrap();
    let Type::Struct { fields, .. } = store.get(id) else { panic!() };
    let b = fields.iter().find(|f| f.name == "b").unwrap();
    assert!(
        matches!(store.get(b.ty), Type::Array { count: Some(16), .. }),
        "{:?}",
        store.get(b.ty)
    );
}

fn record(name: &str, unique: Option<&str>, fields: &[(&str, u32, u32)], plain: bool) -> TpiRec {
    let size = fields.iter().map(|&(_, offset, _)| offset + 4).max().unwrap_or(0);
    TpiRec::Struct {
        name: name.into(),
        unique_name: unique.map(Into::into),
        size,
        fields: fields
            .iter()
            .map(|&(name, offset, ty)| TpiField { name: name.into(), offset, ty })
            .collect(),
        forward: false,
        plain,
    }
}

fn forward(name: &str, unique: Option<&str>) -> TpiRec {
    TpiRec::Struct {
        name: name.into(),
        unique_name: unique.map(Into::into),
        size: 0,
        fields: Vec::new(),
        forward: true,
        plain: false,
    }
}

fn returning(ret: u32) -> TpiProto {
    TpiProto {
        args: Vec::new(),
        variadic: false,
        ret: Some(ret),
        call: 0,
        cxx_return_udt: false,
        this_adjustment: None,
    }
}

const INT: u32 = 0x74;

/// MSVC returns a small aggregate in `eax`/`rax` only when it is C-like
/// all the way down: a class record, or a plain record holding one, is not.
#[test]
fn a_returned_aggregate_is_pod_only_when_it_and_its_members_are_plain() {
    let records = BTreeMap::from([
        (INT, TpiRec::Int { signed: true, size: 4 }),
        (0x1000, record("pod", None, &[("x", 0, INT), ("y", 4, INT)], true)),
        (0x1001, record("cls", None, &[("x", 0, INT), ("y", 4, INT)], false)),
        (0x1002, record("outer", None, &[("inner", 0, 0x1001)], true)),
        (0x1003, forward("pod", None)),
    ]);
    let prototypes = BTreeMap::from([
        (0x10, returning(0x1000)),
        (0x20, returning(0x1001)),
        (0x30, returning(0x1002)),
        (0x40, returning(0x1003)),
    ]);
    let store = TypeStore::from_tpi(&TpiGraph::from_parts(8, records, prototypes));
    let pod = |rva| store.prototype_at(rva).unwrap().ret_pod;
    assert!(pod(0x10));
    assert!(!pod(0x20));
    assert!(!pod(0x30));
    assert!(pod(0x40), "a forward declaration is its complete record");
}

/// `A::Node` and `B::Node` share a name; their forward references resolve
/// by unique (decorated) name to their own definitions, never to the one
/// with more fields.
#[test]
fn same_named_forward_references_resolve_by_unique_name() {
    let (a, b) = (".?AUNode@A@@", ".?AUNode@B@@");
    let records = BTreeMap::from([
        (0x03, TpiRec::Void),
        (INT, TpiRec::Int { signed: true, size: 4 }),
        (0x1010, forward("Node", Some(a))),
        (0x1011, forward("Node", Some(b))),
        (0x1012, record("Node", Some(a), &[("a", 0, INT)], true)),
        (0x1013, record("Node", Some(b), &[("b", 0, INT), ("c", 4, INT)], true)),
        (0x1014, TpiRec::Ptr { pointee: 0x1010, size: 8 }),
        (0x1015, TpiRec::Ptr { pointee: 0x1011, size: 8 }),
    ]);
    let proto = TpiProto { args: vec![0x1014, 0x1015], ..returning(0x03) };
    let tpi = TpiGraph::from_parts(8, records, BTreeMap::from([(0x10, proto)]));
    let store = TypeStore::from_tpi(&tpi);
    let proto = store.prototype_at(0x10).unwrap();
    let first_field = |id: TypeId| {
        let Type::Ptr { pointee, .. } = store.get(id) else { panic!("{:?}", store.get(id)) };
        let aggregate = store.get(*pointee).aggregate().expect("a complete Node");
        (aggregate.fields[0].name.clone(), aggregate.size)
    };
    assert_eq!(first_field(proto.params[0]), ("a".to_owned(), 4));
    assert_eq!(first_field(proto.params[1]), ("b".to_owned(), 8));
}

/// The lua structs are plain C records in the real PDB: no class bits.
#[test]
fn lua_c_structs_are_plain_records() {
    for pdb in ["lua-x64-O2.pdb", "lua-x86-O2.pdb"] {
        let tpi = vect_symbols::pdb_tpi(&corpus_pdb(pdb)).unwrap();
        for name in ["TValue", "lua_State", "Table"] {
            let plain = tpi.iter().find_map(|(_, rec)| match rec {
                TpiRec::Struct { name: n, forward: false, plain, .. } if n == name => Some(*plain),
                _ => None,
            });
            assert_eq!(plain, Some(true), "{pdb}: {name}");
        }
    }
}

/// Two C translation units each define their own `struct node`; neither has
/// a unique name. A `struct node *` parameter could be either, so it stays a
/// pointer to the incomplete declaration (size 0) — the parameter binder
/// refuses that — rather than taking the other unit's layout. Two identical
/// definitions (one header in many units) are one type and still resolve.
#[test]
fn a_c_struct_name_with_two_different_layouts_resolves_to_neither() {
    for identical in [false, true] {
        let second: &[(&str, u32, u32)] =
            if identical { &[("a", 0, INT)] } else { &[("b", 0, INT), ("c", 4, INT)] };
        let records = BTreeMap::from([
            (0x03, TpiRec::Void),
            (INT, TpiRec::Int { signed: true, size: 4 }),
            (0x1010, forward("node", None)),
            (0x1011, TpiRec::Ptr { pointee: 0x1010, size: 8 }),
            (0x1012, record("node", None, &[("a", 0, INT)], true)),
            (0x1013, record("node", None, second, true)),
        ]);
        let proto = TpiProto { args: vec![0x1011], ..returning(0x03) };
        let tpi = TpiGraph::from_parts(8, records, BTreeMap::from([(0x10, proto)]));
        let store = TypeStore::from_tpi(&tpi);
        let param = store.prototype_at(0x10).unwrap().params[0];
        let Type::Ptr { pointee, .. } = store.get(param) else { panic!("{:?}", store.get(param)) };
        let aggregate = store.get(*pointee).aggregate().expect("struct node");
        assert_eq!(aggregate.name, "node");
        if identical {
            assert_eq!((aggregate.size, aggregate.fields.len()), (4, 1));
            assert_eq!(aggregate.fields[0].name, "a");
        } else {
            assert_eq!((aggregate.size, aggregate.fields.len()), (0, 0));
        }
    }
}

/// Same member names and offsets, same size, but a member of another type
/// is another layout: `{int i; float f;}` / `{int i; unsigned f;}`, a
/// bitfield at another bit (its own `LF_BITFIELD` record), and `struct outer
/// { struct inner in; }` whose one (merged) record names a forward `inner`
/// that two units define differently. Each name resolves to neither.
#[test]
fn same_named_records_with_different_member_types_resolve_to_neither() {
    const FLOAT: u32 = 0x40;
    const UINT: u32 = 0x75;
    let base = || {
        BTreeMap::from([
            (0x03, TpiRec::Void),
            (INT, TpiRec::Int { signed: true, size: 4 }),
            (UINT, TpiRec::Int { signed: false, size: 4 }),
            (FLOAT, TpiRec::Float { size: 4 }),
            // Two `LF_BITFIELD`s of `unsigned`: different position/width.
            (0x1020, TpiRec::Alias { underlying: UINT }),
            (0x1021, TpiRec::Alias { underlying: UINT }),
            (0x1010, forward("node", None)),
            (0x1011, TpiRec::Ptr { pointee: 0x1010, size: 8 }),
        ])
    };
    type Members = [(&'static str, u32, u32); 2];
    let cases: [(&str, Members, Members); 2] = [
        ("float vs unsigned", [("i", 0, INT), ("f", 4, FLOAT)], [("i", 0, INT), ("f", 4, UINT)]),
        ("bitfields", [("i", 0, INT), ("b", 4, 0x1020)], [("i", 0, INT), ("b", 4, 0x1021)]),
    ];
    let bound = |records: BTreeMap<u32, TpiRec>| {
        let proto = TpiProto { args: vec![0x1011], ..returning(0x03) };
        let store =
            TypeStore::from_tpi(&TpiGraph::from_parts(8, records, BTreeMap::from([(0x10, proto)])));
        let param = store.prototype_at(0x10).unwrap().params[0];
        let Type::Ptr { pointee, .. } = store.get(param) else { panic!("{:?}", store.get(param)) };
        let aggregate = store.get(*pointee).aggregate().expect("struct node");
        (aggregate.size, aggregate.fields.len())
    };
    for (what, a, b) in cases {
        let mut records = base();
        records.insert(0x1012, record("node", None, &a, true));
        records.insert(0x1013, record("node", None, &b, true));
        assert_eq!(bound(records), (0, 0), "{what}");
        // The same member type index in both copies is one type.
        let mut records = base();
        records.insert(0x1012, record("node", None, &a, true));
        records.insert(0x1013, record("node", None, &a, true));
        assert_eq!(bound(records), (8, 2), "{what}: identical");
    }

    // `struct node { struct inner in; }`: one record, `inner` ambiguous.
    for inner_differs in [true, false] {
        let mut records = base();
        records.insert(0x1030, forward("inner", None));
        records.insert(0x1031, record("inner", None, &[("x", 0, INT)], true));
        let other = if inner_differs { FLOAT } else { INT };
        records.insert(0x1032, record("inner", None, &[("x", 0, other)], true));
        records.insert(0x1012, record("node", None, &[("in", 0, 0x1030)], true));
        let want = if inner_differs { (0, 0) } else { (4, 1) };
        assert_eq!(bound(records), want, "nested, inner differs: {inner_differs}");
    }
}
