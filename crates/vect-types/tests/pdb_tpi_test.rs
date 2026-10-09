//! TPI корпуса `structs.c`: `point`, `mixed`, `node`.

use std::path::PathBuf;

use vect_types::{Type, TypeStore};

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

fn struct_ty<'a>(store: &'a TypeStore, name: &str) -> (vect_types::TypeId, &'a Type) {
    let id = store.struct_named(name).unwrap_or_else(|| panic!("{name}"));
    (id, store.get(id))
}

fn field<'a>(ty: &'a Type, name: &str) -> &'a vect_types::Field {
    let Type::Struct { fields, .. } = ty else { panic!("{name}: {ty:?}") };
    fields.iter().find(|f| f.name == name).unwrap_or_else(|| panic!("{name} in {ty:?}"))
}

#[test]
fn point_from_structs_pdb_has_x_and_y() {
    let store = TypeStore::from_pdb(&corpus_pdb("structs-x64-Od.pdb")).unwrap();
    let (_, ty) = struct_ty(&store, "point");
    let Type::Struct { size, fields, .. } = ty else { panic!("{ty:?}") };
    assert_eq!(*size, 8, "{ty:?}");
    assert_eq!(fields.len(), 2, "{ty:?}");
    let x = field(ty, "x");
    assert_eq!(x.offset, 0);
    assert_eq!(store.get(x.ty), &Type::Int { signed: true, size: 4 });
    let y = field(ty, "y");
    assert_eq!(y.offset, 4);
    assert_eq!(store.get(y.ty), &Type::Int { signed: true, size: 4 });
}

#[test]
fn mixed_from_structs_pdb_has_layout_fields() {
    let store = TypeStore::from_pdb(&corpus_pdb("structs-x64-Od.pdb")).unwrap();
    let (_, ty) = struct_ty(&store, "mixed");
    let Type::Struct { size, .. } = ty else { panic!("{ty:?}") };
    assert_eq!(*size, 24, "{ty:?}");
    let tag = field(ty, "tag");
    assert_eq!(tag.offset, 0);
    assert_eq!(store.get(tag.ty), &Type::Int { signed: true, size: 1 });
    let count = field(ty, "count");
    assert_eq!(count.offset, 2);
    assert_eq!(store.get(count.ty), &Type::Int { signed: true, size: 2 });
    let value = field(ty, "value");
    assert_eq!(value.offset, 4);
    assert_eq!(store.get(value.ty), &Type::Int { signed: true, size: 4 });
    let big = field(ty, "big");
    assert_eq!(big.offset, 8);
    assert_eq!(store.get(big.ty), &Type::Int { signed: true, size: 8 });
    let flags = field(ty, "flags");
    assert_eq!(flags.offset, 16);
    assert_eq!(store.get(flags.ty), &Type::Int { signed: false, size: 1 });
}

#[test]
fn node_from_structs_pdb_has_value_and_next_pointer() {
    let store = TypeStore::from_pdb(&corpus_pdb("structs-x64-Od.pdb")).unwrap();
    let (id, ty) = struct_ty(&store, "node");
    let Type::Struct { size, .. } = ty else { panic!("{ty:?}") };
    assert_eq!(*size, 16, "{ty:?}");
    let value = field(ty, "value");
    assert_eq!(value.offset, 0);
    assert_eq!(store.get(value.ty), &Type::Int { signed: true, size: 4 });
    let next = field(ty, "next");
    assert_eq!(next.offset, 8);
    assert_eq!(store.get(next.ty), &Type::Ptr { pointee: id, size: 8 });
}

#[test]
fn garbage_and_truncated_pdb_are_errors_not_panics() {
    assert!(TypeStore::from_pdb(b"").is_err());
    assert!(TypeStore::from_pdb(b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0").is_err());
    let whole = corpus_pdb("structs-x64-Od.pdb");
    for cut in [1usize, 55, 4096, whole.len() / 2] {
        assert!(TypeStore::from_pdb(&whole[..cut]).is_err(), "cut at {cut}");
    }
}

/// TYP-1: один и тот же PDB — одна и та же арена: те же `TypeId`, тот же
/// выбор полного определения среди одноимённых. На `HashMap` порядок обхода
/// TPI менялся от экземпляра к экземпляру, и с ним — нумерация.
#[test]
fn the_same_pdb_builds_the_same_store_every_time() {
    let pdb = corpus_pdb("lua-x64-O2.pdb");
    let first = TypeStore::from_pdb(&pdb).unwrap();
    for _ in 0..4 {
        assert!(TypeStore::from_pdb(&pdb).unwrap() == first, "TypeStore differs between builds");
    }
}

#[test]
fn real_x86_and_x64_pdbs_preserve_union_kind_and_overlapping_members() {
    for name in ["lua-x86-Od.pdb", "lua-x86-O2.pdb", "lua-x64-Od.pdb", "lua-x64-O2.pdb"] {
        let store = TypeStore::from_pdb(&corpus_pdb(name)).unwrap();
        let id = store.struct_named("Value").expect("Lua Value union");
        let Type::Union { fields, size, .. } = store.get(id) else {
            panic!("{name}: {:?}", store.get(id))
        };
        assert_eq!(*size, 8, "{name}");
        assert!(fields.len() >= 4, "{name}: {fields:?}");
        assert!(fields.iter().all(|f| f.offset == 0), "{name}: {fields:?}");
    }
}
