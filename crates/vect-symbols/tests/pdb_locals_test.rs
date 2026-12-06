//! Independent CodeView witness: llvm-pdbutil dump --symbols --modi=0 on
//! the committed loops PDBs, with variable names from corpus/src/loops.c.
use vect_symbols::{
    PdbCodeOffset, PdbCodeRange, PdbLocal, PdbLocalLifetime, PdbLocalOrigin, PdbLocalRole,
    PdbLocalStorage, PdbProcedureLocals, pdb_procedure_locals,
};

const X86_OD: &[u8] = include_bytes!("../../../corpus/build/loops-x86-Od.pdb");
const X86_O2: &[u8] = include_bytes!("../../../corpus/build/loops-x86-O2.pdb");
const X64_OD: &[u8] = include_bytes!("../../../corpus/build/loops-x64-Od.pdb");
const X64_O2: &[u8] = include_bytes!("../../../corpus/build/loops-x64-O2.pdb");

fn procedure(bytes: &[u8], name: &str) -> PdbProcedureLocals {
    pdb_procedure_locals(bytes)
        .expect("committed PDB")
        .into_iter()
        .find(|f| f.module == 0 && f.name == name)
        .unwrap_or_else(|| panic!("missing local records for {name}"))
}

fn modern<'a>(f: &'a PdbProcedureLocals, name: &str) -> &'a PdbLocal {
    f.locals
        .iter()
        .find(|v| v.origin == PdbLocalOrigin::Local && v.name == name)
        .unwrap_or_else(|| panic!("missing S_LOCAL {name} in {}", f.name))
}

fn range(start: u32, end: u32) -> PdbCodeRange {
    PdbCodeRange { section: 1, start, end }
}

#[test]
fn legacy_locals_keep_signed_offsets_but_do_not_invent_lifetimes() {
    use PdbLocalStorage::{BasePointerRelative, RegisterRelative};
    let x86 = procedure(X86_OD, "first_over");
    assert_eq!(x86.entry, PdbCodeOffset { section: 1, offset: 128 });
    assert_eq!(x86.code_size, 71);
    let x64 = procedure(X64_OD, "first_over");
    assert_eq!(x64.entry, PdbCodeOffset { section: 1, offset: 160 });
    assert_eq!(x64.code_size, 87);
    for (f, origin, placements) in [
        (x86, PdbLocalOrigin::BasePointerRelative, [8, 12, -4, -8].map(BasePointerRelative)),
        (
            x64,
            PdbLocalOrigin::RegisterRelative,
            [32, 40, 0, 4].map(|displacement| RegisterRelative { register: 335, displacement }),
        ),
    ] {
        assert_eq!(f.locals.len(), 4);
        for ((local, name), storage) in
            f.locals.iter().zip(["n", "limit", "i", "acc"]).zip(placements)
        {
            assert_eq!(local.name, name);
            assert_eq!(local.scope, f.record);
            assert_eq!(local.origin, origin);
            assert_eq!(local.role, PdbLocalRole::Unspecified);
            assert_eq!(local.type_index, 0x74);
            assert_eq!(local.locations.len(), 1);
            assert_eq!(local.locations[0].storage, storage);
            assert_eq!(local.locations[0].lifetime, PdbLocalLifetime::Unspecified);
        }
    }
}

#[test]
fn optimized_locals_keep_register_ranges_and_separate_legacy_homes() {
    let f = procedure(X64_O2, "first_over");
    assert_eq!(f.entry, PdbCodeOffset { section: 1, offset: 96 });
    assert_eq!(f.code_size, 38);
    for (name, role, register, start) in [
        ("n", PdbLocalRole::Parameter, 18, 96),
        ("limit", PdbLocalRole::Parameter, 19, 96),
        ("i", PdbLocalRole::Local, 17, 101),
        ("acc", PdbLocalRole::Local, 361, 99),
    ] {
        let local = modern(&f, name);
        assert_eq!(local.role, role);
        assert_eq!(local.type_index, 0x74);
        assert_eq!(local.locations.len(), 1);
        assert_eq!(local.locations[0].storage, PdbLocalStorage::Register(register));
        assert_eq!(local.locations[0].lifetime, PdbLocalLifetime::Ranges(vec![range(start, 134)]));
    }
    for (name, displacement) in [("n", 8), ("limit", 16)] {
        let home = f
            .locals
            .iter()
            .find(|v| v.origin == PdbLocalOrigin::RegisterRelative && v.name == name)
            .expect("independent legacy home record");
        assert_ne!(home.record, modern(&f, name).record);
        assert_eq!(
            home.locations[0].storage,
            PdbLocalStorage::RegisterRelative { register: 335, displacement }
        );
        assert_eq!(home.locations[0].lifetime, PdbLocalLifetime::Unspecified);
    }
}

#[test]
fn optimized_ranges_subtract_gaps_and_keep_their_own_flags() {
    let f = procedure(X64_O2, "collatz");
    let n = modern(&f, "n");
    assert_eq!(n.locations.len(), 3);
    assert_eq!(n.locations[0].storage, PdbLocalStorage::Register(17));
    assert_eq!(
        n.locations[0].lifetime,
        PdbLocalLifetime::Ranges(vec![range(2, 16), range(31, 35)])
    );
    assert_eq!(n.locations[1].storage, PdbLocalStorage::Register(18));
    assert_eq!(n.locations[1].lifetime, PdbLocalLifetime::Ranges(vec![range(0, 2)]));
    assert_eq!(
        n.locations[2].lifetime,
        PdbLocalLifetime::Ranges(vec![range(16, 31), range(35, 36), range(40, 49)])
    );
    assert!(!n.locations[0].may_have_no_name);
    assert!(n.locations[2].may_have_no_name);
}

#[test]
fn optimized_x86_stack_address_can_cover_only_the_entry_byte() {
    let f = procedure(X86_O2, "first_over");
    assert_eq!(f.entry, PdbCodeOffset { section: 1, offset: 80 });
    for (name, displacement) in [("n", 4), ("limit", 8)] {
        let v = modern(&f, name);
        let entry = v
            .locations
            .iter()
            .find(|l| l.storage == PdbLocalStorage::RegisterRelative { register: 21, displacement })
            .expect("explicit ESP entry location");
        assert_eq!(entry.lifetime, PdbLocalLifetime::Ranges(vec![range(80, 81)]));
        assert!(v.locations.iter().any(|l| {
            l.lifetime == PdbLocalLifetime::FullScope
                && l.storage == PdbLocalStorage::FramePointerRelative(displacement)
        }));
    }
}

#[test]
fn local_only_pointer_root_is_available_to_the_truth_graph() {
    use vect_symbols::{TpiRec, pdb_tpi, pdb_tpi_with_roots};
    let x86 = include_bytes!("../../../corpus/build/frames-x86-Od.pdb").as_slice();
    let x64 = include_bytes!("../../../corpus/build/frames-x64-Od.pdb").as_slice();
    for (bytes, index, width) in [(x86, 0x474, 4), (x64, 0x674, 8)] {
        let f = procedure(bytes, "dynamic");
        let p = f.locals.iter().find(|local| local.name == "p").expect("local p");
        assert_eq!(p.type_index, index);
        assert!(pdb_tpi(bytes).unwrap().get(index).is_none());
        let graph = pdb_tpi_with_roots(bytes, &[p.type_index]).unwrap();
        assert_eq!(graph.get(index), Some(&TpiRec::Ptr { pointee: 0x74, size: width }));
        assert_eq!(graph.get(0x74), Some(&TpiRec::Int { signed: true, size: 4 }));
    }
}

#[test]
fn nested_lexical_blocks_keep_distinct_locals_with_the_same_name() {
    let bytes = include_bytes!("../../../corpus/build/lua-x86-Od.pdb");
    let f = procedure(bytes, "aux_upvalue");
    let observations: Vec<_> = f
        .locals
        .iter()
        .filter(|v| v.name == "f")
        .map(|v| (v.record, v.scope, v.type_index, v.locations[0].storage))
        .collect();
    assert_eq!(
        observations,
        [
            (496, 472, 0x11fa, PdbLocalStorage::BasePointerRelative(-4)),
            (540, 516, 0x11fe, PdbLocalStorage::BasePointerRelative(-8)),
        ]
    );
}

#[test]
fn inlinee_name_does_not_replace_the_callers_local_with_the_same_name() {
    let bytes = include_bytes!("../../../corpus/build/lua-x64-O2.pdb");
    let f = procedure(bytes, "lua_getupvalue");
    let local = modern(&f, "name");
    assert_eq!((local.record, local.scope, local.type_index), (8560, 8340, 0x100b));
    assert!(f.locals.iter().all(|v| !(8648..8936).contains(&v.record)));
}
