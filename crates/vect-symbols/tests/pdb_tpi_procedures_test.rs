//! Independent TPI oracle indexed by the exact procedure record type, not RVA.
use std::io::Cursor;

use pdb2::{PDB, PdbInternalSectionOffset};
use vect_symbols::{TpiProto, TpiRec, pdb_procedure_locals, pdb_tpi, pdb_tpi_for_procedures};

const LOOPS: &[u8] = include_bytes!("../../../corpus/build/loops-x86-Od.pdb");
const STRUCTS: &[u8] = include_bytes!("../../../corpus/build/structs-x64-O2.pdb");
const FLOAT: &[u8] = include_bytes!("../../../corpus/build/float-x64-O2.pdb");
const LUA: &[u8] = include_bytes!("../../../corpus/build/lua-x86-Od.pdb");

fn near_c(args: &[u32], ret: u32) -> TpiProto {
    TpiProto {
        args: args.to_vec(),
        variadic: false,
        ret: Some(ret),
        call: 0,
        cxx_return_udt: false,
        this_adjustment: None,
    }
}

#[test]
fn exact_roots_materialize_arguments_return_and_explicit_scalar_pointer_types() {
    let (graph, protos) = pdb_tpi_for_procedures(FLOAT, &[0x69, 0x641], &[0x1026]).unwrap();
    assert_eq!(graph.ptr_width(), 8);
    assert_eq!(graph.prototypes().count(), 0, "no module symbol scan by RVA");
    assert_eq!(protos.len(), 1);
    assert_eq!(protos.get(&0x1026), Some(&near_c(&[0x1020, 0x74], 0x41)));
    assert_eq!(graph.get(0x1020), Some(&TpiRec::Ptr { pointee: 0x101e, size: 8 }));
    assert_eq!(graph.get(0x101e), Some(&TpiRec::Alias { underlying: 0x41 }));
    assert_eq!(graph.get(0x41), Some(&TpiRec::Float { size: 8 }));
    assert_eq!(graph.get(0x74), Some(&TpiRec::Int { signed: true, size: 4 }));
    assert_eq!(graph.get(0x69), Some(&TpiRec::Int { signed: false, size: 1 }));
    assert_eq!(graph.get(0x641), Some(&TpiRec::Ptr { pointee: 0x41, size: 8 }));
    let (without, _) = pdb_tpi_for_procedures(FLOAT, &[], &[0x1026]).unwrap();
    assert_eq!(without.get(0x69), None);
    assert_eq!(without.get(0x641), None);
}

#[test]
fn valid_keys_survive_bad_or_nonprocedure_indices_and_duplicates() {
    let (graph, protos) =
        pdb_tpi_for_procedures(LOOPS, &[], &[0x1038, 0x74, 0x7fff_fffe, 0x1036, 0x1038]).unwrap();
    assert_eq!(graph.ptr_width(), 4);
    assert_eq!(protos.into_iter().collect::<Vec<_>>(), [(0x1038, near_c(&[0x74, 0x74], 0x74))]);
    assert!(pdb_tpi_for_procedures(&[], &[], &[0x1038]).is_err());

    let (graph, protos) = pdb_tpi_for_procedures(STRUCTS, &[], &[0x1138]).unwrap();
    assert_eq!(protos.get(&0x1138), Some(&near_c(&[0x74, 0x1134], 0x74)));
    assert_eq!(graph.get(0x1134), Some(&TpiRec::Ptr { pointee: 0x670, size: 8 }));
}

#[test]
fn an_icf_body_preserves_both_raw_prototypes_without_adopting_either_by_rva() {
    let rows = pdb_procedure_locals(LUA).unwrap();
    let a = rows.iter().find(|row| row.name == "dumpInteger").unwrap();
    let b = rows.iter().find(|row| row.name == "dumpNumber").unwrap();
    assert_eq!((a.module, a.entry), (b.module, b.entry));
    let map = PDB::open(Cursor::new(LUA)).unwrap().address_map().unwrap();
    let offset = PdbInternalSectionOffset { section: a.entry.section, offset: a.entry.offset };
    let rva = offset.to_rva(&map).expect("linked Lua fixture").0;
    let ax = a.prototype.tpi_index().unwrap();
    let bx = b.prototype.tpi_index().unwrap();
    assert_eq!((ax, bx), (0x1359, 0x1366));
    let (graph, protos) = pdb_tpi_for_procedures(LUA, &[], &[ax, bx]).unwrap();
    assert_eq!(protos.len(), 2);
    assert_eq!(protos.get(&ax), Some(&near_c(&[0x1318, 0x13], 3)));
    assert_eq!(protos.get(&bx), Some(&near_c(&[0x1318, 0x41], 3)));
    assert_eq!(graph.get(0x13), Some(&TpiRec::Int { signed: true, size: 8 }));
    assert_eq!(graph.get(0x41), Some(&TpiRec::Float { size: 8 }));
    assert_eq!(graph.get(3), Some(&TpiRec::Void));
    assert!(pdb_tpi(LUA).unwrap().prototypes().all(|(key, _)| key != rva));
}
