//! PDB-only metadata controls, independently inspected with llvm-pdbutil.
use vect_symbols::{
    PdbFrameEvidence, PdbFrameProcedure, PdbProcedureLocals, PdbProcedurePrototype,
    pdb_procedure_locals,
};

const X86_OD: &[u8] = include_bytes!("../../../corpus/build/loops-x86-Od.pdb");
const X86_O2: &[u8] = include_bytes!("../../../corpus/build/loops-x86-O2.pdb");
const STRUCTS_X64: &[u8] = include_bytes!("../../../corpus/build/structs-x64-O2.pdb");

fn find(bytes: &[u8], record: u32) -> PdbProcedureLocals {
    pdb_procedure_locals(bytes)
        .unwrap()
        .into_iter()
        .find(|row| row.module == 0 && row.record == record)
        .expect("exact native procedure record in module 0")
}

fn recorded(row: &PdbProcedureLocals) -> PdbFrameProcedure {
    let PdbFrameEvidence::Recorded(meta) = row.frame else {
        panic!("no native FRAMEPROC evidence: {} {:?}", row.name, row.frame)
    };
    meta
}

#[test]
fn legacy_and_optimized_x86_keep_selectors_as_raw_metadata() {
    let od = find(X86_OD, 396);
    let opt = find(X86_O2, 488);
    assert_eq!(od.prototype, PdbProcedurePrototype::Tpi(0x1038));
    assert_eq!(opt.prototype, PdbProcedurePrototype::Tpi(0x101e));
    assert_eq!(od.prototype.tpi_index(), Some(0x1038));
    assert_eq!(opt.prototype.tpi_index(), Some(0x101e));
    assert_eq!((od.debug_start_offset, od.debug_end_offset), (6, 67));
    assert_eq!((opt.debug_start_offset, opt.debug_end_offset), (1, 36));

    let b = recorded(&od);
    assert_eq!(b.record, 448);
    assert_eq!((b.frame_bytes, b.callee_saved_register_bytes), (8, 0));
    assert_eq!((b.encoded_local_base, b.encoded_parameter_base), (2, 2));
    let b = recorded(&opt);
    assert_eq!(b.record, 716);
    assert_eq!((b.frame_bytes, b.callee_saved_register_bytes), (0, 8));
    assert_eq!((b.encoded_local_base, b.encoded_parameter_base), (1, 1));
    // The identical raw selector 1 on x64 below must not turn either into
    // an architecture-independent physical register claim.
}

#[test]
fn x64_frame_procedure_is_not_a_computed_stack_delta() {
    let row = find(STRUCTS_X64, 508);
    assert_eq!(row.prototype, PdbProcedurePrototype::Tpi(0x1138));
    assert_eq!((row.debug_start_offset, row.debug_end_offset, row.code_size), (16, 163, 189));
    let b = recorded(&row);
    assert_eq!(b.record, 940);
    assert_eq!((b.frame_bytes, b.callee_saved_register_bytes), (112, 8));
    assert_eq!((b.padding_bytes, b.padding_offset), (0, 0));
    assert_eq!((b.encoded_local_base, b.encoded_parameter_base), (1, 1));
}

// Mutate only a precisely identified native record in a disposable byte
// vector; the real fixture and every path recorded in it remain unopened for
// writes. The context ensures no different procedure is accidentally edited.
fn mutate_raw_record(at: usize, edit: impl FnOnce(&mut [u8])) -> Vec<u8> {
    use pdb2::{FallibleIterator, PDB};
    use std::io::Cursor;

    let mut pdb = PDB::open(Cursor::new(X86_OD)).unwrap();
    let dbi = pdb.debug_information().unwrap();
    let module = dbi.modules().unwrap().next().unwrap().unwrap();
    let stream = pdb.raw_stream(module.info().stream).unwrap().unwrap();
    let raw = stream.as_slice();
    let size = usize::from(u16::from_le_bytes(raw[at..at + 2].try_into().unwrap()));
    let record_start = at + 2;
    let record_end = record_start + size;
    let margin = 12;
    let needle = &raw[at - margin..record_end + margin];
    let mut matches = X86_OD.windows(needle.len()).enumerate().filter(|(_, s)| *s == needle);
    let at = matches.next().expect("one contiguous record with context").0 + margin + 2;
    assert!(matches.next().is_none(), "ambiguous physical record position");
    let mut edited = X86_OD.to_vec();
    edit(&mut edited[at..at + size]);
    edited
}

#[test]
fn absent_or_malformed_frame_never_gives_a_selector() {
    let absent = mutate_raw_record(448, |record| {
        assert_eq!(&record[..2], &0x1012u16.to_le_bytes());
        record[..2].copy_from_slice(&0x1101u16.to_le_bytes());
    });
    let row = find(&absent, 396);
    assert_eq!(row.frame, PdbFrameEvidence::Missing);
    assert_eq!((row.locals.len(), row.prototype.tpi_index()), (4, Some(0x1038)));

    let malformed = mutate_raw_record(448, |record| {
        assert_eq!(record.len(), 30);
        record[28] = 0x11;
    });
    let row = find(&malformed, 396);
    assert_eq!(row.frame, PdbFrameEvidence::Refused);
    assert_eq!((row.locals.len(), row.prototype.tpi_index()), (4, Some(0x1038)));
}

#[test]
fn invalid_procedure_scope_cannot_donate_a_frame() {
    let broken = mutate_raw_record(396, |record| {
        assert_eq!(&record[..2], &0x1110u16.to_le_bytes());
        assert_eq!(&record[6..10], &548u32.to_le_bytes());
        record[6..10].copy_from_slice(&448u32.to_le_bytes());
    });
    assert!(
        pdb_procedure_locals(&broken).unwrap().iter().all(|p| p.module != 0 || p.record != 396)
    );
}

#[test]
fn id_forms_resolve_the_same_pdbs_ipi_and_never_treat_id_as_tpi() {
    // Committed native IPI: LF_FUNC_ID 0x1028 first_over -> TPI 0x1038.
    let with_id = |id: u32| {
        mutate_raw_record(396, |record| {
            assert_eq!(&record[..2], &0x1110u16.to_le_bytes());
            assert_eq!(&record[26..30], &0x1038u32.to_le_bytes());
            record[..2].copy_from_slice(&0x1147u16.to_le_bytes());
            record[26..30].copy_from_slice(&id.to_le_bytes());
        })
    };
    let row = find(&with_id(0x1028), 396);
    assert_eq!(row.prototype, PdbProcedurePrototype::Ipi { id: 0x1028, tpi: Some(0x1038) });
    assert_eq!(row.prototype.tpi_index(), Some(0x1038));
    let row = find(&with_id(0x8000_1028), 396);
    assert_eq!(row.prototype, PdbProcedurePrototype::Ipi { id: 0x8000_1028, tpi: None });
    assert_eq!(row.prototype.tpi_index(), None);
}
