//! Stripped fixtures verify the actual declarations chosen by the printer.
use vect_db::queries::Function;
use vect_db::{Database, ImageInput, PdbStatus, decompile, observe_decompiled_types};
use vect_decomp::abi::Abi;
use vect_decomp::c_print::{DeclPlace, DeclType, TypeObservation};
use vect_decomp::signature::ParamLoc;
use vect_symbols::{TpiRec, pdb_procedure_locals, pdb_tpi_for_procedures};

fn stripped(pe: &[u8]) -> (Database, ImageInput) {
    let (db, img) = vect_db::open(pe).expect("owned corpus PE");
    assert!(img.pdb(&db).is_none());
    assert!(img.cache_epoch(&db).is_none());
    (db, img)
}

#[test]
fn observability_does_not_change_the_production_print_or_erase_a_proved_pointer() {
    let pe = include_bytes!("../../../corpus/build/structs-x64-Od.exe");
    let (db, img) = stripped(pe);
    // Independent source map: structs.c weigh, DBI 0 / record 972 / RVA 0x1290.
    let f = Function::new(&db, 0x140001290);
    let normal = decompile(&db, img, f);
    let (actual, observations) = observe_decompiled_types(&db, img, f).expect("stripped image");
    assert_eq!(actual.done, normal.done);
    assert_eq!(actual.value, normal.value);
    assert!(actual.done, "{:?}", actual.diagnostics);
    assert_eq!(
        observations
            .iter()
            .filter(|d| { matches!(d.place, DeclPlace::Parameter { index: 0, .. }) })
            .count(),
        1,
        "the declaration must not include a forward prototype"
    );
    assert!(
        observations.iter().any(|d| {
            matches!(d.place, DeclPlace::Parameter { index: 0, .. }) && d.ty == DeclType::Pointer
        }),
        "positive pointer was not observed: {observations:?}\n{}",
        actual.value.text
    );
}

#[test]
fn generic_integer_spelling_is_unknown_without_positive_type_evidence() {
    let pe = include_bytes!("../../../corpus/build/cond-x64-Od.exe");
    let (db, img) = stripped(pe);
    let f = Function::new(&db, 0x140001210);
    let (actual, observations) = observe_decompiled_types(&db, img, f).expect("stripped image");
    assert!(actual.done, "{:?}", actual.diagnostics);
    // The integer carrier is not a signedness witness on this fixture.
    assert!(
        observations.iter().any(|d| {
            matches!(d.place, DeclPlace::Parameter { index: 0, .. }) && d.ty == DeclType::Unknown
        }),
        "no Unknown observation for parameter: {observations:?}\n{}",
        actual.value.text
    );
}

#[test]
fn floating_frame_declaration_is_observed_without_using_debug_names() {
    let pe = include_bytes!("../../../corpus/build/float-x86-Od.exe");
    let (db, img) = stripped(pe);
    // average; only the prediction is checked. Its legacy PDB variable
    // has no explicit role or lifetime, so this is not an accuracy join.
    let f = Function::new(&db, 0x401000);
    let (actual, observations) = observe_decompiled_types(&db, img, f).expect("stripped image");
    assert!(actual.done, "{:?}", actual.diagnostics);
    assert!(
        observations.iter().any(|d| {
            matches!(d.place, DeclPlace::Frame { offset: -16, .. })
                && d.ty == DeclType::Float { bytes: 8 }
        }),
        "a retained double frame declaration was lost: {observations:?}\n{}",
        actual.value.text
    );
}

#[test]
fn explicit_debug_attachment_is_not_a_valid_input_to_the_blind_observer() {
    let pe = include_bytes!("../../../corpus/build/cond-x64-Od.exe");
    let pdb = include_bytes!("../../../corpus/build/cond-x64-Od.pdb");
    let (db, img) = vect_db::open_with_pdb(pe, Some(pdb)).expect("owned fixture with debug info");
    assert!(img.pdb(&db).is_some());
    let f = Function::new(&db, 0x140001210);
    assert!(observe_decompiled_types(&db, img, f).is_none());
}

#[test]
fn proved_pe32_tail_reports_only_its_real_formal() {
    let pe = include_bytes!("../../../corpus/build/lua-x86-O2.exe");
    let (db, img) = stripped(pe);
    let f = Function::new(&db, 0x42c4a6);
    let (body, prediction) = observe_decompiled_types(&db, img, f).unwrap();
    assert!(
        body.done
            && body.value.text.contains("__declspec(naked) double __cdecl sub_42C4A6(double a0)")
    );
    assert_eq!(
        prediction,
        [TypeObservation {
            place: DeclPlace::Parameter {
                index: 0,
                loc: ParamLoc::Stack { offset: 4 },
                storage_bytes: 8
            },
            ty: DeclType::Float { bytes: 8 },
        }]
    );
}

#[test]
fn native_reference_and_blind_prediction_agree_on_placement_not_on_spelling() {
    let weigh = two_sides(
        include_bytes!("../../../corpus/build/structs-x64-Od.exe"),
        include_bytes!("../../../corpus/build/structs-x64-Od.pdb"),
        0x140001290,
        972,
    );
    assert_eq!(weigh.0, DeclType::Pointer);
    assert!(matches!(weigh.1, TpiRec::Ptr { size: 8, .. }));

    let sign = two_sides(
        include_bytes!("../../../corpus/build/cond-x64-Od.exe"),
        include_bytes!("../../../corpus/build/cond-x64-Od.pdb"),
        0x140001210,
        916,
    );
    assert_eq!(sign.0, DeclType::Unknown);
    assert_eq!(sign.1, TpiRec::Int { signed: true, size: 4 });
}

fn two_sides(pe: &[u8], pdb: &[u8], entry: u64, procedure: u32) -> (DeclType, TpiRec) {
    let (db, img) = stripped(pe);
    let f = Function::new(&db, entry);
    let (body, prediction) = observe_decompiled_types(&db, img, f).unwrap();
    assert!(body.done);
    let gp0 = Abi::for_bits(64).int_args[0];
    let mut slot = prediction.iter().filter(|o| {
        matches!(o.place, DeclPlace::Parameter { loc: ParamLoc::Reg(v), .. }
            if v.space == gp0.space && v.offset == gp0.offset)
    });
    let predicted = slot.next().expect("unique declared Win64 GP entry slot").ty;
    assert!(slot.next().is_none());

    // Load the compiler truth only after finished stripped output. The
    // expected native record and entry are independently pinned in Q0 1.4.
    assert_eq!(vect_db::validate_pdb(img.parsed(&db), Some(pdb)), PdbStatus::Accepted);
    let from_pdb = pdb_procedure_locals(pdb).unwrap();
    let exact = from_pdb.iter().find(|f| f.module == 0 && f.record == procedure).unwrap();
    let index = exact.prototype.tpi_index().unwrap();
    let (graph, prototypes) = pdb_tpi_for_procedures(pdb, &[], &[index]).unwrap();
    let prototype = &prototypes[&index];
    assert_eq!(prototype.args.len(), 1);
    assert_eq!(prototype.call, 0);
    assert!(
        !prototype.variadic && !prototype.cxx_return_udt && prototype.this_adjustment.is_none()
    );
    (predicted, graph.get(prototype.args[0]).unwrap().clone())
}
