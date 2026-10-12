//! Incomplete dependency provenance reaches every consumer without duplication.

#[path = "helpers/pe_fixture.rs"]
mod pe_fixture;

use std::sync::Arc;

use vect_db::queries::Function;
use vect_db::{
    RegionPolicy, decompile, high, open, set_region_policy, signature, structure, types,
};
use vect_decomp::{Diagnostic, DiagnosticKind};

#[test]
fn excluded_signature_remains_partial_through_high_and_c() {
    // A fully supported leaf isolates metadata incompleteness from lifting,
    // stack analysis, budgets and external corpus/compiler dependencies.
    let pe = pe_fixture::x64().with_text(vec![0xB8, 7, 0, 0, 0, 0xC3]).build();
    let (mut db, img) = open(&pe).unwrap();
    let entry = pe_fixture::PREFERRED_BASE_64 + u64::from(pe_fixture::TEXT_RVA);
    let f = Function::new(&db, entry);
    assert!(signature(&db, img, f).done);
    assert!(high(&db, img, f).done);
    assert!(decompile(&db, img, f).done);

    set_region_policy(&mut db, img, Arc::from([(entry, RegionPolicy::Exclude)]));
    let f = Function::new(&db, entry);
    let sig = signature(&db, img, f);
    assert!(!sig.done);
    let proof: Vec<Diagnostic> = sig
        .diagnostics
        .iter()
        .filter(|d| d.kind == DiagnosticKind::ExcludedRegion)
        .cloned()
        .collect();
    assert_eq!(proof.len(), 1);
    assert_eq!(proof[0].addr, entry);
    assert!(proof[0].message.contains("excluded by the user"));

    let h = high(&db, img, f);
    let st = structure(&db, img, f);
    let t = types(&db, img, f);
    let c = decompile(&db, img, f);
    for (name, done, diagnostics) in [
        ("high", h.done, &h.diagnostics),
        ("structure", st.done, &st.diagnostics),
        ("types", t.done, &t.diagnostics),
        ("decompile", c.done, &c.diagnostics),
    ] {
        assert!(!done, "{name}: partial signature was consumed");
        let got: Vec<Diagnostic> = diagnostics
            .iter()
            .filter(|d| d.kind == DiagnosticKind::ExcludedRegion)
            .cloned()
            .collect();
        assert_eq!(got, proof, "{name}: preserve the original proof once");
    }
    assert!(!h.value.blocks.is_empty());
    assert!(!c.value.text.is_empty());
    assert_eq!(c.value.diagnostics, c.diagnostics);

    // Changing only the policy must invalidate the downstream status as well.
    set_region_policy(&mut db, img, Arc::from([(entry, RegionPolicy::Include)]));
    let f = Function::new(&db, entry);
    assert!(signature(&db, img, f).done);
    let c = decompile(&db, img, f);
    assert!(c.done, "{:?}", c.diagnostics);
    assert!(!c.diagnostics.iter().any(|d| d.kind == DiagnosticKind::ExcludedRegion));
}
