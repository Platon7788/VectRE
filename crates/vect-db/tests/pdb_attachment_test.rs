//! Attachment controls use independently built x86/x64 compiler PDBs.
mod common;
use std::path::PathBuf;

fn corpus(name: &str) -> PathBuf {
    common::corpus::corpus_dir().join("build").join(name)
}

#[test]
fn foreign_pdb_is_refused_before_names_or_types_are_consumed() {
    let file = std::fs::read(corpus("cond-x64-Od.exe")).unwrap();
    let foreign = std::fs::read(corpus("cond-x86-Od.pdb")).unwrap();
    let (db, img) = vect_db::open_with_pdb(&file, Some(&foreign)).unwrap();
    assert!(vect_db::pdb_names(&db, img).is_empty(), "a foreign PDB must not rename this image");
    let good = std::fs::read(corpus("cond-x64-Od.pdb")).unwrap();
    let addr = vect_symbols::pdb_functions(&good, img.parsed(&db).base())
        .unwrap()
        .into_iter()
        .find(|f| f.name == "sign")
        .unwrap()
        .addr;
    let types = vect_db::types(&db, img, vect_db::queries::Function::new(&db, addr));
    assert!(!types.done);
    assert!(types.diagnostics.iter().any(|d| d.kind == vect_decomp::DiagnosticKind::PdbTypes));
    let diagnostics = vect_db::image_diagnostics(&db, img);
    assert!(
        diagnostics.iter().any(|d| d.contains("PDB") && d.contains("mismatch")),
        "attachment rejection must be visible without a decompilation: {diagnostics:?}"
    );
}

#[test]
fn matching_pdb_is_accepted_and_names_are_kept() {
    for arch in ["x86", "x64"] {
        let file = std::fs::read(corpus(&format!("cond-{arch}-Od.exe"))).unwrap();
        let pdb = std::fs::read(corpus(&format!("cond-{arch}-Od.pdb"))).unwrap();
        let (db, img) = vect_db::open_with_pdb(&file, Some(&pdb)).unwrap();
        assert!(vect_db::pdb_names(&db, img).values().any(|n| n == "sign" || n == "_sign"));
        assert!(!vect_db::image_diagnostics(&db, img).iter().any(|d| d.contains("PDB")));
    }
}

#[test]
fn malformed_pdb_is_diagnosed_without_requesting_types() {
    let file = std::fs::read(corpus("cond-x64-Od.exe")).unwrap();
    let (db, img) = vect_db::open_with_pdb(&file, Some(b"invalid PDB")).unwrap();
    assert!(vect_db::pdb_names(&db, img).is_empty());
    assert!(vect_db::image_diagnostics(&db, img).iter().any(|d| d.contains("PDB")));
}

#[test]
fn all_executable_procedures_are_discovery_seeds_in_both_modes() {
    for arch in ["x86", "x64"] {
        let file = std::fs::read(corpus(&format!("cond-{arch}-Od.exe"))).unwrap();
        let pdb = std::fs::read(corpus(&format!("cond-{arch}-Od.pdb"))).unwrap();
        let (db, img) = vect_db::open_with_pdb(&file, Some(&pdb)).unwrap();
        let image = img.parsed(&db);
        let truth = vect_symbols::pdb_functions(&pdb, image.base()).unwrap();
        let found = vect_db::queries::functions(&db, img);
        for f in truth.iter().filter(|f| f.len > 0 && image.is_executable(f.addr)) {
            assert!(
                found.binary_search(&f.addr).is_ok(),
                "{arch} PDB start {:x} {} missing",
                f.addr,
                f.name
            );
        }
    }
}

#[test]
fn public_only_labels_and_aliases_are_searchable() {
    use std::collections::BTreeMap;
    let file = std::fs::read(corpus("cond-x64-Od.exe")).unwrap();
    let pdb = std::fs::read(corpus("cond-x64-Od.pdb")).unwrap();
    let (db, img) = vect_db::open_with_pdb(&file, Some(&pdb)).unwrap();
    let base = img.parsed(&db).base();
    let procs = vect_symbols::pdb_functions(&pdb, base).unwrap();
    let public = vect_symbols::pdb_public_functions(&pdb, base).unwrap();
    let candidates: Vec<_> = public
        .iter()
        .filter(|f| {
            img.parsed(&db).is_executable(f.addr)
                && !procs.iter().any(|p| p.addr == f.addr && p.name == f.name)
        })
        .collect();
    assert!(!candidates.is_empty(), "the fixture must contain independently recorded public names");
    let found = vect_db::queries::functions(&db, img);
    let names = vect_db::plain_function_names(&db, img, found);
    let overlay = BTreeMap::new();
    let searchable: Vec<_> =
        candidates.into_iter().filter(|f| found.binary_search(&f.addr).is_ok()).take(8).collect();
    assert!(!searchable.is_empty(), "the public search oracle must exercise discovered functions");
    for f in searchable {
        let query = vect_db::SearchQuery {
            mode: vect_db::SearchMode::Name,
            query: &f.name,
            insn_addr: None,
            names: &names,
            overlay: &overlay,
        };
        let hits = vect_db::search_with(
            &db,
            img,
            &query,
            &vect_db::SearchOptions { whole: true, ..Default::default() },
        )
        .unwrap();
        assert!(
            hits.iter().any(|hit| hit.addr == f.addr),
            "public {} at {:x} missing",
            f.name,
            f.addr
        );
    }
}

#[test]
fn replacing_pdb_bytes_invalidates_identity_names_and_persisted_index_stamp() {
    use salsa::Setter as _;
    use std::sync::Arc;
    let file = std::fs::read(corpus("cond-x64-Od.exe")).unwrap();
    let pdb = std::fs::read(corpus("cond-x64-Od.pdb")).unwrap();
    let (mut db, img) = vect_db::open_with_pdb(&file, None).unwrap();
    let missing = vect_db::discovery_facts(&db, img);
    img.set_pdb(&mut db).to(Some(Arc::from(pdb)));
    assert_eq!(vect_db::pdb_status(&db, img), &vect_db::PdbStatus::Accepted);
    assert!(!vect_db::pdb_names(&db, img).is_empty());
    let present = vect_db::discovery_facts(&db, img);
    assert_ne!(missing, present);
    assert_eq!(present, vect_db::discovery_facts(&db, img));
    img.set_pdb(&mut db).to(Some(Arc::from(&b"invalid"[..])));
    assert!(matches!(vect_db::pdb_status(&db, img), vect_db::PdbStatus::Rejected(_)));
    assert!(vect_db::pdb_names(&db, img).is_empty());
    assert_eq!(missing, vect_db::discovery_facts(&db, img));
}

struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        let stamp =
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        let path =
            std::env::temp_dir().join(format!("vectre-pdb-control-{}-{stamp}", std::process::id()));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn renamed_image_uses_the_rsds_basename_and_prefers_a_matching_sidecar() {
    let scratch = Scratch::new();
    let renamed = scratch.0.join("renamed.exe");
    std::fs::copy(corpus("cond-x64-Od.exe"), &renamed).unwrap();
    std::fs::copy(corpus("cond-x64-Od.pdb"), scratch.0.join("cond-x64-Od.pdb")).unwrap();
    std::fs::copy(corpus("cond-x86-Od.pdb"), scratch.0.join("renamed.pdb")).unwrap();
    let (db, img) = vect_db::open_path_with_sidecar(&renamed, &vect_image::Cancel::none()).unwrap();
    assert_eq!(vect_db::pdb_status(&db, img), &vect_db::PdbStatus::Accepted);
    assert!(vect_db::pdb_names(&db, img).values().any(|n| n == "sign"));
}
