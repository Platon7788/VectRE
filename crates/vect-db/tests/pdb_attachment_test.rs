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

/// Возраст — часть ключа: PDB с тем же GUID от другой сборки (возраст образа
/// не тот, что записал компоновщик, старше или моложе) не прикладывается.
#[test]
fn a_pdb_of_the_same_guid_but_another_age_is_refused() {
    let file = std::fs::read(corpus("cond-x64-Od.exe")).unwrap();
    let pdb = std::fs::read(corpus("cond-x64-Od.pdb")).unwrap();
    // `RSDS`, GUID (16), возраст (u32).
    let at = file.windows(4).position(|w| w == b"RSDS").expect("a CodeView record") + 20;
    let age = u32::from_le_bytes(file[at..at + 4].try_into().unwrap());
    for other in [age + 1, age - 1] {
        let mut rebuilt = file.clone();
        rebuilt[at..at + 4].copy_from_slice(&other.to_le_bytes());
        let (db, img) = vect_db::open_with_pdb(&rebuilt, Some(&pdb)).unwrap();
        let status = vect_db::pdb_status(&db, img);
        assert!(matches!(status, vect_db::PdbStatus::Rejected(_)), "age {other}: {status:?}");
        assert!(vect_db::pdb_names(&db, img).is_empty(), "age {other}: no names from it");
    }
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

/// PDB рядом с образом — ссылка, чью цель правило путей не пропускает (Windows
/// её открывает, и она на этом диске): по ней не идут.
#[cfg(windows)]
#[test]
fn a_pdb_that_is_a_link_out_of_this_machine_is_not_followed() {
    let scratch = Scratch::new();
    let exe = scratch.0.join("cond-x64-Od.exe");
    std::fs::copy(corpus("cond-x64-Od.exe"), &exe).unwrap();
    let real = scratch.0.join("real.bin");
    std::fs::copy(corpus("cond-x64-Od.pdb"), &real).unwrap();
    let link = exe.with_extension("pdb");
    if !odd_link::odd_link(&real, &link) {
        return;
    }
    let (db, img) = vect_db::open_path_with_sidecar(&exe, &vect_image::Cancel::none()).unwrap();
    assert!(vect_db::sidecar_pdb(&exe).is_none() && vect_db::pdb_names(&db, img).is_empty());
}

#[cfg(windows)]
#[path = "../../vect-perf/tests/common/odd_link.rs"]
mod odd_link;
#[path = "helpers/pe_fixture.rs"]
mod pe_fixture;

/// DBG-1: отказ rdex читать каталог отладки — строка диагностики образа с
/// его кодом (группа ошибок по коду), и PDB к такому образу не
/// прикладывается, называя тот же код.
#[test]
fn a_refused_debug_directory_is_an_image_diagnostic_and_rejects_the_pdb() {
    let mut file = pe_fixture::x64().build();
    let slot = 0x98 + 112 + 6 * 8;
    file[slot..slot + 4].copy_from_slice(&0x3000u32.to_le_bytes());
    file[slot + 4..slot + 8].copy_from_slice(&27u32.to_le_bytes());
    let (db, img) = vect_db::open(&file).unwrap();
    let lines = vect_db::image_diagnostics(&db, img);
    let ours: Vec<_> = lines.iter().filter(|l| l.starts_with("debug directory: ")).collect();
    assert!(matches!(&ours[..], [l] if l.starts_with("debug directory: PE0237: ")), "{lines:?}");
    let groups = vect_db::group_diagnostics(lines);
    let group = groups.iter().find(|g| g.code.as_deref() == Some("PE0237")).unwrap();
    assert_eq!(group.level, vect_db::DiagLevel::Error);
    let pdb = std::fs::read(corpus("cond-x64-Od.pdb")).unwrap();
    let (db, img) = vect_db::open_with_pdb(&file, Some(&pdb)).unwrap();
    let vect_db::PdbStatus::Rejected(message) = vect_db::pdb_status(&db, img) else { panic!() };
    assert!(message.starts_with("PDB linkage: PE0237: "), "{message}");
}
