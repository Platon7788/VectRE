//! Overlay имён функций: ключ `(image_id, rva)`, имя — value; reopen жив.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use redb::{Database, TableDefinition};
use vect_project::Project;

fn temp_vectre(tag: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let path =
        std::env::temp_dir().join(format!("vect-project-{}-{n}-{tag}.vectre", std::process::id()));
    let _ = std::fs::remove_file(&path);
    path
}

struct Guard<'a>(&'a Path);
impl Drop for Guard<'_> {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(self.0);
        // Миграция схемы 1 оставляет `<файл>.v1.bak` рядом — тоже наш.
        for v in 1..=3 {
            let _ = std::fs::remove_file(vect_project::backup_path(self.0, v));
        }
    }
}

fn write_mdmp(path: &Path) {
    std::fs::write(path, b"MDMP\x00\x00").unwrap();
}

type ImageRow = (&'static str, &'static str, Option<&'static str>, &'static [u8]);

const META: TableDefinition<&str, u64> = TableDefinition::new("meta");
const IMAGES: TableDefinition<u64, ImageRow> = TableDefinition::new("images");
const OVERLAY_V1: TableDefinition<u64, &str> = TableDefinition::new("overlay");
const OPS_V1: TableDefinition<u64, (&str, u64, Option<&str>, &str)> = TableDefinition::new("ops");

fn write_schema1(
    path: &Path,
    images: &[(u64, &str)],
    overlay: &[(u64, &str)],
    ops: &[(u64, u64, Option<&str>, &str)],
) {
    let db = Database::create(path).unwrap();
    let txn = db.begin_write().unwrap();
    {
        let mut meta = txn.open_table(META).unwrap();
        meta.insert("schema_version", 1u64).unwrap();
        meta.insert("created", 0u64).unwrap();
        let mut table = txn.open_table(IMAGES).unwrap();
        let sha = [0u8; 32];
        for &(id, stored) in images {
            table.insert(id, (stored, "pe", None, sha.as_slice())).unwrap();
        }
        let mut overlay_t = txn.open_table(OVERLAY_V1).unwrap();
        for &(addr, name) in overlay {
            overlay_t.insert(addr, name).unwrap();
        }
        let mut ops_t = txn.open_table(OPS_V1).unwrap();
        for &(seq, addr, old, new) in ops {
            ops_t.insert(seq, ("rename", addr, old, new)).unwrap();
        }
    }
    txn.commit().unwrap();
}

#[test]
fn annotation_keys_are_va_minus_base_and_round_trip_below_the_base() {
    use vect_project::{ImageKind, annotation_key, annotation_va, input_annotation_key};
    let base = 0x140000000;
    // PE: the key is the RVA — the same numbers every earlier build wrote.
    assert_eq!(annotation_key(0x140001000, base), 0x1000);
    assert_eq!(annotation_key(base, base), 0);
    assert_eq!(annotation_va(0x1000, base), 0x140001000);
    // A dump's base is its first module; code below it (other modules, JIT)
    // gets its own key instead of collapsing onto 0 (RV-H H3, finding 5).
    let dump_base = 0x7ff6_0000_0000;
    let low_a = 0x7ff5_0000_1000;
    let low_b = 0x0000_0200_0000;
    let (ka, kb) = (annotation_key(low_a, dump_base), annotation_key(low_b, dump_base));
    assert_ne!(ka, kb);
    assert_ne!(ka, 0);
    assert_eq!(annotation_va(ka, dump_base), low_a);
    assert_eq!(annotation_va(kb, dump_base), low_b);
    // Typed addresses: a PE address below the base is an RVA already; a
    // dump address is always a VA.
    assert_eq!(input_annotation_key(0x140001000, base, ImageKind::Pe), 0x1000);
    assert_eq!(input_annotation_key(0x1000, base, ImageKind::Pe), 0x1000);
    assert_eq!(input_annotation_key(low_a, dump_base, ImageKind::Minidump), ka);
    assert_eq!(input_annotation_key(dump_base + 0x10, dump_base, ImageKind::Minidump), 0x10);
}

/// RV-H H3 (8): a write for an image the project does not have is refused
/// and leaves nothing behind — no orphan rows, no journal entry.
#[test]
fn annotations_for_an_unknown_image_are_refused() {
    let path = temp_vectre("unknown-image");
    let _g = Guard(&path);
    let project = Project::create(&path).unwrap();
    let scratch = (1u64 << 63) | 0x1234;
    for id in [1, scratch] {
        assert!(matches!(
            project.rename_function(id, 0x10, "x"),
            Err(vect_project::Error::MissingPath(_))
        ));
        assert!(matches!(
            project.set_comment(id, 0x10, "x"),
            Err(vect_project::Error::MissingPath(_))
        ));
        assert!(matches!(
            project.add_user_function(id, 0x10),
            Err(vect_project::Error::MissingPath(_))
        ));
    }
    assert!(project.names().unwrap().is_empty());
    assert!(project.comments().unwrap().is_empty());
    assert!(project.user_functions().unwrap().is_empty());
    assert!(matches!(project.undo(), Err(vect_project::Error::NothingToUndo)));
    assert_eq!(project.revision().unwrap(), 0, "a refused write does not bump the revision");
}

#[test]
fn rename_survives_reopen() {
    let path = temp_vectre("rename");
    let _g = Guard(&path);
    let img = path.with_extension("img.dmp");
    write_mdmp(&img);
    let _gi = Guard(&img);
    {
        let project = Project::create(&path).unwrap();
        assert_eq!(project.add_image(&img, None).unwrap(), 1);
        assert_eq!(project.name_of(1, 0x140001000).unwrap(), None);
        project.rename_function(1, 0x140001000, "parse_header").unwrap();
        assert_eq!(project.name_of(1, 0x140001000).unwrap().as_deref(), Some("parse_header"));
        assert_eq!(project.name_of(1, 0x140001001).unwrap(), None);
    }
    let project = Project::open(&path).unwrap();
    assert_eq!(project.name_of(1, 0x140001000).unwrap().as_deref(), Some("parse_header"));
    assert_eq!(project.name_of(1, 0x140001001).unwrap(), None);
}

#[test]
fn two_images_same_rva_keep_distinct_names_after_reopen() {
    let path = temp_vectre("two-rva");
    let _g = Guard(&path);
    let a = path.with_extension("a.dmp");
    let b = path.with_extension("b.dmp");
    write_mdmp(&a);
    write_mdmp(&b);
    let _ga = Guard(&a);
    let _gb = Guard(&b);
    let rva = 0x1000;
    let (id_a, id_b) = {
        let project = Project::create(&path).unwrap();
        let id_a = project.add_image(&a, None).unwrap();
        let id_b = project.add_image(&b, None).unwrap();
        assert_ne!(id_a, id_b);
        project.rename_function(id_a, rva, "alpha").unwrap();
        project.rename_function(id_b, rva, "beta").unwrap();
        assert_eq!(project.name_of(id_a, rva).unwrap().as_deref(), Some("alpha"));
        assert_eq!(project.name_of(id_b, rva).unwrap().as_deref(), Some("beta"));
        (id_a, id_b)
    };
    let project = Project::open(&path).unwrap();
    assert_eq!(project.name_of(id_a, rva).unwrap().as_deref(), Some("alpha"));
    assert_eq!(project.name_of(id_b, rva).unwrap().as_deref(), Some("beta"));
}

#[test]
fn schema1_one_image_migrates_overlay_onto_that_id() {
    let path = temp_vectre("schema1-one");
    let _g = Guard(&path);
    write_schema1(
        &path,
        &[(7, r"C:\solo.exe")],
        &[(0x1000, "parse_header")],
        &[(1, 0x1000, None, "parse_header")],
    );
    let project = Project::open(&path).unwrap();
    assert_eq!(project.name_of(7, 0x1000).unwrap().as_deref(), Some("parse_header"));
    assert_eq!(project.name_of(1, 0x1000).unwrap(), None);
    project.undo().unwrap();
    assert_eq!(project.name_of(7, 0x1000).unwrap(), None);
}

#[test]
fn schema1_two_images_does_not_guess_overlay() {
    let path = temp_vectre("schema1-two");
    let _g = Guard(&path);
    write_schema1(&path, &[(1, r"C:\a.exe"), (2, r"C:\b.exe")], &[(0x1000, "parse_header")], &[]);
    let err = match Project::open(&path) {
        Ok(_) => panic!("schema 1 overlay with two images must not open"),
        Err(e) => e,
    };
    let text = err.to_string();
    assert!(text.contains("overlay") || text.contains("schema"), "{text}");
    assert!(text.contains('2') || text.contains("image"), "{text}");
}

#[test]
fn schema1_two_images_empty_overlay_opens() {
    let path = temp_vectre("schema1-two-empty");
    let _g = Guard(&path);
    write_schema1(&path, &[(1, r"C:\a.exe"), (2, r"C:\b.exe")], &[], &[]);
    let project = Project::open(&path).unwrap();
    assert_eq!(project.images().unwrap().len(), 2);
    assert_eq!(project.name_of(1, 0x1000).unwrap(), None);
}
