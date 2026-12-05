//! Таблицы знаний (SCR-1: `encoding_policy`, `class_names`,
//! `region_policy`) и их каскад при удалении образа.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};
use vect_project::{ListingBookmark, ListingMark, Project};

fn tmp(tag: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!("vect-knowledge-{}-{n}-{tag}", std::process::id()));
    let _ = std::fs::remove_file(&p);
    p
}

struct Guard(Vec<PathBuf>);
impl Drop for Guard {
    fn drop(&mut self) {
        for p in &self.0 {
            let _ = std::fs::remove_file(p);
        }
    }
}

/// Образ со всем, что человек может о нём сказать.
fn told_everything(project: &Project, img: &std::path::Path) -> u64 {
    let id = project.add_image(img, None).unwrap();
    project.rename_function(id, 0x10, "named").unwrap();
    project.set_comment(id, 0x20, "note").unwrap();
    project.add_user_function(id, 0x30).unwrap();
    project.set_region_policy(id, 0x40, "exclude").unwrap();
    project.set_encoding_policy(id, Some("windows-1251")).unwrap();
    project.set_class_name(id, "00ab", "CActor").unwrap();
    let mark = ListingMark { rgba: [1, 2, 3, 4], label: "here".into() };
    project.set_listing_marks(id, &[0x50], Some(&mark)).unwrap();
    let bookmark = ListingBookmark { slot: Some(3), label: "there".into() };
    project.set_listing_bookmark(id, 0x60, Some(&bookmark)).unwrap();
    id
}

/// Всё, что уходит с записью образа, переносится: в другой образ импортом и в
/// другой проект вместе с образом; второй импорт ничего не добавляет, другое
/// значение остаётся и считается.
#[test]
fn everything_the_user_said_about_an_image_moves_with_it() {
    let (path, to) = (tmp("from.vectre"), tmp("to.vectre"));
    let (img, other) = (tmp("from.dmp"), tmp("other.dmp"));
    let _g = Guard(vec![path.clone(), to.clone(), img.clone(), other.clone()]);
    std::fs::write(&img, b"MDMP\0\0").unwrap();
    std::fs::write(&other, b"MDMP\0\x01").unwrap();
    let project = Project::create(&path).unwrap();
    let id = told_everything(&project, &img);
    let told = project.image_knowledge(id).unwrap();

    let dst = Project::create(&to).unwrap();
    let target = dst.add_image(&other, None).unwrap();
    let first = dst.import_knowledge(target, &told, "import:test").unwrap();
    assert_eq!((first.imported(), first.kept), (8, 0), "{first:?}");
    assert_eq!(dst.image_knowledge(target).unwrap(), told);
    let again = dst.import_knowledge(target, &told, "import:test").unwrap();
    assert_eq!((again.imported(), again.kept), (0, 0), "{again:?}");

    dst.set_encoding_policy(target, Some("utf-8")).unwrap();
    dst.set_class_name(target, "00ab", "CPawn").unwrap();
    let mark = ListingMark { rgba: [1, 2, 3, 4], label: "elsewhere".into() };
    dst.set_listing_marks(target, &[0x50], Some(&mark)).unwrap();
    let ours = dst.image_knowledge(target).unwrap();
    let clash = dst.import_knowledge(target, &told, "import:test").unwrap();
    assert_eq!((clash.imported(), clash.kept), (0, 3), "{clash:?}");
    assert_eq!(dst.image_knowledge(target).unwrap(), ours, "the target's own values stay");

    let moved = dst.import_image(&project.export_image(id).unwrap()).unwrap();
    assert_eq!(dst.image_knowledge(moved).unwrap(), told);
}

/// PDB, указанный отдельно, — знание; соседний находится сам. Занятый слот
/// закладки не переходит и считается: у слота один адрес.
#[test]
fn a_chosen_pdb_and_a_taken_bookmark_slot_are_not_dropped_silently() {
    let (path, img) = (tmp("slot.vectre"), tmp("slot.dmp"));
    let (near, far) = (img.with_extension("pdb"), tmp("far.pdb"));
    let _g = Guard(vec![path.clone(), img.clone(), near.clone(), far.clone()]);
    std::fs::write(&img, [0x4D, 0x44, 0x4D, 0x50]).unwrap();
    std::fs::write(&near, "pdb").unwrap();
    std::fs::write(&far, "pdb").unwrap();
    let p = Project::create(&path).unwrap();
    let beside = p.add_image(&img, Some(&near)).unwrap();
    assert!(p.image_knowledge(beside).unwrap().is_empty());
    let from = p.add_image(&img, Some(&far)).unwrap();
    let mark = |label: &str| ListingBookmark { slot: Some(1), label: label.into() };
    p.set_listing_bookmark(from, 0x1000, Some(&mark("ours"))).unwrap();
    let told = p.image_knowledge(from).unwrap();

    let to = p.add_image(&img, None).unwrap();
    p.set_listing_bookmark(to, 0x9000, Some(&mark("theirs"))).unwrap();
    let report = p.import_all_knowledge(to, &told, "import:test").unwrap();
    assert_eq!(report.kept, 1);
    assert_eq!(p.image(to).unwrap().unwrap().pdb, None, "all or nothing");
    let report = p.import_knowledge(to, &told, "import:test").unwrap();
    assert_eq!((report.imported(), report.kept), (2, 1));
    let got = p.image_knowledge(to).unwrap();
    assert_eq!(got.pdb, told.pdb);
    assert_eq!(got.marks.bookmarks[&0x9000], mark("theirs"));
    assert_eq!(got.marks.bookmarks[&0x1000].slot, None);
}

const REGION_POLICY: TableDefinition<(u64, u64), &str> = TableDefinition::new("region_policy");

#[test]
fn knowledge_tables_round_trip_and_go_with_their_image() {
    let path = tmp("k.vectre");
    let img = tmp("k.dmp");
    let _g = Guard(vec![path.clone(), img.clone()]);
    std::fs::write(&img, b"MDMP\0\0").unwrap();
    let project = Project::create(&path).unwrap();
    let id = project.add_image(&img, None).unwrap();
    assert!(project.set_encoding_policy(id, Some("windows-1251")).unwrap());
    assert!(!project.set_encoding_policy(id, Some("windows-1251")).unwrap());
    assert_eq!(project.encoding_policy(id).unwrap().as_deref(), Some("windows-1251"));
    assert!(project.set_class_name(id, "00ab", "CActor").unwrap());
    assert!(project.set_class_name(id, "00ac", "CPawn").unwrap());
    assert_eq!(project.class_names_of_image(id).unwrap().len(), 2);
    assert!(project.set_class_name(id, "00ac", " ").unwrap(), "empty name clears");
    assert_eq!(project.class_names_of_image(id).unwrap().len(), 1);
    project.set_region_policy(id, 0x1000, "exclude").unwrap();
    assert!(project.set_encoding_policy(99, Some("utf-8")).is_err(), "unknown image refused");

    project.remove_image(id).unwrap();
    let again = project.add_image(&img, None).unwrap();
    assert!(project.encoding_policy(again).unwrap().is_none());
    assert!(project.class_names_of_image(again).unwrap().is_empty());
    assert!(project.region_policies_of_image(again).unwrap().is_empty());
    drop(project);
    let db = Database::open(&path).unwrap();
    let txn = db.begin_read().unwrap();
    assert!(txn.open_table(REGION_POLICY).unwrap().get((id, 0x1000)).unwrap().is_none());
}
