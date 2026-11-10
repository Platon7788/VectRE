//! Schema 6: маркеры и закладки листинга — переживают переоткрытие,
//! снимаются, уходят с образом; файл схемы 5 мигрирует (копия `.v5.bak`).

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use redb::{Database, ReadableDatabase, TableDefinition};
use vect_project::{ListingBookmark, ListingMark, Project};

fn tmp(tag: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!("vect-marks-{}-{n}-{tag}", std::process::id()));
    let _ = std::fs::remove_file(&p);
    p
}

struct Guard(Vec<PathBuf>);
impl Drop for Guard {
    fn drop(&mut self) {
        for p in &self.0 {
            let _ = std::fs::remove_file(p);
            let _ = std::fs::remove_file(vect_project::backup_path(p, 5));
        }
    }
}

const META: TableDefinition<&str, u64> = TableDefinition::new("meta");

fn red(label: &str) -> ListingMark {
    ListingMark { rgba: [214, 84, 84, 255], label: label.into() }
}

fn schema_on_disk(path: &Path) -> u64 {
    let db = Database::open(path).unwrap();
    let txn = db.begin_read().unwrap();
    txn.open_table(META).unwrap().get("schema_version").unwrap().unwrap().value()
}

#[test]
fn marks_and_bookmarks_survive_reopen_and_leave_with_the_image() {
    let path = tmp("p.vectre");
    let img = tmp("p.dmp");
    let _g = Guard(vec![path.clone(), img.clone()]);
    std::fs::write(&img, b"MDMP\0\0").unwrap();
    let id = {
        let p = Project::create(&path).unwrap();
        let id = p.add_image(&img, None).unwrap();
        p.set_listing_marks(id, &[0x10, 0x20, 0x30], Some(&red("check"))).unwrap();
        p.set_listing_marks(id, &[0x20], None).unwrap();
        let b = ListingBookmark { slot: Some(3), label: "mov eax, 1".into() };
        p.set_listing_bookmark(id, 0x40, Some(&b)).unwrap();
        p.set_listing_bookmark(id, 0x50, Some(&ListingBookmark { slot: None, label: "x".into() }))
            .unwrap();
        p.set_listing_bookmark(id, 0x50, None).unwrap();
        assert!(p.set_listing_marks(id + 7, &[0x10], Some(&red("no"))).is_err(), "no such image");
        id
    };
    let p = Project::open(&path).unwrap();
    let m = p.listing_marks_of_image(id).unwrap();
    assert_eq!(m.marks.keys().copied().collect::<Vec<_>>(), vec![0x10, 0x30]);
    assert_eq!(m.marks[&0x10], red("check"));
    assert_eq!(m.bookmarks.len(), 1);
    assert_eq!(m.bookmarks[&0x40], ListingBookmark { slot: Some(3), label: "mov eax, 1".into() });
    p.remove_image(id).unwrap();
    let id2 = p.add_image(&img, None).unwrap();
    assert_ne!(id2, id);
    assert_eq!(p.listing_marks_of_image(id).unwrap(), Default::default());
    assert_eq!(p.listing_marks_of_image(id2).unwrap(), Default::default());
}

#[test]
fn a_schema_5_file_migrates_and_takes_marks() {
    let path = tmp("v5.vectre");
    let img = tmp("v5.dmp");
    let _g = Guard(vec![path.clone(), img.clone()]);
    std::fs::write(&img, b"MDMP\0\0").unwrap();
    let id = {
        let p = Project::create(&path).unwrap();
        let id = p.add_image(&img, None).unwrap();
        p.set_comment(id, 0x20, "kept").unwrap();
        id
    };
    // Как файл сборки схемы 5: без таблиц маркеров, `schema_version = 5`.
    {
        let db = Database::open(&path).unwrap();
        let txn = db.begin_write().unwrap();
        txn.delete_table(TableDefinition::<(u64, u64), (u32, &str)>::new("listing_marks")).unwrap();
        txn.delete_table(TableDefinition::<(u64, u64), (Option<u8>, &str)>::new(
            "listing_bookmarks",
        ))
        .unwrap();
        txn.open_table(META).unwrap().insert("schema_version", 5).unwrap();
        txn.commit().unwrap();
    }
    let ro = Project::open_read(&path).unwrap();
    assert_eq!(ro.schema_version(), 5);
    assert_eq!(ro.listing_marks_of_image(id).unwrap(), Default::default(), "no tables yet");
    drop(ro);
    let p = Project::open(&path).unwrap();
    assert_eq!(p.migration().expect("migrated").from, 5);
    assert_eq!(p.comments_of_image(id).unwrap().get(&0x20).map(String::as_str), Some("kept"));
    p.set_listing_marks(id, &[0x20], Some(&red("after"))).unwrap();
    assert_eq!(p.listing_marks_of_image(id).unwrap().marks[&0x20], red("after"));
    drop(p);
    assert_eq!(schema_on_disk(&path), 6);
}
