//! Маркеры и закладки листинга — переживают переоткрытие, снимаются,
//! уходят с образом (файл схемы 5 без них — `migrate_schemas_test`).

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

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
        }
    }
}

fn red(label: &str) -> ListingMark {
    ListingMark { rgba: [214, 84, 84, 255], label: label.into() }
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
