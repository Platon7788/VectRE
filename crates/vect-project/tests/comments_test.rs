//! B9a: пользовательские комментарии листинга — `.vectre`-таблица,
//! reopen жив, undo восстанавливает предыдущее значение (в т.ч. отсутствие).

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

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
    }
}

fn write_mdmp(path: &Path) {
    std::fs::write(path, b"MDMP\x00\x00").unwrap();
}

#[test]
fn comments_persist_across_reopen_and_are_indexed_per_image() {
    let path = temp_vectre("persist");
    let _g = Guard(&path);
    let a = path.with_extension("a.dmp");
    let b = path.with_extension("b.dmp");
    write_mdmp(&a);
    write_mdmp(&b);
    let _ga = Guard(&a);
    let _gb = Guard(&b);
    let (id_a, id_b) = {
        let project = Project::create(&path).unwrap();
        let id_a = project.add_image(&a, None).unwrap();
        let id_b = project.add_image(&b, None).unwrap();
        project.set_comment(id_a, 0x1000, "entry check").unwrap();
        project.set_comment(id_a, 0x1010, "loop head").unwrap();
        project.set_comment(id_b, 0x1000, "vtable ptr").unwrap();
        (id_a, id_b)
    };
    let project = Project::open(&path).unwrap();
    let a_map = project.comments_of_image(id_a).unwrap();
    assert_eq!(a_map.get(&0x1000).map(String::as_str), Some("entry check"));
    assert_eq!(a_map.get(&0x1010).map(String::as_str), Some("loop head"));
    assert_eq!(a_map.len(), 2);
    let b_map = project.comments_of_image(id_b).unwrap();
    assert_eq!(b_map.get(&0x1000).map(String::as_str), Some("vtable ptr"));
    assert_eq!(b_map.len(), 1);
    // Общая таблица содержит обоих.
    let all = project.comments().unwrap();
    assert_eq!(all.len(), 3);
}

#[test]
fn setting_empty_comment_removes_it() {
    let path = temp_vectre("clear");
    let _g = Guard(&path);
    let a = path.with_extension("a.dmp");
    write_mdmp(&a);
    let _ga = Guard(&a);
    let project = Project::create(&path).unwrap();
    let id = project.add_image(&a, None).unwrap();
    project.set_comment(id, 0x1000, "will-go").unwrap();
    assert!(project.comments_of_image(id).unwrap().contains_key(&0x1000));
    // trim -> пусто.
    project.set_comment(id, 0x1000, "   ").unwrap();
    assert!(!project.comments_of_image(id).unwrap().contains_key(&0x1000));
}

#[test]
fn undo_restores_previous_comment_text_or_absence() {
    let path = temp_vectre("undo");
    let _g = Guard(&path);
    let a = path.with_extension("a.dmp");
    write_mdmp(&a);
    let _ga = Guard(&a);
    let project = Project::create(&path).unwrap();
    let id = project.add_image(&a, None).unwrap();
    // Первый: не было → "hi".
    project.set_comment(id, 0x1000, "hi").unwrap();
    // Второй: "hi" → "bye".
    project.set_comment(id, 0x1000, "bye").unwrap();
    assert_eq!(project.comments_of_image(id).unwrap()[&0x1000], "bye");
    // Undo: обратно "hi".
    project.undo().unwrap();
    assert_eq!(project.comments_of_image(id).unwrap()[&0x1000], "hi");
    // Undo: обратно к отсутствию.
    project.undo().unwrap();
    assert!(project.comments_of_image(id).unwrap().is_empty());
}

#[test]
fn undo_after_delete_restores_the_text() {
    let path = temp_vectre("undo-del");
    let _g = Guard(&path);
    let a = path.with_extension("a.dmp");
    write_mdmp(&a);
    let _ga = Guard(&a);
    let project = Project::create(&path).unwrap();
    let id = project.add_image(&a, None).unwrap();
    project.set_comment(id, 0x1000, "keep").unwrap();
    project.set_comment(id, 0x1000, "").unwrap(); // delete
    assert!(project.comments_of_image(id).unwrap().is_empty());
    project.undo().unwrap();
    assert_eq!(project.comments_of_image(id).unwrap()[&0x1000], "keep");
}

#[test]
fn empty_project_has_no_comments_and_no_table_yet() {
    let path = temp_vectre("empty");
    let _g = Guard(&path);
    let project = Project::create(&path).unwrap();
    assert!(project.comments().unwrap().is_empty());
    assert!(project.comments_of_image(42).unwrap().is_empty());
}
