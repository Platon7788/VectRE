//! B9b (2026-09-23): пользовательские seed'ы «Make function here» —
//! `.vectre`-таблица, reopen жив, undo восстанавливает предыдущее наличие
//! (в т.ч. отсутствие).

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use vect_project::Project;

fn temp_vectre(tag: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir()
        .join(format!("vect-project-uf-{}-{n}-{tag}.vectre", std::process::id()));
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
fn user_functions_persist_across_reopen_and_are_indexed_per_image() {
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
        // Два seed'а у образа A и один у B — проверяет per-image scope.
        assert!(project.add_user_function(id_a, 0x1000).unwrap());
        assert!(project.add_user_function(id_a, 0x2000).unwrap());
        assert!(project.add_user_function(id_b, 0x1000).unwrap());
        (id_a, id_b)
    };
    let project = Project::open(&path).unwrap();
    let a_seeds = project.user_functions_of_image(id_a).unwrap();
    assert_eq!(a_seeds, vec![0x1000, 0x2000]);
    let b_seeds = project.user_functions_of_image(id_b).unwrap();
    assert_eq!(b_seeds, vec![0x1000]);
    // Общая карта содержит обоих.
    let all = project.user_functions().unwrap();
    assert_eq!(all.len(), 2);
    assert_eq!(all[&id_a].len(), 2);
    assert_eq!(all[&id_b].len(), 1);
}

#[test]
fn add_user_function_is_idempotent_and_returns_whether_new() {
    let path = temp_vectre("idemp");
    let _g = Guard(&path);
    let a = path.with_extension("a.dmp");
    write_mdmp(&a);
    let _ga = Guard(&a);
    let project = Project::create(&path).unwrap();
    let id = project.add_image(&a, None).unwrap();
    assert!(project.add_user_function(id, 0x1000).unwrap(), "first add is new");
    assert!(!project.add_user_function(id, 0x1000).unwrap(), "second is no-op");
    // Обе записи в ops-журнале — undo пойдёт по обеим.
    assert_eq!(project.user_functions_of_image(id).unwrap(), vec![0x1000]);
}

#[test]
fn remove_user_function_returns_true_only_if_actually_present() {
    let path = temp_vectre("remove");
    let _g = Guard(&path);
    let a = path.with_extension("a.dmp");
    write_mdmp(&a);
    let _ga = Guard(&a);
    let project = Project::create(&path).unwrap();
    let id = project.add_image(&a, None).unwrap();
    assert!(!project.remove_user_function(id, 0x1000).unwrap(), "nothing to remove");
    project.add_user_function(id, 0x1000).unwrap();
    assert!(project.remove_user_function(id, 0x1000).unwrap());
    assert!(project.user_functions_of_image(id).unwrap().is_empty());
}

#[test]
fn undo_restores_previous_presence_across_add_and_remove() {
    let path = temp_vectre("undo");
    let _g = Guard(&path);
    let a = path.with_extension("a.dmp");
    write_mdmp(&a);
    let _ga = Guard(&a);
    let project = Project::create(&path).unwrap();
    let id = project.add_image(&a, None).unwrap();
    // add → remove → add — три записи в ops-журнале.
    project.add_user_function(id, 0x1000).unwrap();
    project.remove_user_function(id, 0x1000).unwrap();
    project.add_user_function(id, 0x1000).unwrap();
    assert_eq!(project.user_functions_of_image(id).unwrap(), vec![0x1000]);
    // Откатываем последний add: возвращается «удалён».
    project.undo().unwrap();
    assert!(project.user_functions_of_image(id).unwrap().is_empty());
    // Откатываем remove: возвращается «был помечен».
    project.undo().unwrap();
    assert_eq!(project.user_functions_of_image(id).unwrap(), vec![0x1000]);
    // Откатываем первый add: возвращается «никогда не было».
    project.undo().unwrap();
    assert!(project.user_functions_of_image(id).unwrap().is_empty());
    // Стек ops-журнала опустел (для этого коммита).
    assert!(project.undo().is_err(), "no more ops to undo");
}

#[test]
fn empty_project_has_no_user_functions_and_no_table_yet() {
    let path = temp_vectre("empty");
    let _g = Guard(&path);
    let project = Project::create(&path).unwrap();
    // Ни при чтении map, ни при чтении по конкретному id таблица
    // не создаётся: `TableDoesNotExist` — валидный сигнал «пусто».
    assert!(project.user_functions().unwrap().is_empty());
    assert!(project.user_functions_of_image(42).unwrap().is_empty());
}
