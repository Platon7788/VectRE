//! SCR-2: импорт знаний образа между хранилищем образца и проектом —
//! дополняет, не перезаписывает, с происхождением `import:…`, откатывается
//! `undo_origin`; сводка, список и удаление хранилищ.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use vect_project::{ItemKind, PreparedImage, Project, origin, samples};

fn tmp_dir(tag: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let d = std::env::temp_dir().join(format!("vect-import-{}-{n}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

struct Guard(PathBuf);
impl Drop for Guard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn sample(dir: &Path) -> PreparedImage {
    let img = dir.join("s.dmp");
    std::fs::write(&img, b"MDMP\x01\x02").unwrap();
    vect_project::prepare_image(&img, None).unwrap()
}

/// Хранилище с именем, комментарием, seed'ом и решением об области.
fn filled_store(dir: &Path, image: &PreparedImage) -> PathBuf {
    let store = samples::store_path(&dir.join("samples"), &image.sha256());
    let p = samples::ensure(&store, image).unwrap();
    let id = p.sample_image_id().unwrap();
    p.rename_function(id, 0x1000, "store_main").unwrap();
    p.rename_function(id, 0x2000, "store_other").unwrap();
    p.set_comment(id, 0x1004, "from the store").unwrap();
    p.add_user_function(id, 0x3000).unwrap();
    p.set_region_policy(id, 0x8000, "exclude").unwrap();
    store
}

#[test]
fn import_fills_gaps_keeps_the_projects_values_and_undoes_as_one_origin() {
    let dir = tmp_dir("fill");
    let _g = Guard(dir.clone());
    let image = sample(&dir);
    let store = filled_store(&dir, &image);
    let knowledge = Project::open_read(&store).unwrap().sample_knowledge().unwrap();
    assert_eq!(knowledge.regions.get(&0x8000).map(String::as_str), Some("exclude"));

    let project = Project::create(&dir.join("p.vectre")).unwrap();
    let id = project.add_prepared(&image).unwrap();
    project.rename_function(id, 0x2000, "project_other").unwrap();
    let from = origin::import("sample:test");
    let report = project.import_knowledge(id, &knowledge, &from).unwrap();
    assert_eq!((report.names, report.comments, report.seeds, report.regions), (1, 1, 1, 1));
    assert_eq!(report.kept, 1, "the project's own name stays");
    let names = project.names_of_image(id).unwrap();
    assert_eq!(names.get(&0x1000).map(String::as_str), Some("store_main"));
    assert_eq!(names.get(&0x2000).map(String::as_str), Some("project_other"));
    assert_eq!(project.user_functions_of_image(id).unwrap(), [0x3000]);
    let owner = project.owner_of(ItemKind::Name, id, 0x1000).unwrap().unwrap();
    assert_eq!(owner.origin, from);
    assert!(origin::is_import(&owner.origin));

    // Второй импорт — ничего нового, ни ревизии.
    let rev = project.revision().unwrap();
    let again = project.import_knowledge(id, &knowledge, &from).unwrap();
    assert_eq!(again.imported(), 0);
    assert_eq!(project.revision().unwrap(), rev);

    let undone = project.undo_origin(&from).unwrap();
    assert_eq!(undone.reverted, 3, "name, comment and seed have a journal row");
    let names = project.names_of_image(id).unwrap();
    assert_eq!(names.get(&0x1000), None);
    assert_eq!(names.get(&0x2000).map(String::as_str), Some("project_other"));
    assert!(project.comments_of_image(id).unwrap().is_empty());
    assert!(project.user_functions_of_image(id).unwrap().is_empty());
}

#[test]
fn a_store_is_summarised_listed_and_removed_without_its_neighbours() {
    let dir = tmp_dir("summary");
    let _g = Guard(dir.clone());
    let image = sample(&dir);
    let samples_dir = dir.join("samples");
    assert!(samples::list(&samples_dir).is_empty());
    let store = filled_store(&dir, &image);
    let s = samples::summary(&store).unwrap().unwrap();
    assert_eq!((s.names, s.comments, s.seeds, s.regions, s.function_index), (2, 1, 1, 1, false));
    assert_eq!(samples::list(&samples_dir), std::slice::from_ref(&store));
    // Файл не хранилища — отказ, не сводка.
    let project = dir.join("p.vectre");
    Project::create(&project).unwrap().add_prepared(&image).unwrap();
    assert!(samples::summary(&project).is_err());

    // Удаление берёт только файл хранилища: соседние копии — не его.
    let name = store.file_name().unwrap().to_string_lossy().into_owned();
    let neighbours: Vec<PathBuf> = ["bak", "bak2", "v4.bak"]
        .iter()
        .map(|tail| store.with_file_name(format!("{name}.{tail}")))
        .collect();
    for n in &neighbours {
        std::fs::write(n, b"someone else's copy").unwrap();
    }
    assert!(samples::remove(&store).unwrap());
    assert!(!store.exists());
    for n in &neighbours {
        assert_eq!(std::fs::read(n).unwrap(), b"someone else's copy", "{}", n.display());
    }
    assert!(!samples::remove(&store).unwrap(), "nothing left to remove");
    assert_eq!(samples::summary(&store).unwrap(), None);
}
