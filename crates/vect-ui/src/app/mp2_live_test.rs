//! MP-2 через настоящий пул и писателя: два проекта на диске открыты
//! рядом. «Сохранить» пишет индексы функций только проекта текущей вкладки
//! (всех его вкладок), «Сохранить всё» — каждого в свой `.vectre`, выход —
//! тоже; перенос образа хабом в открытый проект приносит его имена во
//! вкладку; переименование открытого проекта ведёт его вкладки в новый
//! файл, удаление — закрывает только его; брошенный файл ложится в
//! выбранный проект.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use super::App;
use super::Phase;
use super::drop_target::DropAnswer;
use super::mp_live_test::{HANG, first_function, on_disk, pump, pump_until};
use crate::project_hub;
use crate::worker::ProjectFileOp;

/// Каталог с проектами A (две записи) и B (одна); удаляется в конце.
struct Fixture {
    dir: PathBuf,
    a: PathBuf,
    b: PathBuf,
    /// Образ, которого нет ни в одном проекте (для броска).
    spare: PathBuf,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn fixture(tag: &str) -> Option<Fixture> {
    let corpus = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build");
    let names = ["calls-x64-Od.exe", "arrays-x64-Od.exe", "bits-x64-Od.exe", "loops-x64-Od.exe"];
    let samples: Vec<PathBuf> = names.iter().map(|n| corpus.join(n)).collect();
    for s in &samples {
        if !s.is_file() {
            vect_image::test_input::missing(format_args!("{}: not present", s.display()));
            return None;
        }
    }
    let dir = std::env::temp_dir().join(format!("vect-ui-mp2-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp dir");
    let (a, b) = (dir.join("a.vectre"), dir.join("b.vectre"));
    let pa = vect_project::Project::create(&a).expect("create A");
    assert_eq!(pa.add_image(&samples[0], None).expect("A#1"), 1);
    assert_eq!(pa.add_image(&samples[1], None).expect("A#2"), 2);
    drop(pa);
    let pb = vect_project::Project::create(&b).expect("create B");
    assert_eq!(pb.add_image(&samples[2], None).expect("B#1"), 1);
    drop(pb);
    Some(Fixture { dir, a, b, spare: samples[3].clone() })
}

fn app() -> App {
    let mut app = App::new(|| {});
    app.phase = Phase::Main;
    app.persist_settings = false;
    // Индекс остаётся несохранённым до «Сохранить» — его и проверяем.
    app.settings.application.autosave_functions_after_discover = false;
    app.settings.application.autosave_functions_after_autoanalyze = false;
    app
}

/// Открыть проект `project` (если ещё не открыт) и в нём запись `record`
/// вкладкой; дождаться конца discovery.
fn open_record(app: &mut App, project: &Path, record: u64) -> u64 {
    app.pending_hub_sample = Some((project.to_path_buf(), record));
    match app.view.tab_id_in(project, record) {
        Some(id) => app.open_project_sample(id),
        None => app.queue_open(project.to_path_buf()),
    }
    let project = project.to_path_buf();
    pump_until(app, "the sample opens", |app| {
        app.view
            .tab_id_in(&project, record)
            .is_some_and(|id| app.view.functions_final(id) && app.sample_sections.contains_key(&id))
    });
    app.pending_hub_sample = None;
    app.view.tab_id_in(&project, record).expect("open")
}

/// Записи `.vectre`, у которых на диске есть индекс функций этой версии
/// обнаружения.
fn indexed(project: &Path) -> Vec<u64> {
    let p = vect_project::open_patiently(project, true, HANG).expect("read the project");
    let records: Vec<u64> = p.images().expect("images").iter().map(|r| r.id).collect();
    records
        .into_iter()
        .filter(|&id| {
            p.function_index_candidate(id, vect_db::DISCOVERY_ANALYZER)
                .expect("index candidate")
                .is_some()
        })
        .collect()
}

/// Записи `.vectre` (номера).
fn records(project: &Path) -> Vec<u64> {
    let p = vect_project::open_patiently(project, true, HANG).expect("read the project");
    p.images().expect("images").iter().map(|r| r.id).collect()
}

/// Насосом `for_` — для проверок «ничего не пришло».
fn pump_for(app: &mut App, for_: Duration) {
    let until = Instant::now() + for_;
    while Instant::now() < until {
        pump(app);
        std::thread::sleep(Duration::from_millis(2));
    }
}

/// Исполнить шаги хаба до конца (как «Принять»).
fn run_hub(app: &mut App, steps: Vec<project_hub::Action>) {
    app.project_open = true;
    app.project_modal.exec_for_test(steps);
    // Кадр UI зовёт `drive_hub` каждый раз (`show_project`); здесь — насос.
    let deadline = Instant::now() + HANG;
    loop {
        app.drive_hub();
        if !app.project_modal.is_busy() {
            break;
        }
        assert!(Instant::now() < deadline, "the hub plan runs: waited too long");
        pump(app);
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(!app.project_open, "the plan ran without errors");
}

#[test]
fn save_writes_the_tabs_project_and_save_all_writes_each_into_its_own_file() {
    let Some(fx) = fixture("save") else { return };
    let mut app = app();
    let a1 = open_record(&mut app, &fx.a, 1);
    let b1 = open_record(&mut app, &fx.b, 1);
    let a2 = open_record(&mut app, &fx.a, 2);
    for id in [a1, a2, b1] {
        assert!(app.has_unsaved(id), "tab {id}: the index waits for Save");
    }
    assert_eq!(app.view.current_tab(), Some(a2));
    assert!(app.save_chip().0, "A's Save is green");

    // Save on A's tab: both A tabs, not B's.
    app.save_now();
    pump_until(&mut app, "A's indexes are written", |app| {
        !app.has_unsaved(a1) && !app.has_unsaved(a2)
    });
    assert!(app.has_unsaved(b1), "B is not A's Save");
    assert_eq!(indexed(&fx.a), vec![1, 2]);
    assert_eq!(indexed(&fx.b), Vec::<u64>::new(), "nothing was written into B");
    assert!(!app.save_chip().0, "A has nothing unsaved now");
    assert!(app.save_all_chip().is_some_and(|(dirty, _)| dirty), "B still has");

    // Save all: B's index into B.
    app.save_all();
    pump_until(&mut app, "B's index is written", |app| !app.has_unsaved(b1));
    assert_eq!(indexed(&fx.b), vec![1]);
    assert_eq!(records(&fx.b), vec![1], "B got only its own record");
    assert!(app.save_all_chip().is_some_and(|(dirty, _)| !dirty));
}

#[test]
fn exit_saves_each_projects_index_into_its_own_file() {
    let Some(fx) = fixture("exit") else { return };
    let mut app = app();
    let a1 = open_record(&mut app, &fx.a, 1);
    let b1 = open_record(&mut app, &fx.b, 1);
    assert!(app.has_unsaved(a1) && app.has_unsaved(b1));
    assert!(app.shutdown(), "the pool stops");
    drop(app);
    assert_eq!(indexed(&fx.a), vec![1]);
    assert_eq!(indexed(&fx.b), vec![1]);
}

/// The hub moves A#1 into B while both are open: B's view learns the
/// record's names (re-read), so the moved sample opens in B with them.
#[test]
fn a_hub_move_into_an_open_project_brings_the_names_along() {
    let Some(fx) = fixture("move") else { return };
    let mut app = app();
    let a1 = open_record(&mut app, &fx.a, 1);
    let _b1 = open_record(&mut app, &fx.b, 1);
    let (rva, _) = first_function(&app, a1);
    app.apply_rename(a1, rva, "moved_with_me".into());
    pump_until(&mut app, "the rename is acked", |app| app.unacked_renames.is_empty());

    let step = project_hub::Action::Move { from: fx.a.clone(), image_id: 1, to: fx.b.clone() };
    run_hub(&mut app, vec![step]);
    assert!(!app.tab_open(a1), "the sample left A — its tab closed");
    assert_eq!(records(&fx.b), vec![1, 2]);
    let moved = app.view.tab_id_in(&fx.b, 2).expect("B is open");
    // The re-read is one writer round trip; its absence would never arrive.
    let deadline = Instant::now() + Duration::from_secs(30);
    while app.view.overlay_name(moved, rva) != Some("moved_with_me") {
        assert!(Instant::now() < deadline, "B's view never learned the moved sample's name");
        pump(&mut app);
        std::thread::sleep(Duration::from_millis(2));
    }
    // And opening it in B shows that name.
    let tab = open_record(&mut app, &fx.b, 2);
    assert_eq!(tab, moved);
    assert_eq!(app.view.overlay_name(moved, rva), Some("moved_with_me"));
}

/// Renaming open B in the hub: B's tab keeps working and its next edit
/// lands in the renamed file; deleting it then closes only B — A's tab,
/// names and file stay, and nothing re-creates B's file.
#[test]
fn hub_rename_and_delete_of_an_open_project_touch_only_its_tabs() {
    let Some(fx) = fixture("file-ops") else { return };
    let mut app = app();
    // Удаляемому проекту есть куда сложить знания его образцов.
    app.settings.application.artifacts_dir = fx.dir.join("kept").display().to_string();
    let a1 = open_record(&mut app, &fx.a, 1);
    let b1 = open_record(&mut app, &fx.b, 1);
    let (rva_a, _) = first_function(&app, a1);
    let (rva_b, _) = first_function(&app, b1);
    app.apply_rename(a1, rva_a, "stays_in_a".into());
    pump_until(&mut app, "A's rename is acked", |app| app.unacked_renames.is_empty());

    let b2 = fx.dir.join("b-renamed.vectre");
    let op = ProjectFileOp::Rename { from: fx.b.clone(), to: b2.clone() };
    run_hub(&mut app, vec![project_hub::Action::File(op)]);
    assert!(!fx.b.exists() && b2.is_file(), "the writer renamed the open project");
    assert!(app.tab_open(b1));
    assert_eq!(app.view.project_of_tab(b1), Some(b2.as_path()));
    app.apply_rename(b1, rva_b, "after_rename".into());
    pump_until(&mut app, "B's rename is acked", |app| app.unacked_renames.is_empty());
    assert_eq!(on_disk(&b2).0, vec![((1, rva_b), "after_rename".to_owned())]);
    assert!(!fx.b.exists(), "nothing wrote to the old name");

    let op = ProjectFileOp::Delete { path: b2.clone(), samples_dir: None };
    run_hub(&mut app, vec![project_hub::Action::File(op)]);
    assert!(!b2.exists(), "B is deleted");
    assert!(!app.tab_open(b1) && app.tab_open(a1));
    assert_eq!(app.view.project_paths(), vec![fx.a.clone()]);
    assert_eq!(app.view.overlay_name(a1, rva_a), Some("stays_in_a"));
    pump_for(&mut app, Duration::from_millis(500));
    assert!(!b2.exists() && !fx.b.exists(), "no late write re-created B");
    assert_eq!(on_disk(&fx.a).0, vec![((1, rva_a), "stays_in_a".to_owned())]);
}

/// Two projects open and no project tab current: the dropped file goes
/// into the project the user picks, and only there; «without a project»
/// opens it as a loose tab.
#[test]
fn a_dropped_file_goes_into_the_chosen_project_only() {
    let Some(fx) = fixture("drop") else { return };
    let mut app = app();
    for p in [&fx.a, &fx.b] {
        app.queue_open(p.clone());
        let p = p.clone();
        pump_until(&mut app, "the project opens", |app| app.view.project_slot(&p).is_some());
    }
    assert!(app.view.current_tab().is_none());
    app.handle_dropped_path(fx.spare.clone());
    assert!(app.drop_choice.is_some(), "asked which project");
    app.answer_drop_target(DropAnswer::Project(fx.b.clone()));
    let b = fx.b.clone();
    pump_until(&mut app, "the sample is added to B", |_| records(&b).len() == 2);
    assert_eq!(records(&fx.a), vec![1, 2], "A is untouched");

    app.handle_dropped_path(fx.spare.clone());
    app.answer_drop_target(DropAnswer::Loose);
    let name = fx.spare.file_name().expect("name").to_string_lossy().into_owned();
    pump_until(&mut app, "the loose tab opens", |app| {
        app.view.images().iter().any(|i| i.name == name)
    });
    let tab = app.view.images().iter().find(|i| i.name == name).expect("tab").image_id;
    assert!(app.view.project_of_tab(tab).is_none(), "a tab without a project");
    assert_eq!(records(&fx.a), vec![1, 2]);
    assert_eq!(records(&fx.b).len(), 2);
}
