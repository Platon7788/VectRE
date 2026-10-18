//! DUP-1: один образец (SHA-256) — не больше одной вкладки в приложении.

use super::*;
use crate::confirm::ConfirmKind;
use crate::view::{ImageTab, scratch_image_id};

const SHA: [u8; 32] = [0x5a; 32];

/// Запись образца `id` проекта с хешем [`SHA`].
fn record(id: u64, name: &str) -> ImageTab {
    ImageTab { sha256: SHA, ..project_tab(id, name) }
}

/// Тот же образец, открытый без проекта (копия под путём `name`).
fn loose(name: &str) -> ImageTab {
    ImageTab { sha256: SHA, ..scratch_tab_id(name, scratch_image_id(&SHA)) }
}

fn project_path(tag: &str) -> PathBuf {
    std::env::temp_dir().join(format!("vect-ui-dup-{tag}-{}.vectre", std::process::id()))
}

/// Проект открыт, его записи — `records` (список хаба готов).
fn app_with_project(path: &Path, records: Vec<ImageTab>) -> App {
    let mut app = App::new(|| {});
    app.phase = Phase::Main;
    app.handle_msg(Msg::OpenedProject {
        path: path.to_path_buf(),
        images: records,
        overlay: BTreeMap::new(),
        comments: BTreeMap::new(),
        user_functions: BTreeMap::new(),
    });
    app
}

fn ids(app: &App) -> Vec<u64> {
    app.view.images().iter().map(|i| i.image_id).collect()
}

/// Открыт образец проекта; тот же файл (копия) открыт «Файл → Открыть»,
/// перетаскиванием или вторым запуском — все они приходят
/// `Msg::OpenedScratch`: выбрана вкладка проекта, второй нет, тост
/// называет проект.
#[test]
fn opening_a_project_sample_loose_selects_its_project_tab() {
    let path = project_path("p-then-loose");
    let mut app = app_with_project(&path, vec![record(7, "p.exe"), project_tab(8, "other.exe")]);
    app.open_project_sample(7);
    app.open_project_sample(8);
    assert_eq!(app.view.current_tab(), Some(8));
    app.toasts = Default::default();

    app.handle_msg(Msg::OpenedScratch { image: loose("copy-of-p.exe") });
    assert_eq!(ids(&app), vec![7, 8], "no loose tab next to the project one");
    assert_eq!(app.view.current_tab(), Some(7), "the project tab is selected");
    let want = app
        .locale()
        .t(Key::SampleOpenInProject)
        .replace("{name}", "p.exe")
        .replace("{project}", &path.display().to_string());
    assert_eq!(app.toasts.texts(), vec![want.as_str()]);
}

/// Тот же файл без проекта второй раз (или его копия — id от хеша): одна
/// вкладка, тост «уже открыт без проекта».
#[test]
fn opening_a_loose_sample_twice_keeps_one_tab_and_says_so() {
    let mut app = App::new(|| {});
    app.phase = Phase::Main;
    app.handle_msg(Msg::OpenedScratch { image: loose("a.exe") });
    app.view.add_scratch(scratch_tab_id("b.exe", crate::SCRATCH_ID_BASE | 2));
    app.toasts = Default::default();

    app.handle_msg(Msg::OpenedScratch { image: loose("copy-of-a.exe") });
    assert_eq!(ids(&app), vec![scratch_image_id(&SHA), crate::SCRATCH_ID_BASE | 2]);
    assert_eq!(app.view.current_tab(), Some(scratch_image_id(&SHA)));
    let want = app.locale().t(Key::SampleOpenLoose).replace("{name}", "a.exe");
    assert_eq!(app.toasts.texts(), vec![want.as_str()]);
}

/// Вкладка без проекта открыта; из хаба выбран тот же образец проекта —
/// вопрос, а не вторая вкладка. «Оставить без проекта» (Отмена) — всё как
/// было; «Открыть в проекте» — вкладка без проекта закрыта, открыта вкладка
/// проекта, тост говорит, где остались знания.
#[test]
fn a_project_sample_open_loose_asks_before_replacing_the_loose_tab() {
    let path = project_path("loose-then-p");
    let mut app = app_with_project(&path, vec![record(7, "p.exe"), project_tab(8, "other.exe")]);
    let lid = scratch_image_id(&SHA);
    app.handle_msg(Msg::OpenedScratch { image: loose("p.exe") });
    app.open_project_sample(8);
    app.toasts = Default::default();

    app.open_project_sample(7);
    assert_eq!(ids(&app), vec![lid, 8], "no project tab yet");
    assert_eq!(app.view.current_tab(), Some(lid), "the loose tab is shown under the question");
    let Some(kind @ ConfirmKind::LooseToProject { loose_id, project_image_id, .. }) =
        app.confirm.kind.clone()
    else {
        panic!("the choice is asked: {:?}", app.confirm.kind);
    };
    assert_eq!((loose_id, project_image_id), (lid, 7));
    assert!(app.confirm.open);

    // Отмена — ничего не меняется (Esc, ×, «Оставить без проекта»).
    app.confirm.close();
    assert_eq!(ids(&app), vec![lid, 8]);

    // Снова — и «Открыть в проекте».
    app.open_project_sample(7);
    assert_eq!(app.confirm.kind.as_ref(), Some(&kind));
    let ConfirmKind::LooseToProject { project, store, .. } = kind else { unreachable!() };
    app.loose_to_project(lid, 7, &project, store.as_deref());
    assert_eq!(ids(&app), vec![8, 7], "the loose tab is replaced by the project one");
    assert_eq!(app.view.current_tab(), Some(7));
    let want = app
        .locale()
        .t(Key::LooseClosedForProject)
        .replace("{name}", "p.exe")
        .replace("{where}", &crate::confirm::loose_place(app.locale(), None));
    let texts = app.toasts.texts();
    assert!(texts.contains(&want), "{texts:?}");
}

/// Выбор в хабе образца *другого* проекта (`pending_hub_sample`, проект
/// откроется ответом писателя) — тот же вопрос, что в открытом проекте.
#[test]
fn a_hub_sample_of_a_project_being_opened_asks_too() {
    let mut app = App::new(|| {});
    app.phase = Phase::Main;
    let lid = scratch_image_id(&SHA);
    app.handle_msg(Msg::OpenedScratch { image: loose("p.exe") });
    let path = project_path("pending");
    app.pending_hub_sample = Some((path.clone(), 7));
    app.handle_msg(Msg::OpenedProject {
        path: path.clone(),
        images: vec![record(7, "p.exe")],
        overlay: BTreeMap::new(),
        comments: BTreeMap::new(),
        user_functions: BTreeMap::new(),
    });
    assert_eq!(ids(&app), vec![lid], "the loose tab survives the project open, alone");
    assert!(matches!(
        app.confirm.kind,
        Some(ConfirmKind::LooseToProject { loose_id, project_image_id: 7, .. }) if loose_id == lid
    ));
}

/// Две записи одного образца в проекте (старый проект): вторая открывает
/// вкладку первой.
#[test]
fn two_records_of_one_sample_share_one_tab() {
    let path = project_path("two-records");
    let mut app = app_with_project(&path, vec![record(7, "p.exe"), record(9, "p-copy.exe")]);
    app.open_project_sample(7);
    app.toasts = Default::default();
    app.open_project_sample(9);
    assert_eq!(ids(&app), vec![7]);
    assert_eq!(app.view.current_tab(), Some(7));
    assert_eq!(app.toasts.len(), 1);
    assert!(app.confirm.kind.is_none(), "no question between two project records");
}

/// Без проекта открыт образец, который есть в открытом проекте (вкладки
/// проекта нет): вкладка одна, а тост говорит, что правки пойдут не в
/// проект и как работать в проекте.
#[test]
fn a_loose_open_of_a_project_sample_without_its_tab_hints_at_the_project() {
    let path = project_path("hint");
    let mut app = app_with_project(&path, vec![record(7, "p.exe")]);
    app.toasts = Default::default();
    app.handle_msg(Msg::OpenedScratch { image: loose("p.exe") });
    assert_eq!(ids(&app), vec![scratch_image_id(&SHA)]);
    let want = app
        .locale()
        .t(Key::SampleInProjectHint)
        .replace("{name}", "p.exe")
        .replace("{project}", &path.display().to_string())
        .replace("{where}", &crate::confirm::loose_place(app.locale(), None));
    assert_eq!(app.toasts.texts(), vec![want.as_str()]);
}

/// Записи без хеша (проект старой схемы, вкладки тестов) ни с чем не
/// совпадают: неизвестное — не «тот же образец».
#[test]
fn unknown_hashes_never_match() {
    let path = project_path("zero");
    let mut app = app_with_project(&path, vec![project_tab(7, "a.exe"), project_tab(8, "b.exe")]);
    app.open_project_sample(7);
    app.open_project_sample(8);
    assert_eq!(ids(&app), vec![7, 8]);
}

/// Добавление в проект образца, что там уже есть (`AddedImage` с
/// `existed`), — тост, не молчание.
#[test]
fn adding_a_sample_already_in_the_project_says_so() {
    let path = project_path("added");
    let mut app = app_with_project(&path, vec![record(7, "p.exe")]);
    app.toasts = Default::default();
    app.handle_msg(Msg::AddedImage {
        image: record(7, "p.exe"),
        existed: true,
        project: PathBuf::new(),
    });
    let want =
        app.locale().t(Key::SampleAlreadyInProject).replace("{name}", "p.exe").replace("{id}", "7");
    assert_eq!(app.toasts.texts(), vec![want.as_str()]);
    app.handle_msg(Msg::AddedImage {
        image: record(9, "q.exe"),
        existed: false,
        project: PathBuf::new(),
    });
    assert_eq!(app.toasts.len(), 1, "a new record is not news");
}

/// Пути открытия через настоящий воркер: перетаскивание при открытом
/// проекте (добавление в проект — образец там уже есть, второй записи нет,
/// тост), аргументы второго запуска и «Файл → Открыть» (`open_paths` /
/// `queue_open` → `OpenedScratch` — выбрана вкладка проекта).
#[test]
fn real_opens_of_a_copy_land_on_the_project_tab() {
    let corpus = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build");
    let sample = corpus.join("calls-x64-Od.exe");
    if !vect_image::test_input::present(&sample) {
        return;
    }
    let dir = vect_perf::app_dir::for_tests().join(format!("dup-real-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let original = dir.join("p.exe");
    let copy = dir.join("copy-of-p.exe");
    for p in [&original, &copy] {
        std::fs::copy(&sample, p).unwrap();
    }
    let project = dir.join("p.vectre");
    let _ = std::fs::remove_file(&project);
    let prepared = vect_project::prepare_image(&original, None).unwrap();
    let id = {
        let p = vect_project::Project::create(&project).unwrap();
        p.add_prepared(&prepared).unwrap()
    };
    let rec =
        ImageTab::from_path_with_hash(id, prepared.path(), prepared.kind(), prepared.sha256());
    let mut app = app_with_project(&project, vec![rec]);
    app.open_project_sample(id);
    app.toasts = Default::default();
    let pump = |app: &mut App, n: usize| {
        let deadline = Instant::now() + Duration::from_secs(60);
        while app.toasts.len() < n {
            assert!(Instant::now() < deadline, "timed out: {:?}", app.toasts.texts());
            app.poll_worker();
            thread::sleep(Duration::from_millis(5));
        }
    };

    app.handle_dropped_path(copy.clone());
    pump(&mut app, 1);
    let added = app.locale().t(Key::SampleAlreadyInProject).replace("{name}", "p.exe");
    assert_eq!(app.toasts.texts(), vec![added.replace("{id}", &id.to_string()).as_str()]);

    app.open_paths(vec![copy.clone()]);
    pump(&mut app, 2);
    assert_eq!(ids(&app), vec![id], "one tab of the sample");
    assert_eq!(app.view.current_tab(), Some(id));
    assert!(app.toasts.texts()[1].contains("p.exe"), "{:?}", app.toasts.texts());
    assert!(app.shutdown());
    let _ = std::fs::remove_dir_all(&dir);
}
