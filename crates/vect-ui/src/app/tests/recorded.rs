//! Путь образца выбрал автор проекта: необычный показан с причиной, и до
//! ответа человека вкладки нет — ни проба, ни хеш файла не начались. Путь,
//! который выбрал человек, второй раз не спрашивается, где бы он ни лежал.

use super::*;
use crate::app::recorded::DLG_LOCATE;
use crate::confirm::{AskedSample, ConfirmChoice, ConfirmKind};
use crate::minidump_fixture as minidump;

/// Такой путь правило не пропускает, а сеть для него не нужна.
fn odd(name: &str) -> PathBuf {
    PathBuf::from(format!(r"\??\{}", std::env::temp_dir().join(name).display()))
}

fn project_file(tag: &str) -> PathBuf {
    std::env::temp_dir().join(format!("vect-ui-recorded-{tag}-{}.vectre", std::process::id()))
}

fn samples_read(app: &mut App, project: &Path, path: PathBuf) {
    let record = crate::view::ImageTab { path, ..project_tab(7, "s.exe") };
    app.handle_msg(Msg::ProjectImages { path: project.to_path_buf(), result: Ok(vec![record]) });
}

fn app_with_sample(tag: &str, path: PathBuf) -> App {
    let mut app = App::new(|| {});
    app.phase = Phase::Main;
    app.handle_msg(opened_project(&project_file(tag), BTreeMap::new()));
    samples_read(&mut app, &project_file(tag), path);
    app
}

type Asked = Option<(Option<AskedSample>, PathBuf)>;

fn asked(app: &App) -> Asked {
    match &app.confirm.kind {
        Some(ConfirmKind::RecordedPath { sample, path, .. }) => {
            Some((sample.clone(), path.clone()))
        }
        _ => None,
    }
}

/// Ответить на заданный вопрос так, как это делает карточка.
fn answer(app: &mut App, choice: ConfirmChoice) {
    let (sample, path) = asked(app).expect("a question");
    app.confirm.close();
    app.recorded_choice(&egui::Context::default(), sample, path, choice);
}

fn locate(app: &mut App, found: &Path) {
    crate::dialogs::answer_next(DLG_LOCATE, vec![found.to_path_buf()]);
    answer(app, ConfirmChoice::Confirm);
}

#[test]
fn a_project_sample_with_an_odd_path_asks_before_anything_opens() {
    let path = odd("s.exe");
    let mut app = app_with_sample("ask", path.clone());
    app.open_project_sample(7);
    assert_eq!(asked(&app).expect("a question").1, path);
    assert!(app.view.images().is_empty(), "no tab, so no probe and no hash");

    // «Открыть этот путь» — решение человека, и второй раз его не спрашивают.
    answer(&mut app, ConfirmChoice::Discard);
    assert_eq!(app.view.images()[0].path, path);
    app.close_sample_tab(7);
    app.open_project_sample(7);
    assert_eq!((asked(&app), app.view.images().len()), (None, 1));
}

/// Диалог «указать файл» — один на программу: эти проверки идут подряд.
#[test]
fn the_user_locates_the_file_and_the_sample_opens_from_there() {
    let mut app = app_with_sample("locate", odd("s.exe"));
    let found = std::env::temp_dir().join("found.exe");
    app.open_project_sample(7);
    locate(&mut app, &found);
    app.poll_located_sample();
    assert_eq!(app.view.images()[0].path, found);
    assert_eq!(app.view.current_tab(), Some(7));
    app.close_sample_tab(7);

    // Пока диалог открыт, список образцов сброшен: выбранный файл ждёт его.
    app.open_project_sample(7);
    locate(&mut app, &found);
    app.project_modal.forget_peeks();
    app.poll_located_sample();
    assert!(app.view.images().is_empty(), "the list is being read");
    samples_read(&mut app, &project_file("locate"), odd("s.exe"));
    assert_eq!((asked(&app), &app.view.images()[0].path), (None, &found));
    app.close_sample_tab(7);

    // Проект закрыт, и номер его вкладки занял другой: файл не о нём.
    app.open_project_sample(7);
    locate(&mut app, &found);
    let other = project_file("locate-other");
    app.close_project(&project_file("locate"));
    app.handle_msg(opened_project(&other, BTreeMap::new()));
    samples_read(&mut app, &other, odd("other.exe"));
    assert_eq!(app.view.project_of_tab(7), Some(other.as_path()), "the same tab number");
    app.poll_located_sample();
    assert!(app.view.images().is_empty() && asked(&app).is_none());

    the_located_file_is_written_into_the_project();
}

fn the_located_file_is_written_into_the_project() {
    let dir = vect_perf::app_dir::for_tests();
    let pump = |app: &mut App, until: &dyn Fn(&mut App) -> bool| {
        let deadline = std::time::Instant::now() + Duration::from_secs(60);
        while !until(app) {
            assert!(std::time::Instant::now() < deadline, "timed out");
            app.poll_worker();
            thread::sleep(Duration::from_millis(5));
        }
    };
    let found = dir.join("found.dmp");
    std::fs::write(&found, b"MDMP\0\x21").unwrap();
    let project = dir.join("located.vectre");
    let sha = vect_project::hash_file(&found).unwrap();
    {
        let p = vect_project::Project::create(&project).unwrap();
        let kind = ImageKind::Minidump;
        let image = vect_project::PreparedImage::known(&odd("gone.dmp"), kind, sha).unwrap();
        p.add_prepared(&image).unwrap();
    }
    let mut app = App::new(|| {});
    app.phase = Phase::Main;
    app.queue_open(project.clone());
    pump(&mut app, &|a| a.view.project_slot(&project).is_some());
    let tab = crate::view::project_tab_id(app.view.project_slot(&project).unwrap(), 1).unwrap();
    app.open_project_sample(tab);
    locate(&mut app, &found);
    app.poll_located_sample();
    let recorded = || {
        let held = vect_project::open_patiently(&project, true, vect_project::PEER_WAIT).unwrap();
        held.images().unwrap()[0].clone()
    };
    pump(&mut app, &|_| recorded().path == vect_project::canonical_path(&found).unwrap());
    assert_eq!(recorded().sha256, sha);
    assert!(app.shutdown());
    // Файл с другим содержимым — не этот образец.
    std::fs::write(&found, b"MDMP\0\x22").unwrap();
    let other = vect_project::prepare_image(&found, None).unwrap();
    let p = vect_project::Project::open(&project).unwrap();
    assert!(p.relocate_image(1, &other).unwrap_err().to_string().contains("other contents"));
    drop(p);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn a_plain_local_sample_opens_without_a_question() {
    let dir = vect_perf::app_dir::for_tests();
    std::fs::write(dir.join("s.exe"), b"MZ").unwrap();
    let mut app = app_with_sample("plain", dir.join("s.exe"));
    app.open_project_sample(7);
    assert_eq!((asked(&app), app.view.current_tab()), (None, Some(7)));
    let _ = std::fs::remove_dir_all(dir);
}

/// Образец переехал в другую папку этой машины: VectRE спрашивает, где он, а если
/// файл с тем же содержимым уже открыт — берёт его.
#[test]
fn a_moved_sample_is_asked_about_or_opened_where_the_user_opened_it() {
    let dir = vect_perf::app_dir::for_tests();
    let gone = dir.join("gone.exe");
    let mut app = app_with_sample("moved", gone.clone());
    app.open_project_sample(7);
    assert_eq!(asked(&app).expect("a question").1, gone);
    assert!(app.view.images().is_empty());
    app.confirm.close();

    let found = dir.join("found.exe");
    std::fs::write(&found, b"MZ").unwrap();
    app.open_project_sample_named(
        7,
        Some(super::super::recorded::NamedFile::opened(found.clone())),
    );
    assert_eq!((asked(&app), &app.view.images()[0].path), (None, &found));
    let _ = std::fs::remove_dir_all(dir);
}

/// Записанный путь не становится выбранным оттого, что образец перешёл в
/// другой список или не перешёл никуда: шаг, который должен был положить его в
/// свободные, не удался, и следующий шаг его всё равно не открывает.
#[test]
fn a_recorded_path_is_never_added_to_a_project_wherever_it_lies() {
    let project = project_file("none");
    let path = odd("free.exe");
    let add = project_hub::Action::Add { project, path: path.clone() };
    for released in [false, true] {
        let mut app = App::new(|| {});
        app.phase = Phase::Main;
        if released {
            let image = crate::view::ImageTab { path: path.clone(), ..project_tab(1, "free.exe") };
            app.project_modal.release_samples(&[image]);
            app.open_hub_focus(Some(project_hub::Focus::Free(path.clone())));
            assert_eq!(asked(&app), Some((None, path.clone())));
        }
        app.project_open = true;
        app.project_modal.exec_for_test(vec![add.clone()]);
        app.drive_hub();
        assert_eq!(app.project_modal.inflight_tag(), None, "refused at once, nothing was sent");
        assert!(app.project_open, "the hub stays open with the reason");
    }
}

/// Файл, который человек открыл сам (с сетевого диска тоже), добавляется в
/// проект без вопроса, и из проекта открывается без вопроса.
#[test]
fn a_file_the_user_opened_is_added_to_a_project_without_a_question() {
    let path = odd("mine.exe");
    let mut app = app_with_sample("mine", path.clone());
    let image = crate::view::ImageTab { path: path.clone(), ..scratch_tab("mine.exe") };
    app.handle_msg(Msg::OpenedScratch { image });
    let add = project_hub::Action::Add { project: project_file("none"), path: path.clone() };
    app.project_modal.exec_for_test(vec![add]);
    app.drive_hub();
    assert!(app.project_modal.inflight_tag().is_some(), "sent to the writer");

    let mut app = app_with_sample("added", path.clone());
    let image = crate::view::ImageTab { path, ..project_tab(7, "s.exe") };
    let project = project_file("added");
    app.handle_msg(Msg::AddedImage { image: image.clone(), existed: false, project });
    samples_read(&mut app, &project_file("added"), image.path);
    app.open_project_sample(7);
    assert_eq!((asked(&app), app.view.current_tab()), (None, Some(7)));
}

fn scratch_tab(name: &str) -> crate::view::ImageTab {
    let sha = [0x31; 32];
    let id = crate::view::scratch_image_id(&sha);
    crate::view::ImageTab::from_path_with_hash(id, Path::new(name), ImageKind::Pe, sha)
}

/// Файлы модулей дампа ищутся по выбору в меню его вкладки — дамп открывается
/// заново. Выбор — о проверенном содержимом, а не о хеше, который записал
/// автор проекта.
#[test]
fn looking_for_module_files_is_a_choice_for_the_dump_that_was_checked() {
    let dump = minidump::minidump_with_modules(
        &[(0x1000, &[0xC3; 0x10])],
        &[(0x1000, 0x1000, r"C:\none\m.dll")],
    );
    let dump = minidump::DumpFile::write(&dump);
    let allowed = || {
        let image = vect_image::Image::open_path(&dump.0).unwrap();
        image.dump_meta().unwrap().module_files
    };
    let sha256 = vect_project::hash_file(&dump.0).unwrap();
    let mut app = app_with_sample("module-files", dump.0.clone());
    let record = crate::view::ImageTab {
        path: dump.0.clone(),
        sha256,
        kind: ImageKind::Minidump,
        ..project_tab(7, "d.dmp")
    };
    let result = Ok(vec![record]);
    app.handle_msg(Msg::ProjectImages { path: project_file("module-files"), result });
    app.open_project_sample(7);
    app.reopen_with_module_files(7);
    assert!(!allowed(), "the file is not checked against the recorded hash yet");

    let verified = vect_project::FileMeta::of(&dump.0).ok();
    app.handle_msg(Msg::ChecksumVerified { image_id: 7, warning: None, verified });
    app.reopen_with_module_files(7);
    assert!(allowed());
    assert_eq!(app.view.current_tab(), Some(7), "the dump is open again");
}

/// PDB рядом с образом положил автор папки: ссылка за пределы правила не
/// становится PDB образца — ни у пробы, ни у проекта.
#[cfg(windows)]
#[test]
fn a_pdb_that_is_a_link_out_of_this_machine_is_not_attached() {
    let dir = std::env::temp_dir().join(format!("vect-ui-pdb-link-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let (exe, real) = (dir.join("s.exe"), dir.join("real.bin"));
    std::fs::write(&exe, crate::pe_fixture::x86().build()).unwrap();
    std::fs::write(&real, b"pdb").unwrap();
    if crate::odd_link::odd_link(&real, &exe.with_extension("pdb")) {
        assert_eq!(crate::sample_probe::SampleProbe::probe(&exe).unwrap().pdb, None);
        assert_eq!(crate::app::project_io::sidecar_pdb_path(&exe), None);
    }
    std::fs::remove_dir_all(&dir).unwrap();
}
