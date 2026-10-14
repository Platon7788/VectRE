//! RGN-3: файл сырого региона — вкладкой. Имя дампера — вкладка сразу;
//! без имени — вопрос «база и разрядность» (решающая модалка: клик мимо не
//! решает), ответ запоминается для этих байт, и второе открытие не
//! спрашивает; регион в папке дампа — тост с кнопкой «Открыть папку дампа».

use std::path::PathBuf;
use std::time::Instant;

use vect_image::test_input::region_code32;

use super::uifix::{OUTSIDE, click_at};
use super::*;

/// Ответы пула — в App, пока `until` не скажет «готово» (не дольше 120 с).
fn pump(app: &mut App, until: &dyn Fn(&mut App) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(120);
    while !until(app) {
        assert!(Instant::now() < deadline, "timed out: {:?}", app.toasts.texts());
        app.poll_worker();
        thread::sleep(Duration::from_millis(5));
    }
}

fn dir(tag: &str) -> PathBuf {
    let d = vect_perf::app_dir::for_tests().join(format!("rgn3-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// App с явным каталогом артефактов: ответы без проекта — на диск.
fn app_with_store(artifacts: &std::path::Path) -> App {
    let mut settings = crate::settings::Settings::default();
    settings.application.artifacts_dir = artifacts.display().to_string();
    let mut app = App::headless(settings, || {});
    app.phase = Phase::Main;
    app
}

#[test]
fn a_named_region_opens_one_tab_at_its_base() {
    let d = dir("named");
    let path = d.join("region_0000000006CD0000_00001000_RX.bin");
    std::fs::write(&path, region_code32()).unwrap();
    let mut app = app_with_store(&d.join("artifacts"));
    app.open_paths(vec![path.clone()]);
    pump(&mut app, &|a| !a.view.images().is_empty());
    assert!(app.region_asks.is_empty(), "a named region is not asked about");
    let tab = app.view.images()[0].clone();
    assert_eq!((tab.kind, tab.path.as_path()), (ImageKind::Region, path.as_path()));
    pump(&mut app, &|a| a.sample_offer.as_ref().is_some_and(|o| o.image_id == tab.image_id));
    let probe = &app.sample_offer.as_ref().unwrap().probe;
    assert_eq!((probe.kind, probe.bits, probe.base), (ImageKind::Region, 32, 0x6CD_0000));
    assert_eq!(probe.entry, Some(0x6CD_0000));
    assert_eq!(probe.sections.len(), 1);
    assert!(probe.sections[0].executable);
    assert!(app.shutdown());
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn an_unnamed_region_asks_and_the_answer_is_remembered() {
    let d = dir("unnamed");
    let path = d.join("piece.bin");
    std::fs::write(&path, region_code32()).unwrap();
    let artifacts = d.join("artifacts");
    let mut app = app_with_store(&artifacts);
    app.open_paths(vec![path.clone()]);
    pump(&mut app, &|a| !a.region_asks.is_empty());
    assert!(app.view.images().is_empty(), "no tab before the answer");

    // Решающая модалка: клик мимо карточки ничего не решает.
    let ctx = shell_ctx();
    let _ = frame(&mut app, &ctx);
    let texts = painted_texts(&frame(&mut app, &ctx));
    let title = app.locale().t(Key::RegionAskTitle);
    assert!(texts.iter().any(|t| t == title), "the question is shown: {texts:?}");
    click_at(&mut app, &ctx, OUTSIDE, 1.0);
    assert_eq!(app.region_asks.len(), 1, "a click outside does not answer");

    // Неверная база — «Открыть» не отвечает.
    app.region_asks[0].base = "zz".into();
    assert_eq!(app.region_asks[0].answer(), Err(Key::RegionAskBadBase));
    app.region_asks[0].base = "FFFFF800".into();
    assert_eq!(app.region_asks[0].answer(), Err(Key::RegionAskOutOfSpace), "past 4 GiB");
    app.region_asks[0].base = "10000000".into();
    let params = app.region_asks[0].answer().unwrap();
    app.answer_region(Some(params));
    pump(&mut app, &|a| !a.view.images().is_empty());
    let tab = app.view.images()[0].clone();
    assert_eq!(tab.kind, ImageKind::Region);
    let sha = vect_project::samples::file_sha256(&path).unwrap();
    let samples = artifacts.join(vect_perf::locations::SAMPLES_SUBDIR);
    assert_eq!(vect_project::samples::load_region_answer(&samples, &sha), Some(params));
    assert!(app.shutdown());

    // Новый процесс ответа не знает (забыт здесь) — его приносит каталог
    // хранилищ: вкладка без вопроса, тот же образец.
    vect_image::forget_region(&path);
    let mut again = app_with_store(&artifacts);
    again.open_paths(vec![path.clone()]);
    pump(&mut again, &|a| !a.view.images().is_empty() || !a.region_asks.is_empty());
    assert!(again.region_asks.is_empty(), "the remembered answer is used");
    assert_eq!(again.view.images()[0].image_id, tab.image_id, "the same sample");
    assert!(again.shutdown());
    vect_image::forget_region(&path);
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn cancel_leaves_no_tab_and_asks_again_next_time() {
    let d = dir("cancel");
    let path = d.join("piece.bin");
    std::fs::write(&path, region_code32()).unwrap();
    let mut app = app_with_store(&d.join("artifacts"));
    app.open_paths(vec![path.clone()]);
    pump(&mut app, &|a| !a.region_asks.is_empty());
    app.answer_region(None);
    assert!(app.region_asks.is_empty() && app.view.images().is_empty());
    app.open_paths(vec![path]);
    pump(&mut app, &|a| !a.region_asks.is_empty());
    assert!(app.shutdown());
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn a_region_inside_a_dump_folder_offers_the_folder() {
    let d = dir("folder");
    std::fs::write(
        d.join(vect_image::MANIFEST_NAME),
        br#"{"schema_version":1,"process":{"name":"x.exe","bitness":32},"sidecars":[]}"#,
    )
    .unwrap();
    let path = d.join("region_0000000000400000_00001000_RX.bin");
    std::fs::write(&path, region_code32()).unwrap();
    let mut app = app_with_store(&d.join("artifacts"));
    app.open_paths(vec![path]);
    pump(&mut app, &|a| !a.view.images().is_empty());
    let label = app.locale().t(Key::RegionOpenFolder).to_owned();
    assert!(app.toasts.action_labels().contains(&label), "{:?}", app.toasts.texts());
    assert_eq!(app.view.images().len(), 1, "the tab is the region; the folder is only offered");
    assert!(app.shutdown());
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn asking_again_from_the_tab_menu_replaces_the_tab_with_the_new_sample() {
    let d = dir("again");
    let path = d.join("region_0000000006CD0000_00001000_RX.bin");
    std::fs::write(&path, region_code32()).unwrap();
    let mut app = app_with_store(&d.join("artifacts"));
    app.open_paths(vec![path.clone()]);
    pump(&mut app, &|a| !a.view.images().is_empty());
    let old = app.view.images()[0].image_id;
    app.ask_region_again(old);
    let ask = app.region_asks[0].clone();
    assert_eq!((ask.base.as_str(), ask.bits, ask.code), ("6CD0000", 32, true), "prefilled");
    // Тот же ответ — ничего не меняется.
    app.answer_region(ask.answer().ok());
    assert_eq!(app.view.images()[0].image_id, old);
    // Бит 64 — другой образец: прежняя вкладка закрыта, новая открыта.
    app.ask_region_again(old);
    app.region_asks[0].bits = 64;
    let params = app.region_asks[0].answer().unwrap();
    app.answer_region(Some(params));
    pump(&mut app, &|a| a.view.images().iter().any(|i| i.image_id != old));
    assert_eq!(app.view.images().len(), 1, "the old tab is closed");
    assert_eq!(vect_image::region_answer(&path), Some(params));
    assert!(app.shutdown());
    vect_image::forget_region(&path);
    let _ = std::fs::remove_dir_all(&d);
}
