//! APPDIR: «Где лежат файлы» в Настройках и тост первого хранилища образца.

use super::*;
use crate::worker::Msg;

#[test]
fn settings_projects_tab_shows_where_files_live() {
    let dir = vect_perf::app_dir::for_tests();
    let mut settings = crate::settings::Settings::default();
    settings.application.artifacts_dir = dir.join("artifacts").display().to_string();
    let mut app = App::headless(settings, || {});
    app.phase = Phase::Main;
    app.settings_open = true;
    app.settings_tab = crate::settings::SettingsTab::Projects;
    let ctx = shell_ctx();
    let _ = frame(&mut app, &ctx);
    let texts = painted_texts(&frame(&mut app, &ctx));
    let loc = app.locale();
    for key in [Key::SettingsPlaces, Key::SettingsAppDir, Key::SettingsSamplesDir] {
        let t = loc.t(key);
        assert!(texts.iter().any(|p| p == t), "{t:?} painted: {texts:?}");
    }
    let app_dir = vect_perf::app_dir::app_dir().expect("an app dir").display().to_string();
    assert!(texts.iter().any(|p| p == &app_dir), "app dir {app_dir} painted: {texts:?}");
    let samples = dir.join("artifacts").join("samples").display().to_string();
    assert!(texts.iter().any(|p| p == &samples), "samples dir {samples} painted: {texts:?}");
    let not_yet = format!("— {}", loc.t(Key::SettingsNotCreatedYet));
    assert!(texts.contains(&not_yet), "the samples dir does not exist yet: {texts:?}");
    let open = loc.t(Key::SettingsOpenFolder);
    // SET-1: «Открыть» у двух полей каталогов и у двух строк «Где лежат файлы».
    assert_eq!(texts.iter().filter(|p| *p == open).count(), 4, "Open per row: {texts:?}");
    let _ = std::fs::remove_dir_all(dir);
}

/// Ответы пула — в App, пока `until` не скажет «готово» (не дольше 60 с).
fn pump(app: &mut App, until: &dyn Fn(&App) -> bool) {
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    while !until(app) {
        assert!(std::time::Instant::now() < deadline, "timed out waiting for the writer");
        app.poll_worker();
        thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn the_first_edit_without_a_project_says_where_the_store_was_made_once() {
    let dir = vect_perf::app_dir::for_tests();
    let img = dir.join("solo.dmp");
    std::fs::write(&img, b"MDMP\0\0").unwrap();
    let sha = vect_project::hash_file(&img).unwrap();
    let id = crate::view::scratch_image_id(&sha);
    let mut settings = crate::settings::Settings::default();
    settings.application.artifacts_dir = dir.display().to_string();
    let mut app = App::headless(settings, || {});
    let tab = crate::view::ImageTab::from_path_with_hash(
        id,
        &img,
        vect_project::ImageKind::Minidump,
        sha,
    );
    app.handle_msg(Msg::OpenedScratch { image: tab });
    app.view.set_image_meta(id, 64, 0x1400_0000);

    let made = |app: &mut App| {
        app.toasts
            .texts()
            .iter()
            .filter(|t| t.contains("solo.dmp") && t.contains("samples"))
            .count()
    };
    app.write_rename(id, 0x1000, "first".into(), vect_project::origin::HUMAN);
    pump(&mut app, &|a| a.unacked_renames.is_empty());
    // Задания писателя идут по порядку: создание хранилища ответило раньше
    // правки.
    assert_eq!(made(&mut app), 1, "{:?}", app.toasts.texts());
    let store = app.sample_store_path(id).expect("store path");
    assert!(store.is_file());
    let store = store.display().to_string();
    assert!(app.toasts.texts().iter().any(|t| t.contains(&store)), "{:?}", app.toasts.texts());

    app.write_rename(id, 0x2000, "second".into(), vect_project::origin::HUMAN);
    pump(&mut app, &|a| a.unacked_renames.is_empty());
    for _ in 0..20 {
        app.poll_worker();
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(made(&mut app), 1, "said once: {:?}", app.toasts.texts());
    assert!(app.shutdown());
    let _ = std::fs::remove_dir_all(dir);
}
