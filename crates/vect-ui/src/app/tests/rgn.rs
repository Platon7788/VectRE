//! RGN-1: папка дампа регионов открывается одной вкладкой — через манифест
//! («Файл → Открыть»), через саму папку (бросок, второй запуск) — та же.

use std::time::Instant;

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

#[test]
fn a_dump_folder_opens_as_one_snapshot_tab_by_manifest_or_folder() {
    let corpus = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build");
    let module = corpus.join("calls-x86-Od.exe");
    if !vect_image::test_input::present(&module) {
        return;
    }
    let dir = vect_perf::app_dir::for_tests().join(format!("rgn-{}", std::process::id()));
    let folder = dir.join("app.exe_dump_13-10-2026_10_00_00");
    let manifest = crate::snapshot_fixture::write(&folder, &module).unwrap();
    let mut app = App::new(|| {});
    app.phase = Phase::Main;

    app.open_paths(vec![manifest]);
    pump(&mut app, &|a| !a.view.images().is_empty());
    let tabs = app.view.images();
    assert_eq!(tabs.len(), 1);
    assert_eq!(tabs[0].kind, ImageKind::Snapshot);
    assert_eq!(tabs[0].name, "app.exe_dump_13-10-2026_10_00_00");
    assert_eq!(tabs[0].path, folder, "the tab is the folder, not its manifest");
    let id = tabs[0].image_id;
    pump(&mut app, &|a| a.sample_offer.as_ref().is_some_and(|o| o.image_id == id));
    let probe = &app.sample_offer.as_ref().unwrap().probe;
    assert_eq!(probe.kind, ImageKind::Snapshot);
    assert_eq!(probe.bits, 32);
    assert_eq!(probe.module_count, Some(1));
    // Паспорт папки — у App (окно «Отладка», раздел «Регионы папки»).
    app.dismiss_sample_offer(false);
    let ctx = shell_ctx();
    let deadline = Instant::now() + Duration::from_secs(120);
    while !app.dump_meta.contains_key(&id) {
        assert!(Instant::now() < deadline, "the folder's slot never opened");
        let _ = frame(&mut app, &ctx);
        app.poll_worker();
        thread::sleep(Duration::from_millis(5));
    }
    let info = app.dump_meta[&id].snapshot.as_deref().expect("the folder's passport");
    assert_eq!(info.regions.len(), 3);
    assert_eq!(info.skipped_modules.len(), 1);

    app.toasts = Default::default();
    app.open_paths(vec![folder.clone()]);
    pump(&mut app, &|a| !a.toasts.is_empty());
    assert_eq!(app.view.images().len(), 1, "the folder is the same sample: one tab");
    assert_eq!(app.view.current_tab(), Some(id));
    assert!(app.shutdown());
    let _ = std::fs::remove_dir_all(&dir);
}
