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

/// NOMIGR-R2 #5: проект держит ту же папку дампа под другим (прежним, до
/// F24) ключом — добавление её снова — отказ «remove it first», не вторая
/// запись с пустыми знаниями.
#[test]
fn re_adding_a_dump_folder_held_under_an_older_key_is_refused() {
    use serde_json::json;
    let dir = vect_perf::app_dir::for_tests().join(format!("rgn-oldkey-{}", std::process::id()));
    let folder = dir.join("dump");
    std::fs::create_dir_all(&folder).unwrap();
    let file = "region_0000000000900000_00001000_RW.bin";
    std::fs::write(folder.join(file), vec![0x11u8; 0x1000]).unwrap();
    let region = json!({"base": "0x900000", "size": 0x1000, "protection": "RW",
                        "category": "DataMemoryWritable", "file": file,
                        "non_resident_bytes": 0, "hints": []});
    let write = |name: &str, v: serde_json::Value| {
        std::fs::write(folder.join(name), serde_json::to_vec(&v).unwrap()).unwrap();
    };
    write(
        "regions_manifest.json",
        json!({"schema_version": 1, "bitness": 32, "regions": [region]}),
    );
    write(
        "dump_manifest.json",
        json!({"schema_version": 1, "process": {"name": "app.exe", "bitness": 32},
               "sidecars": [], "loose_regions_manifest": "regions_manifest.json"}),
    );
    let canon = vect_project::canonical_path(&folder).unwrap();
    let project = dir.join("p.vectre");
    let old = vect_project::PreparedImage::known(&canon, ImageKind::Snapshot, [7; 32]).unwrap();
    let id = vect_project::Project::create(&project).unwrap().add_prepared(&old).unwrap();

    let mut app = App::new(|| {});
    app.phase = Phase::Main;
    app.queue_add_image(project.clone(), folder.clone());
    let want = format!("already holds this dump folder as #{id} under an older key; remove it");
    pump(&mut app, &|a| a.toasts.texts().iter().any(|t| t.contains(&want)));
    assert!(app.shutdown());
    let held = vect_project::open_patiently(&project, true, vect_project::PEER_WAIT).unwrap();
    assert_eq!(held.images().unwrap().len(), 1, "no second record");
    drop(held);
    let _ = std::fs::remove_dir_all(&dir);
}
