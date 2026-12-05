//! Хаб проектов и образцы без проекта.

use super::*;

/// UI-X-1 / UI-C-16: хаб и выбор образа не открывают `.vectre` на
/// UI-потоке — список просит писатель, выбор ждёт ответа.
#[test]
fn hub_samples_come_from_the_writer_and_a_pending_choice_opens_on_arrival() {
    let mut app = App::new(|| {});
    app.phase = Phase::Main;
    let path = std::env::temp_dir().join(format!("vect-ui-hub-{}.vectre", std::process::id()));
    app.handle_msg(opened_project(&path, BTreeMap::new()));
    app.project_modal.forget_peeks();
    app.open_project_sample(7);
    assert_eq!(
        app.pending_open_sample.as_ref().map(|p| p.0),
        Some(7),
        "the choice waits for the list"
    );
    assert!(matches!(app.project_modal.peek(&path), Some(project_hub::SamplesPeek::Loading)));
    assert!(app.view.images().is_empty());
    app.handle_msg(Msg::ProjectImages {
        path: path.clone(),
        result: Ok(vec![project_tab(7, "s.exe")]),
    });
    assert_eq!(app.view.current_tab(), Some(7), "the sample opens when the list arrives");
    assert!(app.pending_open_sample.is_none());
}

/// Хаб исполняет план по шагу. Образ, убранный из *другого* проекта,
/// не трогает вкладку текущего с тем же (малым) id; ошибка шага
/// остаётся в хабе (он не закрывается), не тостом.
#[test]
fn hub_steps_touch_only_their_project_and_a_failed_step_keeps_the_hub_open() {
    let mut app = App::new(|| {});
    app.phase = Phase::Main;
    let pid = std::process::id();
    let cur = std::env::temp_dir().join(format!("vect-ui-hub-cur-{pid}.vectre"));
    let other = std::env::temp_dir().join(format!("vect-ui-hub-other-{pid}.vectre"));
    app.handle_msg(opened_project(&cur, BTreeMap::new()));
    app.view.push_image_ex(project_tab(1, "mine.exe"), true);
    let has_tab = |app: &App| app.view.images().iter().any(|i| i.image_id == 1);

    app.project_open = true;
    let remove_other = project_hub::Action::Remove { project: other.clone(), image_id: 1 };
    app.project_modal.exec_for_test(vec![remove_other]);
    app.drive_hub();
    assert!(app.project_modal.is_busy());
    let tag = app.project_modal.inflight_tag().expect("a step in flight");
    app.handle_tagged(tag, Msg::RemovedImage { image_id: 1 });
    assert!(has_tab(&app), "image #1 of another project is not the open tab #1");
    app.drive_hub();
    assert!(!app.project_open, "all steps done — the hub closes");

    app.project_open = true;
    let add = project_hub::Action::Add { project: other.clone(), path: "C:/x/b.exe".into() };
    app.project_modal.exec_for_test(vec![add]);
    app.drive_hub();
    let tag = app.project_modal.inflight_tag().expect("the add in flight");
    // Someone else's failure (a scratch open, tab epoch 0) arriving
    // meanwhile is not this step's: it toasts, the step still waits.
    app.handle_tagged(0, Msg::OpenFailed { err: "other.exe: not a PE".into() });
    assert!(app.project_modal.is_busy(), "the untagged failure is not the hub's");
    assert_eq!(app.toasts.len(), 1);
    app.handle_tagged(tag, Msg::OpenFailed { err: "not a PE".into() });
    app.drive_hub();
    assert!(!app.project_modal.is_busy(), "the failed step ends the run");
    assert!(has_tab(&app), "the open tab is untouched");
    assert!(app.project_open, "an error keeps the hub open");
    assert_eq!(app.toasts.len(), 1, "the step's error is shown by the hub, not as a toast");
}

/// RV-H 11: семпл, которого план не знал (добавлен после «Принять»),
/// а писатель прочитал перед удалением проекта, становится свободным.
#[test]
fn a_hub_delete_frees_the_samples_the_writer_read() {
    let mut app = App::new(|| {});
    app.phase = Phase::Main;
    let gone = std::env::temp_dir().join(format!("vect-ui-hub-del-{}.vectre", std::process::id()));
    app.project_open = true;
    let op = ProjectFileOp::Delete { path: gone.clone(), samples_dir: None };
    app.project_modal.exec_for_test(vec![project_hub::Action::File(op.clone())]);
    app.drive_hub();
    let tag = app.project_modal.inflight_tag().expect("the delete in flight");
    let late = project_tab(5, "late.exe");
    let late_path = late.path.clone();
    app.handle_tagged(tag, Msg::ProjectFileDone { op, result: Ok(()), released: vec![late] });
    assert_eq!(app.project_modal.free_paths(), [late_path]);
}

/// RV-D 14: перенос — один шаг хаба; вкладка закрывается, только если
/// образ ушёл из проекта рабочей области.
#[test]
fn a_hub_move_closes_the_tab_only_when_the_sample_leaves_the_open_project() {
    let mut app = App::new(|| {});
    app.phase = Phase::Main;
    let pid = std::process::id();
    let cur = std::env::temp_dir().join(format!("vect-ui-hub-mv-cur-{pid}.vectre"));
    let other = std::env::temp_dir().join(format!("vect-ui-hub-mv-other-{pid}.vectre"));
    app.handle_msg(opened_project(&cur, BTreeMap::new()));
    app.view.push_image_ex(project_tab(1, "mine.exe"), true);
    let has_tab = |app: &App| app.view.images().iter().any(|i| i.image_id == 1);

    app.project_open = true;
    let into_cur = project_hub::Action::Move { from: other.clone(), image_id: 1, to: cur.clone() };
    app.project_modal.exec_for_test(vec![into_cur]);
    app.drive_hub();
    let tag = app.project_modal.inflight_tag().expect("the move in flight");
    let moved = Msg::MovedImage { from: other.clone(), image_id: 1, to: cur.clone(), new_id: 7 };
    app.handle_tagged(tag, moved);
    assert!(has_tab(&app), "#1 of another project is not the open tab #1");
    app.drive_hub();

    app.project_open = true;
    let out_of_cur =
        project_hub::Action::Move { from: cur.clone(), image_id: 1, to: other.clone() };
    app.project_modal.exec_for_test(vec![out_of_cur]);
    app.drive_hub();
    let tag = app.project_modal.inflight_tag().expect("the move in flight");
    let moved = Msg::MovedImage { from: cur.clone(), image_id: 1, to: other.clone(), new_id: 3 };
    app.handle_tagged(tag, moved);
    assert!(!has_tab(&app), "the sample left the open project");
    app.drive_hub();
    assert!(!app.project_open, "all steps done — the hub closes");
}

#[test]
fn re_dropping_an_open_file_does_not_hash_it_again() {
    // The worker just hashed the file to make its id: that digest proves
    // the tab, so the UI thread must not read and SHA-256 it once more
    // (here the path does not even exist — a re-read would warn).
    let mut app = App::new(|| {});
    app.phase = Phase::Main;
    let digest = [0xabu8; 32];
    let a = crate::view::scratch_image_id(&digest);
    let mut tab = scratch_tab_id("no-such-a.exe", a);
    tab.sha256 = digest;
    app.analysis_unlocked.insert(a);
    app.view.add_scratch(tab.clone());
    app.view.add_scratch(scratch_tab_id("b.exe", crate::SCRATCH_ID_BASE | 2));

    app.handle_msg(Msg::OpenedScratch { image: tab });
    assert_eq!(app.view.current_tab(), Some(a), "its tab is selected");
    assert_eq!(app.view.images().len(), 2);
    assert!(app.checksum_warning.is_none(), "the fresh digest proves the file: no re-read");
    // …so no «could not read» warning either — only DUP-1's «already open».
    let open = app.locale().t(Key::SampleOpenLoose).replace("{name}", "no-such-a.exe");
    assert_eq!(app.toasts.texts(), vec![open.as_str()]);
}

/// Two real samples, opened one after the other without a project, both
/// end with every function analyzed — the headless twin of the manual
/// «open lua, then drop calls» check.
#[test]
fn two_real_samples_analyze_side_by_side_without_a_project() {
    let build = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build");
    let first = build.join("calls-x64-Od.exe");
    let second = build.join("cond-x64-Od.exe");
    if !vect_image::test_input::present(&first) || !vect_image::test_input::present(&second) {
        return;
    }
    let mut app = App::new(|| {});
    app.phase = Phase::Main;
    let deadline = Instant::now() + Duration::from_secs(120);
    let pump = |app: &mut App, until: &dyn Fn(&App) -> bool| {
        while !until(app) {
            assert!(Instant::now() < deadline, "timed out waiting for the worker");
            app.poll_worker();
            app.request_missing();
            thread::sleep(Duration::from_millis(5));
        }
    };
    let open = |app: &mut App, path: &Path| -> u64 {
        let before: Vec<u64> = app.view.images().iter().map(|i| i.image_id).collect();
        app.queue_open(path.to_path_buf());
        pump(app, &|app| app.sample_offer.is_some());
        let id = app.view.current_tab().expect("the new tab is current");
        assert!(!before.contains(&id));
        assert!(crate::view::is_scratch(id));
        app.dismiss_sample_offer(true);
        pump(app, &|app| app.view.functions_final(id) && app.autoanalyze.contains_key(&id));
        id
    };
    let a = open(&mut app, &first);
    let b = open(&mut app, &second);
    assert_ne!(a, b);
    assert_eq!(app.view.images().len(), 2, "both samples stay open");
    // The run of an image is over when nothing of it is queued or in
    // flight; at that moment its strip must be off, its counter full and
    // every function analyzed. A run retired by a kick on the *other*
    // image's reply used to miss its settle and stay «N-1 / N» (see
    // `a_run_retired_by_a_full_snapshot_under_a_full_window_still_finishes`).
    // MEM-1a: и прогрев сигнатур за снимками.
    let warming =
        |app: &App, id| app.warm.get(&id) == Some(&super::super::warm::WarmState::Running);
    pump(&mut app, &|app| {
        !app.aa_active(a) && !app.aa_active(b) && !warming(app, a) && !warming(app, b)
    });
    for id in [a, b] {
        let LoadState::Ready(rows) = app.view.functions_of(id).cloned().unwrap() else {
            panic!("functions of {id:#x}");
        };
        assert!(!rows.is_empty());
        assert_eq!(app.analyzed_count(id), rows.len(), "Functions [N/N] for {id:#x}");
        assert!(
            !app.image_analysis.get(&id).is_some_and(AnalysisState::is_busy),
            "strip of {id:#x} still busy: {:?}",
            app.image_analysis.get(&id).and_then(|s| s.current.as_ref()).map(|c| &c.detail)
        );
        let aa = &app.autoanalyze[&id];
        assert_eq!(aa.done, aa.total, "autoanalyze counter of {id:#x}");
    }
    assert!(app.view.select_tab(a));
    assert!(app.view.current_rva().is_some(), "each tab keeps its own position");
    assert!(app.view.select_tab(b));
    assert!(app.view.current_rva().is_some());

    // Closing a tab releases the worker's slot for it; the other stays.
    assert!(app.worker.is_open(a) && app.worker.is_open(b));
    app.close_sample_tab(a);
    pump(&mut app, &|app| !app.worker.is_open(a));
    assert!(app.worker.is_open(b), "the open tab keeps its database");
    assert_eq!(app.view.images().len(), 1);
}
