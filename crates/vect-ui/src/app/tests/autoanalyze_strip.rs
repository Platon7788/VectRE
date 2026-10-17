//! Автоанализ на полосе: сигнал завершения, вкладки, пауза.

use super::*;

#[test]
fn autoanalysis_completion_plays_the_cue_once_per_image() {
    let mut app = App::new(|| {});
    app.phase = Phase::Main;
    let a = crate::SCRATCH_IMAGE_ID;
    let b = crate::SCRATCH_ID_BASE | 2;
    let c = crate::SCRATCH_ID_BASE | 3;
    app.analysis_unlocked.extend([a, b, c]);
    app.view.add_scratch(scratch_tab("a.exe"));
    app.view.add_scratch(scratch_tab_id("b.exe", b));
    app.view.add_scratch(scratch_tab_id("c.exe", c));
    app.view.set_functions(a, six_rows()[..2].to_vec(), None);
    app.view.set_functions(b, six_rows(), None);
    app.view.set_functions(c, Vec::new(), None);
    let played = |app: &App| app.sound.played.clone();

    // A: two light snapshots drain the run → exactly one cue, in the UI language.
    app.enqueue_autoanalyze(a);
    assert!(played(&app).is_empty(), "enqueue alone is not a completion");
    app.handle_msg(Msg::Snapshot { image_id: a, rva: 0x1000, snap: light_snapshot(), open_gen: 0 });
    assert!(played(&app).is_empty(), "1 / 2 is not a completion");
    app.handle_msg(Msg::Snapshot { image_id: a, rva: 0x2000, snap: light_snapshot(), open_gen: 0 });
    assert_eq!(played(&app), vec![(Cue::AutoanalysisComplete, Locale::Ru)]);
    // MEM-1a: за снимками — прогрев сигнатур; кончился.
    warmed(&mut app, a);

    // An interactive snapshot of A after the run settles the strip again
    // (Progress begins a Snapshot task) — the cue of that run is spent.
    app.handle_msg(Msg::Progress {
        task: crate::analysis::AnalysisTask::Snapshot { image_id: a },
        phase: crate::analysis::AnalysisPhase::Cfg,
        frac: Some(0.5),
        detail: "cfg 0x140001000".into(),
    });
    app.handle_msg(Msg::Snapshot { image_id: a, rva: 0x1000, snap: light_snapshot(), open_gen: 0 });
    assert!(!app.image_analysis[&a].is_busy(), "the interactive strip settled");
    assert_eq!(played(&app).len(), 1, "a settle after the run does not replay the cue");

    // B: pause with work still queued is not a completion; the resumed
    // run drains → B's own cue, in the language of that moment.
    app.settings.application.language = Locale::En;
    app.enqueue_autoanalyze(b);
    assert_eq!((inflight_of(&app, b), queued_of(&app, b)), (4, 2));
    app.set_autoanalyze_paused(b, true);
    for rva in [0x1000u64, 0x2000, 0x3000, 0x4000] {
        app.handle_msg(Msg::Snapshot { image_id: b, rva, snap: light_snapshot(), open_gen: 0 });
    }
    assert_eq!((inflight_of(&app, b), queued_of(&app, b)), (0, 2), "paused: nothing sent");
    assert!(app.image_analysis[&b].is_busy(), "B's strip stays up while paused");
    assert_eq!(played(&app).len(), 1, "a pause is not a completion");
    app.set_autoanalyze_paused(b, false);
    app.handle_msg(Msg::Snapshot { image_id: b, rva: 0x5000, snap: light_snapshot(), open_gen: 0 });
    assert_eq!(played(&app).len(), 1, "5 / 6 is not a completion");
    app.handle_msg(Msg::Snapshot { image_id: b, rva: 0x6000, snap: light_snapshot(), open_gen: 0 });
    assert_eq!(
        played(&app),
        vec![(Cue::AutoanalysisComplete, Locale::Ru), (Cue::AutoanalysisComplete, Locale::En)]
    );

    // C: nothing to analyze → no run → no cue, even when an interactive
    // snapshot later settles its strip.
    app.enqueue_autoanalyze(c);
    // MEM-1a: прогрев образа без функций — порция без работы, сразу конец.
    warmed(&mut app, c);
    app.handle_msg(Msg::Progress {
        task: crate::analysis::AnalysisTask::Snapshot { image_id: c },
        phase: crate::analysis::AnalysisPhase::Cfg,
        frac: None,
        detail: "cfg 0x140001000".into(),
    });
    app.handle_msg(Msg::Snapshot { image_id: c, rva: 0x1000, snap: light_snapshot(), open_gen: 0 });
    assert!(!app.image_analysis[&c].is_busy());
    assert_eq!(played(&app).len(), 2, "an empty queue is not a completion");

    // A second run of A is a new completion.
    app.enqueue_autoanalyze(a);
    app.handle_msg(Msg::Snapshot { image_id: a, rva: 0x1000, snap: light_snapshot(), open_gen: 0 });
    app.handle_msg(Msg::Snapshot { image_id: a, rva: 0x2000, snap: light_snapshot(), open_gen: 0 });
    assert_eq!(played(&app).len(), 3, "each run of an image cues once");
}

#[test]
fn the_strip_shows_the_current_tabs_analysis_and_a_dot_marks_the_busy_background_tab() {
    let mut app = shell_app();
    let a = crate::SCRATCH_IMAGE_ID;
    let b = crate::SCRATCH_ID_BASE | 2;
    app.analysis_unlocked.insert(b);
    app.view.set_functions(a, six_rows(), None);
    app.view.add_scratch(scratch_tab_id("b.exe", b));
    app.view.set_functions(b, vec![main_row()], None);
    app.enqueue_autoanalyze(a);
    // Frames below poll the real worker, which fails the unknown image's
    // jobs at once; pausing A keeps its queue (and the dot) in place.
    app.set_autoanalyze_paused(a, true);
    assert_eq!(app.view.current_tab(), Some(b));
    assert!(!app.strip_analysis().is_busy(), "B is idle: the strip shows B's navigator");
    assert!(app.wants_animation(), "…but the app still animates A's progress");

    // `egui_tabs::TabControl` рисует точку-статус через `circle_filled`,
    // а не текстовым `•` — так что раньше тест ловил именно наш глиф;
    // после A13 достоверная проверка — состояние `SampleTabs::is_busy`,
    // которое `sync` (внутри `App::ui`) выставляет ровно для фоновых
    // автоанализирующих вкладок. Один кадр — прогоним, чтобы sync
    // случился (`shapes_of` заодно вытянет texture-deltas).
    let ctx = shell_ctx();
    let _ = shapes_of(ctx.run_ui(screen_input(), |ui| {
        app.ui(ui, &mut egui_host::Frame::detached(true, false));
    }));
    assert!(app.sample_tabs.is_busy(a), "A's tab carries the busy dot while B is current");
    assert!(!app.sample_tabs.is_busy(b), "B is current — its progress is on the strip, no dot");

    assert!(app.view.select_tab(a));
    assert!(app.strip_analysis().is_busy(), "A is current: its autoanalyze is on the strip");
    let detail = app.strip_analysis().current.as_ref().unwrap().detail.clone();
    assert!(
        detail.starts_with("autoanalyze ") && detail.ends_with(" / 6"),
        "the strip shows A's own counter: {detail}"
    );
    let _ = shapes_of(ctx.run_ui(screen_input(), |ui| {
        app.ui(ui, &mut egui_host::Frame::detached(true, false));
    }));
    assert!(!app.sample_tabs.is_busy(a), "A is current now — progress on strip, no dot");
}

#[test]
fn closing_a_tab_forgets_its_autoanalyze_and_opening_a_project_keeps_scratch_runs() {
    let mut app = App::new(|| {});
    app.phase = Phase::Main;
    let a = crate::SCRATCH_IMAGE_ID;
    app.analysis_unlocked.insert(a);
    app.view.add_scratch(scratch_tab("a.exe"));
    app.view.set_functions(a, six_rows(), None);
    app.enqueue_autoanalyze(a);
    assert_eq!(inflight_of(&app, a), 4);

    app.handle_msg(Msg::OpenedProject {
        path: PathBuf::from("foo.vectre"),
        images: Vec::new(),
        overlay: BTreeMap::new(),
        comments: BTreeMap::new(),
        user_functions: BTreeMap::new(),
    });
    assert_eq!(app.view.active_project(), Some(Path::new("foo.vectre")));
    assert_eq!(app.view.images().len(), 1, "the scratch tab survives the project open");
    assert!(app.analysis_unlocked.contains(&a));
    assert_eq!((inflight_of(&app, a), queued_of(&app, a)), (4, 2));

    app.close_sample_tab(a);
    assert!(app.view.images().is_empty());
    assert!(!app.autoanalyze.contains_key(&a));
    assert_eq!(app.autoanalyze_inflight.len(), 0);
    assert!(!app.image_analysis.contains_key(&a));
    assert_eq!(app.view.entry_of(a), None, "closed tab has no entry via view");

    // The closed tab's last jobs still answer: none of them may create
    // state for it — no rows, no snapshot slot, no strip entry.
    let version = app.view.snapshots_version();
    app.handle_msg(Msg::Snapshot { image_id: a, rva: 0x1000, snap: light_snapshot(), open_gen: 0 });
    assert!(!app.wants_animation(), "a late reply for a closed tab starts nothing");
    app.handle_msg(Msg::Progress {
        task: crate::analysis::AnalysisTask::Snapshot { image_id: a },
        phase: crate::analysis::AnalysisPhase::Cfg,
        frac: Some(0.5),
        detail: "cfg 0x140001000".into(),
    });
    assert!(!app.wants_animation(), "…and neither does a late progress report");
    app.handle_msg(Msg::Functions {
        image_id: a,
        bits: 64,
        base: 0x1400_0000,
        entry: None,
        rows: six_rows(),
    });
    app.handle_msg(Msg::Failed { image_id: a, rva: None, err: "late".into() });
    app.handle_msg(Msg::Failed { image_id: a, rva: Some(0x2000), err: "late".into() });
    assert!(app.view.functions_of(a).is_none(), "a late function list creates no rows");
    assert!(app.view.snapshot_of(a, 0x1000).is_none(), "a late snapshot is dropped");
    assert!(app.view.snapshot_of(a, 0x2000).is_none(), "a late failure is dropped");
    assert_eq!(app.view.snapshots_version(), version, "the map version is untouched");
    assert!(!app.image_analysis.contains_key(&a));
    assert_eq!(app.view.entry_of(a), None, "late Msg::Functions does not leak entry");
    assert!(!app.wants_animation());
}

/// RV-H H4 (19): полоса автоанализа на паузе не просит перерисовку
/// (прежде — 10 Гц всё время паузы); идущий автоанализ — к смене
/// секунды в подписи, не 10 Гц; продолжение — снова.
#[test]
fn a_paused_autoanalyze_strip_does_not_repaint() {
    let mut app = App::new(|| {});
    app.phase = Phase::Main;
    let id = crate::SCRATCH_IMAGE_ID;
    app.analysis_unlocked.insert(id);
    app.view.add_scratch(scratch_tab("pause.exe"));
    app.view.set_functions(id, six_rows(), None);
    app.enqueue_autoanalyze(id);
    let ctx = egui::Context::default();
    let delay = |app: &mut App| {
        let out = ctx.run_ui(egui::RawInput::default(), |ui| app.paint_ida_strip(ui));
        let d = out.viewport_output[&egui::ViewportId::ROOT].repaint_delay;
        let texts = painted_texts(&out.shapes);
        out.drop_without_applying_deltas();
        (d, texts)
    };
    // egui просит пару кадров на старте — смотрим установившийся.
    let mut running = Duration::ZERO;
    for _ in 0..3 {
        running = delay(&mut app).0;
    }
    assert!(running > Duration::ZERO && running <= Duration::from_secs(1), "{running:?}");
    app.set_autoanalyze_paused(id, true);
    let _ = delay(&mut app);
    let (paused, texts) = delay(&mut app);
    assert_eq!(paused, Duration::MAX, "no repaint while paused");
    assert!(texts.iter().any(|t| t.contains("пауз") || t.contains("paused")), "{texts:?}");
    app.set_autoanalyze_paused(id, false);
    let _ = delay(&mut app);
    let (resumed, _) = delay(&mut app);
    assert!(resumed <= Duration::from_secs(1), "{resumed:?}");
}

#[test]
fn paused_autoanalyze_sends_nothing_until_resumed() {
    let mut app = App::new(|| {});
    app.phase = Phase::Main;
    app.analysis_unlocked.insert(crate::SCRATCH_IMAGE_ID);
    app.view.add_scratch(scratch_tab("foo.exe"));
    let base = 0x1400_0000;
    let rows: Vec<crate::view::FunctionRow> = (1..=6u64)
        .map(|i| crate::view::FunctionRow::folded(base + i * 0x1000, base, None, None))
        .collect();
    app.view.set_functions(crate::SCRATCH_IMAGE_ID, rows, None);

    let id = crate::SCRATCH_IMAGE_ID;
    app.enqueue_autoanalyze(id);
    assert_eq!(app.autoanalyze_inflight.len(), 4, "MAX_INFLIGHT jobs go out at once");
    assert_eq!(queued_of(&app, id), 2);

    app.set_autoanalyze_paused(id, true);
    app.handle_msg(Msg::Snapshot {
        image_id: id,
        rva: 0x1000,
        snap: light_snapshot(),
        open_gen: 0,
    });
    assert_eq!(app.autoanalyze_inflight.len(), 3, "the reply is counted…");
    assert_eq!(queued_of(&app, id), 2, "…but nothing new is sent while paused");
    assert!(
        app.strip_analysis().current.is_some(),
        "the strip stays: work is not finished, only paused"
    );

    app.set_autoanalyze_paused(id, false);
    assert_eq!(app.autoanalyze_inflight.len(), 4, "resume refills the in-flight window");
    assert_eq!(queued_of(&app, id), 1);
}

#[test]
fn a_superseded_light_upgrade_is_requested_again() {
    let mut app = App::new(|| {});
    app.phase = Phase::Main;
    app.analysis_unlocked.insert(crate::SCRATCH_IMAGE_ID);
    app.view.add_scratch(scratch_tab("foo.exe"));
    let a = main_row();
    app.view.set_functions(crate::SCRATCH_IMAGE_ID, vec![a.clone()], None);
    app.view.set_snapshot(crate::SCRATCH_IMAGE_ID, a.rva, light_snapshot());

    assert!(app.view.select_function(a.rva));
    app.request_missing(); // marks full_upgrade_pending, sends gen 1
    assert_eq!(app.view.needs_snapshot(), None, "pending upgrade is not re-asked");

    app.handle_msg(Msg::Superseded { image_id: crate::SCRATCH_IMAGE_ID, rva: a.rva });
    assert_eq!(
        app.view.needs_snapshot().map(|(_, _, rva)| rva),
        Some(a.rva),
        "after Superseded the light slot must ask for its upgrade again"
    );
}
