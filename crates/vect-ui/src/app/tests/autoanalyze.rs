//! Автоанализ: очередь, окно, отчёты прогона и сессии.

use super::*;

#[test]
fn a_superseded_snapshot_is_requested_again_when_the_user_returns() {
    let mut app = App::new(|| {});
    app.phase = Phase::Main;
    app.analysis_unlocked.insert(crate::SCRATCH_IMAGE_ID);
    app.view.add_scratch(scratch_tab("foo.exe"));
    let a = main_row();
    let b = crate::view::FunctionRow::folded(0x1400_2000, 0x1400_0000, Some("second"), None);
    app.view.set_functions(crate::SCRATCH_IMAGE_ID, vec![a.clone(), b.clone()], None);

    assert!(app.view.select_function(a.rva));
    app.request_missing();
    assert!(matches!(
        app.view.snapshot_of(crate::SCRATCH_IMAGE_ID, a.rva),
        Some(LoadState::Loading)
    ));

    assert!(app.view.select_function(b.rva));
    app.request_missing();
    // The worker reports A's job as superseded by B's newer generation.
    app.handle_msg(Msg::Superseded { image_id: crate::SCRATCH_IMAGE_ID, rva: a.rva });

    assert!(app.view.select_function(a.rva));
    assert_eq!(
        app.view.needs_snapshot().map(|(_, _, rva)| rva),
        Some(a.rva),
        "A must be asked for again, not stuck in Loading"
    );
}

#[test]
fn autoanalyze_progress_counts_finished_snapshots_out_of_the_total() {
    // Раньше доля была `1 − left/(left+1)` — не зависела от total и врала.
    let mut app = App::new(|| {});
    app.phase = Phase::Main;
    app.analysis_unlocked.insert(crate::SCRATCH_IMAGE_ID);
    app.view.add_scratch(scratch_tab("foo.exe"));
    let base = 0x1400_0000;
    let rows: Vec<crate::view::FunctionRow> = [0x1000u64, 0x2000, 0x3000]
        .iter()
        .map(|rva| crate::view::FunctionRow::folded(base + rva, base, None, None))
        .collect();
    app.view.set_functions(crate::SCRATCH_IMAGE_ID, rows, None);

    app.enqueue_autoanalyze(crate::SCRATCH_IMAGE_ID);
    let cur = app.strip_analysis().current.as_ref().expect("autoanalyze is running");
    assert_eq!(cur.detail, "autoanalyze 0 / 3");
    assert_eq!(cur.frac, 0.0);

    app.handle_msg(Msg::Snapshot {
        image_id: crate::SCRATCH_IMAGE_ID,
        rva: 0x1000,
        snap: light_snapshot(),
        open_gen: 0,
    });
    let cur = app.strip_analysis().current.as_ref().expect("still running");
    assert_eq!(cur.detail, "autoanalyze 1 / 3");
    assert!((cur.frac - 1.0 / 3.0).abs() < 1e-6, "{}", cur.frac);

    app.handle_msg(Msg::Failed {
        image_id: crate::SCRATCH_IMAGE_ID,
        rva: Some(0x2000),
        err: "x".into(),
    });
    let cur = app.strip_analysis().current.as_ref().expect("still running");
    assert_eq!(cur.detail, "autoanalyze 2 / 3", "a failure is finished work too");

    app.handle_msg(Msg::Snapshot {
        image_id: crate::SCRATCH_IMAGE_ID,
        rva: 0x3000,
        snap: light_snapshot(),
        open_gen: 0,
    });
    // MEM-1a: снимки кончились — полоса прогрева сигнатур, потом пусто.
    let cur = app.strip_analysis().current.clone().expect("the warm-up strip");
    assert_eq!(cur.detail, "signatures 0 / 0");
    warmed(&mut app, crate::SCRATCH_IMAGE_ID);
    assert!(app.strip_analysis().current.is_none(), "all three done → strip finished");
    assert!(!app.wants_animation());
}

/// Прогон автоанализа пишет один отчёт, когда кончается: пауза — отдельно
/// от активного времени, отказ снимка — `failed`, а ответы, вернувшиеся
/// во время паузы, досчитываются после продолжения (раньше прогон,
/// поставленный на паузу с работой в полёте, кончался на «N−k / N»).
#[test]
fn an_autoanalyze_run_reports_once_with_the_pause_apart_and_replies_held_over_it() {
    const NAME: &str = "log1-run.exe";
    let perf = PerfCapture::of(NAME);
    let mut app = App::new(|| {});
    app.phase = Phase::Main;
    let id = crate::SCRATCH_IMAGE_ID;
    app.analysis_unlocked.insert(id);
    app.view.add_scratch(scratch_tab(NAME));
    app.view.set_functions(id, six_rows(), None);
    app.enqueue_autoanalyze(id);
    assert_eq!(inflight_of(&app, id), 4);

    app.set_autoanalyze_paused(id, true);
    light_reply(&mut app, id, 0x1000);
    app.handle_msg(Msg::Failed { image_id: id, rva: Some(0x2000), err: "boom".into() });
    assert_eq!(app.autoanalyze[&id].done, 0, "the strip is frozen while paused (D2-B5)");
    thread::sleep(Duration::from_millis(40));
    app.set_autoanalyze_paused(id, false);
    assert_eq!(app.autoanalyze[&id].done, 2, "replies held over the pause count on resume");
    assert!(perf.of_phase(vect_perf::Phase::Autoanalyze).is_empty(), "not finished yet");

    for rva in [0x3000, 0x4000, 0x5000, 0x6000] {
        light_reply(&mut app, id, rva);
    }
    assert!(!app.aa_active(id));
    assert_eq!(app.autoanalyze[&id].done, 6, "the run ends at N / N");
    let runs = perf.of_phase(vect_perf::Phase::Autoanalyze);
    assert_eq!(runs.len(), 1, "one report per run: {runs:?}");
    let r = &runs[0];
    assert_eq!(r.outcome, vect_perf::Outcome::Completed);
    let w = walk_of(r);
    assert_eq!((w.done, w.failed, w.cancelled, w.total), (5, 1, 0, 6));
    assert!(w.paused >= Duration::from_millis(40), "{w:?}");
    assert_eq!(r.active(), r.wall - w.paused);
    assert!(r.machine_line().contains(" outcome=completed "));
    // Позднее обновление полосы (settle) второго отчёта не пишет.
    app.autoanalyze_settle(id);
    assert_eq!(perf.of_phase(vect_perf::Phase::Autoanalyze).len(), 1);
}

/// Вкладка, закрытая посреди прогона, — отчёт `tab_closed` со сделанным
/// и оставшимся, затем итог вкладки; новый прогон поверх идущего —
/// `restarted`.
#[test]
fn a_tab_closed_mid_run_reports_the_run_and_the_session() {
    const NAME: &str = "log1-close.exe";
    let perf = PerfCapture::of(NAME);
    let mut app = App::new(|| {});
    app.phase = Phase::Main;
    let id = crate::SCRATCH_IMAGE_ID;
    app.analysis_unlocked.insert(id);
    app.view.add_scratch(scratch_tab(NAME));
    app.view.set_functions(id, six_rows(), None);
    // Итог вкладки начинается с `LoadFunctions`; открытие и поиск App
    // узнаёт из `Msg::Perf` воркера.
    app.perf_sessions.insert(
        id,
        PerfSession {
            image: NAME.into(),
            sha: None,
            started: Instant::now(),
            stats: vect_perf::SessionStats::default(),
            peak: None,
        },
    );
    let worker_report = |phase, detail| vect_perf::PerfReport {
        phase,
        image: NAME.into(),
        sha: None,
        outcome: vect_perf::Outcome::Completed,
        wall: Duration::from_millis(30),
        cpu: None,
        peak_private: Some(64 << 20),
        detail,
    };
    app.handle_msg(Msg::Perf {
        image_id: id,
        report: Box::new(worker_report(
            vect_perf::Phase::Open,
            vect_perf::Detail::Open(vect_perf::OpenStats { file_size: None, parsed: None }),
        )),
    });
    app.handle_msg(Msg::Perf {
        image_id: id,
        report: Box::new(worker_report(
            vect_perf::Phase::Discovery,
            vect_perf::Detail::Discovery(vect_perf::DiscoveryStats {
                functions: 6,
                cached: false,
                sources: None,
            }),
        )),
    });

    app.enqueue_autoanalyze(id);
    light_reply(&mut app, id, 0x1000);
    app.enqueue_autoanalyze(id);
    let runs = perf.of_phase(vect_perf::Phase::Autoanalyze);
    assert_eq!(runs.len(), 1);
    assert_eq!(runs[0].outcome, vect_perf::Outcome::Restarted);
    assert_eq!(walk_of(&runs[0]).done, 1);

    // Второй прогон: функции, чьи снимки ещё в полёте у первого, в его
    // очередь не попали; ответ такого снимка второму не засчитывается.
    let total = app.autoanalyze[&id].total;
    assert!(total >= 2, "{total}");
    light_reply(&mut app, id, 0x1000);
    light_reply(&mut app, id, 0x2000);
    app.forget_image(id);
    let runs = perf.of_phase(vect_perf::Phase::Autoanalyze);
    assert_eq!(runs.len(), 2, "{runs:?}");
    assert_eq!(runs[1].outcome, vect_perf::Outcome::TabClosed);
    let w = walk_of(&runs[1]);
    assert_eq!((w.done, w.failed, w.cancelled, w.total), (1, 0, total - 1, total), "{w:?}");
    assert!(runs[1].human_line(vect_perf::Lang::En).contains("tab closed after"));

    let sessions = perf.of_phase(vect_perf::Phase::Session);
    assert_eq!(sessions.len(), 1, "{sessions:?}");
    let s = &sessions[0];
    assert_eq!(s.outcome, vect_perf::Outcome::TabClosed);
    let vect_perf::Detail::Session(st) = &s.detail else { panic!("{s:?}") };
    assert_eq!(st.open, Some(Duration::from_millis(30)));
    assert_eq!(st.discovery, Some(Duration::from_millis(30)));
    assert_eq!(st.functions, Some(6));
    assert_eq!((st.autoanalyze_runs, st.autoanalyzed), (2, 2));
    assert!(s.peak_private >= Some(64 << 20));
    assert!(!app.perf_sessions.contains_key(&id), "the session is forgotten with the tab");
    app.forget_image(id);
    assert_eq!(perf.of_phase(vect_perf::Phase::Session).len(), 1, "one summary per tab");
}

#[test]
fn autoanalyze_of_the_first_image_survives_a_second_open() {
    // Владелец 2026-09-18: второй модуль, брошенный без проекта, заменял
    // первый, и его анализ пропадал.
    let mut app = App::new(|| {});
    app.phase = Phase::Main;
    let a = crate::SCRATCH_IMAGE_ID;
    app.analysis_unlocked.insert(a);
    app.view.add_scratch(scratch_tab("a.exe"));
    app.view.set_functions(a, six_rows(), None);
    app.enqueue_autoanalyze(a);
    assert_eq!(inflight_of(&app, a), 4);
    assert_eq!(queued_of(&app, a), 2);

    let b = scratch_tab_id("b.exe", crate::SCRATCH_ID_BASE | 2);
    app.handle_msg(Msg::OpenedScratch { image: b.clone() });
    assert_eq!(app.view.images().len(), 2, "two tabs");
    assert_eq!(app.view.current_tab(), Some(b.image_id), "the new sample is selected");
    assert_eq!(inflight_of(&app, a), 4, "A's in-flight jobs are not forgotten");
    assert_eq!(queued_of(&app, a), 2, "A's queue is not cleared");
    assert!(app.image_analysis[&a].is_busy(), "A's progress state is still running");

    // A's snapshots keep landing, are counted and refill the window.
    app.handle_msg(Msg::Snapshot { image_id: a, rva: 0x1000, snap: light_snapshot(), open_gen: 0 });
    assert!(matches!(app.view.snapshot_of(a, 0x1000), Some(LoadState::Ready(_))));
    assert_eq!(app.autoanalyze[&a].done, 1);
    assert_eq!(app.image_analysis[&a].current.as_ref().unwrap().detail, "autoanalyze 1 / 6");
    assert_eq!(inflight_of(&app, a), 4);
    assert_eq!(queued_of(&app, a), 1);
    assert_eq!(app.aa_progress(a), Some((1, 6)), "the tab dot tip of the background tab");
    assert_eq!(app.aa_progress(b.image_id), None);

    // The same file dropped again: its tab is selected, nothing restarts.
    app.handle_msg(Msg::OpenedScratch { image: scratch_tab("a.exe") });
    assert_eq!(app.view.images().len(), 2, "no duplicate tab");
    assert_eq!(app.view.current_tab(), Some(a));
    assert_eq!(inflight_of(&app, a), 4);
    assert_eq!(queued_of(&app, a), 1);
    assert_eq!(app.autoanalyze[&a].done, 1);
}

/// The flake of `two_real_samples_analyze_side_by_side_without_a_project`
/// under load: the last queued function of B got an interactive full
/// snapshot while A's jobs filled the in-flight window. The kick that
/// later retired it from B's queue ran on A's reply, so B's run ended
/// without its settle — B's strip stayed «autoanalyze 0 / 1» forever, no
/// autosave, no completion cue.
#[test]
fn a_run_retired_by_a_full_snapshot_under_a_full_window_still_finishes() {
    let mut app = App::new(|| {});
    app.phase = Phase::Main;
    let a = crate::SCRATCH_IMAGE_ID;
    let b = crate::SCRATCH_ID_BASE | 2;
    app.analysis_unlocked.extend([a, b]);
    app.view.add_scratch(scratch_tab("a.exe"));
    app.view.add_scratch(scratch_tab_id("b.exe", b));
    app.view.set_functions(a, six_rows(), None);
    app.view.set_functions(b, six_rows()[..1].to_vec(), None);
    app.enqueue_autoanalyze(a);
    app.enqueue_autoanalyze(b);
    assert_eq!((inflight_of(&app, b), queued_of(&app, b)), (0, 1), "no slot free for B");
    assert!(app.image_analysis.get(&b).is_some_and(AnalysisState::is_busy));

    // The user's click on B's only function: its full snapshot arrives
    // while A still holds the whole window.
    app.view.set_snapshot_loading(b, 0x1000);
    let full = crate::view::FunctionSnapshot { light: false, ..light_snapshot() };
    app.handle_msg(Msg::Snapshot { image_id: b, rva: 0x1000, snap: full, open_gen: 0 });
    // A slot frees: that kick retires B's queued function (already full).
    app.handle_msg(Msg::Snapshot { image_id: a, rva: 0x1000, snap: light_snapshot(), open_gen: 0 });
    assert!(!app.aa_active(b), "B has nothing left");
    // MEM-1a: за снимками — прогрев сигнатур (своя полоса); он кончился.
    assert_eq!(app.warm.get(&b), Some(&super::super::warm::WarmState::Running));
    warmed(&mut app, b);
    assert!(
        !app.image_analysis.get(&b).is_some_and(AnalysisState::is_busy),
        "B's run is over, its strip must be too: {:?}",
        app.image_analysis.get(&b).and_then(|s| s.current.as_ref()).map(|c| &c.detail)
    );
    assert_eq!(app.autoanalyze[&b].done, app.autoanalyze[&b].total, "1 / 1, not 0 / 1");
}

#[test]
fn kick_autoanalyze_serves_the_current_tab_first_and_pauses_per_image() {
    let mut app = App::new(|| {});
    app.phase = Phase::Main;
    let a = crate::SCRATCH_IMAGE_ID;
    let b = crate::SCRATCH_ID_BASE | 2;
    app.analysis_unlocked.extend([a, b]);
    app.view.add_scratch(scratch_tab("a.exe"));
    app.view.add_scratch(scratch_tab_id("b.exe", b));
    app.view.set_functions(a, six_rows(), None);
    app.view.set_functions(b, six_rows()[..3].to_vec(), None);
    assert_eq!(app.view.current_tab(), Some(b));

    app.enqueue_autoanalyze(a);
    assert_eq!((inflight_of(&app, a), queued_of(&app, a)), (4, 2), "A fills the window");
    app.enqueue_autoanalyze(b);
    assert_eq!((inflight_of(&app, b), queued_of(&app, b)), (0, 3), "no slot free for B");

    // A slot frees: the current tab (B) is served before A's remaining queue.
    app.handle_msg(Msg::Snapshot { image_id: a, rva: 0x1000, snap: light_snapshot(), open_gen: 0 });
    assert_eq!((inflight_of(&app, b), queued_of(&app, b)), (1, 2));
    assert_eq!((inflight_of(&app, a), queued_of(&app, a)), (3, 2));

    // Pause is per image: B paused, A keeps flowing even while B is current.
    app.set_autoanalyze_paused(b, true);
    app.handle_msg(Msg::Snapshot { image_id: a, rva: 0x2000, snap: light_snapshot(), open_gen: 0 });
    assert_eq!((inflight_of(&app, b), queued_of(&app, b)), (1, 2), "B sends nothing");
    assert_eq!((inflight_of(&app, a), queued_of(&app, a)), (3, 1), "A took the slot");
    assert!(app.autoanalyze[&b].paused && !app.autoanalyze[&a].paused);

    // Resume B: it refills the window first again.
    app.handle_msg(Msg::Snapshot { image_id: a, rva: 0x3000, snap: light_snapshot(), open_gen: 0 });
    assert_eq!((inflight_of(&app, a), queued_of(&app, a)), (3, 0));
    app.set_autoanalyze_paused(b, false);
    assert_eq!(app.autoanalyze_inflight.len(), 4, "the window is full again");
    assert_eq!((inflight_of(&app, b), queued_of(&app, b)), (1, 2), "…but B had no free slot");
    app.handle_msg(Msg::Snapshot { image_id: a, rva: 0x4000, snap: light_snapshot(), open_gen: 0 });
    assert_eq!((inflight_of(&app, b), queued_of(&app, b)), (2, 1));

    // Switching to A does not change which jobs are already out.
    assert!(app.view.select_tab(a));
    for rva in [0x5000u64, 0x6000] {
        app.handle_msg(Msg::Snapshot { image_id: a, rva, snap: light_snapshot(), open_gen: 0 });
    }
    assert_eq!(inflight_of(&app, a), 0);
    warmed(&mut app, a);
    assert!(!app.image_analysis[&a].is_busy(), "A is done → its strip finished");
    assert!(app.image_analysis[&b].is_busy(), "B still runs");
    assert_eq!((inflight_of(&app, b), queued_of(&app, b)), (3, 0));
}
