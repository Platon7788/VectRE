//! Поиск: результаты по образам, отмена, поиск инструкций.

use super::*;

#[test]
fn search_results_are_kept_per_image_and_stale_answers_are_dropped() {
    use vect_db::SearchMode;
    let id = crate::SCRATCH_IMAGE_ID;
    let mut app = App::new(|| {});
    app.search_state.query = "hello".into();
    app.search_state.mode = SearchMode::String;

    app.handle_msg(Msg::OpenedScratch { image: scratch_tab("a.exe") });
    app.view.set_functions(id, vec![main_row()], None);
    app.request_search();
    let seq_first = search_seq_of(&app, id);
    assert!(seq_first > 0);
    app.handle_msg(Msg::Search { image_id: id, seq: seq_first, hits: vec![hit("from a.exe")] });
    match app.search_state.state_of(id) {
        Some(LoadState::Ready(hits)) => assert_eq!(hits[0].text, "from a.exe"),
        other => panic!("{other:?}"),
    }
    // Тот же запрос — без нового задания.
    app.request_search();
    assert_eq!(search_seq_of(&app, id), seq_first);

    // A second sample opens as its own tab; the search box now targets it.
    let b = crate::SCRATCH_ID_BASE | 2;
    app.handle_msg(Msg::OpenedScratch { image: scratch_tab_id("b.exe", b) });
    assert_eq!(app.view.current_tab(), Some(b));
    assert!(app.search_state.state_of(b).is_none(), "b has no hits of its own yet");
    app.view.set_functions(b, vec![main_row()], None);
    app.request_search();
    let seq_b = search_seq_of(&app, b);
    assert!(seq_b > seq_first);
    assert!(matches!(app.search_state.state_of(b), Some(LoadState::Loading)));
    // Ответ для b со старым `seq` не принимается.
    app.handle_msg(Msg::Search { image_id: b, seq: seq_first, hits: vec![hit("stale")] });
    assert!(matches!(app.search_state.state_of(b), Some(LoadState::Loading)));
    app.handle_msg(Msg::Search { image_id: b, seq: seq_b, hits: vec![hit("from b.exe")] });

    // Back on a.exe: its hits are still there (kept per image); the open
    // of b invalidated keys, so the same query is asked again.
    assert!(app.view.select_tab(id));
    match app.search_state.state_of(id) {
        Some(LoadState::Ready(hits)) => assert_eq!(hits[0].text, "from a.exe"),
        other => panic!("{other:?}"),
    }
    app.request_search();
    assert!(search_seq_of(&app, id) > seq_b, "re-sent after invalidation");
}

#[test]
fn open_failed_and_opened_project_invalidate_the_search_and_cancel_it() {
    use vect_db::SearchMode;
    let id = crate::SCRATCH_IMAGE_ID;
    let mut app = App::new(|| {});
    app.search_state.query = "x".into();
    app.search_state.mode = SearchMode::Name;
    app.handle_msg(Msg::OpenedScratch { image: scratch_tab("a.exe") });
    app.view.set_functions(id, vec![main_row()], None);
    app.request_search();
    let seq = search_seq_of(&app, id);
    app.handle_msg(Msg::OpenFailed { err: "nope".into() });
    assert!(app.search_state.key_of(id).is_none());
    app.handle_msg(Msg::Search { image_id: id, seq, hits: vec![hit("late")] });
    assert!(
        !matches!(app.search_state.state_of(id), Some(LoadState::Ready(_))),
        "an answer of a cancelled search is dropped"
    );

    app.handle_msg(Msg::OpenedProject {
        path: PathBuf::from("foo.vectre"),
        images: vec![scratch_tab("foo.exe")],
        overlay: BTreeMap::new(),
        comments: BTreeMap::new(),
        user_functions: BTreeMap::new(),
    });
    assert!(app.search_state.key_of(id).is_none());
}

#[test]
fn insn_search_follows_the_selected_function_and_needs_one() {
    use vect_db::SearchMode;
    let id = crate::SCRATCH_IMAGE_ID;
    let mut app = App::new(|| {});
    app.search_state.query = "mov".into();
    app.search_state.mode = SearchMode::Insn;
    app.handle_msg(Msg::OpenedScratch { image: scratch_tab("a.exe") });
    app.view.set_functions(id, vec![main_row()], None);
    app.run_search(true);
    match app.search_state.state_of(id) {
        Some(LoadState::Failed(msg)) if msg == app.locale().t(Key::SearchNoFunction) => {}
        Some(LoadState::Loading) => {
            let key = app.search_state.key_of(id).expect("key");
            assert_eq!(key.addr, app.view.current_row().map(|r| r.addr));
        }
        other => panic!("{other:?}"),
    }
}
