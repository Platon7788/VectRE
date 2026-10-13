//! «Сделать функцией»: отказы, оптимистичная строка, откат.

use super::*;

#[test]
fn make_function_here_without_project_shows_a_toast_and_does_not_send_a_job() {
    let mut app = app_with_exec_section();
    assert!(app.view.active_project().is_none());
    app.make_function_here(crate::SCRATCH_IMAGE_ID, 0x1400_2000);
    assert!(!app.toasts.is_empty(), "MakeFunctionNoProject toast");
    assert!(
        app.view.functions_of(crate::SCRATCH_IMAGE_ID).is_none(),
        "no optimistic row without a project"
    );
}

/// RV-H H3 (8): a scratch tab next to an open project is not in it —
/// its seed would land in the `.vectre` under a made-up id.
#[test]
fn make_function_here_on_a_scratch_tab_next_to_a_project_is_refused() {
    let mut app = app_with_exec_section();
    app.view.set_project(PathBuf::from("t.vectre"), Vec::new());
    app.make_function_here(crate::SCRATCH_IMAGE_ID, 0x1400_2000);
    let no_project = app.locale().t(Key::MakeFunctionNoProject);
    assert!(app.toasts.texts().iter().any(|t| t == no_project));
    assert!(app.view.functions_of(crate::SCRATCH_IMAGE_ID).is_none(), "no optimistic row");
}

#[test]
fn make_function_here_on_data_address_shows_a_toast_and_no_row() {
    let mut app = project_app_with_exec_section();
    // 0x1400_9000 — вне единственной executable-секции.
    app.make_function_here(1, 0x1400_9000);
    assert!(!app.toasts.is_empty(), "MakeFunctionNotCode toast");
    assert!(app.view.functions_of(1).is_none(), "no row created for a non-code address");
}

#[test]
fn make_function_here_adds_an_optimistic_row_in_a_project() {
    let id = 1;
    let mut app = project_app_with_exec_section();
    app.make_function_here(id, 0x1400_2000);
    // Строка появилась немедленно, без ожидания worker'а.
    let LoadState::Ready(rows) = app.view.functions_of(id).expect("rows") else {
        panic!("expected Ready");
    };
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].addr, 0x1400_2000);
    assert_eq!(rows[0].rva, 0x2000);
}

/// UI-V-10: «Make function» и её откат пересобирают чанк листинга.
#[test]
fn make_function_here_and_its_rollback_refresh_the_listing_chunk() {
    let id = 1;
    let mut app = project_app_with_exec_section();
    app.analysis_unlocked.insert(id);
    app.view.mark_slot_open(id);
    app.ensure_doc(id);
    let key = ListingDoc::chunk_key(0x1400_2000);
    app.make_function_here(id, 0x1400_2000);
    assert!(app.doc_requested.contains(&(id, key)), "the chunk is asked again");
    app.doc_requested.clear();
    let ticket = app.unacked_seeds[0].ticket;
    app.handle_msg(Msg::UserFunctionAdded {
        image_id: id,
        rva: 0x2000,
        result: Err("x".into()),
        ticket,
    });
    assert!(app.doc_requested.contains(&(id, key)), "the rollback refreshes it too");
}

#[test]
fn make_function_here_twice_on_same_address_is_no_op() {
    let id = 1;
    let mut app = project_app_with_exec_section();
    app.make_function_here(id, 0x1400_2000);
    app.make_function_here(id, 0x1400_2000);
    let LoadState::Ready(rows) = app.view.functions_of(id).expect("rows") else {
        panic!("expected Ready");
    };
    assert_eq!(rows.len(), 1, "duplicate P at the same addr does not double the row");
}

#[test]
fn user_function_added_err_rolls_the_optimistic_row_back_and_toasts() {
    let id = 1;
    let mut app = project_app_with_exec_section();
    app.make_function_here(id, 0x1400_2000);
    assert_eq!(
        match app.view.functions_of(id).expect("rows") {
            LoadState::Ready(rows) => rows.len(),
            _ => 0,
        },
        1
    );
    let toast_count_before = app.toasts.len();
    let ticket = app.unacked_seeds[0].ticket;
    app.handle_msg(Msg::UserFunctionAdded {
        image_id: id,
        rva: 0x2000,
        result: Err("disk write failed".into()),
        ticket,
    });
    // Строка снята обратно.
    let n_after = match app.view.functions_of(id).expect("rows") {
        LoadState::Ready(rows) => rows.len(),
        _ => 0,
    };
    assert_eq!(n_after, 0, "optimistic row rolled back on Err");
    assert!(app.toasts.len() > toast_count_before, "toast surfaced");
}
