//! Жизненный цикл перекрёстков обоих потребителей, без закрытия окна.

use super::*;
use egui_listing::{XrefReply, XrefStatus};

fn open_both(app: &mut App, addr: u64) {
    let tables = app.tables.entry(1).or_default();
    for state in [&mut tables.listing, &mut tables.c_pane.state] {
        state.begin_xrefs_request(addr, "refs".into(), 1).unwrap();
    }
}

#[test]
fn open_xrefs_retry_discovery_and_deduplicate_both_panes() {
    let mut app = app_with_project_image();
    let addr = 0x1400_1000;
    app.view.set_functions_loading(1);
    open_both(&mut app, addr);
    app.request_open_xrefs();
    assert!(!app.xrefs_requested.contains_key(&(1, addr)));
    app.handle_msg(Msg::Functions {
        image_id: 1,
        bits: 64,
        base: 0x1400_0000,
        entry: None,
        rows: six_rows(),
    });
    app.request_open_xrefs();
    assert_eq!(app.xrefs_requested.len(), 1);
    app.request_open_xrefs();
    assert_eq!(app.xrefs_requested.len(), 1);
}

#[test]
fn rename_refreshes_ready_popup_and_old_reply_does_not_remove_fresh_request() {
    let mut app = app_with_project_image();
    let addr = 0x1400_1000;
    open_both(&mut app, addr);
    let old = app.view.names_version(1);
    app.request_xrefs(1, addr);
    let old_id = app.xrefs_requested[&(1, addr)];
    app.on_xrefs(1, addr, Vec::new(), Vec::new(), old, old_id);
    {
        let state = &mut app.tables.get_mut(&1).unwrap().listing;
        let token = state.xrefs_request().unwrap().clone();
        state.apply_xrefs_reply(&token, 1, Ok(XrefReply::default())).unwrap();
    }
    app.apply_rename(1, 0x1000, "new_name".into());
    assert!(!app.xrefs.contains_key(&1));
    app.request_open_xrefs();
    assert!(app.xrefs_requested.contains_key(&(1, addr)));
    app.on_xrefs(1, addr, Vec::new(), Vec::new(), old, old_id);
    assert!(app.xrefs_requested.contains_key(&(1, addr)), "old reply cannot release fresh job");
    assert!(!app.xrefs.contains_key(&1));
    let current = app.view.names_version(1);
    app.on_xrefs(1, addr, Vec::new(), Vec::new(), current, app.xrefs_requested[&(1, addr)]);
    assert!(!app.xrefs_requested.contains_key(&(1, addr)));
    assert!(app.xrefs[&1].contains_key(&addr));
}

#[test]
fn failed_xrefs_remain_error_without_retry_storm_or_fake_empty_cache() {
    let mut app = app_with_project_image();
    let addr = 0x1400_1000;
    open_both(&mut app, addr);
    app.request_open_xrefs();
    app.handle_msg(Msg::XrefsFailed {
        image_id: 1,
        addr,
        names_version: app.view.names_version(1),
        request_id: app.xrefs_requested[&(1, addr)],
        err: "query failed".into(),
    });
    let tables = &app.tables[&1];
    for state in [&tables.listing, &tables.c_pane.state] {
        assert_eq!(state.xrefs_status(), Some(&XrefStatus::Error("query failed".into())));
    }
    assert!(!app.xrefs.contains_key(&1));
    for _ in 0..50 {
        app.request_open_xrefs();
        assert!(!app.xrefs_requested.contains_key(&(1, addr)));
    }
    app.tables.get_mut(&1).unwrap().listing.refresh_xrefs_request(1).unwrap();
    app.request_open_xrefs();
    assert!(app.xrefs_requested.contains_key(&(1, addr)), "explicit retry schedules one job");
}

#[test]
fn stale_xref_failure_and_partial_discovery_do_not_reuse_old_cache() {
    let mut app = app_with_project_image();
    let addr = 0x1400_1000;
    open_both(&mut app, addr);
    let old = app.view.names_version(1);
    app.request_xrefs(1, addr);
    let old_id = app.xrefs_requested[&(1, addr)];
    app.on_xrefs(1, addr, Vec::new(), Vec::new(), old, old_id);
    app.handle_msg(Msg::FunctionsPartial {
        image_id: 1,
        bits: 64,
        base: 0x1400_0000,
        entry: None,
        rows: six_rows(),
    });
    assert!(!app.xrefs.contains_key(&1));
    app.apply_rename(1, 0x1000, "fresh".into());
    app.request_open_xrefs();
    assert!(app.xrefs_requested.contains_key(&(1, addr)));
    app.handle_msg(Msg::XrefsFailed {
        image_id: 1,
        addr,
        names_version: old,
        request_id: old_id,
        err: "old failure".into(),
    });
    assert!(app.xrefs_requested.contains_key(&(1, addr)));
    for state in [&app.tables[&1].listing, &app.tables[&1].c_pane.state] {
        assert!(!matches!(state.xrefs_status(), Some(XrefStatus::Error(_))));
    }
}

/// Реальный paint/event adapter: новое имя появляется без закрытия popup
/// и без PointerMoved. Подтверждённая пустая from-секция тоже очищается.
#[test]
fn open_popup_paints_renamed_worker_reply_on_idle_frames() {
    use crate::listing_source::{DocSource, NameTips};
    use egui_listing::{Line, LineBuilder, Xref, XrefKind};
    use egui_test_rig::Rig;

    let mut app = app_with_project_image();
    let addr = 0x1400_1000;
    app.sample_sections.insert(1, vec![section(".text", addr, addr + 0x1000)]);
    app.ensure_doc(1);
    let insert = |app: &mut App| {
        let mut line = Line::default();
        LineBuilder::new(&mut line).address(addr).mnemonic("ret");
        app.docs.get_mut(&1).unwrap().insert_chunk(addr, vec![line], Vec::new());
    };
    insert(&mut app);
    app.tables.entry(1).or_default().listing.begin_xrefs_request(addr, "refs".into(), 1).unwrap();
    let reply =
        |name: &str| vec![Xref { addr: addr + 0x1000, kind: XrefKind::Call, label: name.into() }];
    app.request_xrefs(1, addr);
    app.on_xrefs(
        1,
        addr,
        reply("old_label"),
        reply("old_from"),
        app.view.names_version(1),
        app.xrefs_requested[&(1, addr)],
    );
    let rig = Rig::new(egui::vec2(1100.0, 800.0));
    let frame = |app: &mut App| {
        let functions = match app.view.functions_of(1) {
            Some(LoadState::Ready(rows)) => rows.as_slice(),
            _ => &[],
        };
        let src = DocSource {
            doc: &app.docs[&1],
            functions,
            names_version: app.view.names_version(1),
            names: NameTips::default(),
            progress: None,
            xrefs: &app.xrefs[&1],
            data_names: None,
            agent_marks: None,
            lane: None,
        };
        let state = &mut app.tables.get_mut(&1).unwrap().listing;
        let mut out = None;
        let shot = rig.frame(Vec::new(), |ui| {
            out = Some(crate::listing_pane::show(ui, 1, 64, &src, state));
        });
        app.on_listing_frame(1, out.unwrap());
        shot
    };
    let _ = frame(&mut app);
    let before = frame(&mut app);
    assert!(before.text_hits().iter().any(|hit| hit.text.contains("old_label")));
    app.apply_rename(1, 0x2000, "new_label".into());
    app.request_open_xrefs();
    app.on_xrefs(
        1,
        addr,
        reply("new_label"),
        Vec::new(),
        app.view.names_version(1),
        app.xrefs_requested[&(1, addr)],
    );
    insert(&mut app);
    let _ = frame(&mut app);
    let after = frame(&mut app);
    assert!(after.text_hits().iter().any(|hit| hit.text.contains("new_label")));
    assert!(!after.text_hits().iter().any(|hit| hit.text.contains("old_label")));
    let state = &app.tables[&1].listing;
    assert_eq!(state.xrefs_status(), Some(&XrefStatus::Ready));
    assert!(state.xref_popup.as_ref().unwrap().from.is_empty());
}

/// Факты образа инвалидируют ресурс без переименования: старый отказ
/// не вправе завершать новый managed-запрос обеих панелей.
#[test]
fn image_facts_late_xrefs_failure_keeps_new_request_and_tokens() {
    use crate::listing_source::{DocSource, NameTips, sync_xrefs};
    let sync = |app: &mut App| {
        let empty = Default::default();
        let functions = match app.view.functions_of(1) {
            Some(LoadState::Ready(rows)) => rows.as_slice(),
            _ => &[],
        };
        let src = DocSource {
            doc: &app.docs[&1],
            functions,
            names_version: app.view.names_version(1),
            names: NameTips::default(),
            progress: None,
            xrefs: app.xrefs.get(&1).unwrap_or(&empty),
            data_names: None,
            agent_marks: None,
            lane: None,
        };
        let tables = app.tables.get_mut(&1).unwrap();
        for state in [&mut tables.listing, &mut tables.c_pane.state] {
            sync_xrefs(state, &src);
        }
    };
    let mut app = app_with_project_image();
    let addr = 0x1400_1000;
    app.sample_sections.insert(1, vec![section(".text", addr, addr + 0x1000)]);
    app.ensure_doc(1);
    open_both(&mut app, addr);
    sync(&mut app);
    let old_token = app.tables[&1].listing.xrefs_request().unwrap().clone();
    let old_generation = app.docs[&1].generation();
    let names_version = app.view.names_version(1);
    app.request_open_xrefs();
    assert!(app.xrefs_requested.contains_key(&(1, addr)));
    let old_id = app.xrefs_requested[&(1, addr)];
    app.handle_msg(Msg::ImageFacts { image_id: 1, ready: true });
    assert_eq!(app.view.names_version(1), names_version);
    assert_ne!(app.docs[&1].generation(), old_generation);
    assert!(!app.xrefs_requested.contains_key(&(1, addr)));
    sync(&mut app);
    let fresh = app.tables[&1].listing.xrefs_request().unwrap().clone();
    let fresh_c = app.tables[&1].c_pane.state.xrefs_request().unwrap().clone();
    assert_ne!(fresh, old_token);
    app.request_open_xrefs();
    assert!(app.xrefs_requested.contains_key(&(1, addr)));
    app.handle_msg(Msg::XrefsFailed {
        image_id: 1,
        addr,
        names_version,
        request_id: old_id,
        err: "old cohort failed".into(),
    });
    assert!(app.xrefs_requested.contains_key(&(1, addr)), "late failure cannot release fresh job");
    assert!(!app.xrefs.contains_key(&1));
    assert_eq!(app.tables[&1].listing.xrefs_request(), Some(&fresh));
    assert_eq!(app.tables[&1].c_pane.state.xrefs_request(), Some(&fresh_c));
    for state in [&app.tables[&1].listing, &app.tables[&1].c_pane.state] {
        assert_eq!(state.xrefs_status(), Some(&XrefStatus::Loading));
    }
    app.handle_msg(Msg::Xrefs {
        image_id: 1,
        addr,
        to: Vec::new(),
        from: Vec::new(),
        names_version,
        request_id: app.xrefs_requested[&(1, addr)],
    });
    sync(&mut app);
    assert!(!app.xrefs_requested.contains_key(&(1, addr)));
    for state in [&app.tables[&1].listing, &app.tables[&1].c_pane.state] {
        assert_eq!(state.xrefs_status(), Some(&XrefStatus::Ready));
    }
}

/// Запоздалый успешный ответ также не публикует прежний payload в новом
/// поколении; свежий ответ при этом должен завершаться штатно.
#[test]
fn image_facts_late_xrefs_success_keeps_new_request_and_cache_empty() {
    use crate::listing_source::{DocSource, NameTips, sync_xrefs};
    use egui_listing::{Xref, XrefKind};
    let sync = |app: &mut App| {
        let empty = Default::default();
        let functions = match app.view.functions_of(1) {
            Some(LoadState::Ready(rows)) => rows.as_slice(),
            _ => &[],
        };
        let src = DocSource {
            doc: &app.docs[&1],
            functions,
            names_version: app.view.names_version(1),
            names: NameTips::default(),
            progress: None,
            xrefs: app.xrefs.get(&1).unwrap_or(&empty),
            data_names: None,
            agent_marks: None,
            lane: None,
        };
        let tables = app.tables.get_mut(&1).unwrap();
        for state in [&mut tables.listing, &mut tables.c_pane.state] {
            sync_xrefs(state, &src);
        }
    };
    let mut app = app_with_project_image();
    let addr = 0x1400_1000;
    app.sample_sections.insert(1, vec![section(".text", addr, addr + 0x1000)]);
    app.ensure_doc(1);
    open_both(&mut app, addr);
    sync(&mut app);
    let old_token = app.tables[&1].listing.xrefs_request().unwrap().clone();
    let names_version = app.view.names_version(1);
    let old_generation = app.docs[&1].generation();
    app.request_open_xrefs();
    assert!(app.xrefs_requested.contains_key(&(1, addr)));
    let old_id = app.xrefs_requested[&(1, addr)];
    app.handle_msg(Msg::ImageFacts { image_id: 1, ready: true });
    assert_eq!(app.view.names_version(1), names_version);
    assert_ne!(app.docs[&1].generation(), old_generation);
    assert!(!app.xrefs_requested.contains_key(&(1, addr)));
    sync(&mut app);
    let fresh = app.tables[&1].listing.xrefs_request().unwrap().clone();
    let fresh_c = app.tables[&1].c_pane.state.xrefs_request().unwrap().clone();
    assert_ne!(fresh, old_token);
    app.request_open_xrefs();
    assert!(app.xrefs_requested.contains_key(&(1, addr)));
    let reply =
        |label: &str| vec![Xref { addr: addr + 0x100, kind: XrefKind::Call, label: label.into() }];
    app.handle_msg(Msg::Xrefs {
        image_id: 1,
        addr,
        to: reply("old cohort"),
        from: Vec::new(),
        names_version,
        request_id: old_id,
    });
    assert!(app.xrefs_requested.contains_key(&(1, addr)), "late success cannot release fresh job");
    assert!(!app.xrefs.contains_key(&1), "late payload cannot refill invalidated cache");
    assert_eq!(app.tables[&1].listing.xrefs_request(), Some(&fresh));
    assert_eq!(app.tables[&1].c_pane.state.xrefs_request(), Some(&fresh_c));
    app.handle_msg(Msg::Xrefs {
        image_id: 1,
        addr,
        to: reply("fresh cohort"),
        from: Vec::new(),
        names_version,
        request_id: app.xrefs_requested[&(1, addr)],
    });
    sync(&mut app);
    assert!(!app.xrefs_requested.contains_key(&(1, addr)));
    for state in [&app.tables[&1].listing, &app.tables[&1].c_pane.state] {
        assert_eq!(state.xrefs_status(), Some(&XrefStatus::Ready));
        assert_eq!(state.xref_popup.as_ref().unwrap().to[0].label.as_str(), "fresh cohort");
    }
}

/// Повторная доставка завершённого отказа/ответа не завершает Retry того
/// же адреса, даже когда имена и версия popup остаются неизменными.
#[test]
fn duplicate_xrefs_reply_after_error_does_not_consume_retry() {
    let mut app = app_with_project_image();
    let addr = 0x1400_1000;
    open_both(&mut app, addr);
    let names_version = app.view.names_version(1);
    app.request_open_xrefs();
    let old_id = app.xrefs_requested[&(1, addr)];
    app.handle_msg(Msg::XrefsFailed {
        image_id: 1,
        addr,
        names_version,
        request_id: old_id,
        err: "first failure".into(),
    });
    assert!(!app.xrefs_requested.contains_key(&(1, addr)));
    let tables = app.tables.get_mut(&1).unwrap();
    for state in [&mut tables.listing, &mut tables.c_pane.state] {
        assert_eq!(state.xrefs_status(), Some(&XrefStatus::Error("first failure".into())));
        state.refresh_xrefs_request(1).unwrap();
    }
    app.request_open_xrefs();
    let fresh_id = app.xrefs_requested[&(1, addr)];
    assert!(fresh_id > old_id);
    let fresh_token = app.tables[&1].listing.xrefs_request().unwrap().clone();
    app.handle_msg(Msg::XrefsFailed {
        image_id: 1,
        addr,
        names_version,
        request_id: old_id,
        err: "duplicate failure".into(),
    });
    app.handle_msg(Msg::Xrefs {
        image_id: 1,
        addr,
        names_version,
        request_id: old_id,
        to: Vec::new(),
        from: Vec::new(),
    });
    assert_eq!(app.xrefs_requested.get(&(1, addr)), Some(&fresh_id));
    assert!(!app.xrefs.contains_key(&1));
    assert_eq!(app.tables[&1].listing.xrefs_request(), Some(&fresh_token));
    for state in [&app.tables[&1].listing, &app.tables[&1].c_pane.state] {
        assert_eq!(state.xrefs_status(), Some(&XrefStatus::Loading));
    }
    app.handle_msg(Msg::Xrefs {
        image_id: 1,
        addr,
        names_version,
        request_id: fresh_id,
        to: Vec::new(),
        from: Vec::new(),
    });
    assert!(!app.xrefs_requested.contains_key(&(1, addr)));
    assert!(app.xrefs[&1].contains_key(&addr));
    let tables = app.tables.get_mut(&1).unwrap();
    for state in [&mut tables.listing, &mut tables.c_pane.state] {
        let token = state.xrefs_request().unwrap().clone();
        state.apply_xrefs_reply(&token, 1, Ok(XrefReply::default())).unwrap();
        assert_eq!(state.xrefs_status(), Some(&XrefStatus::Ready));
    }
}

/// Последний ID допустим; последующий запрос явно отказывается до вставки
/// pending/отправки worker job, вместо повторения ID после переполнения.
#[test]
fn xrefs_request_counter_does_not_wrap_or_reset_with_cache() {
    let mut app = app_with_project_image();
    let addr = 0x1400_1000;
    app.next_xrefs_request = u64::MAX - 1;
    app.request_xrefs(1, addr);
    assert_eq!(app.xrefs_requested.get(&(1, addr)), Some(&u64::MAX));
    app.names_changed(1);
    assert!(app.xrefs_requested.is_empty());
    assert_eq!(app.next_xrefs_request, u64::MAX);
    let refused =
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| app.request_xrefs(1, addr)));
    assert!(refused.is_err());
    assert!(app.xrefs_requested.is_empty());
    assert_eq!(app.next_xrefs_request, u64::MAX);
}

/// Обновление открытых панелей идёт каждый кадр: пока discovery идёт,
/// статус ожидания ставится один раз — при переходе, — а не затирает
/// каждый кадр другое сообщение. Снова — после выхода из ожидания.
#[test]
fn open_xrefs_wait_status_is_set_on_transition_only() {
    use crate::view::ViewStatus;
    let mut app = app_with_project_image();
    let addr = 0x1400_1000;
    app.view.set_functions_loading(1);
    open_both(&mut app, addr);
    app.request_open_xrefs();
    assert_eq!(app.view.status(), Some(ViewStatus::XrefsWaitDiscovery));
    app.view.set_status(Some(ViewStatus::RenameSessionOnly));
    for _ in 0..3 {
        app.request_open_xrefs();
    }
    assert_eq!(app.view.status(), Some(ViewStatus::RenameSessionOnly), "no per-frame overwrite");
    let tables = app.tables.get_mut(&1).unwrap();
    tables.listing.close_xrefs();
    tables.c_pane.state.close_xrefs();
    app.request_open_xrefs();
    open_both(&mut app, addr);
    app.request_open_xrefs();
    assert_eq!(app.view.status(), Some(ViewStatus::XrefsWaitDiscovery), "new wait is reported");
    // An explicit `X` always explains itself.
    app.view.set_status(None);
    app.request_xrefs(1, addr);
    assert_eq!(app.view.status(), Some(ViewStatus::XrefsWaitDiscovery));
}
