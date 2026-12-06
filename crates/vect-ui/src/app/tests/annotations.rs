//! Правки пользователя: имена, комментарии, перезагрузка проекта.

use super::*;
use crate::view::FunctionRow;

/// A reopened tab can request discovery before the writer's overlay reload
/// arrives. Recreate both orders of the first batch and reload, without sleeps.
fn reopened_tab_keeps_current_names(reload_before_first_batch: bool) {
    let mut app = app_with_project_image();
    let path = app.view.active_project().unwrap().to_path_buf();
    let reload = |overlay| Msg::ProjectOverlayReloaded {
        path: path.clone(),
        overlay,
        comments: BTreeMap::new(),
        user_functions: BTreeMap::new(),
    };
    let base = 0x1400_0000u64;
    app.handle_msg(reload(BTreeMap::from([
        ((1, 0x2000), "stale_name".to_owned()),
        ((1, 0x4000), "stale_second_batch".to_owned()),
    ])));
    app.close_sample_tab(1);
    app.view.push_image_ex(project_tab(1, "a.exe"), true);
    app.view.set_functions_loading(1);

    let refresh = || {
        reload(BTreeMap::from([
            ((1, 0x1000), "committed_name".to_owned()),
            ((1, 0x3000), "committed_second_batch".to_owned()),
        ]))
    };
    let first = || {
        vec![
            FunctionRow::folded(base + 0x1000, base, None, Some("entry_symbol")),
            FunctionRow::folded(base + 0x2000, base, Some("stale_name"), Some("pdb_symbol")),
        ]
    };
    let second = || {
        vec![
            FunctionRow::folded(base + 0x3000, base, None, Some("other_entry")),
            FunctionRow::folded(
                base + 0x4000,
                base,
                Some("stale_second_batch"),
                Some("export_name"),
            ),
        ]
    };
    let partial = |rows| Msg::FunctionsPartial { image_id: 1, bits: 64, base, entry: None, rows };
    let names = |app: &App, keys: &[u64]| -> Vec<String> {
        keys.iter().map(|&key| app.harness_row_name(1, base + key).unwrap()).collect()
    };
    if reload_before_first_batch {
        app.handle_msg(refresh());
    }
    app.handle_msg(partial(first()));
    if !reload_before_first_batch {
        assert_eq!(names(&app, &[0x1000, 0x2000]), ["entry_symbol", "stale_name"]);
        app.handle_msg(refresh());
    }
    assert_eq!(app.view.overlay_name(1, 0x1000), Some("committed_name"));
    assert_eq!(app.view.overlay_name(1, 0x2000), None);
    assert_eq!(names(&app, &[0x1000, 0x2000]), ["committed_name", "pdb_symbol"]);

    app.handle_msg(partial(second()));
    assert!(!app.view.functions_final(1));
    let keys = [0x1000, 0x2000, 0x3000, 0x4000];
    let expected = ["committed_name", "pdb_symbol", "committed_second_batch", "export_name"];
    assert_eq!(names(&app, &keys), expected);

    app.handle_msg(Msg::Functions {
        image_id: 1,
        bits: 64,
        base,
        entry: None,
        rows: first().into_iter().chain(second()).collect(),
    });
    assert!(app.view.functions_final(1));
    assert_eq!(names(&app, &keys), expected);
    assert_eq!(app.names_arc(1)[&(base + 0x1000)], "committed_name");
}

#[test]
fn reopened_tab_uses_a_reload_that_arrived_before_its_first_rows() {
    reopened_tab_keeps_current_names(true);
}

#[test]
fn reopened_tab_keeps_current_names_through_partial_and_final_discovery() {
    reopened_tab_keeps_current_names(false);
}

#[test]
fn reopened_tab_clears_the_last_overlay_from_stale_rows() {
    let mut app = app_with_project_image();
    let path = app.view.active_project().unwrap().to_path_buf();
    let reload = |overlay| Msg::ProjectOverlayReloaded {
        path: path.clone(),
        overlay,
        comments: BTreeMap::new(),
        user_functions: BTreeMap::new(),
    };
    let base = 0x1400_0000u64;
    let rva = 0x1000;
    let addr = base + rva;
    let other = ((2, rva), "untouched".to_owned());
    app.handle_msg(reload(BTreeMap::from([((1, rva), "stale_name".to_owned()), other.clone()])));
    app.close_sample_tab(1);
    app.view.push_image_ex(project_tab(1, "a.exe"), true);
    app.view.set_functions_loading(1);
    app.handle_msg(reload(BTreeMap::from([other])));
    assert!(app.view.overlay_of_image(1).is_empty());
    assert_eq!(app.view.overlay_name(2, rva), Some("untouched"));

    let rows = || vec![FunctionRow::folded(addr, base, Some("stale_name"), Some("export_name"))];
    app.handle_msg(Msg::FunctionsPartial {
        image_id: 1,
        bits: 64,
        base,
        entry: None,
        rows: rows(),
    });
    assert_eq!(app.harness_row_name(1, addr).as_deref(), Some("export_name"));
    app.handle_msg(Msg::Functions { image_id: 1, bits: 64, base, entry: None, rows: rows() });
    assert_eq!(app.harness_row_name(1, addr).as_deref(), Some("export_name"));
    assert!(app.view.row_at_addr(1, addr).unwrap().unnamed.is_none());
}

/// UI-V-2 / UI-C-9: reload после записи MCP меняет имена в строках и
/// показывает комментарии открытых вкладок сразу; неподтверждённая
/// правка пользователя не перетирается снимком, прочитанным до неё;
/// тост — только когда что-то изменилось.
#[test]
fn a_project_reload_applies_names_and_comments_and_keeps_unacked_edits() {
    let mut app = app_with_project_image();
    let path = app.view.active_project().unwrap().to_path_buf();
    let base = 0x1400_0000u64;
    let reload = |overlay: &[((u64, u64), &str)], comments: &[((u64, u64), &str)]| {
        Msg::ProjectOverlayReloaded {
            path: path.clone(),
            overlay: overlay.iter().map(|(k, v)| (*k, v.to_string())).collect(),
            comments: comments.iter().map(|(k, v)| (*k, v.to_string())).collect(),
            user_functions: BTreeMap::new(),
        }
    };
    let name_of = |app: &App, rva: u64| {
        let Some(LoadState::Ready(rows)) = app.view.functions_of(1) else { panic!() };
        rows.iter().find(|r| r.rva == rva).unwrap().name.clone()
    };
    let toasts = app.toasts.len();
    app.handle_msg(reload(&[((1, 0x1000), "mcp_name")], &[((1, 0x2000), "mcp note")]));
    assert_eq!(name_of(&app, 0x1000), "mcp_name", "the row shows the new name");
    assert_eq!(app.view.comment(1, base + 0x2000), Some("mcp note"), "at once, by VA");
    assert_eq!(app.toasts.len(), toasts + 1);

    // Nothing changed on disk → no toast, and nothing is redone: the
    // rows, their names and the searches keep their versions (RV-H H3).
    let versions = (app.view.functions_version(1), app.view.names_version(1));
    app.handle_msg(reload(&[((1, 0x1000), "mcp_name")], &[((1, 0x2000), "mcp note")]));
    assert_eq!(app.toasts.len(), toasts + 1, "an unchanged reload is silent");
    assert_eq!((app.view.functions_version(1), app.view.names_version(1)), versions);

    // The user renames; a reload read before that write lands first.
    app.apply_rename(1, 0x3000, "mine".into());
    app.handle_msg(reload(&[((1, 0x1000), "mcp_name")], &[]));
    assert_eq!(name_of(&app, 0x3000), "mine", "an unacked edit is not overwritten");
    assert_eq!(app.view.comment(1, base + 0x2000), None, "a removed comment disappears");
    let ticket = app.unacked_renames[0].ticket;
    app.handle_msg(Msg::Renamed { image_id: 1, rva: 0x3000, result: Ok(()), ticket });
    assert!(app.unacked_renames.is_empty());
    // Overlay gone on disk: the row goes back to its address name.
    app.handle_msg(reload(&[], &[]));
    assert_eq!(name_of(&app, 0x1000), "sub_14001000");
}

/// RV-H H3 (17): a rename reaches everything that shows names — the
/// caller's C (its snapshot is reprinted, the old one stays meanwhile),
/// the CFG graph built from the reprint (same function: camera kept),
/// the names map sent with every job, a late xrefs answer computed with
/// the old names (not cached).
#[test]
fn a_rename_reaches_the_callers_c_graph_names_map_and_xrefs() {
    let mut app = app_with_project_image();
    let base = 0x1400_0000u64;
    let (caller, callee) = (0x1000u64, 0x2000u64);
    let snap = |c: &str, names_version| crate::view::FunctionSnapshot {
        c: c.into(),
        cfg: vec![crate::view::CfgBlock {
            id: 0,
            start: base + caller,
            end: base + caller + 5,
            succs: Vec::new(),
        }],
        cfg_entry: Some(0),
        names_version,
        ..Default::default()
    };
    assert!(app.view.select_function(caller));
    app.view.set_snapshot(1, caller, snap("sub_14002000();", app.view.names_version(1)));
    assert_eq!(app.view.needs_snapshot(), None);
    assert_eq!(app.names_arc(1)[&(base + callee)], "sub_14002000");
    let (ctx, loc) = (egui::Context::default(), app.locale());
    let mut state = egui_graph::GraphState::default();
    let mut config = crate::graph::cfg_config();
    let mut cache = None;
    let mut paint = |view: &ViewState, cache: &mut Option<(GraphKey, egui_graph::Graph<u64>)>| {
        let mut click = None;
        run_ui(&ctx, egui::RawInput::default(), |ui| {
            cfg_graph_pane(
                ui,
                view,
                loc,
                &mut click,
                true,
                Some(&mut state),
                Some(&mut config),
                Some(cache),
                None,
            );
        });
        cache.as_ref().map(|(k, _)| *k).expect("a graph")
    };
    let before = paint(&app.view, &mut cache);

    // A late xrefs answer for the old names is asked for now.
    app.request_xrefs(1, base + caller);
    let asked_with = app.view.names_version(1);

    app.apply_rename(1, callee, "parse".into());
    assert_eq!(app.names_arc(1)[&(base + callee)], "parse", "no manual invalidation needed");
    assert_eq!(app.view.needs_snapshot(), Some((1, base + caller, caller)), "C reprints");
    assert!(app.view.has_displayable_snapshot(1, caller));
    app.view.mark_full_upgrade_pending(1, caller);
    let open_gen = app.image_open_gen.get(&1).copied().unwrap_or(0);
    app.handle_msg(Msg::Snapshot {
        image_id: 1,
        rva: caller,
        snap: snap("parse();", app.view.names_version(1)),
        open_gen,
    });
    assert_eq!(app.view.needs_snapshot(), None);
    let after = paint(&app.view, &mut cache);
    assert_eq!(after.func, before.func, "the same function: the camera is kept");
    assert_ne!(after, before, "the graph is rebuilt from the reprint");

    app.request_xrefs(1, base + caller);
    let request_id = app.xrefs_requested[&(1, base + caller)];
    app.handle_msg(Msg::Xrefs {
        image_id: 1,
        addr: base + caller,
        to: Vec::new(),
        from: Vec::new(),
        names_version: asked_with,
        request_id,
    });
    assert!(
        app.xrefs.get(&1).is_none_or(|m| !m.contains_key(&(base + caller))),
        "an answer with the old names is not cached"
    );
    app.handle_msg(Msg::Xrefs {
        image_id: 1,
        addr: base + caller,
        to: Vec::new(),
        from: Vec::new(),
        names_version: app.view.names_version(1),
        request_id,
    });
    assert!(app.xrefs[&1].contains_key(&(base + caller)));
}

/// RV-H H3 (36): a failed Ctrl+R answers the request — the next reload
/// the watcher makes (nothing changed) must not toast «reloaded». Nor
/// may a Ctrl+R of a project that is no longer open.
#[test]
fn a_failed_or_orphaned_manual_reload_leaves_no_spurious_toast() {
    let mut app = app_with_project_image();
    let path = app.view.active_project().unwrap().to_path_buf();
    let done = app.locale().t(Key::ReloadDone);
    let unchanged = |path: &Path| Msg::ProjectOverlayReloaded {
        path: path.to_path_buf(),
        overlay: BTreeMap::new(),
        comments: BTreeMap::new(),
        user_functions: BTreeMap::new(),
    };
    app.reload_project_overlay();
    app.handle_msg(Msg::ProjectOverlayFailed { path: path.clone(), err: "locked".into() });
    assert!(app.toasts.texts().iter().any(|t| t.contains("locked")));
    app.handle_msg(unchanged(&path));
    assert!(
        !app.toasts.texts().iter().any(|t| t == done),
        "a watcher reload after a failed Ctrl+R"
    );

    // Ctrl+R answered with changes / without: the toast still follows it.
    app.reload_project_overlay();
    app.handle_msg(unchanged(&path));
    assert!(app.toasts.texts().iter().any(|t| t == done), "a manual reload is confirmed");

    // Ctrl+R, then another project opens before the answer.
    let before = app.toasts.texts().iter().filter(|t| **t == done).count();
    app.reload_project_overlay();
    let other = std::env::temp_dir().join("vect-ui-h3-reload-other.vectre");
    app.handle_msg(opened_project(&other, BTreeMap::new()));
    app.handle_msg(unchanged(&other));
    let after = app.toasts.texts().iter().filter(|t| **t == done).count();
    assert_eq!(after, before, "the old project's Ctrl+R does not confirm the new one's reload");
}

/// RV-H H3 (20): closing a tab does not drop the guard of its unacked
/// rename — the project's overlay outlives the tab, and a reload read
/// before the write would have erased the name. An ack removes exactly
/// its own edit (by ticket); a project change drops them all.
#[test]
fn a_closed_tabs_unacked_rename_survives_a_stale_reload() {
    let mut app = app_with_project_image();
    let path = app.view.active_project().unwrap().to_path_buf();
    let reload = |overlay: &[((u64, u64), &str)]| Msg::ProjectOverlayReloaded {
        path: path.clone(),
        overlay: overlay.iter().map(|(k, v)| (*k, v.to_string())).collect(),
        comments: BTreeMap::new(),
        user_functions: BTreeMap::new(),
    };
    app.apply_rename(1, 0x3000, "first".into());
    app.apply_rename(1, 0x3000, "second".into());
    let tickets: Vec<u64> = app.unacked_renames.iter().map(|u| u.ticket).collect();
    assert_eq!(tickets.len(), 2);
    assert_ne!(tickets[0], tickets[1]);
    app.close_sample_tab(1);
    assert_eq!(app.unacked_renames.len(), 2, "closing the tab keeps the guards");

    // A reload read before either write: the name the user gave stays.
    app.handle_msg(reload(&[]));
    assert_eq!(app.view.overlay_name(1, 0x3000), Some("second"));

    // The first ack removes the first edit only — the second is still
    // on its way, and a reload that saw only the first keeps «second».
    app.handle_msg(Msg::Renamed { image_id: 1, rva: 0x3000, result: Ok(()), ticket: tickets[0] });
    assert_eq!(app.unacked_renames.len(), 1);
    assert_eq!(app.unacked_renames[0].text, "second");
    app.handle_msg(reload(&[((1, 0x3000), "first")]));
    assert_eq!(app.view.overlay_name(1, 0x3000), Some("second"));

    // An ack with a ticket nobody holds (another project's write) is
    // not taken for ours.
    app.handle_msg(Msg::Renamed { image_id: 1, rva: 0x3000, result: Ok(()), ticket: 0 });
    assert_eq!(app.unacked_renames.len(), 1);

    // MP-1: another project opened next to it keeps this project's guards;
    // closing this project drops them.
    let other = std::env::temp_dir().join("vect-ui-h3-other.vectre");
    app.handle_msg(opened_project(&other, BTreeMap::new()));
    assert_eq!(app.unacked_renames.len(), 1, "opening another project keeps the guards");
    app.close_project(&path);
    assert!(app.unacked_renames.is_empty() && app.unacked_comments.is_empty());
}

/// F27: a reload (the watcher, after an earlier write) that lands while
/// an unname is still unacked keeps the name removed — the guard of an
/// empty name is «no overlay», not an overlay `""` (the agent's
/// `rename name=""` showed an empty Functions row until the next reload).
#[test]
fn a_reload_during_an_unacked_unname_shows_the_name_without_overlay() {
    let mut app = app_with_project_image();
    let path = app.view.active_project().unwrap().to_path_buf();
    let addr = 0x1400_3000;
    let plain = app.view.row_at_addr(1, addr).unwrap().name.clone();
    app.apply_rename(1, 0x3000, "mine".into());
    let named = app.unacked_renames[0].ticket;
    app.handle_msg(Msg::Renamed { image_id: 1, rva: 0x3000, result: Ok(()), ticket: named });
    app.apply_rename(1, 0x3000, String::new());
    assert_eq!(app.view.row_at_addr(1, addr).unwrap().name, plain);
    // Read before the unname reached the disk: the old name is there.
    app.handle_msg(Msg::ProjectOverlayReloaded {
        path,
        overlay: BTreeMap::from([((1, 0x3000), "mine".to_owned())]),
        comments: BTreeMap::new(),
        user_functions: BTreeMap::new(),
    });
    assert_eq!(app.view.row_at_addr(1, addr).unwrap().name, plain, "never an empty name");
    assert_eq!(app.view.overlay_name(1, 0x3000), None);
    assert!(!app.view.overlay_of_image(1).contains_key(&0x3000), "nor to the worker");
}

/// RV-H H3 (8): a scratch tab next to an open project keeps its names
/// and comments in the session — nothing goes to the project's writer
/// (the `.vectre` would get rows under a made-up id), and a reload of
/// the project neither wipes them nor takes scratch rows from disk.
#[test]
fn scratch_annotations_stay_in_the_session_and_survive_a_project_reload() {
    let mut app = app_with_project_image();
    let path = app.view.active_project().unwrap().to_path_buf();
    let s = crate::SCRATCH_IMAGE_ID;
    let base = 0x1400_0000u64;
    app.view.add_scratch(scratch_tab_id("solo.exe", s));
    app.view.set_image_meta(s, 64, base);
    app.view.set_functions(
        s,
        vec![crate::view::FunctionRow::folded(base + 0x1000, base, None, None)],
        None,
    );
    app.apply_rename(s, 0x1000, "solo_main".into());
    assert!(app.unacked_renames.is_empty(), "no project write for a scratch tab");
    assert_eq!(app.view.status(), Some(crate::view::ViewStatus::RenameSessionOnly));
    let edit = egui_listing::CommentEdit {
        line: 0,
        address: Some(base + 0x1004),
        text: "solo note".into(),
    };
    app.on_listing_frame(
        s,
        crate::listing_pane::PaneOutput {
            events: egui_listing::ListingEvents {
                comment_edited: Some(edit),
                ..Default::default()
            },
            visible: 0..0,
            make_function_here_addr: None,
        },
    );
    assert!(app.unacked_comments.is_empty(), "no project write for a scratch comment");
    assert_eq!(app.view.comment(s, base + 0x1004), Some("solo note"));

    // A project reload (MCP wrote something) — with stray scratch rows.
    app.handle_msg(Msg::ProjectOverlayReloaded {
        path,
        overlay: [((1, 0x1000), "mcp".to_owned()), ((s, 0x1000), "orphan".to_owned())].into(),
        comments: [((s, 0x1004), "orphan".to_owned())].into(),
        user_functions: BTreeMap::new(),
    });
    assert_eq!(app.view.overlay_name(s, 0x1000), Some("solo_main"));
    let row = app.view.row_at_addr(s, base + 0x1000).map(|r| r.name.clone());
    assert_eq!(row.as_deref(), Some("solo_main"));
    assert_eq!(app.view.comment(s, base + 0x1004), Some("solo note"));
    assert_eq!(app.view.overlay_name(1, 0x1000), Some("mcp"), "the project's name applies");

    // The project's own image still goes to the writer.
    app.apply_rename(1, 0x2000, "proj".into());
    assert_eq!(app.unacked_renames.len(), 1);
}

/// UI-C-13: `X` до конца discovery не шлёт задание (оно заняло бы
/// поток пула на минуты), а объясняет в статусе.
#[test]
fn xrefs_wait_for_the_final_function_list() {
    let mut app = App::new(|| {});
    app.phase = Phase::Main;
    let id = crate::SCRATCH_IMAGE_ID;
    app.view.add_scratch(scratch_tab("a.exe"));
    app.view.set_functions_partial(id, six_rows());
    app.request_xrefs(id, 0x1400_1000);
    assert!(app.xrefs_requested.is_empty(), "no job while discovery runs");
    assert_eq!(app.view.status(), Some(crate::view::ViewStatus::XrefsWaitDiscovery));
    app.view.set_functions(id, six_rows(), None);
    app.request_xrefs(id, 0x1400_1000);
    assert!(app.xrefs_requested.contains_key(&(id, 0x1400_1000)));
}

#[test]
fn rename_flow_begins_on_the_current_function_and_commits_the_new_name() {
    let mut app = App::new(|| {});
    app.phase = Phase::Main;
    app.analysis_unlocked.insert(crate::SCRATCH_IMAGE_ID);
    app.view.add_scratch(scratch_tab("foo.exe"));
    app.view.set_functions(crate::SCRATCH_IMAGE_ID, vec![main_row()], None);
    let rva = main_row().rva;
    app.sample_sections.insert(
        crate::SCRATCH_IMAGE_ID,
        vec![crate::sample_probe::SectionInfo {
            name: ".text".into(),
            start: 0x1400_1000,
            end: 0x1400_2000,
            executable: true,
        }],
    );
    app.ensure_doc(crate::SCRATCH_IMAGE_ID);
    let generation = app.docs[&crate::SCRATCH_IMAGE_ID].generation();
    app.on_listing_chunk(crate::SCRATCH_IMAGE_ID, 0x1400_1000, generation, vec![], vec![]);
    assert!(app.docs[&crate::SCRATCH_IMAGE_ID].has_chunk(0x1400_1000));

    assert!(app.rename.is_none());
    app.begin_rename();
    let r = app.rename.as_ref().expect("rename dialog for the current function");
    assert_eq!((r.image_id, r.rva), (crate::SCRATCH_IMAGE_ID, rva));
    assert_eq!(r.text, "main", "prefilled with the current name");

    app.rename.as_mut().unwrap().text = "  parse_header ".into();
    app.commit_rename();
    assert!(app.rename.is_none());
    assert_eq!(app.view.current_row().unwrap().name, "parse_header", "trimmed and applied");
    assert!(
        !app.docs[&crate::SCRATCH_IMAGE_ID].has_chunk(0x1400_1000),
        "listing chunks carried the old name and are recomputed"
    );
    assert_eq!(app.view.status(), Some(crate::view::ViewStatus::RenameSessionOnly));

    app.begin_rename();
    app.rename.as_mut().unwrap().text = "   ".into();
    app.commit_rename();
    // FIX-RN: пустое имя снимает своё имя (как у агента и в IDA).
    assert_ne!(app.view.current_row().unwrap().name, "parse_header", "empty name clears it");
    assert_eq!(app.view.overlay_name(crate::SCRATCH_IMAGE_ID, rva).filter(|n| !n.is_empty()), None);
}
