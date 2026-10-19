//! MP-2: every write goes to the tab's project or the one chosen — never to
//! «the active one» by default: Save per project and Save all, the drop
//! question instead of a refusal, hub buttons and hub steps on open
//! projects. The real pool and writer — `app/mp2_live_test.rs`.

use super::mp::{mp_path, names, opened, record, two_projects};
use super::uifix::{OUTSIDE, centre_of, click_at, cross_of};
use super::*;
use crate::app::drop_target::DropAnswer;
use crate::view::scratch_image_id;

/// Save is green for the current tab's project — any tab of it with
/// something unsaved — and not for another project's; the tip names it.
#[test]
fn save_turns_green_for_the_current_tabs_project_only() {
    let (a, b) = (mp_path("save-green-a"), mp_path("save-green-b"));
    let (mut app, a1, b1) = two_projects(&a, &b);
    let label_a = project_hub::project_label(&a);
    let label_b = project_hub::project_label(&b);
    assert_eq!(app.view.current_tab(), Some(b1));
    app.dirty_tabs.insert(a1);

    let (dirty, tip) = app.save_chip();
    assert!(!dirty, "A's unsaved index does not make B's Save green");
    assert!(tip.contains(&label_b), "the tip names the tab's project: {tip}");
    let (all_dirty, all_tip) = app.save_all_chip().expect("two projects — Save all is shown");
    assert!(all_dirty);
    assert!(all_tip.contains(&label_a) && !all_tip.contains(&label_b), "{all_tip}");
    assert_eq!(app.unsaved_tabs(), vec![a1]);
    assert_eq!(app.unsaved_tabs_of(1), Vec::<u64>::new());

    assert!(app.view.select_tab(a1));
    let (dirty, tip) = app.save_chip();
    assert!(dirty, "A's tab — A has something unsaved");
    assert!(tip.contains(&label_a), "{tip}");

    // A loose tab current: no project — Save is not green, Save all still is.
    let loose = scratch_tab_id("l.exe", scratch_image_id(&[0x10; 32]));
    app.view.add_scratch(loose);
    assert!(!app.save_chip().0);
    assert!(app.save_all_chip().is_some_and(|(d, _)| d));

    // Seeds unread: the index is not written, so it is not «unsaved» (FIX-RN).
    app.index_incomplete.insert(a1);
    assert!(app.save_all_chip().is_some_and(|(d, _)| !d));
}

/// One project open: Save all is the same as Save — no second button.
#[test]
fn one_project_has_no_save_all_button() {
    let a = mp_path("save-one");
    let mut app = App::new(|| {});
    app.phase = Phase::Main;
    app.handle_msg(opened(&a, vec![record(1, "a.exe", 0xa1)]));
    app.open_project_sample(1);
    assert!(app.save_all_chip().is_none());
    let (_, tip) = app.save_chip();
    assert_eq!(tip, app.locale().t(Key::SaveNow), "one project — the plain tip");
}

/// Save all with nothing unsaved writes nothing and says so; Save on a
/// loose tab next to several projects does not name one of them.
#[test]
fn save_all_with_nothing_unsaved_and_save_on_a_loose_tab_say_why() {
    let (a, b) = (mp_path("save-why-a"), mp_path("save-why-b"));
    let (mut app, _a1, _b1) = two_projects(&a, &b);
    app.toasts = Default::default();
    app.save_all();
    assert_eq!(app.toasts.texts(), vec![app.locale().t(Key::SaveAllNothing)]);
    assert!(app.save_now_pending.is_empty());

    let loose = scratch_tab_id("l.exe", scratch_image_id(&[0x10; 32]));
    app.view.add_scratch(loose);
    app.toasts = Default::default();
    app.save_now();
    let want =
        app.locale().t(Key::SaveScratchTabMany).replace("{name}", "l.exe").replace("{n}", "2");
    assert_eq!(app.toasts.texts(), vec![want.as_str()]);
}

/// Ctrl+Shift+S is Save all, not also Ctrl+S (the current tab's project).
#[test]
fn ctrl_shift_s_is_save_all_and_not_save() {
    let (a, b) = (mp_path("save-keys-a"), mp_path("save-keys-b"));
    let (mut app, _a1, _b1) = two_projects(&a, &b);
    let ctx = shell_ctx();
    let _ = frame(&mut app, &ctx);
    app.toasts = Default::default();
    let mods = egui::Modifiers::COMMAND.plus(egui::Modifiers::SHIFT);
    let key = |pressed| egui::Event::Key {
        key: egui::Key::S,
        physical_key: None,
        pressed,
        repeat: false,
        modifiers: mods,
    };
    let input = egui::RawInput {
        screen_rect: Some(SCREEN),
        events: vec![egui::Event::ModifiersChanged(mods), key(true), key(false)],
        ..Default::default()
    };
    let _ = shapes_of(ctx.run_ui(input, |ui| {
        app.ui(ui, &mut egui_host::Frame::detached(true, false));
    }));
    // Nothing unsaved anywhere: Save all says so; Save would have toasted
    // B's tab state (no analysis stamp) instead.
    assert_eq!(app.toasts.texts(), vec![app.locale().t(Key::SaveAllNothing)]);
}

/// Several projects, a loose tab current: the drop asks which project;
/// files dropped meanwhile join the question; Cancel adds and opens
/// nothing; a project closed while asking gets nothing — a toast says so.
#[test]
fn a_drop_with_several_projects_asks_which_project() {
    let (a, b) = (mp_path("ask-a"), mp_path("ask-b"));
    let (mut app, _a1, _b1) = two_projects(&a, &b);
    let loose = scratch_tab_id("l.exe", scratch_image_id(&[0x10; 32]));
    app.view.add_scratch(loose);
    app.toasts = Default::default();

    app.handle_dropped_path(PathBuf::from("x.exe"));
    app.handle_dropped_path(PathBuf::from("y.exe"));
    app.handle_dropped_path(PathBuf::from("x.exe"));
    let choice = app.drop_choice.clone().expect("asked");
    assert_eq!(choice.files, vec![PathBuf::from("x.exe"), PathBuf::from("y.exe")]);
    assert_eq!(choice.projects, vec![a.clone(), b.clone()]);
    app.answer_drop_target(DropAnswer::Cancel);
    assert!(app.drop_choice.is_none());
    assert!(app.toasts.texts().is_empty());
    assert_eq!(names(&app), vec!["a.exe", "b.exe", "l.exe"], "nothing opened");

    app.handle_dropped_path(PathBuf::from("z.exe"));
    app.close_project(&a);
    app.answer_drop_target(DropAnswer::Project(a.clone()));
    assert!(app.drop_choice.is_none());
    let label = project_hub::project_label(&a);
    let want = app.locale().t(Key::DropTargetGone).replace("{project}", &label);
    assert_eq!(app.toasts.texts(), vec![want.as_str()], "no write into a closed project");
}

/// The question is a decision modal: a click beside it decides nothing; ×
/// and Esc are Cancel; a project button answers with that project.
#[test]
fn the_drop_question_closes_only_by_a_button_cross_or_escape() {
    let (a, b) = (mp_path("ask-ui-a"), mp_path("ask-ui-b"));
    let (mut app, _a1, _b1) = two_projects(&a, &b);
    let loose = scratch_tab_id("l.exe", scratch_image_id(&[0x10; 32]));
    app.view.add_scratch(loose);
    let ctx = shell_ctx();
    let loc = app.locale();

    app.handle_dropped_path(PathBuf::from("x.exe"));
    let _ = frame(&mut app, &ctx);
    let shapes = frame(&mut app, &ctx);
    let texts = painted_texts(&shapes);
    assert!(texts.iter().any(|t| t == loc.t(Key::DropTargetTitle)), "{texts:?}");
    let label_b = project_hub::project_label(&b);
    assert!(texts.contains(&label_b), "a button per open project: {texts:?}");
    click_at(&mut app, &ctx, OUTSIDE, 1.0);
    let _ = frame(&mut app, &ctx);
    assert!(app.drop_choice.is_some(), "a click outside decides nothing");

    click_at(&mut app, &ctx, cross_of(&ctx, "vect_drop_target"), 2.0);
    assert!(app.drop_choice.is_none(), "× is Cancel");

    app.handle_dropped_path(PathBuf::from("x.exe"));
    let _ = frame(&mut app, &ctx);
    let _ = frame(&mut app, &ctx);
    let _ = key_frame(&mut app, &ctx, egui::Key::Escape);
    assert!(app.drop_choice.is_none(), "Esc is Cancel");

    // A project button is the answer (the add itself — the live test).
    app.handle_dropped_path(PathBuf::from("x.exe"));
    let _ = frame(&mut app, &ctx);
    let shapes = frame(&mut app, &ctx);
    app.toasts = Default::default();
    click_at(&mut app, &ctx, centre_of(&shapes, &label_b), 3.0);
    assert!(app.drop_choice.is_none(), "B was chosen");
    assert!(app.toasts.texts().is_empty(), "B is open — no refusal");
}

/// Hub buttons with nothing selected in the tree act on the only open
/// project; with several open there is no default — not «the active one».
#[test]
fn hub_buttons_have_no_default_project_among_several() {
    let (a, b) = (PathBuf::from("a.vectre"), PathBuf::from("b.vectre"));
    let one = [a.clone()];
    let open = project_hub::Open { active: Some(&a), all: &one };
    assert_eq!(open.default_target(), Some(a.as_path()));
    let two = [a.clone(), b.clone()];
    let open = project_hub::Open { active: Some(&b), all: &two };
    assert_eq!(open.default_target(), None, "the active project is not a default target");
    assert_eq!(project_hub::Open::default().default_target(), None);
}

/// A hub removal of record 1 of open B closes B's tab only — A's tab with
/// the same record number stays.
#[test]
fn a_hub_removal_in_one_open_project_closes_only_its_tab() {
    let (a, b) = (mp_path("hub-rm-a"), mp_path("hub-rm-b"));
    let (mut app, a1, b1) = two_projects(&a, &b);
    app.project_open = true;
    let remove = project_hub::Action::Remove { project: b.clone(), image_id: 1 };
    app.project_modal.exec_for_test(vec![remove]);
    app.drive_hub();
    let tag = app.project_modal.inflight_tag().expect("the removal in flight");
    app.handle_tagged(tag, Msg::RemovedImage { image_id: 1 });
    assert!(app.tab_open(a1), "A's record 1 is not B's");
    assert!(!app.tab_open(b1));
    assert_eq!(app.view.overlay_name(a1, 0x1000), Some("name_in_a"));
    assert_eq!(app.view.overlay_name(b1, 0x1000), None, "B's record went with its names");
}

/// Deleting open B in the hub: B closes before the file goes (its dirty
/// index is not written into a file about to vanish); A's tabs, unsaved
/// index and watcher stay.
#[test]
fn a_hub_delete_of_one_open_project_leaves_the_other() {
    let (a, b) = (mp_path("hub-del-a"), mp_path("hub-del-b"));
    let (mut app, a1, b1) = two_projects(&a, &b);
    app.dirty_tabs.extend([a1, b1]);
    app.project_open = true;
    let op = ProjectFileOp::Delete { path: b.clone(), unreadable_ok: false, samples_dir: None };
    app.project_modal.exec_for_test(vec![project_hub::Action::File(op.clone())]);
    app.drive_hub();
    assert_eq!(app.view.project_slot(&b), None, "B is closed before its file goes");
    assert!(!app.tab_open(b1) && !app.dirty_tabs.contains(&b1));
    assert!(app.save_now_pending.is_empty(), "nothing is written into B");
    assert!(app.tab_open(a1) && app.dirty_tabs.contains(&a1), "A is untouched");
    assert!(app.project_watchers.contains_key(&a) && !app.project_watchers.contains_key(&b));
    let tag = app.project_modal.inflight_tag().expect("the delete in flight");
    app.handle_tagged(tag, Msg::ProjectFileDone { op, result: Ok(()), released: Vec::new() });
    assert_eq!(app.view.project_paths(), vec![a.clone()]);
}

/// Renaming open B in the hub: B's tabs follow the new file (writes,
/// labels, watcher); A is untouched.
#[test]
fn a_hub_rename_of_an_open_project_moves_its_tabs_to_the_new_file() {
    let (a, b) = (mp_path("hub-mv-a"), mp_path("hub-mv-b"));
    let b2 = mp_path("hub-mv-b-renamed");
    let (mut app, a1, b1) = two_projects(&a, &b);
    app.project_open = true;
    let op = ProjectFileOp::Rename { from: b.clone(), to: b2.clone() };
    app.project_modal.exec_for_test(vec![project_hub::Action::File(op.clone())]);
    app.drive_hub();
    let tag = app.project_modal.inflight_tag().expect("the rename in flight");
    app.handle_tagged(tag, Msg::ProjectFileDone { op, result: Ok(()), released: Vec::new() });
    assert!(app.tab_open(b1), "B's tab stays");
    assert_eq!(app.view.project_of_tab(b1), Some(b2.as_path()));
    assert_eq!(app.annotation_project(b1).as_deref(), Some(b2.as_path()));
    assert_eq!(app.view.project_of_tab(a1), Some(a.as_path()));
    assert_eq!(app.view.project_slot(&b), None);
    assert!(!app.project_watchers.contains_key(&b));
}
