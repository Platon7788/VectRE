//! MP-3: a tab per (project, sample). The same sample recorded in two open
//! projects is two tabs; inside one project, and between a loose tab and a
//! project, DUP-1 holds as before (one tab, the question). «Undo all of an
//! agent» works on the project it names.

use super::mp::{mp_path, names, opened, record};
use super::*;
use crate::view::{ImageTab, scratch_image_id};

/// Projects A (record 1) and B (records 3, 4) hold the same sample (hash
/// `0x5a`) as A1 and B3; A1 is open.
fn same_sample_in_two(tag: &str) -> (App, PathBuf, PathBuf) {
    let (a, b) = (mp_path(&format!("{tag}-a")), mp_path(&format!("{tag}-b")));
    let mut app = App::new(|| {});
    app.phase = Phase::Main;
    app.handle_msg(opened(&a, vec![record(1, "same.exe", 0x5a)]));
    app.open_project_sample(1);
    app.handle_msg(opened(&b, vec![record(3, "same.exe", 0x5a), record(4, "other.exe", 0x44)]));
    app.toasts = Default::default();
    (app, a, b)
}

/// The owner's MP stage: the same sample in two projects is a tab of each
/// (names, comments and writes are per project); choosing B's record opens
/// B's tab, no «already open» toast.
#[test]
fn the_same_sample_in_two_projects_is_a_tab_per_project() {
    let (mut app, a, b) = same_sample_in_two("tab-per");
    let b3 = app.view.tab_id_in(&b, 3).expect("B open");
    app.open_project_sample(b3);
    assert_eq!(names(&app), vec!["same.exe", "same.exe"], "a tab of each project");
    assert_eq!(app.view.current_tab(), Some(b3));
    assert_eq!(app.view.project_of_tab(1), Some(a.as_path()));
    assert_eq!(app.view.project_of_tab(b3), Some(b.as_path()));
    assert!(app.toasts.is_empty(), "{:?}", app.toasts.texts());
    // Choosing it again in B selects B's tab, not a third one.
    app.open_project_sample(1);
    app.open_project_sample(b3);
    assert_eq!(app.view.images().len(), 2);
    assert_eq!(app.view.current_tab(), Some(b3));
}

/// The file opened without a project while two projects hold it: no loose
/// tab (DUP-1), the current project's tab is selected — the toast names its
/// project.
#[test]
fn a_loose_open_of_a_sample_of_two_projects_selects_the_current_ones_tab() {
    let (mut app, _a, b) = same_sample_in_two("loose-two");
    let b3 = app.view.tab_id_in(&b, 3).expect("B open");
    app.open_project_sample(b3);
    app.toasts = Default::default();
    let sha = [0x5au8; 32];
    let copy = ImageTab { sha256: sha, ..scratch_tab_id("copy.exe", scratch_image_id(&sha)) };
    let held = app.opened_scratch(copy, false);
    assert_eq!(held, b3, "the current tab holds it");
    assert_eq!(app.view.images().len(), 2, "no loose tab");
    let want = app
        .locale()
        .t(Key::SampleOpenInProject)
        .replace("{name}", "same.exe")
        .replace("{project}", &b.display().to_string());
    assert_eq!(app.toasts.texts(), vec![want.as_str()]);
    // Another tab current: the first holder (A's), still no loose tab.
    app.view.select_tab(1);
    let copy = ImageTab { sha256: sha, ..scratch_tab_id("copy.exe", scratch_image_id(&sha)) };
    assert_eq!(app.opened_scratch(copy, false), 1);
    assert_eq!(app.view.images().len(), 2);
}

/// A loose tab of the sample and a project choice: DUP-1's question stays —
/// in a second project too (the loose tab is not a project's tab).
#[test]
fn a_loose_tab_still_asks_before_a_project_tab_of_the_same_sample() {
    let (a, b) = (mp_path("ask-a"), mp_path("ask-b"));
    let mut app = App::new(|| {});
    app.phase = Phase::Main;
    let sha = [0x5au8; 32];
    app.handle_msg(opened(&a, vec![record(1, "same.exe", 0x5a)]));
    app.handle_msg(opened(&b, vec![record(3, "same.exe", 0x5a)]));
    let loose = ImageTab { sha256: sha, ..scratch_tab_id("same.exe", scratch_image_id(&sha)) };
    let loose_id = app.opened_scratch(loose, false);
    let b3 = app.view.tab_id_in(&b, 3).expect("B open");
    app.open_project_sample(b3);
    assert_eq!(app.view.images().len(), 1, "no project tab before the user decides");
    assert!(
        matches!(
            app.confirm.kind,
            Some(crate::confirm::ConfirmKind::LooseToProject { loose_id: l, project_image_id, .. })
                if l == loose_id && project_image_id == b3
        ),
        "the DUP-1 question"
    );
}

/// «Undo all of an agent» with several projects: the named project gets the
/// undo; none named — the refusal of MP-1 (no guess).
#[test]
fn undo_all_of_an_agent_goes_to_the_project_it_names() {
    let (mut app, a, b) = same_sample_in_two("undo");
    app.undo_agent("agent:scout".to_owned(), None, None);
    assert_eq!(app.toasts.texts(), vec![app.locale().t(Key::UndoSeveralProjects)]);
    assert!(app.pending_undo_projects().is_empty());
    app.toasts = Default::default();
    app.undo_agent("agent:scout".to_owned(), Some(b.clone()), None);
    assert_eq!(app.pending_undo_projects(), vec![b.clone()]);
    assert!(app.toasts.is_empty(), "{:?}", app.toasts.texts());
    // A project that is not open: a toast, no undo.
    let gone = mp_path("undo-gone");
    app.undo_agent("agent:scout".to_owned(), Some(gone), None);
    assert_eq!(app.pending_undo_projects(), vec![b]);
    assert_eq!(app.toasts.texts().len(), 1);
    // One project open: no name needed.
    app.close_project(&a);
    app.toasts = Default::default();
    app.undo_agent("agent:other".to_owned(), None, None);
    assert_eq!(app.pending_undo_projects().len(), 2);
}
