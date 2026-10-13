//! MP-1: several projects open at once — tab ids carry the project slot,
//! opening one project keeps the others' tabs, closing one closes only its
//! tabs, reloads and writes go to the tab's own project.

use super::*;
use crate::view::{ImageTab, project_tab_id, scratch_image_id};

pub(super) fn mp_path(tag: &str) -> PathBuf {
    std::env::temp_dir().join(format!("vect-ui-mp-{tag}-{}.vectre", std::process::id()))
}

pub(super) fn opened(path: &Path, records: Vec<ImageTab>) -> Msg {
    opened_with(path, records, BTreeMap::new(), BTreeMap::new())
}

pub(super) fn opened_with(
    path: &Path,
    records: Vec<ImageTab>,
    overlay: BTreeMap<(u64, u64), String>,
    comments: BTreeMap<(u64, u64), String>,
) -> Msg {
    Msg::OpenedProject {
        path: path.to_path_buf(),
        images: records,
        overlay,
        comments,
        user_functions: BTreeMap::new(),
    }
}

/// Record `id` of a project, with its own hash (`sha` byte).
pub(super) fn record(id: u64, name: &str, sha: u8) -> ImageTab {
    ImageTab { sha256: [sha; 32], ..project_tab(id, name) }
}

pub(super) fn names(app: &App) -> Vec<&str> {
    app.view.images().iter().map(|i| i.name.as_str()).collect()
}

/// Projects A and B both open, record 1 of each opened as a tab.
pub(super) fn two_projects(a: &Path, b: &Path) -> (App, u64, u64) {
    let mut app = App::new(|| {});
    app.phase = Phase::Main;
    let mut overlay = BTreeMap::new();
    overlay.insert((1u64, 0x1000u64), "name_in_a".to_owned());
    app.handle_msg(opened_with(a, vec![record(1, "a.exe", 0xa1)], overlay, BTreeMap::new()));
    let a1 = app.view.tab_id_in(a, 1).expect("A is open");
    app.open_project_sample(a1);
    let mut overlay = BTreeMap::new();
    overlay.insert((1u64, 0x1000u64), "name_in_b".to_owned());
    app.handle_msg(opened_with(b, vec![record(1, "b.exe", 0xb1)], overlay, BTreeMap::new()));
    let b1 = app.view.tab_id_in(b, 1).expect("B is open");
    app.open_project_sample(b1);
    (app, a1, b1)
}

/// The owner's bug (2026-10-12): a sample of project A is open; project B
/// is opened and its sample 1 — the same record number as A's — next to
/// it. A's tab stays, B's is a tab of its own.
#[test]
fn opening_another_project_keeps_the_first_projects_tabs() {
    let (a, b) = (mp_path("keep-a"), mp_path("keep-b"));
    let (app, a1, b1) = two_projects(&a, &b);
    assert_eq!(names(&app), vec!["a.exe", "b.exe"], "both projects' tabs are open");
    assert_eq!(a1, 1, "the first project keeps record ids as tab ids");
    assert_eq!(b1, project_tab_id(1, 1).expect("slot 1"));
    assert_ne!(a1, b1);
    assert_eq!(app.view.current_tab(), Some(b1));
    assert_eq!(app.view.project_of_tab(a1), Some(a.as_path()));
    assert_eq!(app.view.project_of_tab(b1), Some(b.as_path()));
    assert_eq!(app.view.active_project(), Some(b.as_path()));
    // Each tab shows its own project's names.
    assert_eq!(app.view.overlay_name(a1, 0x1000), Some("name_in_a"));
    assert_eq!(app.view.overlay_name(b1, 0x1000), Some("name_in_b"));
    // Writes of a tab go to its own project.
    assert_eq!(app.annotation_project(a1).as_deref(), Some(a.as_path()));
    assert_eq!(app.annotation_project(b1).as_deref(), Some(b.as_path()));
}

/// Closing one project closes only its tabs; the other project and the
/// loose tabs keep theirs (names, slot, watcher).
#[test]
fn closing_a_project_closes_only_its_tabs() {
    let (a, b) = (mp_path("close-a"), mp_path("close-b"));
    let (mut app, a1, b1) = two_projects(&a, &b);
    let loose =
        ImageTab { sha256: [0x10; 32], ..scratch_tab_id("l.exe", scratch_image_id(&[0x10; 32])) };
    app.handle_msg(Msg::OpenedScratch { image: loose.clone() });
    assert_eq!(names(&app), vec!["a.exe", "b.exe", "l.exe"]);

    app.close_project(&a);
    assert_eq!(names(&app), vec!["b.exe", "l.exe"], "only A's tab is gone");
    assert_eq!(app.view.overlay_name(a1, 0x1000), None, "A's names went with it");
    assert_eq!(app.view.overlay_name(b1, 0x1000), Some("name_in_b"), "B's names stay");
    assert_eq!(app.view.project_slot(&a), None);
    assert_eq!(app.view.project_of_tab(b1), Some(b.as_path()));
    assert!(!app.project_watchers.contains_key(&a));
    assert!(app.project_watchers.contains_key(&b));
    assert_eq!(app.view.active_project(), Some(b.as_path()));

    // A again: lowest free slot (0) — its record 1 is tab 1 again, B's stays.
    app.handle_msg(opened(&a, vec![record(1, "a.exe", 0xa1)]));
    assert_eq!(app.view.project_slot(&a), Some(0));
    assert_eq!(app.view.tab_id_in(&b, 1), Some(b1));
}

/// Opening an already open project (File → Open again, second launch) does
/// not close it: its tabs stay and its names are re-read in place.
#[test]
fn reopening_an_open_project_keeps_its_tabs_and_rereads_its_names() {
    let (a, b) = (mp_path("reopen-a"), mp_path("reopen-b"));
    let (mut app, a1, b1) = two_projects(&a, &b);
    let mut overlay = BTreeMap::new();
    overlay.insert((1u64, 0x1000u64), "renamed_on_disk".to_owned());
    app.handle_msg(opened_with(&a, vec![record(1, "a.exe", 0xa1)], overlay, BTreeMap::new()));
    assert_eq!(names(&app), vec!["a.exe", "b.exe"]);
    assert_eq!(app.view.overlay_name(a1, 0x1000), Some("renamed_on_disk"));
    assert_eq!(app.view.overlay_name(b1, 0x1000), Some("name_in_b"));
    assert_eq!(app.view.projects().len(), 2);
}

/// A reload of one project (watcher, Ctrl+R) touches only its tabs: its
/// record numbers are its own, not another project's tab ids.
#[test]
fn a_reload_of_one_project_does_not_touch_the_other() {
    let (a, b) = (mp_path("reload-a"), mp_path("reload-b"));
    let (mut app, a1, b1) = two_projects(&a, &b);
    let mut overlay = BTreeMap::new();
    overlay.insert((1u64, 0x1000u64), "b_from_peer".to_owned());
    let mut comments = BTreeMap::new();
    comments.insert((1u64, 0x1010u64), "b comment".to_owned());
    app.handle_msg(Msg::ProjectOverlayReloaded {
        path: b.clone(),
        overlay,
        comments,
        user_functions: BTreeMap::new(),
    });
    assert_eq!(app.view.overlay_name(b1, 0x1000), Some("b_from_peer"));
    assert_eq!(app.view.overlay_name(a1, 0x1000), Some("name_in_a"), "A's name is not B's");
    assert_eq!(app.view.comment(a1, 0x1400_1010), None, "B's comment is not A's");

    // An empty reload of A keeps B's names.
    app.handle_msg(Msg::ProjectOverlayReloaded {
        path: a.clone(),
        overlay: BTreeMap::new(),
        comments: BTreeMap::new(),
        user_functions: BTreeMap::new(),
    });
    assert_eq!(app.view.overlay_name(a1, 0x1000), None);
    assert_eq!(app.view.overlay_name(b1, 0x1000), Some("b_from_peer"));
}

/// DUP-1 stays global in MP-1: the same sample (hash) recorded in two
/// projects is one tab — the second project's choice selects the first's
/// tab and says where it is open (MCP `imgN` is keyed by the tab's path;
/// per-project tabs come with MP-3).
#[test]
fn the_same_sample_in_two_projects_is_one_tab() {
    let (a, b) = (mp_path("dup-a"), mp_path("dup-b"));
    let mut app = App::new(|| {});
    app.phase = Phase::Main;
    app.handle_msg(opened(&a, vec![record(1, "same.exe", 0x5a)]));
    app.open_project_sample(1);
    app.handle_msg(opened(&b, vec![record(3, "same.exe", 0x5a), record(4, "other.exe", 0x44)]));
    let b4 = app.view.tab_id_in(&b, 4).expect("B open");
    app.open_project_sample(b4);
    app.toasts = Default::default();

    let b3 = app.view.tab_id_in(&b, 3).expect("B open");
    app.open_project_sample(b3);
    assert_eq!(names(&app), vec!["same.exe", "other.exe"], "no second tab of the sample");
    assert_eq!(app.view.current_tab(), Some(1), "A's tab of it is selected");
    let want = app
        .locale()
        .t(Key::SampleOpenInProject)
        .replace("{name}", "same.exe")
        .replace("{project}", &a.display().to_string());
    assert_eq!(app.toasts.texts(), vec![want.as_str()], "the toast names A, not the active B");
}

/// The hub's choice of a sample of a project that is not open yet waits
/// for that project (`pending_hub_sample` is (project, record)); a reply of
/// another project does not take it.
#[test]
fn a_hub_sample_waits_for_its_own_project() {
    let (a, b) = (mp_path("pend-a"), mp_path("pend-b"));
    let mut app = App::new(|| {});
    app.phase = Phase::Main;
    app.handle_msg(opened(&a, vec![record(1, "a.exe", 0xa1)]));
    app.pending_hub_sample = Some((b.clone(), 2));
    app.handle_msg(opened(&a, vec![record(1, "a.exe", 0xa1)]));
    assert!(app.view.images().is_empty(), "A's reply does not open B's sample");
    app.handle_msg(opened(&b, vec![record(2, "b.exe", 0xb2)]));
    assert_eq!(names(&app), vec!["b.exe"]);
    assert_eq!(app.view.current_tab(), project_tab_id(1, 2));
}

/// The tab strip names the project of each tab once more than one project
/// is open; the tooltip leads with the tab's own `.vectre` (a loose tab:
/// only its file).
#[test]
fn tabs_name_their_project_when_several_are_open() {
    let (a, b) = (mp_path("label-a"), mp_path("label-b"));
    let mut app = App::new(|| {});
    app.phase = Phase::Main;
    app.handle_msg(opened(&a, vec![record(1, "a.exe", 0xa1)]));
    app.open_project_sample(1);
    let ctx = shell_ctx();
    let _ = frame(&mut app, &ctx);
    let one = app.sample_tabs.item(1).expect("A's tab");
    assert_eq!(one.title, "a.exe", "one project — the plain name");

    app.handle_msg(opened(&b, vec![record(1, "b.exe", 0xb1)]));
    let b1 = app.view.tab_id_in(&b, 1).expect("B open");
    app.open_project_sample(b1);
    let _ = frame(&mut app, &ctx);
    let label_a = crate::project_hub::project_label(&a);
    let label_b = crate::project_hub::project_label(&b);
    let ta = app.sample_tabs.item(1).expect("A's tab");
    assert_eq!(ta.title, format!("a.exe · {label_a}"));
    assert!(ta.tooltip.starts_with(&a.display().to_string()), "{}", ta.tooltip);
    let tb = app.sample_tabs.item(b1).expect("B's tab");
    assert_eq!(tb.title, format!("b.exe · {label_b}"));
    assert!(tb.tooltip.starts_with(&b.display().to_string()), "{}", tb.tooltip);
}

/// A dropped image goes into the current tab's project; with several
/// projects open and a loose tab current, which project is a guess — MP-1
/// refused; MP-2 asks (`app/tests/mp2.rs`). Nothing is added or opened
/// before the answer.
#[test]
fn a_drop_with_several_projects_goes_to_the_tabs_project_or_asks() {
    let (a, b) = (mp_path("drop-a"), mp_path("drop-b"));
    let (mut app, a1, _b1) = two_projects(&a, &b);
    assert!(app.view.select_tab(a1));
    assert_eq!(app.drop_target_project().as_deref(), Some(a.as_path()));

    let loose = scratch_tab_id("l.exe", scratch_image_id(&[0x10; 32]));
    app.view.add_scratch(loose);
    assert_eq!(app.drop_target_project(), None);
    app.toasts = Default::default();
    app.handle_dropped_path(PathBuf::from("new.exe"));
    assert!(app.drop_choice.is_some(), "asked, not refused");
    assert!(app.toasts.texts().is_empty());
    assert_eq!(names(&app), vec!["a.exe", "b.exe", "l.exe"], "nothing opened");
}

/// Ids: the first project's tabs are its record numbers; a later slot sits
/// above them; the writer gets the record back; loose ids are untouched.
#[test]
fn project_tab_ids_round_trip() {
    use crate::view::{record_of, slot_of};
    assert_eq!(project_tab_id(0, 7), Some(7));
    let id = project_tab_id(3, 7).expect("fits");
    assert_eq!((slot_of(id), record_of(id)), (Some(3), 7));
    assert!(!crate::view::is_scratch(id));
    assert_eq!(project_tab_id(0, 1u64 << 32), None, "a record above 32 bits is refused");
    let loose = scratch_image_id(&[0x77; 32]);
    assert_eq!((slot_of(loose), record_of(loose)), (None, loose));
}

/// A project whose record number does not fit a tab id is not opened: a
/// toast, no slot, the open projects unchanged.
#[test]
fn a_project_with_a_huge_record_number_is_refused() {
    let (a, b) = (mp_path("huge-a"), mp_path("huge-b"));
    let mut app = App::new(|| {});
    app.phase = Phase::Main;
    app.handle_msg(opened(&a, vec![record(1, "a.exe", 0xa1)]));
    app.toasts = Default::default();
    app.handle_msg(opened(&b, vec![record(1u64 << 33, "b.exe", 0xb1)]));
    assert_eq!(app.view.project_slot(&b), None);
    assert_eq!(app.view.projects().len(), 1);
    assert_eq!(app.toasts.texts().len(), 1);
}
