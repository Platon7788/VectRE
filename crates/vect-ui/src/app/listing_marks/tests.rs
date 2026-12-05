//! Маркер и закладка листинга переживают переоткрытие проекта: настоящий
//! `App` без окна, проект на диске, пул и писатель.

use std::path::PathBuf;
use std::thread;
use std::time::{Duration, Instant};

use egui_listing::{ListingEvents, Mark, MarkChange};

use super::super::{App, Phase};
use super::restore;
use crate::listing_pane::PaneOutput;

/// Предел — только против зависания.
const HANG: Duration = Duration::from_secs(600);

fn pump_until(app: &mut App, what: &str, mut done: impl FnMut(&App) -> bool) {
    let deadline = Instant::now() + HANG;
    while !done(app) {
        assert!(Instant::now() < deadline, "{what}: waited too long");
        while let Some((epoch, msg)) = app.worker.try_recv_tagged() {
            if !app.is_stale_reply(epoch, &msg) {
                app.handle_tagged(epoch, msg);
            }
        }
        app.request_missing();
        if app.sample_offer.is_some() {
            app.dismiss_sample_offer(false);
        }
        thread::sleep(Duration::from_millis(2));
    }
}

fn open_app(project: &std::path::Path, id: u64) -> App {
    let mut app = App::new(|| {});
    app.phase = Phase::Main;
    app.pending_hub_sample = Some((project.to_path_buf(), id));
    app.queue_open(project.to_path_buf());
    pump_until(&mut app, "the sample opens", |app| app.view.known_base(id).is_some());
    app
}

fn red() -> Mark {
    Mark { color: egui::Color32::from_rgb(214, 84, 84), label: "check".into() }
}

#[test]
fn a_mark_and_a_bookmark_survive_reopening_the_project() {
    let sample =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build/calls-x64-Od.exe");
    if !sample.is_file() {
        vect_image::test_input::missing(format_args!("{}: not present", sample.display()));
        return;
    }
    let dir = std::env::temp_dir().join(format!("vect-ui-marks-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp dir");
    let project = dir.join("marks.vectre");
    let id = {
        let p = vect_project::Project::create(&project).expect("create project");
        p.add_image(&sample, None).expect("add image")
    };

    let mut app = open_app(&project, id);
    let base = app.view.known_base(id).expect("base");
    let (marked, booked) = (base + 0x1000, base + 0x1010);
    // Как виджет: состояние уже изменено, событие кадра — приложению.
    let state = &mut app.tables.entry(id).or_default().listing;
    state.marks.set(marked, red());
    assert!(state.bookmarks.toggle(booked, "mov eax, 1"));
    let events = ListingEvents {
        mark_changed: Some(MarkChange { addresses: vec![marked], mark: Some(red()) }),
        bookmark_toggled: Some((booked, true)),
        ..ListingEvents::default()
    };
    app.on_listing_frame(id, PaneOutput { events, visible: 0..0, make_function_here_addr: None });
    let on_disk = || {
        let p = vect_project::open_patiently(&project, true, HANG).expect("read the project");
        p.listing_marks_of_image(id).expect("marks")
    };
    let deadline = Instant::now() + HANG;
    while on_disk().bookmarks.is_empty() {
        assert!(Instant::now() < deadline, "the writer saves the marks");
        thread::sleep(Duration::from_millis(5));
    }
    drop(app);

    let mut app = open_app(&project, id);
    pump_until(&mut app, "the marks come back", |app| {
        app.tables.get(&id).is_some_and(|t| t.listing.bookmarks.contains(booked))
    });
    let state = &app.tables[&id].listing;
    assert_eq!(state.marks.get(marked), Some(&red()));
    assert_eq!(state.bookmarks.get(booked).map(|b| b.label.as_str()), Some("mov eax, 1"));
    drop(app);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Импорт сохранённого анализа в открытый проект приносит и маркеры — сразу в
/// открытую вкладку.
#[test]
fn imported_marks_appear_in_the_open_tab() {
    let sample =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build/calls-x64-Od.exe");
    if !sample.is_file() {
        vect_image::test_input::missing(format_args!("{}: not present", sample.display()));
        return;
    }
    let dir = vect_perf::app_dir::for_tests();
    let (project, store) = (dir.join("marks.vectre"), dir.join("store.vectre"));
    let image = vect_project::prepare_image(&sample, None).expect("prepare");
    let id = {
        let p = vect_project::Project::create(&project).expect("create project");
        p.add_prepared(&image).expect("add image")
    };
    {
        let s = vect_project::samples::ensure(&store, &image).expect("store");
        let mark = vect_project::ListingMark { rgba: [214, 84, 84, 255], label: "check".into() };
        s.set_listing_marks(s.sample_image_id().expect("id"), &[0x1000], Some(&mark)).expect("set");
    }
    let mut app = open_app(&project, id);
    // Чтения маркеров при открытии вкладки (последнее — с открытым слотом) уже
    // в очереди писателя, раньше импорта.
    pump_until(&mut app, "the slot opens", |app| app.slot_images.contains_key(&id));
    let marked = app.view.known_base(id).expect("base") + 0x1000;
    let op = crate::worker::KnowledgeOp::Import { store, project, image_id: id };
    app.send_job(crate::worker::Job::Knowledge { op });
    pump_until(&mut app, "the imported mark is shown", |app| {
        app.tables.get(&id).is_some_and(|t| t.listing.marks.contains(marked))
    });
    drop(app);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn restoring_keeps_what_the_user_set_meanwhile_and_takes_slots() {
    let mut state = egui_listing::ListingState::new();
    let base = 0x1400_0000;
    let mine = Mark { color: egui::Color32::from_rgb(88, 156, 240), label: "mine".into() };
    state.marks.set(base + 0x10, mine.clone());
    let mut stored = vect_project::ListingMarks::default();
    let saved = vect_project::ListingMark { rgba: [214, 84, 84, 255], label: "check".into() };
    stored.marks.insert(0x10, saved.clone());
    stored.marks.insert(0x20, saved);
    let slot = vect_project::ListingBookmark { slot: Some(2), label: "here".into() };
    stored.bookmarks.insert(0x30, slot);
    restore(&mut state, base, &stored);
    assert_eq!(state.marks.get(base + 0x10), Some(&mine), "the newer edit wins");
    assert_eq!(state.marks.get(base + 0x20), Some(&red()));
    assert_eq!(state.bookmarks.slot(2), Some(base + 0x30));
}
