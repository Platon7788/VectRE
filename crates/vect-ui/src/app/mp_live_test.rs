//! MP-1 через настоящий пул и писателя: два проекта на диске, у обоих образ
//! — запись 1. Оба открыты вкладками рядом; имя и комментарий каждой
//! вкладки ложатся в её `.vectre`, не в другой; закрытие одного проекта
//! оставляет вкладку и слот другого.

use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use super::{App, Phase};
use crate::view::LoadState;

/// Предел — только против зависания.
pub(super) const HANG: Duration = Duration::from_secs(600);

pub(super) fn pump(app: &mut App) {
    while let Some((epoch, msg)) = app.worker.try_recv_tagged() {
        if app.is_stale_reply(epoch, &msg) {
            continue;
        }
        app.handle_tagged(epoch, msg);
    }
    app.request_missing();
    if app.sample_offer.is_some() {
        app.dismiss_sample_offer(false);
    }
}

pub(super) fn pump_until(app: &mut App, what: &str, mut done: impl FnMut(&App) -> bool) {
    let deadline = Instant::now() + HANG;
    while !done(app) {
        assert!(Instant::now() < deadline, "{what}: waited too long");
        pump(app);
        thread::sleep(Duration::from_millis(2));
    }
}

struct Fixture {
    dir: PathBuf,
    a: PathBuf,
    b: PathBuf,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn fixture() -> Option<Fixture> {
    let corpus = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build");
    let (sa, sb) = (corpus.join("calls-x64-Od.exe"), corpus.join("bits-x64-Od.exe"));
    for s in [&sa, &sb] {
        if !s.is_file() {
            vect_image::test_input::missing(format_args!("{}: not present", s.display()));
            return None;
        }
    }
    let dir = std::env::temp_dir().join(format!("vect-ui-mp-live-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp dir");
    let (a, b) = (dir.join("a.vectre"), dir.join("b.vectre"));
    for (project, sample) in [(&a, &sa), (&b, &sb)] {
        let p = vect_project::Project::create(project).expect("create project");
        assert_eq!(p.add_image(sample, None).expect("add image"), 1, "both samples are record 1");
    }
    Some(Fixture { dir, a, b })
}

/// Хаб: открыть проект и в нём запись 1 вкладкой; дождаться конца
/// discovery. Ответ — id вкладки.
fn open_sample(app: &mut App, project: &Path) -> u64 {
    app.pending_hub_sample = Some((project.to_path_buf(), 1));
    app.queue_open(project.to_path_buf());
    let project = project.to_path_buf();
    pump_until(app, "the sample opens", |app| {
        app.view
            .tab_id_in(&project, 1)
            .is_some_and(|id| app.view.functions_final(id) && app.sample_sections.contains_key(&id))
    });
    app.view.tab_id_in(&project, 1).expect("open")
}

pub(super) fn first_function(app: &App, id: u64) -> (u64, u64) {
    let Some(LoadState::Ready(rows)) = app.view.functions_of(id) else {
        panic!("rows of tab {id}");
    };
    let row = rows.first().expect("a function");
    (row.rva, row.addr)
}

/// Аннотации файла: `((запись, rva), текст)` по порядку.
pub(super) type Rows = Vec<((u64, u64), String)>;

/// Имена и комментарии `.vectre` на диске.
pub(super) fn on_disk(project: &Path) -> (Rows, Rows) {
    let p = vect_project::open_patiently(project, true, HANG).expect("read the project");
    (
        p.names().expect("names").into_iter().collect(),
        p.comments().expect("comments").into_iter().collect(),
    )
}

#[test]
fn two_projects_side_by_side_write_into_their_own_files() {
    let Some(fx) = fixture() else { return };
    let mut app = App::new(|| {});
    app.phase = Phase::Main;
    let a1 = open_sample(&mut app, &fx.a);
    let b1 = open_sample(&mut app, &fx.b);
    assert_ne!(a1, b1, "record 1 of two projects — two tabs");
    assert!(app.tab_open(a1), "opening B kept A's tab");
    assert!(app.worker.is_open(a1) && app.worker.is_open(b1), "both slots live");

    let (rva_a, addr_a) = first_function(&app, a1);
    let (rva_b, addr_b) = first_function(&app, b1);
    app.apply_rename(a1, rva_a, "only_in_a".into());
    app.apply_rename(b1, rva_b, "only_in_b".into());
    let _ = app.apply_comment(a1, addr_a, "comment a", false, vect_project::origin::HUMAN);
    let _ = app.apply_comment(b1, addr_b, "comment b", false, vect_project::origin::HUMAN);
    pump_until(&mut app, "the writer acks", |app| {
        app.unacked_renames.is_empty() && app.unacked_comments.is_empty()
    });

    let (names_a, comments_a) = on_disk(&fx.a);
    let (names_b, comments_b) = on_disk(&fx.b);
    assert_eq!(names_a, vec![((1, rva_a), "only_in_a".to_owned())], "A has A's name only");
    assert_eq!(names_b, vec![((1, rva_b), "only_in_b".to_owned())], "B has B's name only");
    assert_eq!(comments_a.len(), 1);
    assert_eq!(comments_a[0].1, "comment a");
    assert_eq!(comments_b.len(), 1);
    assert_eq!(comments_b[0].1, "comment b");

    // Closing A leaves B's tab, slot and names.
    app.close_project(&fx.a);
    assert!(!app.tab_open(a1));
    assert!(app.tab_open(b1));
    assert_eq!(app.view.overlay_name(b1, rva_b), Some("only_in_b"));
    pump_until(&mut app, "A's slot is released", |app| !app.worker.is_open(a1));
    assert!(app.worker.is_open(b1), "B's slot stays");
    drop(app);
}
