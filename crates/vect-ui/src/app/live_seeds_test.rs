//! MG-1 (спек MG §5.5, §6.4): seed «Сделать функцией» — свой и внешнего
//! писателя (CLI, отдельный `vectre-mcp`) — доходит до живого слота пула без
//! переоткрытия образа: `functions_of` слота содержит его, строка в
//! Функциях есть, `Msg::FunctionsDelta` пришёл. Настоящий `App` без окна:
//! проект на диске, пул, писатель проекта.

use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use vect_db::queries::{Function, cfg as cfg_of, functions};

use super::{App, Phase};
use crate::view::LoadState;
use crate::worker::{Job, Msg};

/// Предел — только против зависания.
const HANG: Duration = Duration::from_secs(600);

/// Что пришло от пула за время прокачки (для проверок «без переоткрытия»).
#[derive(Default)]
struct Seen {
    deltas: usize,
    opened: usize,
    functions: usize,
}

/// Разобрать ответы пула, как `poll_worker`, и запомнить нужные.
fn pump(app: &mut App, seen: &mut Seen) {
    while let Some((epoch, msg)) = app.worker.try_recv_tagged() {
        if app.is_stale_reply(epoch, &msg) {
            continue;
        }
        match &msg {
            Msg::FunctionsDelta { .. } => seen.deltas += 1,
            Msg::Opened { .. } => seen.opened += 1,
            Msg::Functions { .. } => seen.functions += 1,
            _ => {}
        }
        app.handle_tagged(epoch, msg);
    }
    app.request_missing();
    if app.sample_offer.is_some() {
        app.dismiss_sample_offer(false);
    }
}

fn pump_until(
    app: &mut App,
    seen: &mut Seen,
    what: &str,
    mut done: impl FnMut(&App, &Seen) -> bool,
) {
    let deadline = Instant::now() + HANG;
    while !done(app, seen) {
        assert!(Instant::now() < deadline, "{what}: waited too long");
        pump(app, seen);
        thread::sleep(Duration::from_millis(2));
    }
}

struct Fixture {
    dir: PathBuf,
    project: PathBuf,
    image_id: u64,
    /// Начало блока внутри функции — не функция, пока не seed.
    seed: u64,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn fixture(tag: &str) -> Option<Fixture> {
    let sample =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build/calls-x64-Od.exe");
    if !sample.is_file() {
        vect_image::test_input::missing(format_args!("{}: not present", sample.display()));
        return None;
    }
    let dir = std::env::temp_dir().join(format!("vect-ui-live-seeds-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp dir");
    let project = dir.join("seeds.vectre");
    let p = vect_project::Project::create(&project).expect("create project");
    let image_id = p.add_image(&sample, None).expect("add image");
    drop(p);
    let (db, img) = vect_db::open_path(&sample).expect("open");
    let found = functions(&db, img).clone();
    let seed = found
        .iter()
        .flat_map(|&f| {
            let graph = cfg_of(&db, img, Function::new(&db, f));
            graph.blocks().map(|(_, b)| b.start).filter(|&s| s != f).collect::<Vec<_>>()
        })
        .find(|s| found.binary_search(s).is_err())
        .expect("an inner block");
    Some(Fixture { dir, project, image_id, seed })
}

/// App с открытым проектом и вкладкой его образа; discovery кончилась.
fn open_app(fx: &Fixture, seen: &mut Seen) -> App {
    let mut app = App::new(|| {});
    app.phase = Phase::Main;
    app.pending_hub_sample = Some((fx.project.clone(), fx.image_id));
    app.queue_open(fx.project.clone());
    let id = fx.image_id;
    pump_until(&mut app, seen, "the sample opens", |app, _| {
        app.view.functions_final(id) && app.sample_sections.contains_key(&id)
    });
    app
}

fn row_present(app: &App, id: u64, addr: u64) -> bool {
    matches!(app.view.functions_of(id), Some(LoadState::Ready(rows)) if rows.iter().any(|r| r.addr == addr))
}

fn slot_has(app: &App, id: u64, addr: u64) -> bool {
    app.worker
        .with_slot(id, |db, img| functions(db, img).contains(&addr))
        .expect("the slot is open")
}

fn seeds_on_disk(project: &Path, id: u64) -> Vec<u64> {
    let p = vect_project::open_patiently(project, true, HANG).expect("read the project");
    p.user_functions_of_image(id).expect("seeds")
}

#[test]
fn make_function_reaches_the_live_slot() {
    let Some(fx) = fixture("own") else { return };
    let mut seen = Seen::default();
    let mut app = open_app(&fx, &mut seen);
    let id = fx.image_id;
    assert!(!slot_has(&app, id, fx.seed), "the fixture seed must not be a function yet");
    let before = (seen.opened, seen.functions);

    app.make_function_here(id, fx.seed);
    assert!(row_present(&app, id, fx.seed), "the optimistic row");
    pump_until(&mut app, &mut seen, "the delta", |app, seen| {
        seen.deltas > 0 && app.unacked_seeds.is_empty()
    });
    assert!(slot_has(&app, id, fx.seed), "the live slot discovered the seed");
    assert!(row_present(&app, id, fx.seed));
    assert_eq!((seen.opened, seen.functions), before, "no reopen of the image");
    let base = app.view.image_base(id).expect("base");
    assert_eq!(seeds_on_disk(&fx.project, id), [fx.seed - base], "and the project has it");
    drop(app);
}

#[test]
fn seeds_from_a_peer_reach_the_live_slot() {
    let Some(fx) = fixture("peer") else { return };
    let mut seen = Seen::default();
    let mut app = open_app(&fx, &mut seen);
    let id = fx.image_id;
    let base = app.view.image_base(id).expect("base");
    let names_before = app.view.names_version(id);
    let before = (seen.opened, seen.functions);

    // Внешний писатель (как `vectre-mcp` в другом процессе): заявка
    // ожидания, файл у писателя GUI отпускается.
    {
        let p = vect_project::open_patiently(&fx.project, false, HANG).expect("peer writer");
        assert!(p.add_user_function(id, fx.seed - base).expect("add seed"));
    }
    // Watcher тоже пришлёт reload (дребезг 500 мс) — здесь не ждём его.
    app.send_job(Job::ReloadProjectOverlay { project: fx.project.clone() });
    pump_until(&mut app, &mut seen, "the delta", |_, seen| seen.deltas > 0);
    assert!(slot_has(&app, id, fx.seed), "the peer's seed is in the live slot");
    assert!(row_present(&app, id, fx.seed), "and in the rows");
    assert!(app.view.names_version(id) > names_before, "names changed for listing, C, graph");
    assert_eq!((seen.opened, seen.functions), before, "no reopen of the image");

    // Снятие seed'а внешним писателем (undo) — функция уходит из слота и строк.
    {
        let p = vect_project::open_patiently(&fx.project, false, HANG).expect("peer writer");
        assert!(p.remove_user_function(id, fx.seed - base).expect("remove seed"));
    }
    let deltas = seen.deltas;
    app.send_job(Job::ReloadProjectOverlay { project: fx.project.clone() });
    pump_until(&mut app, &mut seen, "the second delta", |_, seen| seen.deltas > deltas);
    assert!(!slot_has(&app, id, fx.seed), "the removed seed is gone from the live slot");
    assert!(!row_present(&app, id, fx.seed), "and from the rows");
    drop(app);
}
