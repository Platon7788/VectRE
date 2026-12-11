//! Хаб добавляет много файлов в проект: настоящие App, пул и писатель
//! `.vectre`, кадры хаба через `egui::Context` без окна. Сколько кадров,
//! пересборок строк и перечитываний списков стоит отложить N файлов и
//! исполнить «Принять» — счётчики не должны расти с N.
//!
//! ```text
//! cargo test -p vect-ui --release --lib app::hub_cost_test -- --ignored --nocapture
//! ```

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use super::mp_live_test::{HANG, pump};
use super::{App, Phase};

/// Каталог с пустым проектом и N разными образами; удаляется в конце.
struct Fixture {
    dir: PathBuf,
    project: PathBuf,
    samples: Vec<PathBuf>,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn fixture(tag: &str, n: usize) -> Option<Fixture> {
    let corpus = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build");
    let source = corpus.join("calls-x64-Od.exe");
    let Ok(bytes) = std::fs::read(&source) else {
        vect_image::test_input::missing(format_args!("{}: not present", source.display()));
        return None;
    };
    let dir = std::env::temp_dir().join(format!("vect-ui-hubcost-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp dir");
    let project = dir.join("many.vectre");
    drop(vect_project::Project::create(&project).expect("create the project"));
    // Разные хеши: один и тот же образ с разным хвостом (оверлей).
    let samples = (0..n)
        .map(|i| {
            let path = dir.join(format!("s{i:03}.exe"));
            let mut file = bytes.clone();
            file.extend_from_slice(&(i as u64).to_le_bytes());
            std::fs::write(&path, file).expect("write a sample");
            path
        })
        .collect();
    Some(Fixture { dir, project, samples })
}

fn app(projects_dir: &Path, project: &Path) -> App {
    let mut app = App::new(|| {});
    app.phase = Phase::Main;
    app.persist_settings = false;
    app.settings.application.projects_dir = projects_dir.display().to_string();
    app.settings.application.recent_projects = vec![project.display().to_string()];
    app
}

/// Кадр хаба; время кадра на UI-потоке.
fn frame(app: &mut App, ctx: &egui::Context) -> Duration {
    let t = Instant::now();
    ctx.run_ui(egui::RawInput::default(), |ui| app.show_project(ui, &vect_theme::NXT_DARK))
        .drop_without_applying_deltas();
    t.elapsed()
}

#[derive(Debug, Default)]
struct Cost {
    frames: u64,
    ui: Duration,
    worst: Duration,
    wall: Duration,
    rebuilds: u64,
    peeks: u64,
}

/// Кадры и насос, пока `done`; счётчики хаба — разницей.
fn run(app: &mut App, ctx: &egui::Context, mut done: impl FnMut(&App) -> bool) -> Cost {
    let start = Instant::now();
    let (r0, p0) = (app.project_modal.rebuilds_for_test(), app.project_modal.peeks_gen_for_test());
    let mut cost = Cost::default();
    while !done(app) {
        assert!(start.elapsed() < HANG, "the hub hangs");
        let t = frame(app, ctx);
        cost.frames += 1;
        cost.ui += t;
        cost.worst = cost.worst.max(t);
        pump(app);
        std::thread::sleep(Duration::from_millis(1));
    }
    cost.wall = start.elapsed();
    cost.rebuilds = app.project_modal.rebuilds_for_test() - r0;
    cost.peeks = app.project_modal.peeks_gen_for_test() - p0;
    cost
}

/// Хаб открыт, проект раскрыт и его список прочитан.
fn open_hub(app: &mut App, ctx: &egui::Context, project: &Path) {
    app.project_open = true;
    let _ = frame(app, ctx);
    app.project_modal.expand_for_test(project);
    let _ = run(app, ctx, |app| {
        matches!(app.project_modal.peek(project), Some(crate::project_hub::SamplesPeek::Ready(_)))
    });
}

/// Отложить `paths` в раскрытый проект (30 кадров) и «Принять».
fn stage_and_accept(
    app: &mut App,
    ctx: &egui::Context,
    project: &Path,
    paths: &[PathBuf],
) -> (Cost, Cost) {
    app.project_modal.stage_attach_for_test(project, paths.to_vec());
    let mut frames = 0;
    let staged = run(app, ctx, |_| {
        frames += 1;
        frames > 30
    });
    assert_eq!(app.project_modal.pending(), paths.len(), "every file is staged");
    app.hub_start(None);
    let accepted = run(app, ctx, |app| !app.project_modal.is_busy());
    assert!(!app.project_open, "the plan ran without errors");
    (staged, accepted)
}

fn images_in(project: &Path) -> usize {
    let p = vect_project::open_patiently(project, true, HANG).expect("read the project");
    p.images().expect("images").len()
}

/// Отложить N файлов в раскрытый проект и «Принять».
fn add_many(n: usize) -> Option<(Cost, Cost)> {
    let fx = fixture(&n.to_string(), n)?;
    let ctx = egui::Context::default();
    egui_icons::install(&ctx);
    let mut app = app(&fx.dir, &fx.project);
    open_hub(&mut app, &ctx, &fx.project);
    let costs = stage_and_accept(&mut app, &ctx, &fx.project, &fx.samples);
    assert_eq!(images_in(&fx.project), n, "every file is in the project");
    Some(costs)
}

/// В проекте уже `held` образов; `rounds` раз подряд добавить по `each`
/// файлов, каждый раз открывая хаб заново. Цена простого кадра и каждого
/// «Принять» не должна расти ни с `held`, ни от раунда к раунду.
fn add_in_rounds(held: usize, rounds: usize, each: usize) -> Option<(Cost, Vec<Cost>)> {
    let fx = fixture(&format!("r{held}"), held + rounds * each)?;
    let (old, new) = fx.samples.split_at(held);
    let prepared: Vec<_> = old
        .iter()
        .enumerate()
        .map(|(i, path)| {
            let mut sha = [0xA5; 32];
            sha[..8].copy_from_slice(&(i as u64).to_le_bytes());
            vect_project::PreparedImage::known(path, vect_project::ImageKind::Pe, sha)
                .expect("a known image")
        })
        .collect();
    let p = vect_project::open_patiently(&fx.project, false, HANG).expect("open the project");
    p.add_prepared_many(&prepared).expect("preload");
    drop(p);
    let ctx = egui::Context::default();
    egui_icons::install(&ctx);
    let mut app = app(&fx.dir, &fx.project);
    open_hub(&mut app, &ctx, &fx.project);
    let mut frames = 0;
    let idle = run(&mut app, &ctx, |_| {
        frames += 1;
        frames > 30
    });
    let mut accepts = Vec::new();
    for chunk in new.chunks(each) {
        open_hub(&mut app, &ctx, &fx.project);
        accepts.push(stage_and_accept(&mut app, &ctx, &fx.project, chunk).1);
    }
    assert_eq!(images_in(&fx.project), held + new.len(), "every file is in the project");
    Some((idle, accepts))
}

#[test]
#[ignore = "measurement: cargo test -p vect-ui --release --lib app::hub_cost_test -- --ignored --nocapture"]
fn hub_add_many_report() {
    for n in [10, 40, 120] {
        let Some((staged, accepted)) = add_many(n) else { return };
        println!("HUB-COST n={n} staged: {staged:?}");
        println!("HUB-COST n={n} accept: {accepted:?}");
    }
    for held in [0, 200] {
        let Some((idle, accepts)) = add_in_rounds(held, 5, 2) else { return };
        println!("HUB-COST held={held} idle 30 frames: {idle:?}");
        for (k, cost) in accepts.iter().enumerate() {
            println!("HUB-COST held={held} accept #{k} (2 files): {cost:?}");
        }
    }
}

/// «Принять» на N файлов в один проект перечитывает списки проектов и
/// пересобирает строки хаба один раз — в конце плана, а не после каждого
/// файла (раньше на 120 файлов — 360 перечитываний и 357 пересборок).
#[test]
fn accepting_many_files_rereads_the_hub_once() {
    let Some((_, accepted)) = add_many(12) else { return };
    assert!(accepted.peeks <= 2, "peeks must not grow with the file count: {accepted:?}");
    assert!(accepted.rebuilds <= 2, "rebuilds must not grow with the file count: {accepted:?}");
}
