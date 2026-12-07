//! Ворота `cache_gate` (CAS-1, дизайн 2026-10-05 §9.6): кэш производного
//! анализа не меняет ни одного ответа и после переоткрытия не считает ничего.
//!
//! - **Равенство:** по всему корпусу — дайджесты всех продуктов
//!   (`vect_db::cache::product_digests`) без кэша, с кэшем на запись и с
//!   кэшем на чтение равны; второе открытие не вычисляет ни одного продукта
//!   (телеметрия кэша), а принудительная самопроверка каждого попадания —
//!   0 расхождений.
//! - **Порча:** 1000 случайных байт в сегментах (100 раундов по 10) — 0
//!   неверных ответов, 0 падений.
//! - **Конкурентность:** два процесса пишут и читают одни эпохи, вытесняя
//!   друг у друга (предел 4 МиБ), `VECTRE_CACHE_GATE_SECS` секунд (по
//!   умолчанию 60; спек — 600) — 0 неверных ответов, 0 порченых сегментов.
//! - **Переоткрытие:** `Engine.dll` дампа владельца AdenLand (ключ
//!   `VECTRE_CACHE_REOPEN`, [`vect_image::test_input::local_input`]) в
//!   отдельном процессе — до «листинг + навигатор + имена» за ≤ 1 с с кэшем.
//!
//! Кэш тестов — под `TMP` (у прогонов — `target\tmp` на D:).

mod common;

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use vect_db::cache::{ProductDigest, force_checks, product_digests};
use vect_db::{
    ANALYSIS_STACK, CacheState, Database, ImageInput, cache_status, enable_cache, flush_cache,
    open_cache, open_path_with_sidecar, run_deferred_checks,
};

/// Декомпиляций в дайджесте — первые по адресу.
const DECOMPILES: usize = 16;

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join("vect-cache-gate").join(format!(
        "{name}-{}-{:x}",
        std::process::id(),
        vect_cas::now_nanos()
    ));
    std::fs::create_dir_all(&dir).expect("a scratch dir");
    dir
}

fn identity(path: &Path) -> [u8; 32] {
    vect_project::hash_file(path).expect("the sample identity")
}

fn open(path: &Path, cache: Option<(&Path, Option<u64>, [u8; 32])>) -> (Database, ImageInput) {
    let (mut db, img) =
        open_path_with_sidecar(path, &vect_image::Cancel::none()).expect("the image opens");
    db.set_telemetry(false);
    if let Some((root, cap, id)) = cache {
        let c = open_cache(root, cap).expect("the cache root");
        assert_eq!(enable_cache(&mut db, img, c, id), CacheState::On);
    }
    (db, img)
}

/// `f` на потоке со стеком пула (рекурсия `signature`).
fn on_stack<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    std::thread::Builder::new()
        .stack_size(ANALYSIS_STACK)
        .spawn(f)
        .expect("a thread")
        .join()
        .unwrap_or_else(|p| std::panic::resume_unwind(p))
}

fn first_diff(a: &[ProductDigest], b: &[ProductDigest]) -> Option<String> {
    a.iter().zip(b).find(|(x, y)| x != y).map(|(x, y)| format!("{x:?} != {y:?}"))
}

#[test]
fn corpus_answers_are_equal_and_a_second_open_computes_nothing() {
    let pairs = common::corpus::corpus_pairs();
    if pairs.is_empty() {
        return;
    }
    on_stack(move || {
        let root = scratch("corpus");
        let mut failures = Vec::new();
        let (mut hits, mut checked) = (0u64, 0usize);
        for (exe, _) in &pairs {
            let name = exe.file_name().unwrap().to_string_lossy().into_owned();
            let id = identity(exe);
            let bare = {
                let (db, img) = open(exe, None);
                product_digests(&db, img, DECOMPILES)
            };
            let cold = {
                let (db, img) = open(exe, Some((&root, None, id)));
                let d = product_digests(&db, img, DECOMPILES);
                flush_cache(&db);
                d
            };
            if let Some(d) = first_diff(&cold, &bare) {
                failures.push(format!("{name}: writing run differs: {d}"));
                continue;
            }
            let (db, img) = open(exe, Some((&root, None, id)));
            force_checks(&db, true);
            let warm = product_digests(&db, img, DECOMPILES);
            let report = run_deferred_checks(&db, img);
            let status = cache_status(&db);
            if let Some(d) = first_diff(&warm, &bare) {
                failures.push(format!("{name}: served run differs: {d}"));
            }
            for p in &status.products {
                if p.computed != 0 {
                    failures.push(format!(
                        "{name}: {} computed {} times on reopen",
                        p.name, p.computed
                    ));
                }
                hits += p.hits;
            }
            if report.mismatches != 0 || status.state != CacheState::On {
                failures.push(format!("{name}: self-check {report:?}, state {:?}", status.state));
            }
            checked += report.checked;
        }
        println!(
            "cache_gate: {} binaries, {hits} hits, {checked} deferred self-checks",
            pairs.len()
        );
        assert!(failures.is_empty(), "{}", failures.join("\n"));
        let _ = std::fs::remove_dir_all(&root);
    });
}

fn segments(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).into_iter().flatten().flatten() {
            let p = e.path();
            if p.is_dir() {
                if p.file_name().is_none_or(|n| n != "quarantine" && n != "trash") {
                    stack.push(p);
                }
            } else if p.extension().is_some_and(|x| x == "vseg") {
                out.push(p);
            }
        }
    }
    out.sort();
    out
}

fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap().flatten() {
        let p = e.path();
        let q = to.join(e.file_name());
        if p.is_dir() {
            copy_tree(&p, &q);
        } else {
            std::fs::copy(&p, &q).unwrap();
        }
    }
}

/// xorshift64* — свой, чтобы раунды воспроизводились по номеру.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
}

fn sample(name: &str) -> Option<PathBuf> {
    let p = common::corpus::corpus_dir().join("build").join(name);
    vect_image::test_input::present(&p).then_some(p)
}

#[test]
fn a_thousand_random_flipped_bytes_give_no_wrong_answer_and_no_crash() {
    let Some(exe) = sample("lua-x86-O2.exe") else { return };
    on_stack(move || {
        let pristine = scratch("flips-pristine");
        let id = identity(&exe);
        let bare = {
            let (db, img) = open(&exe, None);
            product_digests(&db, img, DECOMPILES)
        };
        {
            let (db, img) = open(&exe, Some((&pristine, None, id)));
            let _ = product_digests(&db, img, DECOMPILES);
            flush_cache(&db);
        }
        let mut corrupt = 0u64;
        for round in 0..100u64 {
            let root = scratch(&format!("flips-{round}"));
            copy_tree(&pristine, &root);
            let segs = segments(&root);
            let mut rng = Rng(0x9e37_79b9_7f4a_7c15 ^ (round + 1));
            for _ in 0..10 {
                let s = &segs[(rng.next() % segs.len() as u64) as usize];
                let mut bytes = std::fs::read(s).unwrap();
                let at = (rng.next() % bytes.len() as u64) as usize;
                bytes[at] ^= (rng.next() % 255 + 1) as u8;
                std::fs::write(s, &bytes).unwrap();
            }
            let (db, img) = open(&exe, Some((&root, None, id)));
            let got = product_digests(&db, img, DECOMPILES);
            if let Some(d) = first_diff(&got, &bare) {
                panic!("round {round}: a wrong answer after flipped bytes: {d}");
            }
            corrupt += cache_status(&db).stats.corrupt;
            drop(db);
            let _ = std::fs::remove_dir_all(&root);
        }
        println!("cache_gate: 1000 flipped bytes, {corrupt} segments quarantined, 0 wrong answers");
        assert!(corrupt > 0, "the flips never hit a read segment");
        let _ = std::fs::remove_dir_all(&pristine);
    });
}

const CHILD: &str = "VECTRE_CACHE_GATE_CHILD";
const CHILD_ROOT: &str = "VECTRE_CACHE_GATE_ROOT";

fn run_child(test: &str, role: &str, root: &Path, extra: &[(&str, String)]) -> std::process::Child {
    let mut cmd = std::process::Command::new(std::env::current_exe().unwrap());
    cmd.args([test, "--exact", "--nocapture", "--test-threads=1"])
        .env(CHILD, role)
        .env(CHILD_ROOT, root);
    for (k, v) in extra {
        cmd.env(k, v);
    }
    cmd.spawn().expect("a child test process")
}

fn wait_ok(mut c: std::process::Child, what: &str) {
    let status = c.wait().expect("the child exits");
    assert!(status.success(), "{what}: {status}");
}

#[test]
fn two_processes_writing_and_evicting_one_sample_see_no_wrong_answer() {
    const TEST: &str = "two_processes_writing_and_evicting_one_sample_see_no_wrong_answer";
    let Some(exe) = sample("lua-x64-O2.exe") else { return };
    if let Ok(role) = std::env::var(CHILD) {
        let root = PathBuf::from(std::env::var_os(CHILD_ROOT).unwrap());
        let secs: u64 =
            std::env::var("VECTRE_CACHE_GATE_SECS").ok().and_then(|s| s.parse().ok()).unwrap_or(60);
        on_stack(move || concurrent_child(&exe, &root, &role, Duration::from_secs(secs)));
        return;
    }
    let root = scratch("concurrent");
    let a = run_child(TEST, "a", &root, &[]);
    let b = run_child(TEST, "b", &root, &[]);
    wait_ok(a, "process a");
    wait_ok(b, "process b");
    let _ = std::fs::remove_dir_all(&root);
}

/// Процесс конкурентности: эпохи из 16 тождеств, предел 4 МиБ — вытеснение
/// идёт всё время; каждое открытие сверяется с ответом без кэша.
fn concurrent_child(exe: &Path, root: &Path, role: &str, run: Duration) {
    let bare = {
        let (db, img) = open(exe, None);
        product_digests(&db, img, 4)
    };
    let t = Instant::now();
    let mut seed = if role == "a" { 0x1234_5678 } else { 0x8765_4321 };
    let (mut rounds, mut corrupt) = (0u64, 0u64);
    while t.elapsed() < run {
        let mut rng = Rng(seed);
        seed = rng.next();
        let id = [(seed % 16) as u8; 32];
        let (db, img) = open(exe, Some((root, Some(4 << 20), id)));
        let got = product_digests(&db, img, 4);
        if let Some(d) = first_diff(&got, &bare) {
            panic!("process {role}, round {rounds}: a wrong answer: {d}");
        }
        flush_cache(&db);
        corrupt += cache_status(&db).stats.corrupt;
        if rounds % 4 == 0 {
            let c = open_cache(root, Some(4 << 20)).unwrap();
            let _ = c.evict_now();
        }
        rounds += 1;
    }
    println!("cache_gate: process {role}: {rounds} rounds, {corrupt} corrupt segments");
    assert_eq!(corrupt, 0, "process {role}: segments failed their sums without injected faults");
}

/// До «листинг + навигатор + имена»: тождество образца, открытие, список
/// функций, имена, факты образа (`noreturn_functions` — CFG у листинга),
/// листинг у входа и заголовки первых 256 функций. Ответ — время и число
/// функций.
pub fn first_screen(path: &Path, root: Option<&Path>) -> (Duration, usize) {
    let t = Instant::now();
    let mut laps = Vec::new();
    let mut lap = |what: &'static str, at: &mut Instant| {
        laps.push(format!("{what} {:.3}", at.elapsed().as_secs_f64()));
        *at = Instant::now();
    };
    let mut at = Instant::now();
    let id = identity(path);
    lap("identity", &mut at);
    let (db, img) = open(path, root.map(|r| (r, None, id)));
    lap("open", &mut at);
    let found = vect_db::queries::functions(&db, img).clone();
    lap("functions", &mut at);
    let _names = vect_db::plain_function_names(&db, img, &found);
    lap("names", &mut at);
    let _ = vect_db::queries::noreturn_functions(&db, img);
    lap("noreturn", &mut at);
    let entry = img.parsed(&db).entry_point().or(found.first().copied());
    if let Some(e) = entry.filter(|e| found.binary_search(e).is_ok()) {
        let _ = vect_db::listing(&db, img, vect_db::queries::Function::new(&db, e));
    }
    for &f in found.iter().take(256) {
        let _ = vect_db::frame_facts(&db, img, vect_db::queries::Function::new(&db, f));
    }
    lap("listing", &mut at);
    let took = t.elapsed();
    println!("cache_gate: laps (s): {}", laps.join(", "));
    flush_cache(&db);
    (took, found.len())
}

#[test]
fn engine_dll_reopens_to_the_first_screen_within_a_second() {
    const TEST: &str = "engine_dll_reopens_to_the_first_screen_within_a_second";
    let Some(path) = vect_image::test_input::local_input_or_missing(
        "VECTRE_CACHE_REOPEN",
        "AdenLand Engine.dll to reopen",
    ) else {
        return;
    };
    let path = PathBuf::from(path);
    if !vect_image::test_input::present(&path) {
        return;
    }
    if let Ok(role) = std::env::var(CHILD) {
        let root = PathBuf::from(std::env::var_os(CHILD_ROOT).unwrap());
        let (took, n) = on_stack({
            let path = path.clone();
            let cached = role != "bare";
            move || first_screen(&path, cached.then_some(root.as_path()))
        });
        println!("cache_gate: {role}: {} functions, first screen {:.3} s", n, took.as_secs_f64());
        if role == "warm" {
            assert!(took <= Duration::from_secs(1), "reopen took {took:?} > 1 s");
        }
        return;
    }
    let root = scratch("reopen");
    for role in ["bare", "fill", "warm"] {
        wait_ok(run_child(TEST, role, &root, &[]), role);
    }
    let _ = std::fs::remove_dir_all(&root);
}
