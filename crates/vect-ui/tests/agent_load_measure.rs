//! Замер MEM-2 (дизайн 2026-10-05 §3.2, сценарий INV-2) в GUI-хосте: App
//! без окна (`GuiHarness`, не `vect-ui.exe`); образ — ключ `VECTRE_LOAD_IMAGE`
//! (`vect_image::test_input::local_input`), у владельца — AdenLand `Engine.dll`.
//!
//! - `agents` — 8 агентов MCP параллельно × 1000 вызовов (`decompile`,
//!   `disasm`, `xrefs`, страница `functions` по кругу): живая куча и
//!   частные байты до, в пике и после, задержки p50/p95/max по
//!   инструментам, барьеры вытеснения слота (слились / нет, самое долгое
//!   ожидание) — приёмка п. 1: куча ≤ 2 × рабочий набор, пауз > 250 мс нет
//!   (INV-2: 127 МБ → 3047 МБ, одно вытеснение 13,6 с);
//! - `goto` — `gui_goto` × 1000 по разным функциям, каждый — до полного
//!   снимка вида: сколько полных снимков держит вид и память (приёмка п. 3:
//!   ≤ 64 × 340 КБ; INV-2 — ~340 КБ на функцию без предела);
//! - `pressure` — то же `goto` под давлением `Shrink` (сторож подменён):
//!   полных снимков — только текущий.
//!
//! Каждый путь — в своём процессе. Порогов нет — таблица; гоняет `cargo
//! xtask measure agent_load`.
#![allow(clippy::print_stdout, clippy::print_stderr)]

mod common;

use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use common::{HANG, call, connect_as, text};
use serde_json::json;
use vect_ui::harness::GuiHarness;

const MODE: &str = "VECTRE_LOAD_MODE";
const TEST: &str = "agent_load";
const AGENTS: usize = 8;
const CALLS: usize = 1000;
const GOTOS: usize = 1000;
const TOOLS: [&str; 4] = ["decompile", "disasm", "xrefs", "functions"];
/// Имя агента, за которым следует пользователь в `goto`.
const LOADER: &str = "loader";

fn image() -> Option<PathBuf> {
    vect_image::test_input::local_input_or_missing("VECTRE_LOAD_IMAGE", "image to load")
        .map(PathBuf::from)
}

fn mb(b: u64) -> f64 {
    b as f64 / 1_048_576.0
}

fn private_bytes() -> u64 {
    vect_perf::governor::private_now().unwrap_or(0)
}

fn live_bytes() -> u64 {
    vect_perf::live_heap::heap_bytes().map_or(0, |(a, _)| a)
}

/// Пики живой кучи и частных байт, отсчёт раз в 20 мс.
struct Peaks {
    stop: Arc<AtomicBool>,
    live: Arc<AtomicUsize>,
    private: Arc<AtomicUsize>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Peaks {
    fn start() -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let (l, p) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let thread = {
            let (stop, l, p) = (Arc::clone(&stop), Arc::clone(&l), Arc::clone(&p));
            std::thread::spawn(move || {
                let (mut n, mut spent, mut worst) = (0u32, Duration::ZERO, Duration::ZERO);
                while !stop.load(Ordering::Relaxed) {
                    let t = Instant::now();
                    l.fetch_max(live_bytes() as usize, Ordering::Relaxed);
                    p.fetch_max(private_bytes() as usize, Ordering::Relaxed);
                    let took = t.elapsed();
                    (n, spent, worst) = (n + 1, spent + took, worst.max(took));
                    std::thread::sleep(Duration::from_millis(20));
                }
                // Цена самого замера (`HeapSummary` берёт замок кучи).
                eprintln!(
                    "sampler: {n} samples, {:.0} us mean, {:.1} ms worst",
                    spent.as_secs_f64() * 1e6 / f64::from(n.max(1)),
                    worst.as_secs_f64() * 1e3
                );
            })
        };
        Self { stop, live: l, private: p, thread: Some(thread) }
    }

    fn finish(mut self) -> (u64, u64) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        (self.live.load(Ordering::Relaxed) as u64, self.private.load(Ordering::Relaxed) as u64)
    }
}

/// Фрагментация кучи (дизайн §3.2 м2): закоммичено кучей против
/// выделенного в ней сейчас.
fn heap_line() -> String {
    let (alloc, committed) = vect_perf::live_heap::heap_bytes().unwrap_or((0, 0));
    format!(
        "heap {:.0} MB allocated in {:.0} MB committed ({:.0} % free inside the heap)",
        mb(alloc),
        mb(committed),
        100.0 * committed.saturating_sub(alloc) as f64 / committed.max(1) as f64
    )
}

fn pct(sorted: &[Duration], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let i = ((sorted.len() - 1) as f64 * p).round() as usize;
    sorted[i].as_secs_f64() * 1000.0
}

/// `p50 / p95 / p99 / max` мс.
fn latencies(mut v: Vec<Duration>) -> String {
    v.sort();
    format!(
        "{:.1} / {:.1} / {:.1} / {:.1} ms",
        pct(&v, 0.5),
        pct(&v, 0.95),
        pct(&v, 0.99),
        pct(&v, 1.0)
    )
}

/// Сколько первых вызовов агента — прогрев (факты образа, первые
/// сигнатуры): их максимум печатается отдельно от установившегося.
const WARMUP: usize = 40;

#[test]
#[ignore = "measurement: cargo xtask measure agent_load"]
fn agent_load() {
    if let Ok(mode) = std::env::var(MODE) {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(8)
            .thread_stack_size(8 << 20)
            .enable_all()
            .build()
            .expect("runtime");
        rt.block_on(child(&mode));
        return;
    }
    let Some(image) = image() else {
        return;
    };
    if !image.is_file() {
        vect_image::test_input::missing(format_args!("{}: not present", image.display()));
        return;
    }
    println!("MEM-2 GUI host (App without a window), {}", image.display());
    let only = std::env::var("VECTRE_LOAD_ONLY").ok();
    for mode in ["agents", "goto", "pressure"] {
        if only.as_deref().is_some_and(|o| o != mode) {
            continue;
        }
        let exe = std::env::current_exe().expect("the test binary");
        let out = Command::new(exe)
            .args([TEST, "--exact", "--ignored", "--nocapture", "--test-threads=1"])
            .env(MODE, mode)
            .output()
            .expect("the child test runs");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success(), "{mode}: {stdout}\n{}", String::from_utf8_lossy(&out.stderr));
        // Строка теста libtest (`test … ... `) может стоять перед первой.
        for l in stdout.lines().filter_map(|l| l.split_once("MEASURE ").map(|(_, m)| m)) {
            println!("{l}");
        }
    }
}

async fn child(mode: &str) {
    let path = image().expect("the parent resolved the image");
    let h = GuiHarness::start();
    let url = tokio::task::block_in_place(|| h.url()).expect("the host listens");
    let token = h.token();
    // MCP-1: агент с именем — `goto` идёт за ним (следование), иначе
    // `gui_goto` только предлагает и вид не двигается.
    let client = connect_as(&url, token.as_deref(), LOADER).await;
    h.open(&path);
    let tab = tokio::task::block_in_place(|| h.wait_tab(&path, HANG)).expect("discovery");
    let images = call(&client, "images", json!({})).await;
    let image = images.structured_content.unwrap()["images"][0]["image"]
        .as_str()
        .expect("the tab id")
        .to_owned();
    let mut addrs = Vec::new();
    let mut cursor = serde_json::Value::Null;
    loop {
        let args = json!({ "image": image, "limit": 10_000, "cursor": cursor });
        let page = call(&client, "functions", args).await.structured_content.expect("functions");
        let items = page["items"].as_array().expect("items");
        addrs.extend(items.iter().filter_map(|f| f["addr"].as_u64()));
        cursor = page["next_cursor"].clone();
        if cursor.is_null() {
            break;
        }
    }
    match mode {
        "agents" => agents(&url, token.as_deref(), &image, &addrs, &h, tab.image_id).await,
        "goto" | "pressure" => goto(&client, &image, &addrs, &h, tab.image_id, mode).await,
        other => panic!("unknown mode {other}"),
    }
    drop(client);
    assert!(tokio::task::block_in_place(|| h.shutdown()));
}

async fn agents(
    url: &str,
    token: Option<&str>,
    image: &str,
    addrs: &[u64],
    h: &GuiHarness,
    tab: u64,
) {
    let mut clients = Vec::new();
    for i in 0..AGENTS {
        clients.push(Arc::new(connect_as(url, token, &format!("agent-{i}")).await));
    }
    let addrs: Arc<[u64]> = Arc::from(addrs);
    let (l0, p0) = (live_bytes(), private_bytes());
    // Автоанализ вкладки (предложение принято, как у пользователя) идёт
    // вместе с агентами: снимки и прогрев делят с ними пул.
    let busy = tokio::task::block_in_place(|| h.analysis_busy(tab));
    println!(
        "MEASURE agents: at the start autoanalysis running {}, signature warm-up {}, {}/{} \
         functions analysed",
        busy.0, busy.1, busy.2.0, busy.2.1
    );
    let peaks = Peaks::start();
    let t = Instant::now();
    let started = t;
    let mut tasks = Vec::new();
    for (i, client) in clients.iter().enumerate() {
        let (client, addrs, image) = (Arc::clone(client), Arc::clone(&addrs), image.to_owned());
        tasks.push(tokio::spawn(async move {
            let mut lat: [Vec<(usize, Duration)>; 4] = Default::default();
            let mut slowest: Vec<(Duration, f64, usize, &str, u64)> = Vec::new();
            let mut errors = 0;
            for k in 0..CALLS {
                let addr = addrs[(i * 977 + k * 7919) % addrs.len()];
                let tool = k % TOOLS.len();
                let args = match TOOLS[tool] {
                    "functions" => json!({ "image": image, "limit": 100 }),
                    _ => json!({ "image": image, "addr": addr }),
                };
                let t = Instant::now();
                let r = call(&client, TOOLS[tool], args).await;
                lat[tool].push((k, t.elapsed()));
                slowest.push((t.elapsed(), (t - started).as_secs_f64(), i, TOOLS[tool], addr));
                if r.is_error == Some(true) {
                    errors += 1;
                    if errors <= 3 {
                        eprintln!("{} {addr:#x}: {}", TOOLS[tool], text(&r));
                    }
                }
            }
            slowest.sort_by_key(|s| std::cmp::Reverse(s.0));
            slowest.truncate(12);
            (lat, errors, slowest)
        }));
    }
    let mut lat: [Vec<(usize, Duration)>; 4] = Default::default();
    let mut errors = 0;
    let mut slowest = Vec::new();
    for task in tasks {
        let (l, e, slow) = task.await.expect("agent");
        slowest.extend(slow);
        for (all, mine) in lat.iter_mut().zip(l) {
            all.extend(mine);
        }
        errors += e;
    }
    let secs = t.elapsed().as_secs_f64();
    let _ = vect_db::reclaim::flush(Duration::from_secs(60));
    let (lp, pp) = peaks.finish();
    let (l1, p1) = (live_bytes(), private_bytes());
    let b = tokio::task::block_in_place(|| h.barrier_stats());
    println!(
        "MEASURE agents: {AGENTS} x {CALLS} calls in {secs:.1} s ({errors} refused); live heap \
         {:.0} -> peak {:.0} -> {:.0} MB (peak +{:.0}, kept +{:.0}); private {:.0} -> peak {:.0} -> \
         {:.0} MB",
        mb(l0),
        mb(lp),
        mb(l1),
        mb(lp.saturating_sub(l0)),
        mb(l1.saturating_sub(l0)),
        mb(p0),
        mb(pp),
        mb(p1),
    );
    println!("MEASURE agents: {}", heap_line());
    slowest.sort_by_key(|s| std::cmp::Reverse(s.0));
    let top = TOOLS.iter().flat_map(|t| slowest.iter().filter(move |s| s.3 == *t).take(2));
    for (d, at, agent, tool, addr) in top {
        println!(
            "MEASURE agents: slow call {tool} {addr:#x} by agent {agent} at {at:.1} s: {:.0} ms",
            d.as_secs_f64() * 1000.0
        );
    }
    for (tool, l) in TOOLS.iter().zip(lat) {
        let warm = l.iter().filter(|(k, _)| *k < WARMUP).map(|(_, d)| *d).max().unwrap_or_default();
        let steady: Vec<Duration> =
            l.iter().filter(|(k, _)| *k >= WARMUP).map(|(_, d)| *d).collect();
        println!(
            "MEASURE agents: {tool:<9} {} calls, p50/p95/p99/max {}; after the first {WARMUP} \
             calls of each agent {}; max during them {:.1} ms; {} calls >= 500 ms at the client",
            l.len(),
            latencies(l.iter().map(|(_, d)| *d).collect()),
            latencies(steady),
            warm.as_secs_f64() * 1000.0,
            l.iter().filter(|(_, d)| *d >= Duration::from_millis(500)).count()
        );
    }
    light_calls_on_the_server(h);
    println!(
        "MEASURE agents: eviction barriers {} drained, {} undrained, longest wait behind a barrier \
         {:.1} ms, longest slot away on eviction {:.1} ms",
        b.evicted,
        b.undrained,
        b.longest_wait_us as f64 / 1000.0,
        b.longest_away_us as f64 / 1000.0
    );
}

/// MCP-1 (остаток 7c): где лёгкий вызов (`disasm`, `xrefs`, `functions`)
/// провёл секунды — журнал GUI-хоста (последние 5 000 вызовов) делит
/// стену сервера на очередь пула и работу; разница со временем клиента —
/// транспорт и рантайм клиента.
fn light_calls_on_the_server(h: &GuiHarness) {
    let journal = tokio::task::block_in_place(|| h.mcp_journal());
    let mut light: Vec<_> = journal
        .iter()
        .filter(|r| matches!(r.name.as_str(), "disasm" | "xrefs" | "functions"))
        .collect();
    let slow = light.iter().filter(|r| r.wall >= Duration::from_millis(500)).count();
    light.sort_by_key(|r| std::cmp::Reverse(r.wall));
    println!(
        "MEASURE agents: light calls in the host journal: {} kept, {slow} with a server wall >= \
         500 ms",
        light.len()
    );
    for r in light.iter().take(6) {
        println!(
            "MEASURE agents: slow light call on the server: {} {} by {}: wall {:.0} ms, queued in \
             the GUI pool {:.0} ms, work {:.0} ms",
            r.name,
            r.args,
            r.origin,
            r.wall.as_secs_f64() * 1000.0,
            r.queued.as_secs_f64() * 1000.0,
            r.wall.saturating_sub(r.queued).as_secs_f64() * 1000.0
        );
    }
}

async fn goto(
    client: &common::Client,
    image: &str,
    addrs: &[u64],
    h: &GuiHarness,
    tab: u64,
    mode: &str,
) {
    if mode == "pressure" {
        tokio::task::block_in_place(|| {
            h.set_memory_pressure(Some(vect_perf::governor::Pressure::Shrink));
        });
    }
    // MCP-1: пользователь следует за агентом — `gui_goto` двигает вид.
    tokio::task::block_in_place(|| h.follow(&format!("agent:{LOADER}"), true));
    let step = (addrs.len() / GOTOS).max(1);
    let (l0, p0) = (live_bytes(), private_bytes());
    let peaks = Peaks::start();
    let t = Instant::now();
    let mut lat = Vec::new();
    let mut done = 0;
    for &addr in addrs.iter().step_by(step).take(GOTOS) {
        let s = Instant::now();
        let r = call(client, "gui_goto", json!({ "image": image, "addr": addr })).await;
        if r.is_error == Some(true) {
            eprintln!("{addr:#x}: {}", text(&r));
            continue;
        }
        tokio::task::block_in_place(|| {
            let _ = h.wait_full_snapshot(tab, addr, HANG);
        });
        lat.push(s.elapsed());
        done += 1;
    }
    let secs = t.elapsed().as_secs_f64();
    let _ = vect_db::reclaim::flush(Duration::from_secs(60));
    let (lp, pp) = peaks.finish();
    let (l1, p1) = (live_bytes(), private_bytes());
    let full = tokio::task::block_in_place(|| h.full_snapshots());
    println!(
        "MEASURE {mode}: {done} gui_goto to a full snapshot in {secs:.1} s, {} per goto; full \
         snapshots kept {full}; live heap {:.0} -> peak {:.0} -> {:.0} MB (kept +{:.0}, {:.0} KB \
         per goto); private {:.0} -> peak {:.0} -> {:.0} MB",
        latencies(lat),
        mb(l0),
        mb(lp),
        mb(l1),
        mb(l1.saturating_sub(l0)),
        l1.saturating_sub(l0) as f64 / 1024.0 / done.max(1) as f64,
        mb(p0),
        mb(pp),
        mb(p1),
    );
}
