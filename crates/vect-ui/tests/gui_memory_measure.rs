//! Замер MG-3 / MG-8 (спек MG §5.3, BD-11): 100 декомпиляций одних и тех же
//! функций combase — агентом через GUI-хост (`decompile`) и кликами
//! пользователя по Функциям (полный снимок: листинг, C, граф, перекрёстки).
//! Сколько частной памяти держит процесс GUI до, в пике и после (L2 слота
//! вытесняется после каждого задания пула — и агента, и пользователя).
//!
//! Каждый путь — в своём процессе (этот же тест, запущенный заново с
//! `VECTRE_MG_MEMORY_MODE=agent|user`): куча, отданная одним путём, не
//! маскирует рост другого. Порогов нет — таблица; гоняет
//! `cargo xtask measure gui_agent_memory` (release).

mod common;

use std::path::Path;
use std::process::Command;
use std::time::Instant;

use common::{HANG, call, connect, text};
use serde_json::json;
use vect_ui::harness::GuiHarness;

const SAMPLE: &str = r"C:\Windows\System32\combase.dll";
const CALLS: usize = 100;
const MODE: &str = "VECTRE_MG_MEMORY_MODE";
const TEST: &str = "agent_and_user_decompile_memory";

fn private_mb() -> f64 {
    use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, get_current_pid};
    let Ok(pid) = get_current_pid() else { return 0.0 };
    let Ok(mut s) = System::new() else { return 0.0 };
    s.refresh_processes_specifics(
        ProcessesToUpdate::Some(&[pid]),
        true,
        ProcessRefreshKind::nothing().with_memory(),
    );
    s.process(pid).map_or(0.0, |p| p.virtual_memory() as f64 / 1_048_576.0)
}

/// Итог одного пути: строка `MEASURE mode before peak after calls secs`.
#[derive(Debug, Clone, Copy)]
struct Run {
    before: f64,
    peak: f64,
    after: f64,
    calls: usize,
    secs: f64,
}

impl Run {
    fn kept(&self) -> f64 {
        self.after - self.before
    }
}

#[test]
#[ignore = "measurement: cargo xtask measure gui_agent_memory"]
fn agent_and_user_decompile_memory() {
    if let Ok(mode) = std::env::var(MODE) {
        common::runtime().block_on(child(&mode));
        return;
    }
    if !Path::new(SAMPLE).is_file() {
        vect_image::test_input::missing(format_args!("{SAMPLE}: not present"));
        return;
    }
    let agent = spawn("agent");
    let user = spawn("user");
    println!(
        "MG-8 decompile memory, {SAMPLE}, {CALLS} functions (every 1/100 of the first 10 000)"
    );
    println!(
        "path   | private MB after discovery | peak (+)      | after (+)      | KB/call kept | s"
    );
    for (name, r) in [("agent", agent), ("user", user)] {
        println!(
            "{name:<6} | {:>26.0} | {:>5.0} (+{:>4.0}) | {:>5.0} (+{:>5.0}) | {:>12.0} | {:.1}",
            r.before,
            r.peak,
            r.peak - r.before,
            r.after,
            r.kept(),
            r.kept() * 1024.0 / r.calls.max(1) as f64,
            r.secs,
        );
    }
    let ratio = agent.kept() / user.kept().max(1.0);
    println!("agent kept / user kept = {ratio:.2}");
}

/// Этот же тест в отдельном процессе с `MODE=<mode>`.
fn spawn(mode: &str) -> Run {
    let exe = std::env::current_exe().expect("the test binary");
    let out = Command::new(exe)
        .args([TEST, "--exact", "--ignored", "--nocapture", "--test-threads=1"])
        .env(MODE, mode)
        .output()
        .expect("the child test runs");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{mode}: {stdout}\n{}", String::from_utf8_lossy(&out.stderr));
    let line = stdout
        .lines()
        .find_map(|l| l.split_once(&format!("MEASURE {mode} ")).map(|(_, v)| v))
        .unwrap_or_else(|| panic!("{mode}: no MEASURE line in\n{stdout}"));
    let v: Vec<f64> = line.split_whitespace().map(|x| x.parse().expect("a number")).collect();
    Run { before: v[0], peak: v[1], after: v[2], calls: v[3] as usize, secs: v[4] }
}

/// Один путь: открыть combase как пользователь (бросить файл), дождаться
/// discovery, взять те же функции, 100 декомпиляций выбранным путём.
async fn child(mode: &str) {
    let h = GuiHarness::start();
    let url = tokio::task::block_in_place(|| h.url()).expect("the host listens");
    let client = connect(&url, h.token().as_deref()).await;
    h.open(Path::new(SAMPLE));
    let tab =
        tokio::task::block_in_place(|| h.wait_tab(Path::new(SAMPLE), HANG)).expect("discovery");
    let images = call(&client, "images", json!({})).await;
    let image = images.structured_content.unwrap()["images"][0]["image"]
        .as_str()
        .expect("the tab as imgN")
        .to_owned();
    let listed = call(&client, "functions", json!({ "image": image, "limit": 10_000 })).await;
    let addrs: Vec<u64> = listed.structured_content.unwrap()["items"]
        .as_array()
        .expect("functions")
        .iter()
        .filter_map(|f| f["addr"].as_u64())
        .collect();
    let step = (addrs.len() / CALLS).max(1);
    let before = private_mb();
    let mut peak = before;
    let t = Instant::now();
    let mut done = 0;
    for &addr in addrs.iter().step_by(step).take(CALLS) {
        match mode {
            "agent" => {
                let got = call(&client, "decompile", json!({ "image": image, "addr": addr })).await;
                if got.is_error == Some(true) {
                    println!("{addr:#x}: {}", text(&got));
                }
            }
            _ => tokio::task::block_in_place(|| {
                assert!(h.click_function(tab.image_id, addr), "{addr:#x}: no row");
                if h.wait_full_snapshot(tab.image_id, addr, HANG) != Some(true) {
                    println!("{addr:#x}: snapshot failed");
                }
            }),
        }
        done += 1;
        peak = peak.max(private_mb());
    }
    let secs = t.elapsed().as_secs_f64();
    let after = private_mb();
    println!("MEASURE {mode} {before:.1} {peak:.1} {after:.1} {done} {secs:.2}");
    drop(client);
    assert!(tokio::task::block_in_place(|| h.shutdown()));
}
