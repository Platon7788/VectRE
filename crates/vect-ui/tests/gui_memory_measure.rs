//! Замер MG-3 (спек MG §5.3, BD-11): агент через GUI-хост декомпилирует 100
//! функций combase — сколько частной памяти держит процесс GUI до, в пике и
//! после (L2 слота вытесняется после каждого задания пула, в том числе
//! задания агента). Порогов нет — таблица; гоняет
//! `cargo xtask measure gui_agent_memory` (release).

mod common;

use std::path::Path;
use std::time::Instant;

use common::{HANG, call, connect, text};
use serde_json::json;
use vect_ui::harness::GuiHarness;

const SAMPLE: &str = r"C:\Windows\System32\combase.dll";
const CALLS: usize = 100;

fn private_mb() -> f64 {
    use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, get_current_pid};
    let Ok(pid) = get_current_pid() else { return 0.0 };
    let mut s = System::new();
    s.refresh_processes_specifics(
        ProcessesToUpdate::Some(&[pid]),
        true,
        ProcessRefreshKind::nothing().with_memory(),
    );
    s.process(pid).map_or(0.0, |p| p.virtual_memory() as f64 / 1_048_576.0)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "measurement: cargo xtask measure gui_agent_memory"]
async fn agent_decompiles_through_the_gui_host_memory() {
    if !Path::new(SAMPLE).is_file() {
        vect_image::test_input::missing(format_args!("{SAMPLE}: not present"));
        return;
    }
    let h = GuiHarness::start();
    let url = tokio::task::block_in_place(|| h.url()).expect("the host listens");
    let client = connect(&url, h.token().as_deref()).await;
    let t0 = Instant::now();
    let opened = call(&client, "open", json!({ "path": SAMPLE })).await;
    let image = opened.structured_content.unwrap()["image"].as_str().unwrap().to_owned();
    tokio::task::block_in_place(|| h.wait_tab(Path::new(SAMPLE), HANG)).expect("discovery");
    let discovered = t0.elapsed();
    let before = private_mb();
    let listed = call(&client, "functions", json!({ "image": image, "limit": 10_000 })).await;
    let addrs: Vec<u64> = listed.structured_content.unwrap()["items"]
        .as_array()
        .expect("functions")
        .iter()
        .filter_map(|f| f["addr"].as_u64())
        .collect();
    let step = (addrs.len() / CALLS).max(1);
    let mut peak = before;
    let t1 = Instant::now();
    let mut done = 0;
    for &addr in addrs.iter().step_by(step).take(CALLS) {
        let got = call(&client, "decompile", json!({ "image": image, "addr": addr })).await;
        if got.is_error == Some(true) {
            println!("{addr:#x}: {}", text(&got));
        }
        done += 1;
        peak = peak.max(private_mb());
    }
    let clicks = t1.elapsed();
    let after = private_mb();
    println!(
        "MG-3 agent memory, {SAMPLE}: {} functions; GUI discovery {:.1} s\n\
         {done} decompile calls through the GUI host in {:.1} s\n\
         private MB: after discovery {before:.0}, peak {peak:.0} (+{:.0}), after {after:.0} \
         (+{:.0}, {:.1} KB/call kept)",
        addrs.len(),
        discovered.as_secs_f64(),
        clicks.as_secs_f64(),
        peak - before,
        after - before,
        (after - before) * 1024.0 / done.max(1) as f64,
    );
    drop(client);
    assert!(tokio::task::block_in_place(|| h.shutdown()));
}
