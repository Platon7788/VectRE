//! Замер, не ворота (`cargo xtask measure concurrency_speedup`): восемь
//! `ssa` kernel32 параллельно против тех же восьми подряд — по стене.
//!
//! До RV-F3 это были ворота `concurrency_test::eight_readers_share_one_cache`
//! с порогом «параллельно ≤ 0,75× подряд» в обычном наборе — граница по
//! часам, которая под нагрузкой хоста падала не по коду. Само свойство
//! (восемь читателей делят один кэш, ни один запрос не исполняется дважды)
//! теперь проверяется там механизмом — журналом исполнений слота; здесь
//! только печатается, сколько даёт параллельность.

mod common;

use std::sync::Arc;
use std::time::Instant;

use common::{Live, call, entry, open, start, text};
use rmcp::model::CallToolResult;
use serde_json::json;

const KERNEL32: &str = r"C:\Windows\System32\kernel32.dll";

/// Две восьмёрки: восемь после входа (миллисекунды — мерится HTTP) и восемь
/// самых больших по `.pdata` (лифт и SSA).
async fn two_eights(live: &Live, image: &str) -> (Vec<u64>, Vec<u64>) {
    let r = call(live, "functions", json!({ "image": image, "limit": vect_mcp::tools::MAX_LIMIT }))
        .await;
    let all: Vec<(u64, u64)> = r.structured_content.unwrap()["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| (i["addr"].as_u64().unwrap(), i["size"].as_u64().unwrap_or(0)))
        .collect();
    let e = entry(live, image).await;
    let at = all.iter().position(|&(a, _)| a == e).expect("the entry is a function");
    let after_entry = all[at + 1..at + 9].iter().map(|&(a, _)| a).collect();
    let mut by_size = all.clone();
    by_size.sort_by_key(|&(a, size)| (std::cmp::Reverse(size), a));
    let largest = by_size[..8].iter().map(|&(a, _)| a).collect();
    (after_entry, largest)
}

async fn ssa(live: &Live, image: &str, addr: u64) -> CallToolResult {
    call(live, "ssa", json!({ "image": image, "addr": addr })).await
}

/// Последовательный и параллельный прогон — на двух серверах с холодным
/// SSA: на одном второму прогону достался бы готовый кэш.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "замер времени, не ворота: `cargo xtask measure concurrency_speedup`"]
async fn eight_ssa_in_parallel_against_in_a_row() {
    if !std::path::Path::new(KERNEL32).exists() {
        vect_image::test_input::missing(format_args!("{KERNEL32}: not present on this host"));
        return;
    }
    let seq = start().await;
    let image = open(&seq, KERNEL32).await;
    let (after_entry, largest) = two_eights(&seq, &image).await;
    let mut sequential = Vec::new();
    let mut t_seq = Vec::new();
    for eight in [&after_entry, &largest] {
        let started = Instant::now();
        let mut answers = Vec::new();
        for &a in eight {
            answers.push(ssa(&seq, &image, a).await);
        }
        t_seq.push(started.elapsed());
        sequential.push(answers);
    }
    drop(seq);

    let par = Arc::new(start().await);
    let image = open(&par, KERNEL32).await;
    let mut t_par = Vec::new();
    for (i, eight) in [&after_entry, &largest].into_iter().enumerate() {
        let started = Instant::now();
        let handles: Vec<_> = eight
            .iter()
            .map(|&a| {
                let live = par.clone();
                let image = image.clone();
                tokio::spawn(async move { ssa(&live, &image, a).await })
            })
            .collect();
        let mut answers = Vec::new();
        for h in handles {
            answers.push(h.await.unwrap());
        }
        t_par.push(started.elapsed());
        for ((a, s), p) in eight.iter().zip(&sequential[i]).zip(&answers) {
            assert_eq!(text(s), text(p), "{a:#x}: parallel answer differs");
        }
    }
    for (i, what) in ["after the entry", "largest"].into_iter().enumerate() {
        eprintln!(
            "eight ssa on kernel32 ({what}): sequential {:?}, parallel {:?} ({:.2}×)",
            t_seq[i],
            t_par[i],
            t_par[i].as_secs_f64() / t_seq[i].as_secs_f64()
        );
    }
}
