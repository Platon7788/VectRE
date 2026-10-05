//! MEM-1a: сколько стека берёт один уровень рекурсии `signature` по графу
//! вызовов — откуда `DEPTH_BAND` (`vect_db::call_budget`): глубина, которая
//! укладывается в стек потока анализа (64 МиБ) с запасом ×4.
//!
//! Не ворота — замер: `cargo test -p vect-db --release --test stack_probe --
//! --ignored --nocapture`. Цепочка вызовов `h2` длиной `N` (меньше полосы —
//! бюджет глубины не срабатывает) без прогрева: `signature` верхней функции
//! рекурсивно спрашивает всю цепочку. Каждая попытка — дочерний процесс
//! (переполнение стека — аварийное завершение, его не поймать); бинарный
//! поиск наименьшего стека, на котором попытка проходит.

#[path = "helpers/hostile_pe.rs"]
mod hostile_pe;

use std::process::Command;

use vect_db::queries::{Function, functions};
use vect_db::signature;

const CHAIN: u32 = 400;

/// Одна попытка — в дочернем процессе (`VECTRE_STACK_PROBE=<байт стека>`).
#[test]
#[ignore = "дочерний процесс stack_probe_runs"]
fn stack_probe_child() {
    let Ok(stack) = std::env::var("VECTRE_STACK_PROBE") else { return };
    let stack: usize = stack.parse().unwrap();
    let bits64 = std::env::var("VECTRE_STACK_PROBE_BITS").is_ok_and(|b| b == "64");
    let file = hostile_pe::h2_chain(bits64, CHAIN);
    let (db, img) = vect_db::open(&file).unwrap();
    let top = functions(&db, img).first().copied().unwrap();
    std::thread::Builder::new()
        .stack_size(stack)
        .spawn(move || {
            let _ = signature(&db, img, Function::new(&db, top));
        })
        .unwrap()
        .join()
        .unwrap();
}

fn attempt(stack: usize, bits: &str) -> bool {
    let exe = std::env::current_exe().unwrap();
    Command::new(exe)
        .args(["--ignored", "--exact", "stack_probe_child", "--nocapture"])
        .env("VECTRE_STACK_PROBE", stack.to_string())
        .env("VECTRE_STACK_PROBE_BITS", bits)
        .output()
        .is_ok_and(|o| o.status.success())
}

#[test]
#[ignore = "замер MEM-1a: стек на уровень рекурсии signature"]
fn stack_probe_runs() {
    for bits in ["32", "64"] {
        assert!(attempt(256 << 20, bits), "{bits}: even 256 MiB is not enough");
        let (mut lo, mut hi) = (64usize << 10, 256usize << 20);
        while hi - lo > 16 << 10 {
            let mid = (lo + hi) / 2;
            if attempt(mid, bits) {
                hi = mid;
            } else {
                lo = mid;
            }
        }
        eprintln!(
            "x{bits}: chain {CHAIN}: smallest stack {} KiB -> {} bytes per level; levels in 64 MiB: {}",
            hi >> 10,
            hi / CHAIN as usize,
            (64usize << 20) / (hi / CHAIN as usize)
        );
    }
}
