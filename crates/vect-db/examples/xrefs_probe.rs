//! Interleaved cold xrefs scans, with CFG warmed before the measured region.
//! Run: cargo run -p vect-db --example xrefs_probe -- <PE file>.
use std::time::Instant;
use vect_analysis::direct_call_targets;
use vect_db::queries::{Function, cfg, disassembler, functions};
use vect_db::{PageSource, call_sites, direct_calls, open};

fn main() {
    let path = std::env::args().nth(1).expect("PE file path");
    let bytes = std::fs::read(&path).expect("read PE");
    for both in [false, true] {
        let mut old = Vec::new();
        let mut shared = Vec::new();
        for round in 0..10 {
            for mode in if round % 2 == 0 { [false, true] } else { [true, false] } {
                let (db, img) = open(&bytes).expect("open PE");
                let addrs = functions(&db, img).clone();
                let dis = disassembler(img.parsed(&db).bits());
                for &addr in &addrs {
                    cfg(&db, img, Function::new(&db, addr));
                }
                let start = Instant::now();
                let mut edges = 0;
                for &addr in &addrs {
                    let f = Function::new(&db, addr);
                    if mode {
                        edges += direct_calls(&db, img, f).len();
                    } else {
                        let mut targets =
                            direct_call_targets(&PageSource::new(&db, img), &dis, cfg(&db, img, f));
                        targets.sort_unstable();
                        targets.dedup();
                        edges += targets.len();
                    }
                    if both {
                        std::hint::black_box(call_sites(&db, img, f));
                    }
                }
                let elapsed = start.elapsed().as_micros();
                std::hint::black_box(edges);
                if mode {
                    shared.push(elapsed);
                } else {
                    old.push(elapsed);
                }
            }
        }
        old.sort_unstable();
        shared.sort_unstable();
        println!(
            "workload={} samples=10 legacy_us={old:?} shared_us={shared:?} median_ratio={:.3}",
            if both { "targets_and_sites" } else { "targets_only" },
            shared[5] as f64 / old[5] as f64
        );
    }
}
