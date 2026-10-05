//! Замер LST-2 (`--ignored --nocapture`, release): сколько стоит сборка
//! чанков листинга на большом образе — имена кадра выкл. и вкл., холодная
//! (свежая база: discovery, затем первый проход — кадры функций считаются)
//! и тёплая (второй проход — из мемо).
//!
//! `VECTRE_CHUNK_COST=<образ>` (`VECTRE_CHUNK_COST_ADDR=<hex>` — начало,
//! по умолчанию начало первой секции кода; `VECTRE_CHUNK_COST_N` — чанков,
//! по умолчанию 64):
//! `cargo test -p vect-ui --release --lib chunk_cost -- --ignored --nocapture`.

use super::*;
use crate::listing_look::ListingLook;

fn pass(slot: &Opened, keys: &[u64], look: ListingLook) -> (Duration, Duration, usize) {
    let mut times = Vec::with_capacity(keys.len());
    let mut lines = 0;
    for &k in keys {
        let t = Instant::now();
        let (l, _) =
            build_chunk(slot, k, &Arc::default(), &BTreeMap::new(), Default::default(), look);
        times.push(t.elapsed());
        lines += l.len();
    }
    let total = times.iter().sum();
    let max = times.iter().copied().max().unwrap_or_default();
    (total, max, lines)
}

#[test]
#[ignore = "measurement: VECTRE_CHUNK_COST=<image> cargo test --release -- --ignored chunk_cost"]
fn chunk_cost() {
    let Ok(path) = std::env::var("VECTRE_CHUNK_COST") else { return };
    let n: u64 =
        std::env::var("VECTRE_CHUNK_COST_N").ok().and_then(|s| s.parse().ok()).unwrap_or(64);
    for frame_names in [false, true] {
        let look = ListingLook { frame_names, ..ListingLook::default() };
        let t = Instant::now();
        let slot = open_slot(Path::new(&path), None, Arc::from(Vec::<u64>::new())).expect("open");
        let funcs = functions_of(&slot.db, slot.img).len();
        slot.functions_final.store(true, Ordering::Relaxed);
        slot.facts.mark_ready();
        let opened = t.elapsed();
        let sections = doc_sections(slot.img.parsed(&slot.db));
        let start = std::env::var("VECTRE_CHUNK_COST_ADDR")
            .ok()
            .and_then(|a| u64::from_str_radix(a.trim_start_matches("0x"), 16).ok())
            .unwrap_or_else(|| sections.iter().find(|s| s.executable).expect("code").start);
        let first = ListingDoc::chunk_key(start);
        let keys: Vec<u64> = (0..n).map(|k| first + k * crate::listing_doc::CHUNK).collect();
        let (cold, cold_max, lines) = pass(&slot, &keys, look);
        let (warm, warm_max, _) = pass(&slot, &keys, look);
        eprintln!(
            "frame_names={frame_names}: open+discovery {opened:?} ({funcs} functions); {n} chunks, \
             {lines} lines: cold {cold:?} (max {cold_max:?}), warm {warm:?} (max {warm_max:?})"
        );
    }
}
