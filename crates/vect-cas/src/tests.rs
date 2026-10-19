use std::time::Duration;

use super::*;

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join("vect-cas-tests").join(format!(
        "{name}-{}-{:x}",
        std::process::id(),
        now_nanos()
    ));
    std::fs::create_dir_all(&dir).expect("a scratch dir");
    dir
}

const CFG: Tag = tag("cfg");
const DEC: Tag = tag("decomp");
const ID: [u8; 32] = [0xab; 32];
const EPOCH: [u8; 32] = [0x11; 32];

fn cache(root: &Path) -> Arc<Cache> {
    Cache::open(root, Limits { cap: Some(1 << 30), keep: &[(DEC, 4)] }).unwrap()
}

#[test]
fn a_value_put_and_flushed_is_a_hit_for_another_cache_on_the_same_root() {
    let root = scratch("hit");
    {
        let c = cache(&root);
        let e = c.epoch(&ID, &EPOCH).unwrap();
        assert_eq!(e.get(CFG, 1, 7), Lookup::Miss);
        e.put(CFG, 1, 7, b"seven", Duration::from_millis(3));
        assert!(e.contains(CFG, 1, 7));
        assert_eq!(e.flush().unwrap(), 1);
        assert_eq!(e.get(CFG, 1, 7), Lookup::Hit(b"seven".to_vec()));
    }
    // «Другой процесс»: свой `Cache`, тот же корень.
    let c = cache(&root);
    let e = c.epoch(&ID, &EPOCH).unwrap();
    assert_eq!(e.get(CFG, 1, 7), Lookup::Hit(b"seven".to_vec()));
    // Другая версия продукта и другая эпоха — промах.
    assert_eq!(e.get(CFG, 2, 7), Lookup::Miss);
    let other = c.epoch(&ID, &[0x22; 32]).unwrap();
    assert_eq!(other.get(CFG, 1, 7), Lookup::Miss);
    assert_eq!(c.stats().hits, 1);
}

#[test]
fn dropping_the_store_flushes_what_was_put() {
    let root = scratch("drop");
    {
        let c = cache(&root);
        c.epoch(&ID, &EPOCH).unwrap().put(CFG, 1, 1, b"one", Duration::ZERO);
    }
    let c = cache(&root);
    assert_eq!(c.epoch(&ID, &EPOCH).unwrap().get(CFG, 1, 1), Lookup::Hit(b"one".to_vec()));
}

#[test]
fn a_foreign_segment_written_later_is_picked_up_on_a_miss() {
    let root = scratch("reload");
    let a = cache(&root);
    let ea = a.epoch(&ID, &EPOCH).unwrap();
    assert_eq!(ea.get(CFG, 1, 5), Lookup::Miss);
    let b = cache(&root);
    let eb = b.epoch(&ID, &EPOCH).unwrap();
    eb.put(CFG, 1, 5, b"five", Duration::ZERO);
    eb.flush().unwrap();
    // Перечитывание каталога — не чаще раза в 2 с.
    std::thread::sleep(Duration::from_millis(2100));
    assert_eq!(ea.get(CFG, 1, 5), Lookup::Hit(b"five".to_vec()));
}

#[test]
fn many_flushes_compact_into_one_segment_with_every_value() {
    let root = scratch("compact");
    let c = cache(&root);
    let e = c.epoch(&ID, &EPOCH).unwrap();
    for k in 0..(COMPACT_OVER as u64 + 3) {
        e.put(CFG, 1, k, format!("value {k}").as_bytes(), Duration::from_millis(1));
        e.flush().unwrap();
    }
    assert!(e.segment_count(CFG, 1) <= 4, "{} segments", e.segment_count(CFG, 1));
    for k in 0..(COMPACT_OVER as u64 + 3) {
        assert_eq!(e.get(CFG, 1, k), Lookup::Hit(format!("value {k}").into_bytes()), "key {k}");
    }
    let c2 = cache(&root);
    let e2 = c2.epoch(&ID, &EPOCH).unwrap();
    assert_eq!(e2.get(CFG, 1, 0), Lookup::Hit(b"value 0".to_vec()));
}

#[test]
fn a_kept_product_keeps_only_its_most_recent_entries_after_compaction() {
    let root = scratch("keep");
    let c = cache(&root);
    let e = c.epoch(&ID, &EPOCH).unwrap();
    for k in 0..(COMPACT_OVER as u64 + 1) {
        e.put(DEC, 1, k, b"c text", Duration::ZERO);
        e.flush().unwrap();
    }
    let kept: Vec<u64> =
        (0..(COMPACT_OVER as u64 + 1)).filter(|&k| e.get(DEC, 1, k) != Lookup::Miss).collect();
    assert_eq!(kept.len(), 4, "{kept:?}");
    assert!(kept.contains(&(COMPACT_OVER as u64)), "the newest stays: {kept:?}");
}

#[test]
fn a_corrupted_segment_is_quarantined_and_answers_miss() {
    let root = scratch("corrupt");
    let dir = {
        let c = cache(&root);
        let e = c.epoch(&ID, &EPOCH).unwrap();
        e.put(CFG, 1, 9, &[9u8; 200], Duration::ZERO);
        e.flush().unwrap();
        e.dir().to_path_buf()
    };
    let seg = std::fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .find(|p| p.extension().is_some_and(|x| x == "vseg"))
        .unwrap();
    let mut bytes = std::fs::read(&seg).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 0xff;
    std::fs::write(&seg, &bytes).unwrap();
    let c = cache(&root);
    let e = c.epoch(&ID, &EPOCH).unwrap();
    assert_eq!(e.get(CFG, 1, 9), Lookup::Corrupt);
    assert_eq!(e.get(CFG, 1, 9), Lookup::Miss);
    assert!(dir.join("quarantine").read_dir().unwrap().next().is_some());
    assert!(c.stats().corrupt >= 1);
}

#[test]
fn quarantine_all_disables_the_epoch() {
    let root = scratch("disable");
    let c = cache(&root);
    let e = c.epoch(&ID, &EPOCH).unwrap();
    e.put(CFG, 1, 1, b"x", Duration::ZERO);
    e.flush().unwrap();
    e.quarantine_all("self-check mismatch");
    assert!(e.is_disabled());
    assert_eq!(e.get(CFG, 1, 1), Lookup::Miss);
    drop(e);
    let c2 = cache(&root);
    assert_eq!(c2.epoch(&ID, &EPOCH).unwrap().get(CFG, 1, 1), Lookup::Miss);
}

#[test]
fn eviction_removes_the_cheapest_closed_epochs_first() {
    let root = scratch("evict");
    let c = Cache::open(&root, Limits { cap: Some(300 << 10), keep: &[] }).unwrap();
    // Несжимаемые 200 КиБ (xorshift).
    let noise = |seed: u64| -> Vec<u8> {
        let mut x = seed | 1;
        (0..(200usize << 10))
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x as u8
            })
            .collect()
    };
    // Две закрытые эпохи: дешёвая и дорогая; третья — открыта.
    for (epoch, cost) in [([1u8; 32], 1u64), ([2u8; 32], 100_000)] {
        let e = c.epoch(&ID, &epoch).unwrap();
        e.put(CFG, 1, 1, &noise(u64::from(epoch[0])), Duration::from_millis(cost));
        e.flush().unwrap();
        // Метка «открыто» снимается при закрытии.
        drop(e);
    }
    let open = c.epoch(&ID, &[3u8; 32]).unwrap();
    open.put(CFG, 1, 1, &noise(3), Duration::ZERO);
    open.flush().unwrap();
    let r = c.evict_now();
    assert!(r.epochs >= 1, "{r:?}");
    let alive = |epoch: [u8; 32]| c.epoch(&ID, &epoch).unwrap().get(CFG, 1, 1) != Lookup::Miss;
    assert!(!alive([1u8; 32]), "the cheap epoch goes first");
    assert!(open.get(CFG, 1, 1) != Lookup::Miss, "an open epoch stays");
}

#[test]
fn a_repro_bundle_holds_both_values() {
    let root = scratch("repro");
    let c = cache(&root);
    let dir = c.write_repro("cfg", 0x401000, "image sha …", b"cached", b"fresh").unwrap();
    assert_eq!(std::fs::read(dir.join("cached.bin")).unwrap(), b"cached");
    assert_eq!(std::fs::read(dir.join("fresh.bin")).unwrap(), b"fresh");
}
