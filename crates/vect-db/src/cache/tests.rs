//! Кэш внутри запросов: ответы с кэшем равны ответам без него, вторая база
//! берёт всё из кэша, патч и семена меняют эпоху, порча — промах.

use std::path::{Path, PathBuf};

use super::*;
use crate::{ANALYSIS_STACK, open_path, patch, set_user_seeds};

fn sample() -> Option<PathBuf> {
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build/arrays-x64-O2.exe");
    vect_image::test_input::present(&p).then_some(p)
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join("vect-db-cache-tests").join(format!(
        "{name}-{}-{:x}",
        std::process::id(),
        vect_cas::now_nanos()
    ));
    std::fs::create_dir_all(&dir).expect("a scratch dir");
    dir
}

/// Анализ — на потоке со стеком пула (рекурсия `signature`).
fn on_stack<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    std::thread::Builder::new().stack_size(ANALYSIS_STACK).spawn(f).unwrap().join().unwrap()
}

const ID: [u8; 32] = [0x42; 32];

fn opened(path: &Path, root: Option<&Path>) -> (Database, ImageInput) {
    let (mut db, img) = open_path(path).unwrap();
    if let Some(root) = root {
        let cache = open_cache(root, Some(1 << 30)).unwrap();
        assert_eq!(enable_cache(&mut db, img, cache, ID), CacheState::On);
    }
    (db, img)
}

fn computed(db: &Database, name: &str) -> u64 {
    cache_status(db).products.iter().find(|p| p.name == name).unwrap().computed
}

#[test]
fn a_second_open_takes_every_product_from_the_cache_and_answers_the_same() {
    let Some(path) = sample() else { return };
    on_stack(move || {
        let root = scratch("second-open");
        let (bare_db, bare_img) = opened(&path, None);
        let bare = product_digests(&bare_db, bare_img, 8);
        let first = {
            let (db, img) = opened(&path, Some(&root));
            let d = product_digests(&db, img, 8);
            flush_cache(&db);
            d
        };
        assert_eq!(first, bare, "the first, writing run answers as without a cache");
        let (db, img) = opened(&path, Some(&root));
        let second = product_digests(&db, img, 8);
        assert_eq!(second, bare, "answers served from the cache are the same");
        let status = cache_status(&db);
        for p in &status.products {
            assert_eq!(p.computed, 0, "{} was computed on the second open: {status:?}", p.name);
            assert!(p.hits > 0, "{} never hit: {status:?}", p.name);
        }
    });
}

#[test]
fn a_patch_ends_the_epoch_and_new_seeds_start_another() {
    let Some(path) = sample() else { return };
    on_stack(move || {
        let root = scratch("epochs");
        {
            let (db, img) = opened(&path, Some(&root));
            let _ = product_digests(&db, img, 0);
            flush_cache(&db);
        }
        let (mut db, img) = opened(&path, Some(&root));
        let epoch = img.cache_epoch(&db).expect("an epoch");
        let found = crate::queries::functions(&db, img).clone();
        assert_eq!(computed(&db, "functions"), 0);
        // Семя — другая эпоха: список считается заново.
        let extra = found[found.len() / 2] + 1;
        set_user_seeds(&mut db, img, std::sync::Arc::from(vec![extra]));
        let other = img.cache_epoch(&db).expect("another epoch");
        assert_ne!(other, epoch);
        let _ = crate::queries::functions(&db, img);
        assert_eq!(computed(&db, "functions"), 1);
        // Патч — эпохи нет, ответ без кэша.
        let entry = found[0];
        patch(&mut db, entry, &[0xc3]).unwrap();
        assert_eq!(img.cache_epoch(&db), None);
        assert_eq!(cache_status(&db).state, CacheState::Patched);
        // Семена снова прежние — эпоха не возвращается (байты пропатчены).
        set_user_seeds(&mut db, img, std::sync::Arc::from(Vec::<u64>::new()));
        assert_eq!(img.cache_epoch(&db), None);
    });
}

#[test]
fn flipped_bytes_in_every_segment_are_misses_not_wrong_answers() {
    let Some(path) = sample() else { return };
    on_stack(move || {
        let root = scratch("flips");
        let (bare_db, bare_img) = opened(&path, None);
        let bare = product_digests(&bare_db, bare_img, 4);
        {
            let (db, img) = opened(&path, Some(&root));
            let _ = product_digests(&db, img, 4);
            flush_cache(&db);
        }
        // По байту в каждом сегменте каждые 97 байт.
        let mut segs = Vec::new();
        let mut stack = vec![root.clone()];
        while let Some(d) = stack.pop() {
            for e in std::fs::read_dir(&d).unwrap().flatten() {
                let p = e.path();
                if p.is_dir() {
                    stack.push(p);
                } else if p.extension().is_some_and(|x| x == "vseg") {
                    segs.push(p);
                }
            }
        }
        assert!(!segs.is_empty());
        for s in &segs {
            let mut bytes = std::fs::read(s).unwrap();
            for i in (0..bytes.len()).step_by(97) {
                bytes[i] ^= 0x5a;
            }
            std::fs::write(s, &bytes).unwrap();
        }
        let (db, img) = opened(&path, Some(&root));
        assert_eq!(product_digests(&db, img, 4), bare);
        assert!(cache_status(&db).stats.corrupt > 0);
    });
}

#[test]
fn forced_self_checks_agree_and_a_forged_value_is_caught() {
    let Some(path) = sample() else { return };
    on_stack(move || {
        let root = scratch("checks");
        {
            let (db, img) = opened(&path, Some(&root));
            let _ = product_digests(&db, img, 2);
            flush_cache(&db);
        }
        let (db, img) = opened(&path, Some(&root));
        force_checks(&db, true);
        let _ = product_digests(&db, img, 2);
        assert!(deferred_checks(&db) > 0);
        let r = run_deferred_checks(&db, img);
        assert!(r.checked > 0 && r.mismatches == 0, "{r:?}");
        assert_eq!(cache_status(&db).state, CacheState::On);

        // Подделка: верные суммы, неверное значение — ловит только
        // самопроверка.
        let entry = crate::queries::functions(&db, img)[0];
        let epoch = img.cache_epoch(&db).unwrap();
        let dir = db.cas.store(&epoch).unwrap().dir().to_path_buf();
        drop(db);
        for e in std::fs::read_dir(&dir).unwrap().flatten() {
            let p = e.path();
            if p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with("purge-")) {
                std::fs::remove_file(&p).unwrap();
            }
        }
        {
            let wrong =
                products::StackPurge::encode(&vect_analysis::StackEffect::Purge(0x7777)).unwrap();
            let c = vect_cas::Cache::open(&root, vect_cas::Limits::default()).unwrap();
            let e = c.epoch(&ID, &epoch).unwrap();
            assert_eq!(e.dir(), dir);
            let (tag, version) = (products::StackPurge::TAG, products::StackPurge::VERSION);
            e.put(tag, version, entry, &wrong, std::time::Duration::ZERO);
            e.flush().unwrap();
        }
        let (db, img) = opened(&path, Some(&root));
        force_checks(&db, true);
        let got = crate::queries::stack_purge(&db, img, crate::queries::Function::new(&db, entry));
        assert_ne!(got, Some(0x7777), "the self-check answers the recomputed value");
        assert!(matches!(cache_status(&db).state, CacheState::Mismatch(_)));
        assert!(root.join("repro").read_dir().unwrap().next().is_some());
    });
}

#[test]
fn a_patch_after_answers_served_from_the_cache_matches_a_fresh_patched_base() {
    let Some(path) = sample() else { return };
    on_stack(move || {
        let root = scratch("patch-after");
        {
            let (db, img) = opened(&path, Some(&root));
            let _ = product_digests(&db, img, 4);
            flush_cache(&db);
        }
        let (mut db, img) = opened(&path, Some(&root));
        let served = product_digests(&db, img, 4);
        assert!(cache_status(&db).products.iter().all(|p| p.computed == 0));
        let found = crate::queries::functions(&db, img).clone();
        // `ret` на входе средней функции — меняет её CFG, сигнатуру, C.
        let at = found[found.len() / 2];
        patch(&mut db, at, &[0xc3]).unwrap();
        let after = product_digests(&db, img, 4);
        let (mut bare, bare_img) = opened(&path, None);
        patch(&mut bare, at, &[0xc3]).unwrap();
        assert_eq!(after, product_digests(&bare, bare_img, 4));
        assert_ne!(after, served, "the patch changed some answer");
    });
}
