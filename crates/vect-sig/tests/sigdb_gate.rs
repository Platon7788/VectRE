//! Ворота SIG-0 — база сигнатур на всём корпусе `vectre-sigpack/2`.
//!
//! - **Импорт целиком:** все пакеты PE x86/x64 корпуса
//!   (корпус сигнатур владельца, ключ `VECTRE_SIGCORPUS`,
//!   `vect_image::test_input::local_input`) входят в базу, ни один не
//!   отвергнут; число записей — как в манифестах.
//! - **Без потерь:** каждая запись базы равна записи своего пакета (всё,
//!   кроме `demangled`), по порядку, с провенансом пакета.
//! - **Индексы ровно по записям:** `verify` — пары индексов имени и FID
//!   full/specific совпадают с записями без пропусков и лишних.
//! - **Повторный импорт** ничего не пишет и поколения не меняет.
//! - **Скорость:** открытие базы, поиск по имени и по FID full — замер с
//!   порогами (без mmap: индекс блоков в памяти, блок — чтением).

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use vect_sig::{Body, Hit, ImportOptions, Pack, Query, SigDb, default_target, pack_dirs};

fn corpus() -> Option<PathBuf> {
    let c = PathBuf::from(vect_image::test_input::local_input_or_missing(
        "VECTRE_SIGCORPUS",
        "signature corpus",
    )?);
    if c.join("packs").is_dir() {
        Some(c)
    } else {
        vect_image::test_input::missing(format_args!("signature corpus {}", c.display()));
        None
    }
}

fn scratch() -> PathBuf {
    let d = std::env::temp_dir().join(format!("sigdb-gate-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn percentile(v: &mut [Duration], p: f64) -> Duration {
    v.sort_unstable();
    v[((v.len() as f64 - 1.0) * p) as usize]
}

/// Записи базы против записей пакетов: сегмент за сегментом, пакет за
/// пакетом в порядке таблицы пакетов.
fn compare_with_packs(db: &SigDb, corpus: &Path) -> u64 {
    let mut n = 0u64;
    for seg in db.segments() {
        let mut block = 0;
        let mut pending = Vec::new().into_iter();
        for (ord, info) in seg.packs.iter().enumerate() {
            let dir = corpus.join("packs").join(info.family.name()).join(&info.id);
            let pack = Pack::open(&dir).unwrap();
            assert_eq!(&pack.info, info, "pack table entry of {}", info.id);
            for want in pack.records(ord as u32).unwrap() {
                let got = pending.next().unwrap_or_else(|| {
                    pending = seg.block(block).unwrap().into_iter();
                    block += 1;
                    pending.next().expect("a record per pack record")
                });
                assert_eq!(got, want, "{} in {}", want.name, info.id);
                n += 1;
            }
        }
        assert!(
            pending.next().is_none() && block == seg.blocks(),
            "{}: extra records",
            seg.entry.file
        );
    }
    n
}

#[test]
fn the_whole_corpus_imports_reads_back_as_packed_and_answers_fast() {
    let Some(corpus) = corpus() else { return };
    let db_dir = scratch();

    // Что корпус обещает по умолчанию.
    let (mut want_packs, mut want_records) = (0usize, 0u64);
    for d in pack_dirs(&corpus) {
        let p = Pack::open(&d).unwrap_or_else(|e| panic!("{e}"));
        if default_target(&p.info.binfmt, &p.info.arch) {
            want_packs += 1;
            want_records += p.info.records;
        }
    }
    assert!(want_packs > 0);

    let t = Instant::now();
    let rep = vect_sig::import(&db_dir, &corpus, &ImportOptions::default()).unwrap();
    let import_s = t.elapsed().as_secs_f64();
    assert!(rep.refused.is_empty(), "refused: {:#?}", rep.refused);
    assert_eq!((rep.imported, rep.records), (want_packs, want_records));
    let bytes: u64 = rep.segments.iter().map(|s| s.bytes).sum();
    println!(
        "sigdb_gate: import {} packs, {} records, {} segments, {} MiB in {import_s:.1} s",
        rep.imported,
        rep.records,
        rep.segments.len(),
        bytes >> 20
    );

    let t = Instant::now();
    let db = SigDb::open(&db_dir).unwrap();
    let open = t.elapsed();
    assert!(db.warnings().is_empty(), "{:?}", db.warnings());
    assert_eq!(db.records(), want_records);

    let t = Instant::now();
    assert_eq!(compare_with_packs(&db, &corpus), want_records);
    println!(
        "sigdb_gate: every record equals its pack record ({:.1} s)",
        t.elapsed().as_secs_f64()
    );

    let v = vect_sig::verify(&db_dir).unwrap();
    assert_eq!((v.records, v.unindexed), (want_records, 0), "{:?}", v.warnings);
    assert!(v.warnings.is_empty(), "{:?}", v.warnings);
    println!("sigdb_gate: indexes equal the records ({:.1} s)", v.elapsed.as_secs_f64());

    // Поиск: каждая 997-я запись — по имени, у FID и по full: кандидаты по
    // индексу (то, с чего начинает сопоставление) и чтение одной записи.
    let (mut by_name, mut by_full, mut fetch) = (Vec::new(), Vec::new(), Vec::new());
    let mut widest = 0usize;
    for (si, seg) in db.segments().iter().enumerate() {
        for ordinal in (0..seg.meta.records).step_by(997) {
            let hit = Hit { segment: si as u32, ordinal };
            let t = Instant::now();
            let rec = db.record(hit).unwrap();
            fetch.push(t.elapsed());
            let arch = Some(seg.meta.arch.as_str());
            let t = Instant::now();
            let hits = db.hits(arch, Query::Name(&rec.name));
            by_name.push(t.elapsed());
            assert!(hits.contains(&hit), "{} by name", rec.name);
            if let Body::GhidraFid { full_hash, .. } = rec.body {
                let t = Instant::now();
                let hits = db.hits(arch, Query::FidFull(full_hash));
                by_full.push(t.elapsed());
                widest = widest.max(hits.len());
                assert!(hits.contains(&hit), "{} by fid full", rec.name);
            }
        }
    }
    // `find` по имени (запись и отсев коллизий) — на каждой 50-й пробе.
    let mut find = Vec::new();
    for seg in db.segments() {
        for ordinal in (0..seg.meta.records).step_by(997 * 50) {
            let rec = seg.record(ordinal).unwrap();
            let t = Instant::now();
            let found = db.find(Some(&seg.meta.arch), Query::Name(&rec.name));
            find.push(t.elapsed());
            assert!(found.iter().all(|f| f.record.names().any(|n| n == rec.name)));
        }
    }
    assert!(db.read_failures().is_empty());
    let us = |d: Duration| d.as_secs_f64() * 1e6;
    let (n50, n99) = (percentile(&mut by_name, 0.5), percentile(&mut by_name, 0.99));
    let (f50, f99) = (percentile(&mut by_full, 0.5), percentile(&mut by_full, 0.99));
    let (r50, r99) = (percentile(&mut fetch, 0.5), percentile(&mut fetch, 0.99));
    let (d50, d99) = (percentile(&mut find, 0.5), percentile(&mut find, 0.99));
    println!(
        "sigdb_gate: open {:.1} ms; hits by name {} p50 {:.0} µs p99 {:.0} µs; hits by fid full {} p50 {:.0} µs p99 {:.0} µs (widest {widest}); record {:.0}/{:.0} µs; find by name {} p50 {:.0} µs p99 {:.0} µs",
        open.as_secs_f64() * 1e3,
        by_name.len(),
        us(n50),
        us(n99),
        by_full.len(),
        us(f50),
        us(f99),
        us(r50),
        us(r99),
        find.len(),
        us(d50),
        us(d99)
    );
    assert!(open < Duration::from_millis(50), "open {open:?}");
    assert!(n50 < Duration::from_micros(200), "hits by name p50 {n50:?}");
    assert!(f50 < Duration::from_micros(200), "hits by fid full p50 {f50:?}");
    assert!(r50 < Duration::from_micros(300), "one record p50 {r50:?}");

    // Повторный импорт — ничего нового.
    let again = vect_sig::import(&db_dir, &corpus, &ImportOptions::default()).unwrap();
    assert_eq!((again.imported, again.already, again.generation), (0, want_packs, rep.generation));
    drop(db);
    std::fs::remove_dir_all(&db_dir).unwrap();
}
