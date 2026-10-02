//! R8: долгие двери rdex в запросах (`function_map`, `module_layout`,
//! `pointer_relocations`) и в открытии образа останавливаются отменой
//! задания и ожидающей записью; отказ — отмена salsa без memo.
//!
//! Детерминированные тесты — на корпусе. Замер задержки на большом образе
//! (`mshtml.dll`) — `#[ignore]`, в release:
//! `cargo test --release -p vect-db --test rdex_cancel_test -- --ignored --nocapture`.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use vect_db::queries::with_discovery_cancel;
use vect_db::{Db, catch_cancelled, dump_heaps, function_map, layout_near, pointer_relocations};

fn corpus(name: &str) -> Option<PathBuf> {
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build").join(name);
    if p.is_file() {
        Some(p)
    } else {
        vect_image::test_input::missing(format_args!("{}: not present", p.display()));
        None
    }
}

fn raised() -> Arc<AtomicBool> {
    Arc::new(AtomicBool::new(true))
}

/// Имена исполнившихся запросов с этим префиксом.
fn executed(db: &vect_db::Database, name: &str) -> usize {
    db.take_executed().iter().filter(|q| q.starts_with(name)).count()
}

#[test]
fn a_cancelled_rdex_query_leaves_no_memo_and_the_next_call_is_complete() {
    let Some(path) = corpus("lua-x64-O2.exe") else { return };
    let (db, img) = vect_db::open_path(&path).unwrap();
    let (fresh, fresh_img) = vect_db::open_path(&path).unwrap();
    let base = img.parsed(&db).base();

    // Поднятый флаг задания — оба запроса к картам rdex отменены, не пусты.
    assert_eq!(
        catch_cancelled(|| with_discovery_cancel(raised(), || function_map(&db, img).is_some())),
        None
    );
    assert_eq!(
        catch_cancelled(|| with_discovery_cancel(raised(), || {
            layout_near(&db, img, base).map(|l| l.all().len())
        })),
        None
    );
    // Релокации PE — один разбор директории без долгой двери: пробу никто не
    // спрашивает, ответ полный (у дампа — модуль за модулем, с пробой:
    // `vect-image/tests/cancel_test.rs`).
    let relocs = catch_cancelled(|| {
        with_discovery_cancel(raised(), || pointer_relocations(&db, img).sites.len())
    });
    assert_eq!(relocs, Some(pointer_relocations(&fresh, fresh_img).sites.len()));
    db.take_executed();

    // Без флага — исполняются заново (memo отказа нет) и дают то же, что
    // свежая база.
    let map = function_map(&db, img).clone().expect("a PE has a map");
    assert_eq!(executed(&db, "function_map"), 1, "rebuilt, not served from a memo");
    assert_eq!(Some(&map), function_map(&fresh, fresh_img).as_ref());
    let layout = layout_near(&db, img, base).map(|l| l.all().to_vec());
    assert_eq!(layout, layout_near(&fresh, fresh_img, base).map(|l| l.all().to_vec()));
    assert!(layout.is_some(), "the image is its own module");

    // Опущенный флаг ничего не отменяет.
    let calm = Arc::new(AtomicBool::new(false));
    let (db3, img3) = vect_db::open_path(&path).unwrap();
    let n = catch_cancelled(|| {
        with_discovery_cancel(calm, || {
            function_map(&db3, img3).as_ref().map(|m| m.functions().len())
        })
    });
    assert_eq!(n, Some(Some(map.functions().len())));
}

/// Открытие с пробой флага задания (`job_cancel`): поднятый флаг — отказ
/// `is_cancelled`, опущенный или без флага — та же база.
#[test]
fn an_open_under_a_raised_job_flag_is_refused_as_cancelled() {
    let Some(path) = corpus("lua-x64-O2.exe") else { return };
    let err = with_discovery_cancel(raised(), || {
        vect_db::open_path_with(&path, None, &vect_db::job_cancel()).err()
    })
    .expect("refused");
    assert!(err.is_cancelled(), "{err}");
    assert!(!vect_db::job_cancel().is_cancelled(), "no flag outside the job");
    let (db, img) = vect_db::open_path_with(&path, None, &vect_db::job_cancel()).unwrap();
    assert!(img.parsed(&db).seed_entries().len() > 10);
}

/// Ожидающая запись: другой клон зовёт сеттер и ждёт, пока снимок
/// отпустит базу, — проба снимка отвечает «стоп», хотя salsa флаг
/// ревизии держит у себя (событие `DidSetCancellationFlag`).
#[test]
fn a_pending_write_raises_the_probe_of_a_live_snapshot() {
    let Some(path) = corpus("calls-x64-Od.exe") else { return };
    let (mut db, img) = vect_db::open_path(&path).unwrap();
    let snapshot = db.clone();
    let probe = snapshot.rdex_cancel();
    assert!(!probe.is_cancelled(), "no write yet");
    let seed = img.parsed(&db).base() + 0x1000;
    let writer = std::thread::spawn(move || {
        vect_db::set_user_seeds(&mut db, img, Arc::from(vec![seed]));
        db
    });
    let deadline = Instant::now() + Duration::from_secs(10);
    while !probe.is_cancelled() {
        assert!(Instant::now() < deadline, "the probe never saw the pending write");
        std::thread::sleep(Duration::from_millis(1));
    }
    drop(snapshot);
    let db = writer.join().expect("the write completes once the snapshot is gone");
    // Новая проба после записи — снова молчит.
    assert!(!db.rdex_cancel().is_cancelled());
}

fn mshtml() -> Option<PathBuf> {
    let p = PathBuf::from(r"C:\Windows\System32\mshtml.dll");
    if p.is_file() {
        Some(p)
    } else {
        vect_image::test_input::missing(format_args!("{} is not present", p.display()));
        None
    }
}

/// Задержка отмены на большом образе: запрос стартует на своём потоке,
/// флаг поднимается через `after` после старта, меряется время от флага до
/// возврата.
fn cancel_latency(
    run: impl FnOnce() + Send + 'static,
    after: Duration,
) -> (Duration, Option<Duration>) {
    let flag = Arc::new(AtomicBool::new(false));
    let (started_tx, started_rx) = std::sync::mpsc::channel();
    let job = {
        let flag = flag.clone();
        std::thread::spawn(move || {
            let started = Instant::now();
            let out = catch_cancelled(|| {
                with_discovery_cancel(flag, || {
                    let _ = started_tx.send(());
                    run()
                })
            });
            (out.is_some(), started.elapsed())
        })
    };
    started_rx.recv().expect("started");
    std::thread::sleep(after);
    let raised_at = Instant::now();
    flag.store(true, Ordering::Relaxed);
    let (finished, _) = job.join().expect("no panic");
    let latency = raised_at.elapsed();
    (latency, finished.then_some(latency))
}

/// Замер (release): полная сборка против отмены через треть её — для
/// `function_map`, `module_layout` и открытия образа на `mshtml.dll`.
/// До R8 закрытие вкладки ждало всю сборку; после — < 100 мс по контракту
/// rdex (собственного времени потока), здесь граница стены — 400 мс.
#[test]
#[ignore = "latency measurement on System32 mshtml.dll; run in release"]
fn closing_a_job_mid_rdex_build_returns_within_the_bound_on_mshtml() {
    let Some(path) = mshtml() else { return };
    let t = Instant::now();
    let (db, img) = vect_db::open_path(&path).unwrap();
    let open_full = t.elapsed();
    let base = img.parsed(&db).base();
    let t = Instant::now();
    let _ = function_map(&db, img);
    let map_full = t.elapsed();
    let t = Instant::now();
    let _ = layout_near(&db, img, base);
    let layout_full = t.elapsed();

    let mut report = Vec::new();
    let bound = Duration::from_millis(400);
    for (what, full) in
        [("open", open_full), ("function_map", map_full), ("module_layout", layout_full)]
    {
        let path = path.clone();
        // База — заранее, вне замера: флаг встаёт посреди самой сборки.
        let (db, img) = vect_db::open_path(&path).unwrap();
        let (latency, finished) = cancel_latency(
            move || match what {
                "open" => {
                    if let Err(e) = vect_db::open_path_with(&path, None, &vect_db::job_cancel())
                        && e.is_cancelled()
                    {
                        vect_db::unwind_cancelled();
                    }
                }
                "function_map" => {
                    let _ = function_map(&db, img);
                }
                _ => {
                    let _ = layout_near(&db, img, img.parsed(&db).base());
                }
            },
            full / 3,
        );
        report.push(format!(
            "{what}: full {:.1} ms, cancel returned in {:.1} ms{}",
            full.as_secs_f64() * 1e3,
            latency.as_secs_f64() * 1e3,
            if finished.is_some() { " (finished before the flag)" } else { "" }
        ));
        assert!(latency < bound, "{what}: {latency:?} after the flag (full build {full:?})");
    }
    eprintln!("{}", report.join("\n"));
}

#[path = "../../vect-image/tests/common/minidump.rs"]
mod minidump;

/// F17 (rdex K1): обход куч дампа — запрос с пробой базы. Поднятый флаг
/// задания — отмена без memo; без флага — обход (отказы rdex внутри
/// ответа, не пусто), один раз на образ; у PE — «не дамп» без обхода.
#[test]
fn a_cancelled_heap_walk_leaves_no_memo_and_the_next_call_walks_once() {
    let base = 0x7FF6_0000_0000u64;
    let page = vec![0u8; 0x1000];
    let file = minidump::DumpFile::write(&minidump::minidump_with_modules(
        &[(base, &page)],
        &[(base, 0x1000, r"C:\app.exe")],
    ));
    let (db, img) = vect_db::open_path(&file.0).unwrap();
    let cancelled =
        catch_cancelled(|| with_discovery_cancel(raised(), || dump_heaps(&db, img).clone()));
    assert_eq!(cancelled, None);
    db.take_executed();

    let walked = dump_heaps(&db, img).clone();
    assert_eq!(executed(&db, "dump_heaps"), 1, "walked anew, not served from a memo");
    let heaps = walked.heaps().expect("a dump is walked");
    assert!(heaps.heaps.is_empty() && !heaps.refusals.is_empty(), "{heaps:?}");
    assert_eq!(dump_heaps(&db, img), &walked);
    assert_eq!(executed(&db, "dump_heaps"), 0, "one walk per image");

    let Some(path) = corpus("lua-x64-O2.exe") else { return };
    let (db, img) = vect_db::open_path(&path).unwrap();
    assert_eq!(dump_heaps(&db, img), &vect_image::HeapWalk::NotADump);
}
