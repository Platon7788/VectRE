//! MG-1 (спек MG §5.5, §16.2 `barrier_test`): лёгкое чтение пула, отменённое
//! записью seed'ов своего образа, повторяется один раз и отвечает как
//! обычно — без «query cancelled»; отмена по другой причине (закрытие
//! вкладки, локальная отмена) не повторяется. Запись ставится ровно посреди
//! чтения крючком `read_hook` (клон уже выдан заданию), без гонки по часам.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use vect_db::queries::{Function, cfg as cfg_of};

use super::*;
use crate::listing_doc::ListingDoc;

/// Предел ожидания — только против зависания.
const HANG: Duration = Duration::from_secs(600);

fn corpus() -> Option<PathBuf> {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build/calls-x64-Od.exe");
    if path.is_file() {
        Some(path)
    } else {
        vect_image::test_input::missing(format_args!("{}: not present", path.display()));
        None
    }
}

fn reply_for(worker: &Worker, id: u64) -> Msg {
    let deadline = Instant::now() + HANG;
    loop {
        match worker.recv_tagged_within(deadline.saturating_duration_since(Instant::now())) {
            Some((_, msg @ (Msg::ListingChunk { .. } | Msg::ListingChunkFailed { .. })))
                if msg_is_for(&msg, id) =>
            {
                return msg;
            }
            Some((_, Msg::Failed { image_id, err, .. })) if image_id == id => panic!("{err}"),
            Some(_) => {}
            None => panic!("no reply for image {id}"),
        }
    }
}

fn msg_is_for(msg: &Msg, id: u64) -> bool {
    matches!(msg, Msg::ListingChunk { image_id, .. } | Msg::ListingChunkFailed { image_id, .. } if *image_id == id)
}

/// Открыть образ пулом (`LoadFunctions`) — слот в карте, discovery кончилась.
/// Ответ: VA начала блока внутри функции (seed) и ключ первого чанка кода.
fn open(worker: &Worker, id: u64, path: PathBuf) -> (u64, u64) {
    worker.send(Job::LoadFunctions {
        image_id: id,
        path,
        pdb: None,
        overlay: BTreeMap::new(),
        project: None,
        sha: None,
        identity: None,
    });
    let deadline = Instant::now() + HANG;
    loop {
        match worker.recv_tagged_within(deadline.saturating_duration_since(Instant::now())) {
            Some((_, Msg::Functions { image_id, .. })) if image_id == id => break,
            Some((_, Msg::Failed { image_id, err, .. })) if image_id == id => panic!("{err}"),
            Some(_) => {}
            None => panic!("image {id} never opened"),
        }
    }
    worker
        .with_slot(id, |db, img| {
            let found = functions_of(db, img).clone();
            let seed = found
                .iter()
                .flat_map(|&f| {
                    let graph = cfg_of(db, img, Function::new(db, f));
                    graph.blocks().map(|(_, b)| b.start).filter(|&s| s != f).collect::<Vec<_>>()
                })
                .find(|s| found.binary_search(s).is_err())
                .expect("an inner block");
            let text = doc_sections(img.parsed(db)).into_iter().find(|s| s.executable);
            (seed, ListingDoc::chunk_key(text.expect("code section").start))
        })
        .expect("slot")
}

fn chunk(id: u64, key: u64) -> Job {
    Job::ListingChunk {
        image_id: id,
        key,
        names: Arc::new(BTreeMap::new()),
        display: vect_db::NameDisplay::default(),
        look: Default::default(),
        comments: Arc::new(BTreeMap::new()),
        generation: 7,
    }
}

/// Ждать, пока запись не поднимет флаг ревизии этого клона (сеттер salsa
/// уже ждёт его) — первый же запрос на клоне раскрутится отменой.
fn until_write_pending(slot: &Opened) {
    let deadline = Instant::now() + HANG;
    while !vect_db::write_pending(&slot.db) {
        assert!(Instant::now() < deadline, "the write never reached this clone");
        std::thread::sleep(Duration::from_millis(1));
    }
}

#[test]
fn a_light_job_cancelled_by_a_write_is_retried_once() {
    let Some(path) = corpus() else { return };
    let worker = Worker::spawn(|| {});
    let id = 0xB1_0001;
    let (seed, key) = open(&worker, id, path);
    let attempts = Arc::new(AtomicUsize::new(0));
    let writer = Arc::new(std::sync::Mutex::new(None));
    {
        let (attempts, writer, slots) =
            (Arc::clone(&attempts), Arc::clone(&writer), Arc::clone(&worker.opened));
        read_hook::set(id, move |slot| {
            if attempts.fetch_add(1, Ordering::SeqCst) == 0 {
                // Первая попытка держит клон: запись seed'а с другого потока,
                // ждать, пока она не отменит этот клон.
                let slots = Arc::clone(&slots);
                let handle = std::thread::spawn(move || {
                    slots.write(id, 0, |s| {
                        vect_db::set_user_seeds(&mut s.db, s.img, Arc::from(vec![seed]));
                    })
                });
                until_write_pending(slot);
                *writer.lock().expect("writer") = Some(handle);
            }
        });
    }
    worker.send(chunk(id, key));
    let msg = reply_for(&worker, id);
    read_hook::clear(id);
    let written = writer.lock().expect("writer").take().expect("the hook ran").join();
    assert!(written.expect("writer thread").is_some(), "the write went through");
    match msg {
        Msg::ListingChunk { lines, generation, .. } => {
            assert!(!lines.is_empty());
            assert_eq!(generation, 7);
        }
        Msg::ListingChunkFailed { err, .. } => panic!("the chunk failed: {err}"),
        _ => unreachable!(),
    }
    assert_eq!(attempts.load(Ordering::SeqCst), 2, "retried exactly once");
    assert_eq!(worker.opened.write_generation(id), 1);
    assert_eq!(
        worker.with_slot(id, |db, img| img.user_seeds(db).to_vec()).expect("slot"),
        [seed],
        "the retry read the new revision"
    );
}

/// Отмена не записью (локальная отмена salsa) — не повторяется: отказ, как
/// до MG-1.
#[test]
fn a_read_cancelled_not_by_a_write_is_not_retried() {
    let Some(path) = corpus() else { return };
    let worker = Worker::spawn(|| {});
    let id = 0xB1_0002;
    let (_, key) = open(&worker, id, path);
    let attempts = Arc::new(AtomicUsize::new(0));
    {
        let attempts = Arc::clone(&attempts);
        read_hook::set(id, move |_| {
            if attempts.fetch_add(1, Ordering::SeqCst) == 0 {
                vect_db::unwind_cancelled();
            }
        });
    }
    worker.send(chunk(id, key));
    let msg = reply_for(&worker, id);
    read_hook::clear(id);
    assert!(
        matches!(&msg, Msg::ListingChunkFailed { err, .. } if err == "query cancelled"),
        "a cancellation without a write is a refusal"
    );
    assert_eq!(attempts.load(Ordering::SeqCst), 1, "not retried");
}

/// Вкладку закрыли посреди чтения — не повторяется, даже если запись в это
/// время тоже шла: ответ закрытой эпохи никому не нужен.
#[test]
fn a_read_of_a_closed_tab_is_not_retried_even_after_a_write() {
    let Some(path) = corpus() else { return };
    let worker = Worker::spawn(|| {});
    let id = 0xB1_0003;
    let (seed, key) = open(&worker, id, path);
    let epoch = 77;
    let attempts = Arc::new(AtomicUsize::new(0));
    {
        let (attempts, slots, jobs) =
            (Arc::clone(&attempts), Arc::clone(&worker.opened), Arc::clone(&worker.jobs));
        read_hook::set(id, move |slot| {
            if attempts.fetch_add(1, Ordering::SeqCst) == 0 {
                jobs.cancel_epoch(epoch);
                let slots = Arc::clone(&slots);
                std::thread::spawn(move || {
                    slots.write(id, 0, |s| {
                        vect_db::set_user_seeds(&mut s.db, s.img, Arc::from(vec![seed]));
                    })
                });
                until_write_pending(slot);
            }
        });
    }
    worker.send_tagged(epoch, chunk(id, key));
    let msg = reply_for(&worker, id);
    read_hook::clear(id);
    assert!(
        matches!(&msg, Msg::ListingChunkFailed { err, .. } if err == "image closed while loading"),
        "a closed tab's read is refused"
    );
    assert_eq!(attempts.load(Ordering::SeqCst), 1, "not retried");
}

/// Флаг задания опрашивают discovery и двери rdex, но не снимок вида, чанк
/// листинга и факты образа: остановка пула доходит до них отменой salsa
/// снимка, который взяло задание (`opened::slot_for`). Крючок держит
/// чтение, идущее по запросам salsa и не смотрящее на флаг; `shutdown`
/// обязан дождаться пула в срок. До этого `shutdown` отсоединял такое
/// задание и отвечал `false` — `gui_tools_test` под нагрузкой падал на
/// `assert!(h.shutdown())`, когда снимок вкладки шёл дольше 750 мс.
#[test]
fn shutdown_stops_a_read_that_never_polls_the_job_flag() {
    let Some(path) = corpus() else { return };
    let mut worker = Worker::spawn(|| {});
    let id = 0xB1_0004;
    let (_, key) = open(&worker, id, path);
    let (started_tx, started_rx) = std::sync::mpsc::channel();
    let spins = Arc::new(AtomicUsize::new(0));
    {
        let spins = Arc::clone(&spins);
        read_hook::set(id, move |slot| {
            let _ = started_tx.send(());
            let deadline = Instant::now() + Duration::from_secs(60);
            while Instant::now() < deadline {
                let _ = functions_of(&slot.db, slot.img);
                spins.fetch_add(1, Ordering::Relaxed);
            }
        });
    }
    // Задание без эпохи: его тоже останавливает остановка пула.
    worker.send(chunk(id, key));
    started_rx.recv_timeout(HANG).expect("the chunk took its slot");
    let t = Instant::now();
    let joined = worker.shutdown(Duration::from_secs(5));
    let took = t.elapsed();
    read_hook::clear(id);
    assert!(spins.load(Ordering::Relaxed) > 0, "the read was running");
    assert!(joined, "the pool did not stop in POOL_EXIT_WAIT (took {took:?})");
}
