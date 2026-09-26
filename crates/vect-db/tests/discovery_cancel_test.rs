//! UI-C-14: отмена обнаружения функций — отмена запроса salsa, без memo.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use vect_db::queries::{functions, noreturn_functions, with_discovery_cancel};
use vect_db::{catch_cancelled, data_refs};

fn corpus(name: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build").join(name);
    std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

#[test]
fn a_cancelled_discovery_leaves_no_memo_and_the_next_call_is_complete() {
    let file = corpus("lua-x64-O2.exe");
    let (db, img) = vect_db::open(&file).unwrap();

    let flag = Arc::new(AtomicBool::new(true));
    let cancelled =
        catch_cancelled(|| with_discovery_cancel(flag.clone(), || functions(&db, img).len()));
    assert_eq!(cancelled, None, "a raised flag cancels the query");

    // Флаг снят с потока; memo не записан — список полный, как у свежей базы.
    let after = functions(&db, img).clone();
    let (fresh_db, fresh_img) = vect_db::open(&file).unwrap();
    assert_eq!(after, *functions(&fresh_db, fresh_img));
    assert!(after.len() > 700, "{}", after.len());

    // Опущенный флаг ничего не отменяет.
    let flag = Arc::new(AtomicBool::new(false));
    let (db3, img3) = vect_db::open(&file).unwrap();
    let n = catch_cancelled(|| with_discovery_cancel(flag, || functions(&db3, img3).len()));
    assert_eq!(n, Some(after.len()));
}

/// RV-C 7: неподвижная точка `noreturn` по образу слушает флаг задания.
/// Отменённая — раскрутка с `salsa::Cancelled`, не пустой ответ («все
/// возвращаются» запомнился бы как окончательный): memo нет, следующий
/// вызов исполняет запрос заново и отвечает как свежая база.
#[test]
fn a_cancelled_noreturn_fixpoint_leaves_no_memo_and_recomputes_in_full() {
    let file = corpus("lua-x64-O2.exe");
    let (db, img) = vect_db::open(&file).unwrap();
    let _ = functions(&db, img).len();
    let _ = db.take_executed();

    let flag = Arc::new(AtomicBool::new(true));
    let cancelled =
        catch_cancelled(|| with_discovery_cancel(flag, || noreturn_functions(&db, img).len()));
    assert_eq!(cancelled, None, "a raised job flag cancels the fixpoint");

    let _ = db.take_executed();
    let after = noreturn_functions(&db, img).clone();
    assert!(
        db.take_executed().iter().any(|q| q.starts_with("noreturn_functions(")),
        "the cancelled fixpoint left a memo"
    );
    let (fresh_db, fresh_img) = vect_db::open(&file).unwrap();
    assert_eq!(after, *noreturn_functions(&fresh_db, fresh_img));
    assert!(!after.is_empty(), "lua has noreturn functions (luaD_throw, …)");
}

/// RV-C 7: `cfg` функции опрашивает флаг задания на входе — образный цикл
/// (`data_refs` по CFG всех функций) останавливается, memo цикла нет.
#[test]
fn a_raised_job_flag_stops_an_image_wide_cfg_loop() {
    let file = corpus("lua-x64-O2.exe");
    let (db, img) = vect_db::open(&file).unwrap();
    let _ = functions(&db, img).len();
    let flag = Arc::new(AtomicBool::new(true));
    let cancelled =
        catch_cancelled(|| with_discovery_cancel(flag, || data_refs(&db, img).all().len()));
    assert_eq!(cancelled, None);
    let (fresh_db, fresh_img) = vect_db::open(&file).unwrap();
    assert_eq!(data_refs(&db, img).all().len(), data_refs(&fresh_db, fresh_img).all().len());
}

/// Замер (RV-C 7): задержка отмены посреди `noreturn_functions` на
/// большом образе (`VECTRE_NORETURN_IMAGE`, по умолчанию combase):
/// полный счёт, затем флаг поднимается на четверти этого времени.
#[test]
#[ignore = "measurement: cargo test -p vect-db --release --test discovery_cancel_test -- --ignored --nocapture"]
fn noreturn_cancel_latency() {
    use std::time::{Duration, Instant};
    let path = std::env::var_os("VECTRE_NORETURN_IMAGE")
        .map_or_else(|| PathBuf::from(r"C:\Windows\System32\combase.dll"), PathBuf::from);
    if !path.is_file() {
        vect_image::test_input::missing(format_args!("{}: not present", path.display()));
        return;
    }
    let (db, img) = vect_db::open_path(&path).unwrap();
    let n = functions(&db, img).len();
    let t = Instant::now();
    let full = noreturn_functions(&db, img).len();
    let whole = t.elapsed();
    eprintln!("{}: {n} functions, noreturn {full}, full fixpoint {whole:?}", path.display());

    let (db, img) = vect_db::open_path(&path).unwrap();
    let _ = functions(&db, img).len();
    let flag = Arc::new(AtomicBool::new(false));
    let (tx, rx) = std::sync::mpsc::channel();
    let worker = {
        let flag = Arc::clone(&flag);
        let db = db.clone();
        std::thread::spawn(move || {
            let out = catch_cancelled(|| {
                with_discovery_cancel(flag, || noreturn_functions(&db, img).len())
            });
            let _ = tx.send(Instant::now());
            out
        })
    };
    let raise_after = whole / 4;
    if rx.recv_timeout(raise_after).is_ok() {
        eprintln!("finished before the flag was raised ({raise_after:?})");
        return;
    }
    let raised = Instant::now();
    flag.store(true, std::sync::atomic::Ordering::Relaxed);
    let done = rx.recv_timeout(Duration::from_secs(600)).expect("the fixpoint returned");
    let out = worker.join().expect("worker");
    eprintln!("cancel latency {:?}, answer {out:?}", done.saturating_duration_since(raised));
}
