//! Снимок базы (спек §2, §7): `db.clone()` отвечает на запрос из другого
//! потока — тем же результатом и из того же кэша.
//!
//! Реальный образ — как в `pages_test`: тест пропускается, если файла нет на
//! хосте. `ImageInput` — `Copy` и `Send`; `Function<'db>` живёт заёмом базы,
//! поэтому в поток уезжает адрес входа, а ручка создаётся уже там.

use vect_db::queries::{Function, cfg, functions};
use vect_db::{Db as _, open};

const NOTEPAD: &str = r"C:\Windows\System32\notepad.exe";

#[test]
fn a_snapshot_answers_a_query_from_another_thread_with_the_same_result() {
    if !std::path::Path::new(NOTEPAD).exists() {
        vect_image::test_input::missing(format_args!("{NOTEPAD}: not present on this host"));
        return;
    }
    let (db, img) = open(&std::fs::read(NOTEPAD).unwrap()).unwrap();
    let entry = functions(&db, img)[0];
    let here = cfg(&db, img, Function::new(&db, entry)).len();
    assert!(here > 0);
    db.take_executed();

    let snap = db.clone();
    let there = std::thread::spawn(move || cfg(&snap, img, Function::new(&snap, entry)).len())
        .join()
        .unwrap();
    assert_eq!(there, here);

    // Снимок делит хранилище с оригиналом: запрос, уже сосчитанный здесь,
    // там не исполнялся заново — буфер `executed` общий, и он пуст.
    let executed = db.take_executed();
    assert!(executed.is_empty(), "{executed:?}");
}

#[test]
fn a_snapshot_computes_what_the_original_has_not_and_the_original_sees_it() {
    if !std::path::Path::new(NOTEPAD).exists() {
        vect_image::test_input::missing(format_args!("{NOTEPAD}: not present on this host"));
        return;
    }
    let (db, img) = open(&std::fs::read(NOTEPAD).unwrap()).unwrap();
    let entry = *functions(&db, img).last().unwrap();
    db.take_executed();

    let snap = db.clone();
    let there = std::thread::spawn(move || cfg(&snap, img, Function::new(&snap, entry)).len())
        .join()
        .unwrap();
    let names: Vec<String> =
        db.take_executed().into_iter().map(|e| e.split('(').next().unwrap().to_owned()).collect();
    assert!(names.contains(&"cfg".to_owned()), "{names:?}");

    // Оригинал берёт результат снимка из кэша — ничего не исполняется.
    let here = cfg(&db, img, Function::new(&db, entry)).len();
    assert_eq!(here, there);
    assert!(db.take_executed().is_empty());
}

/// Снимок, переживший `patch` в другом клоне: salsa отменяет его запрос, и
/// `catch_cancelled` отдаёт `None`; `patch` завершается, а не виснет в
/// ожидании снимка, и следующий запрос на новой ревизии отвечает.
///
/// RV-F2: без «50 мс на вход в запрос» — снимок ждёт сигнала
/// [`vect_db::write_pending`] (патч поднял флаг ревизии и ждёт снимки) и
/// только тогда спрашивает: отмена обязательна, а не один из двух исходов.
#[test]
fn a_patch_cancels_a_snapshot_mid_query_and_catch_cancelled_says_so() {
    if !std::path::Path::new(NOTEPAD).exists() {
        vect_image::test_input::missing(format_args!("{NOTEPAD}: not present on this host"));
        return;
    }
    let (mut db, img) = open(&std::fs::read(NOTEPAD).unwrap()).unwrap();
    let entry = functions(&db, img)[0];
    let byte = {
        let page = db.pages().page_at(entry).expect("entry lies in code");
        let off = usize::try_from(entry - page.start(&db)).unwrap();
        page.bytes(&db)[off]
    };

    let snap = db.clone();
    assert!(!vect_db::write_pending(&snap), "no write yet");
    let reader = std::thread::spawn(move || {
        while !vect_db::write_pending(&snap) {
            std::thread::yield_now();
        }
        vect_db::catch_cancelled(|| vect_db::ssa_census(&snap, img, 2).functions)
    });
    vect_db::patch(&mut db, entry, &[byte ^ 0x01]).unwrap();
    assert_eq!(reader.join().expect("cancellation is not a panic"), None, "not cancelled");
    // База жива и отвечает на новой ревизии; флаг опущен.
    assert!(!vect_db::write_pending(&db));
    assert!(!functions(&db, img).is_empty());
}
