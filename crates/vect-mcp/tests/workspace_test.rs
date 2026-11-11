//! `Workspace` и `ImageSlot` без транспорта: идентичность образа, снимки под
//! патчем, журнал патчей.

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use tokio_util::sync::CancellationToken;
use vect_mcp::{ImageId, ReadError, Workspace};

const NOTEPAD: &str = r"C:\Windows\System32\notepad.exe";

fn notepad() -> Option<&'static str> {
    Path::new(NOTEPAD).exists().then_some(NOTEPAD).or_else(|| {
        vect_image::test_input::missing(format_args!("{NOTEPAD}: not present on this host"));
        None
    })
}

/// Предел ожиданий по сигналу — страховка от зависания, не мера скорости.
const HANG: std::time::Duration = std::time::Duration::from_secs(300);

/// Сколько ответов читателей и патчей делает молот.
const HAMMER: usize = 16;

/// Ждать условие, опрашивая; предел — [`HANG`].
async fn wait_until(cond: impl Fn() -> bool, what: &str) {
    let deadline = std::time::Instant::now() + HANG;
    while !cond() {
        assert!(std::time::Instant::now() < deadline, "{what}");
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
    }
}

#[test]
fn the_same_file_opens_once_under_its_file_name() {
    let Some(path) = notepad() else { return };
    let ws = Workspace::new();
    let (a, slot_a) = ws.open(Path::new(path)).unwrap();
    assert_eq!(a, ImageId("notepad.exe".to_owned()));
    assert_eq!(slot_a.id(), "notepad.exe");
    assert!(ws.get(&ImageId("img1".to_owned())).is_some(), "the old alias");
    // Тот же файл другой записью пути — тот же слот.
    let (b, slot_b) = ws.open(Path::new(&path.to_lowercase())).unwrap();
    assert_eq!(a, b);
    assert!(Arc::ptr_eq(&slot_a, &slot_b));
    assert_eq!(slot_a.path, path, "the path stays as first given");
    assert_eq!(ws.list().len(), 1);

    assert!(ws.close(&a));
    assert!(!ws.close(&a), "closing twice is a no");
    assert!(ws.get(&a).is_none());
    assert!(!ws.close(&ImageId("nonsense".to_owned())));

    // Заново открытый образ — то же имя, новый номер-псевдоним: старый не
    // переиспользуется.
    let (c, _) = ws.open(Path::new(path)).unwrap();
    assert_eq!(c, ImageId("notepad.exe".to_owned()));
    assert!(ws.get(&ImageId("img1".to_owned())).is_none());
    assert!(ws.get(&ImageId("img2".to_owned())).is_some());
}

/// `open` открывает только обычный файл на локальном диске. Сетевой путь
/// отвергается по тексту пути, до `canonicalize` (тот сам открыл бы файл —
/// для чужого хоста это SMB с NTLM-ответом); устройство — до `read`
/// (чтение с `CON` держало бы поток вечно); каталог — не файл (кроме папки
/// дампа регионов, RGN-1: `dump_folder_test`).
#[test]
fn opening_a_share_a_device_or_a_directory_is_refused_before_any_read() {
    let ws = Workspace::new();
    // UNC-путь к локальному файлу: тот же notepad, но через `\\localhost`
    // — проверка обязана сработать по префиксу, а не после чтения.
    let unc = r"\\localhost\c$\Windows\System32\notepad.exe";
    let e = ws.open(Path::new(unc)).unwrap_err().to_string();
    assert_eq!(
        e,
        format!(
            "{unc}: сетевые пути и устройства не открываются, каталоги тоже — только обычный \
             файл или папка дампа с dump_manifest.json"
        )
    );
    // Что отказ случается до `canonicalize` (без SMB-рукопожатия), а не
    // после, здесь различимо только часами — это проверяет модульный тест
    // `shares_and_devices_are_refused_before_canonicalize` в `workspace.rs`
    // (RV-F1).
    for bad in [r"\\.\pipe\vectre-nope", r"\\?\UNC\localhost\c$\x.exe", "//localhost/c$/x.exe"] {
        let e = ws.open(Path::new(bad)).unwrap_err().to_string();
        assert!(e.contains("сетевые пути и устройства не открываются"), "{bad}: {e}");
    }

    // Устройство: ошибка за секунду, а не поток, читающий консоль.
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let ws = Workspace::new();
        let _ = tx.send(ws.open(Path::new("CON")).map(|(id, _)| id).map_err(|e| e.to_string()));
    });
    let con = rx.recv_timeout(std::time::Duration::from_secs(60)).expect("open(CON) hangs");
    let e = con.expect_err("CON opened as an image");
    assert!(e.contains("сетевые пути и устройства не открываются"), "{e}");

    // Каталог.
    let e = ws.open(Path::new(r"C:\Windows\System32")).unwrap_err().to_string();
    assert!(e.starts_with(r"C:\Windows\System32: "), "{e}");
    assert!(e.contains("каталоги тоже"), "{e}");
    assert!(ws.list().is_empty(), "a refused open must not leave a slot");
}

#[test]
fn opening_a_non_pe_or_a_missing_file_says_which() {
    let ws = Workspace::new();
    let missing = ws.open(Path::new(r"C:\definitely\not\here.exe")).unwrap_err().to_string();
    assert!(missing.starts_with(r"reading C:\definitely\not\here.exe: "), "{missing}");

    let dir = std::env::temp_dir().join("vect-mcp-not-a-pe.bin");
    std::fs::write(&dir, b"MZ but nothing else").unwrap();
    let bad = ws.open(&dir).unwrap_err().to_string();
    assert!(bad.starts_with(&format!("parsing {}: ", dir.display())), "{bad}");
    assert!(bad.contains("not a usable PE image"), "{bad}");
    let _ = std::fs::remove_file(&dir);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cancelled_token_is_refused_before_any_work() {
    let Some(path) = notepad() else { return };
    let ws = Workspace::new();
    let (_, slot) = ws.open(Path::new(path)).unwrap();
    let ct = CancellationToken::new();
    ct.cancel();
    let r = slot.with_db(ct, |db, img| vect_db::queries::functions(db, img).len()).await;
    assert_eq!(r, Err(ReadError::Cancelled));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_panic_in_the_closure_is_an_error_and_the_slot_still_answers() {
    let Some(path) = notepad() else { return };
    let ws = Workspace::new();
    let (_, slot) = ws.open(Path::new(path)).unwrap();
    let r = slot.with_db(CancellationToken::new(), |_, _| -> usize { panic!("on purpose") }).await;
    assert_eq!(r, Err(ReadError::Panicked("on purpose".to_owned())));
    let n = slot
        .with_db(CancellationToken::new(), |db, img| vect_db::queries::functions(db, img).len())
        .await
        .unwrap();
    assert!(n > 0);
}

/// Спек F §9: патч во время параллельных чтений завершается, читатели
/// повторяют на новой ревизии и отвечают; журнал патчей — один патч, и после
/// повторного `ssa` всех функций число пересчётов `cfg`/`vir_ssa` ненулевое.
#[tokio::test(flavor = "multi_thread")]
async fn a_patch_under_parallel_readers_completes_and_readers_answer() {
    let Some(path) = notepad() else { return };
    let ws = Workspace::new();
    let (_, slot) = ws.open(Path::new(path)).unwrap();
    // Прогрев: SSA всех функций до патча, иначе «пересчёт» после него — это
    // первый счёт.
    let entry = slot
        .with_db(CancellationToken::new(), |db, img| {
            for &f in vect_db::queries::functions(db, img) {
                vect_db::queries::vir_ssa(db, img, vect_db::queries::Function::new(db, f));
            }
            vect_db::queries::functions(db, img)[0]
        })
        .await
        .unwrap();

    let readers: Vec<_> = (0..4)
        .map(|_| {
            let slot = slot.clone();
            tokio::spawn(async move {
                slot.with_db(CancellationToken::new(), |db, img| {
                    vect_db::ssa_census(db, img, 2).functions
                })
                .await
            })
        })
        .collect();
    // Читатели взяли снимки — патч ляжет под ними, а не до них (RV-F1:
    // сигнал вместо «подождать 30 мс»).
    wait_until(|| slot.live_snapshots() > 0, "no reader took a snapshot").await;

    let byte = slot
        .with_db(CancellationToken::new(), move |db, _| {
            use vect_db::Db as _;
            let page = db.pages().page_at(entry)?;
            let off = usize::try_from(entry - page.start(db)).ok()?;
            page.bytes(db).get(off).copied()
        })
        .await
        .unwrap()
        .expect("entry lies in code");
    let patcher = {
        let slot = slot.clone();
        tokio::task::spawn_blocking(move || slot.patch(entry, &[byte ^ 0x01]))
    };
    let outcome = patcher.await.unwrap().unwrap();
    assert_eq!(outcome.applied, 1);

    let total = slot
        .with_db(CancellationToken::new(), |db, img| vect_db::queries::functions(db, img).len())
        .await
        .unwrap();
    for r in readers {
        assert_eq!(r.await.unwrap().unwrap(), total);
    }

    let patches = slot.patches();
    assert_eq!(patches.len(), 1);
    assert_eq!(
        (patches[0].addr, &patches[0].old[..], &patches[0].new[..]),
        (entry, &[byte][..], &[byte ^ 0x01][..])
    );
    assert_eq!(slot.patch_count(), 1);

    // После патча SSA всех функций считается заново там, где нужно: число
    // пересчётов — с момента патча до этого вопроса.
    slot.with_db(CancellationToken::new(), |db, img| {
        for &f in vect_db::queries::functions(db, img) {
            vect_db::queries::vir_ssa(db, img, vect_db::queries::Function::new(db, f));
        }
    })
    .await
    .unwrap();
    let since = slot.patches()[0].reexecuted_since;
    eprintln!("after one patch and ssa of all {total} functions: {since:?}");
    assert!(since.cfg >= 1, "{since:?}");
    assert!(since.vir_ssa >= 1, "{since:?}");
    assert!(since.vir_ssa < total, "a patch must not recompute the whole image: {since:?}");
}

/// Патч не в коде — ошибка ядра с её текстом, и слот жив.
#[tokio::test(flavor = "multi_thread")]
async fn a_patch_outside_code_is_refused_with_the_kernel_text() {
    let Some(path) = notepad() else { return };
    let ws = Workspace::new();
    let (_, slot) = ws.open(Path::new(path)).unwrap();
    let e = slot.patch(0x10, &[0x90]).unwrap_err();
    assert_eq!(e.to_string(), "0x10 is not code");
    assert!(slot.patches().is_empty());
    let n = slot
        .with_db(CancellationToken::new(), |db, img| vect_db::queries::functions(db, img).len())
        .await
        .unwrap();
    assert!(n > 0);
}

/// Молот: восемь читателей крутят `functions`/`vir_ssa`, пока другой поток
/// патчит байт точки входа туда и обратно. Ни один замок не ждёт другого:
/// всё завершается, ни паники, ни отмены; читатель, которого патчи отменяли
/// восемь раз подряд, получает `Starved` — это законно.
///
/// RV-F2: молот идёт не «две секунды», а до счёта — [`HAMMER`] ответов и
/// столько же патчей; предел [`HANG`] — страховка от взаимной блокировки,
/// не мера скорости.
#[tokio::test(flavor = "multi_thread")]
async fn readers_and_a_patch_loop_hammer_the_slot_without_deadlock() {
    let Some(path) = notepad() else { return };
    let ws = Workspace::new();
    let (_, slot) = ws.open(Path::new(path)).unwrap();
    let entry = slot
        .with_db(CancellationToken::new(), |db, img| vect_db::queries::functions(db, img)[0])
        .await
        .unwrap();
    let byte = slot
        .with_db(CancellationToken::new(), move |db, _| {
            use vect_db::Db as _;
            let page = db.pages().page_at(entry).expect("entry lies in code");
            let off = usize::try_from(entry - page.start(db)).unwrap();
            page.bytes(db)[off]
        })
        .await
        .unwrap();

    let stop = CancellationToken::new();
    let (answered, patched) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let readers: Vec<_> = (0..8usize)
        .map(|i| {
            let slot = slot.clone();
            let stop = stop.clone();
            let answered = answered.clone();
            tokio::spawn(async move {
                let (mut ok, mut starved) = (0usize, 0usize);
                while !stop.is_cancelled() {
                    let r = if i.is_multiple_of(2) {
                        slot.with_db(CancellationToken::new(), |db, img| {
                            vect_db::queries::functions(db, img).len()
                        })
                        .await
                    } else {
                        slot.with_db(CancellationToken::new(), move |db, img| {
                            let f = vect_db::queries::Function::new(db, entry);
                            vect_db::queries::vir_ssa(db, img, f).is_ok() as usize
                        })
                        .await
                    };
                    match r {
                        Ok(_) => {
                            ok += 1;
                            answered.fetch_add(1, Ordering::SeqCst);
                        }
                        Err(ReadError::Starved(_)) => starved += 1,
                        Err(e) => panic!("reader {i}: {e}"),
                    }
                }
                (ok, starved)
            })
        })
        .collect();
    let patcher = {
        let slot = slot.clone();
        let stop = stop.clone();
        let patched = patched.clone();
        let answered = answered.clone();
        tokio::spawn(async move {
            let mut n = 0usize;
            while !stop.is_cancelled() {
                // Темп: следующий патч — после хотя бы одного ответа с
                // прошлого. Остальные читатели в этот миг посреди чтения —
                // патч их отменяет, как и прежде; но молот не требует, чтобы
                // чтение отладочной сборки успевало между двумя патчами
                // (иначе он мерил бы скорость, а не взаимную блокировку).
                let seen = answered.load(Ordering::SeqCst);
                while n > 0 && answered.load(Ordering::SeqCst) == seen && !stop.is_cancelled() {
                    tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                }
                let slot = slot.clone();
                let next = if n.is_multiple_of(2) { byte ^ 0x01 } else { byte };
                tokio::task::spawn_blocking(move || slot.patch(entry, &[next]))
                    .await
                    .unwrap()
                    .unwrap();
                n += 1;
                patched.fetch_add(1, Ordering::SeqCst);
            }
            n
        })
    };

    let run = async {
        while answered.load(Ordering::SeqCst) < HAMMER || patched.load(Ordering::SeqCst) < HAMMER {
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
        stop.cancel();
        let mut totals = (0usize, 0usize);
        for r in readers {
            let (ok, starved) = r.await.unwrap();
            totals.0 += ok;
            totals.1 += starved;
        }
        (totals, patcher.await.unwrap())
    };
    let ((ok, starved), patches) = tokio::time::timeout(HANG, run)
        .await
        .expect("the hammer finishes: no lock waits on another");
    eprintln!("hammer: {ok} reads ok, {starved} starved, {patches} patches");
    assert!(ok >= HAMMER && patches >= HAMMER);
    assert_eq!(slot.patch_count(), patches);
    // Каждый патч в журнале — и последний оставил байт таким, каким он его
    // записал.
    let last = slot.patches().last().unwrap().new[0];
    let now = slot
        .with_db(CancellationToken::new(), move |db, _| {
            use vect_db::Db as _;
            let page = db.pages().page_at(entry).unwrap();
            let off = usize::try_from(entry - page.start(db)).unwrap();
            page.bytes(db)[off]
        })
        .await
        .unwrap();
    assert_eq!(now, last);
}

/// Будущее `with_db`, уроненное до ответа (клиент отвалился, задача
/// уронена по TTL), всё равно отдаёт журналу то, что исполнил его снимок:
/// запись идёт в блокирующем потоке, не после `await`. RV-H 21: уроненное
/// будущее останавливает вычисление (следующий вход в запрос раскрутится),
/// поэтому замыкание здесь досчитывает `vir_ssa` **до** падения будущего и
/// только потом ждёт его — счёт журнала от остановки не зависит.
#[tokio::test(flavor = "multi_thread")]
async fn a_dropped_read_still_records_what_it_reexecuted() {
    let Some(path) = notepad() else { return };
    let ws = Workspace::new();
    let (_, slot) = ws.open(Path::new(path)).unwrap();
    let entry = slot
        .with_db(CancellationToken::new(), |db, img| {
            for &f in vect_db::queries::functions(db, img) {
                vect_db::queries::vir_ssa(db, img, vect_db::queries::Function::new(db, f));
            }
            img.parsed(db).entry_point().expect("notepad has an entry point")
        })
        .await
        .unwrap();
    let byte = slot
        .with_db(CancellationToken::new(), move |db, _| {
            use vect_db::Db as _;
            let page = db.pages().page_at(entry)?;
            let off = usize::try_from(entry - page.start(db)).ok()?;
            page.bytes(db).get(off).copied()
        })
        .await
        .unwrap()
        .expect("entry lies in code");
    {
        let slot = slot.clone();
        tokio::task::spawn_blocking(move || slot.patch(entry, &[byte ^ 0x01]))
            .await
            .unwrap()
            .unwrap();
    }
    assert_eq!(slot.patches()[0].reexecuted_since.vir_ssa, 0, "nothing asked yet");

    // Блокирующий поток досчитал `vir_ssa` и ждёт; будущее роняется, не
    // дождавшись ответа.
    let computed = Arc::new(AtomicBool::new(false));
    let dropped = Arc::new(AtomicBool::new(false));
    let mut read = Box::pin(slot.with_db(CancellationToken::new(), {
        let (computed, dropped) = (Arc::clone(&computed), Arc::clone(&dropped));
        move |db, img| {
            vect_db::queries::vir_ssa(db, img, vect_db::queries::Function::new(db, entry));
            computed.store(true, Ordering::SeqCst);
            while !dropped.load(Ordering::SeqCst) {
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
        }
    }));
    let first_poll =
        std::future::poll_fn(|cx| std::task::Poll::Ready(read.as_mut().poll(cx))).await;
    assert!(first_poll.is_pending(), "the read answered before it could be dropped");
    while !computed.load(Ordering::SeqCst) {
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
    }
    drop(read);
    dropped.store(true, Ordering::SeqCst);

    let started = std::time::Instant::now();
    loop {
        let since = slot.patches()[0].reexecuted_since;
        if since.vir_ssa >= 1 {
            eprintln!("dropped read recorded {since:?} after {:?}", started.elapsed());
            break;
        }
        assert!(
            started.elapsed() < std::time::Duration::from_secs(120),
            "the dropped read's recomputation never reached the ledger: {since:?}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
}
