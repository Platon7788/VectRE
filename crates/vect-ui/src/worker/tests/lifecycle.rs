//! Закрытие вкладки, отмена, выход, пул потоков и их стек, пробуждение UI.

use super::*;

#[test]
fn closing_an_image_releases_the_workers_slot() {
    // Ids are per digest now: without a close, every sample ever opened
    // would keep its salsa database resident for the whole session.
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build/calls-x64-Od.exe");
    if !path.is_file() {
        vect_image::test_input::missing(format_args!("{}: not present", path.display()));
        return;
    }
    let worker = Worker::spawn(|| {});
    let id = SCRATCH_IMAGE_ID;
    worker.send(Job::LoadFunctions {
        image_id: id,
        path,
        pdb: None,
        overlay: BTreeMap::new(),
        project: None,
        sha: None,
        identity: None,
    });
    recv_until(&worker, |m| matches!(m, Msg::Functions { .. })).expect("functions");
    assert!(worker.is_open(id), "LoadFunctions keeps the image open for snapshots and chunks");

    worker.send(Job::CloseImage { image_id: id });
    let closed =
        recv_until(&worker, |m| matches!(m, Msg::ImageClosed { .. })).expect("ImageClosed");
    assert!(matches!(closed, Msg::ImageClosed { image_id } if image_id == id));
    assert!(!worker.is_open(id), "the slot (salsa db + image) is released");

    worker.send(Job::ListingChunk {
        image_id: id,
        key: 0,
        names: Arc::new(BTreeMap::new()),
        display: vect_db::NameDisplay::default(),
        look: Default::default(),
        comments: Arc::new(BTreeMap::new()),
        generation: 0,
    });
    let reply = recv_reply(&worker).expect("chunk reply");
    assert!(
        matches!(&reply, Msg::ListingChunkFailed { err, .. } if err == "image is not loaded"),
        "a closed image answers like one never opened"
    );
}

/// UI-C-14: `CloseImage` эпохи посреди discovery поднимает её флаг —
/// `functions` раскручивается, задание отвечает «закрыт», memo нет:
/// следующий вызов на той же базе даёт полный список.
#[test]
fn closing_an_epoch_mid_discovery_cancels_it_without_a_memo() {
    let Some(path) = lua_path() else { return };
    let file = std::fs::read(&path).expect("read");
    let (db, img) = vect_db::open(&file).expect("open");
    let (tx, _rx) = mpsc::channel();
    let inbox = JobInbox::new(tx);
    let fail = PanicFallback::Failed { image_id: 1, rva: None };
    let (started_tx, started_rx) = mpsc::channel();
    let job = {
        let inbox = Arc::clone(&inbox);
        thread::spawn(move || {
            let msg = run_cancellable(&inbox, 5, &fail, || {
                let _ = started_tx.send(());
                let n = functions_of(&db, img).len();
                Msg::Failed { image_id: 1, rva: None, err: format!("finished: {n}") }
            });
            (msg, db)
        })
    };
    started_rx.recv().expect("started");
    inbox.push_tagged(5, Job::CloseImage { image_id: 1 });
    let (msg, db) = job.join().expect("no panic");
    assert!(
        matches!(&msg, Msg::Failed { err, .. } if err == "image closed while loading"),
        "cancelled, not finished"
    );
    let after = functions_of(&db, img).clone();
    let (fresh_db, fresh_img) = vect_db::open(&file).expect("open");
    assert_eq!(after, *functions_of(&fresh_db, fresh_img), "no partial memo");
    // Закрытая эпоха — флаг сразу поднят; чужая — нет.
    assert!(inbox.cancel_flag(5).load(Ordering::Relaxed));
    assert!(!inbox.cancel_flag(6).load(Ordering::Relaxed));
    assert!(!inbox.cancel_flag(0).load(Ordering::Relaxed), "no tab closes epoch 0");
}

/// RV-C 19: отмена salsa в задании без эпохи — ответ-отказ «query
/// cancelled», а не паника (тост «worker panicked»).
#[test]
fn a_cancelled_query_in_a_job_without_an_epoch_is_not_a_panic() {
    let (tx, _rx) = mpsc::channel();
    let inbox = JobInbox::new(tx);
    let fail = PanicFallback::Failed { image_id: 1, rva: None };
    let out = std::panic::catch_unwind(AssertUnwindSafe(|| {
        run_cancellable(&inbox, 0, &fail, || vect_db::unwind_cancelled())
    }));
    let msg = out.expect("a salsa cancellation escaped the job as a panic");
    assert!(matches!(&msg, Msg::Failed { err, .. } if err == "query cancelled"));
}

/// R8: задание закрытой эпохи не строит карт rdex и не разбирает образ —
/// `layout_near` (карта модуля с RTTI) и открытие (`open_job_db`, таблицы
/// указателей) раскручиваются отменой, ответ — «закрыт», memo нет:
/// следующий вызов на той же базе даёт полную раскладку.
#[test]
fn a_closed_epoch_stops_rdex_builds_and_the_open_without_a_memo() {
    let Some(path) = lua_path() else { return };
    let (db, img) = vect_db::open_path(&path).expect("open");
    let base = img.parsed(&db).base();
    let (tx, _rx) = mpsc::channel();
    let inbox = JobInbox::new(tx);
    let fail = PanicFallback::Failed { image_id: 1, rva: None };
    inbox.push_tagged(5, Job::CloseImage { image_id: 1 });
    let err_of = |msg: &Msg| match msg {
        Msg::Failed { err, .. } => Some(err.clone()),
        _ => None,
    };
    let closed = |msg: &Msg| err_of(msg).as_deref() == Some("image closed while loading");

    let msg = run_cancellable(&inbox, 5, &fail, || {
        let n = vect_db::layout_near(&db, img, base).map_or(0, |l| l.all().len());
        Msg::Failed { image_id: 1, rva: None, err: format!("finished: {n}") }
    });
    assert!(closed(&msg), "layout of a closed tab: {:?}", err_of(&msg));
    let msg = run_cancellable(&inbox, 5, &fail, || match open_job_db(&path, None) {
        Ok(_) => Msg::Failed { image_id: 1, rva: None, err: "opened".into() },
        Err(err) => Msg::Failed { image_id: 1, rva: None, err },
    });
    assert!(closed(&msg), "open of a closed tab: {:?}", err_of(&msg));

    let (fresh_db, fresh_img) = vect_db::open_path(&path).expect("open");
    assert_eq!(
        vect_db::layout_near(&db, img, base),
        vect_db::layout_near(&fresh_db, fresh_img, base),
        "no memo of the cancelled build"
    );
    // Живая эпоха — всё как без отмены.
    let msg = run_cancellable(&inbox, 6, &fail, || match open_job_db(&path, None) {
        Ok(_) => Msg::Failed { image_id: 1, rva: None, err: "opened".into() },
        Err(err) => Msg::Failed { image_id: 1, rva: None, err },
    });
    assert_eq!(err_of(&msg).as_deref(), Some("opened"));
}

/// R8 сквозь пул, замер (release): вкладку большого образа
/// (`mshtml.dll`) закрыли посреди открытия (таблицы указателей rdex —
/// ~1 с) — ответ «закрыт» приходит за доли секунды после `CloseImage`,
/// а не после конца разбора; пул свободен (следующее задание отвечает).
/// `cargo test --release -p vect-ui --lib -- --ignored --nocapture closing_a_big_tab`
#[test]
#[ignore = "latency measurement on System32 mshtml.dll; run in release"]
fn closing_a_big_tab_mid_open_frees_the_worker_within_the_bound() {
    let path = PathBuf::from(r"C:\Windows\System32\mshtml.dll");
    if !path.is_file() {
        vect_image::test_input::missing(format_args!("{} is not present", path.display()));
        return;
    }
    let t = Instant::now();
    drop(vect_db::open_path(&path).expect("open"));
    let full_open = t.elapsed();

    let worker = Worker::spawn(|| {});
    let id = SCRATCH_IMAGE_ID;
    worker.send_tagged(
        9,
        Job::LoadFunctions {
            image_id: id,
            path: path.clone(),
            pdb: None,
            overlay: BTreeMap::new(),
            project: None,
            sha: None,
            identity: None,
        },
    );
    std::thread::sleep(full_open / 3);
    let closed_at = Instant::now();
    worker.send_tagged(9, Job::CloseImage { image_id: id });
    let deadline = Instant::now() + REPLY_BOUND;
    let latency = loop {
        match recv_tagged(&worker, deadline) {
            Some((9, Msg::Failed { err, .. })) => {
                assert_eq!(err, "image closed while loading");
                break closed_at.elapsed();
            }
            Some((9, Msg::Functions { .. })) => panic!("a closed tab got its functions"),
            Some(_) => {}
            None => panic!("no reply"),
        }
    };
    eprintln!(
        "mshtml.dll: full open {:.1} ms; closed at {:.1} ms into it, the job ended {:.1} ms later",
        full_open.as_secs_f64() * 1e3,
        (full_open / 3).as_secs_f64() * 1e3,
        latency.as_secs_f64() * 1e3
    );
    assert!(latency < Duration::from_millis(400), "{latency:?} (full open {full_open:?})");
    assert!(!worker.is_open(id), "the closed epoch leaves no slot");
}

/// R8, выход посреди открытия большого образа (release): `shutdown`
/// поднимает флаги заданий, долгая дверь rdex (таблицы указателей)
/// останавливается, пул присоединяется — не отсоединяется по
/// [`POOL_EXIT_WAIT`], как было, пока разбор не видел флага.
/// `cargo test --release -p vect-ui --lib -- --ignored --nocapture exiting_mid_open`
#[test]
#[ignore = "latency measurement on System32 mshtml.dll; run in release"]
fn exiting_mid_open_of_a_big_image_joins_the_pool_within_the_bound() {
    let path = PathBuf::from(r"C:\Windows\System32\mshtml.dll");
    if !path.is_file() {
        vect_image::test_input::missing(format_args!("{} is not present", path.display()));
        return;
    }
    let t = Instant::now();
    drop(vect_db::open_path(&path).expect("open"));
    let full_open = t.elapsed();

    let mut worker = Worker::spawn(|| {});
    worker.send_tagged(
        9,
        Job::LoadFunctions {
            image_id: SCRATCH_IMAGE_ID,
            path: path.clone(),
            pdb: None,
            overlay: BTreeMap::new(),
            project: None,
            sha: None,
            identity: None,
        },
    );
    std::thread::sleep(full_open / 3);
    let t = Instant::now();
    let joined = worker.shutdown(Duration::from_secs(5));
    let took = t.elapsed();
    eprintln!(
        "mshtml.dll: full open {:.1} ms; exit at {:.1} ms into it took {:.1} ms",
        full_open.as_secs_f64() * 1e3,
        (full_open / 3).as_secs_f64() * 1e3,
        took.as_secs_f64() * 1e3
    );
    assert!(joined, "every pool thread ended (took {took:?})");
    assert!(took < Duration::from_millis(400), "{took:?} (full open {full_open:?})");
}

/// UI-C-14 сквозь пул: вкладку закрыли, пока шла discovery, — задание
/// кончается ответом «закрыт» (UI отбросит его по эпохе), без списка
/// функций и слота; новая вкладка того же образа получает полный список.
#[test]
fn closing_a_tab_during_discovery_ends_the_job_and_a_reopen_is_complete() {
    let Some(path) = lua_path() else { return };
    let worker = Worker::spawn(|| {});
    let id = SCRATCH_IMAGE_ID;
    let load = || Job::LoadFunctions {
        image_id: id,
        path: path.clone(),
        pdb: None,
        overlay: BTreeMap::new(),
        project: None,
        sha: None,
        identity: None,
    };
    let next = |epoch: u64, want: &dyn Fn(&Msg) -> bool| -> Msg {
        let deadline = Instant::now() + REPLY_BOUND;
        loop {
            match recv_tagged(&worker, deadline) {
                Some((e, msg)) if e == epoch && want(&msg) => return msg,
                Some(_) => {}
                None => panic!("no reply for epoch {epoch}"),
            }
        }
    };
    worker.send_tagged(7, load());
    // LOG-1: отчёт об открытии приходит до `Opened`.
    let Msg::Perf { report: open, .. } = next(7, &|m| matches!(m, Msg::Perf { .. })) else {
        unreachable!()
    };
    assert_eq!((open.phase, open.outcome), (vect_perf::Phase::Open, vect_perf::Outcome::Completed));
    // `Opened` — слот в карте, discovery начинается.
    next(7, &|m| matches!(m, Msg::Opened { .. }));
    worker.send_tagged(7, Job::CloseImage { image_id: id });
    // `ImageClosed` может прийти раньше ответа discovery — ждём оба.
    let (mut end, mut closed, mut perf) = (None, false, Vec::new());
    while end.is_none() || !closed {
        match next(7, &|m| {
            matches!(
                m,
                Msg::Functions { .. }
                    | Msg::Failed { .. }
                    | Msg::ImageClosed { .. }
                    | Msg::Perf { .. }
            )
        }) {
            Msg::ImageClosed { .. } => closed = true,
            Msg::Perf { report, .. } => perf.push(report),
            msg => end = Some(msg),
        }
    }
    // LOG-1: остановленный поиск — отчёт `tab_closed`, без списка.
    assert_eq!(perf.len(), 1, "{perf:?}");
    assert_eq!(perf[0].phase, vect_perf::Phase::Discovery);
    assert_eq!(perf[0].outcome, vect_perf::Outcome::TabClosed, "{:?}", perf[0]);
    assert!(
        matches!(&end, Some(Msg::Failed { err, .. }) if err == "image closed while loading"),
        "a closed tab gets no function list (nothing to persist)"
    );
    assert!(!worker.is_open(id), "the closed epoch leaves no slot");

    worker.send_tagged(8, load());
    let mut perf = Vec::new();
    let rows = loop {
        match next(8, &|m| matches!(m, Msg::Functions { .. } | Msg::Perf { .. })) {
            Msg::Functions { rows, .. } => break rows,
            Msg::Perf { report, .. } => perf.push(report),
            _ => unreachable!(),
        }
    };
    // Match the worker's discovery inputs: a matching local PDB also seeds
    // functions. Comparing with a bytes-only database tests a different image.
    let (db, img) =
        vect_db::open_path_with_sidecar(&path, &vect_image::Cancel::none()).expect("open");
    assert_eq!(rows.len(), functions_of(&db, img).len(), "the reopened tab has the full list");
    // LOG-1: открытие и полный поиск с раскладкой по источникам.
    let phases: Vec<_> = perf.iter().map(|r| (r.phase, r.outcome)).collect();
    assert_eq!(
        phases,
        [
            (vect_perf::Phase::Open, vect_perf::Outcome::Completed),
            (vect_perf::Phase::Discovery, vect_perf::Outcome::Completed)
        ]
    );
    let vect_perf::Detail::Discovery(d) = &perf[1].detail else { unreachable!() };
    assert_eq!(d.functions, rows.len());
    assert_eq!(d.sources.map(|s| s.total()), Some(rows.len()));
    assert!(perf[1].cpu.is_some_and(|c| c.scope == vect_perf::CpuScope::Thread) || !cfg!(windows));
}

#[test]
fn job_completion_wakes_parked_loop() {
    // `wake` зовётся *после* отправки ответа (`run_one`): проверка
    // счётчика сразу после `recv` гонялась с пулом. Ждём сам вызов.
    let (woke_tx, woke_rx) = mpsc::channel();
    let worker = Worker::spawn(move || {
        let _ = woke_tx.send(());
    });
    worker.send(Job::Open { path: PathBuf::from("no-such-vect-ui-wake-test.exe"), samples: None });
    let msg = recv_reply(&worker).expect("worker Msg");
    assert!(matches!(msg, Msg::OpenFailed { .. }));
    assert!(woke_rx.recv_timeout(REPLY_BOUND).is_ok(), "wake after Msg");
}

/// An analysis thread holds 4 MiB of live stack — twice Rust's 2 MiB
/// default, which would abort the test process on overflow.
#[test]
fn analysis_threads_get_the_large_stack() {
    const _: () = assert!(WORKER_STACK_SIZE >= 8 * 1024 * 1024);
    // 64 × 64 KiB frames; the array is touched through a reference so
    // a debug build does not add by-value copies of it.
    fn burn(depth: usize) -> u8 {
        let mut frame = [depth as u8; 64 * 1024];
        std::hint::black_box(&mut frame);
        if depth == 0 { frame[0] } else { burn(depth - 1).wrapping_add(frame[frame.len() - 1]) }
    }
    let out = analysis_thread("vect-ui-stack-test").spawn(|| burn(64)).unwrap().join();
    assert!(out.is_ok());
}

#[test]
fn worker_pool_spawns_at_least_two_threads() {
    // Smoke: pool handles Mid+High without deadlock.
    let worker = Worker::spawn(|| {});
    worker.send(Job::LoadCatalog {
        image_id: 1,
        path: PathBuf::from("no-such-catalog.bin"),
        pdb: None,
    });
    worker.send(Job::Open { path: PathBuf::from("no-such-pool-open.exe"), samples: None });
    let got = (0..2).filter_map(|_| recv_reply(&worker)).count();
    assert_eq!(got, 2, "pool should complete both jobs");
}

/// MEM-1b: задание пула под сторожем памяти: утечка внутри задания (тело,
/// которое смотрит флаг задания, как пробы запросов) останавливается до
/// потолка — ответ задания — отказ `memory_ceiling` с корнем и числами, тост
/// ушёл; повтор того же автоматического корня отказывает сразу, не
/// исполняя тела; действие пользователя (повтор) — исполняет. Сторож —
/// свой, с потолком «сейчас + 1,25 ГиБ» (срыв на 1 ГиБ ниже): утечка —
/// сотни МиБ, не гигабайты.
#[test]
fn a_leaking_job_ends_with_a_memory_ceiling_refusal_and_the_pool_lives() {
    use super::super::dispatch::{Governed, try_cancellable};
    use vect_perf::governor::{Ceiling, GIB, Governor, POLL, private_now};
    let base = private_now().expect("private bytes");
    let gov = Governor::new(Ceiling { hard: base + GIB + GIB / 4 }, POLL, None);
    let (tx, _rx) = mpsc::channel();
    let inbox = JobInbox::new(tx);
    let fail = PanicFallback::Failed { image_id: 1, rva: None };
    let root = "autoanalysis of 0x401000 in leak.exe";
    let toasts = std::sync::Mutex::new(Vec::new());
    let notify = |m: Msg| toasts.lock().unwrap().push(m);
    let t = Instant::now();
    let governed = Governed { gov: Some(&gov), root: Some((root.into(), false)), notify: &notify };
    let msg = try_cancellable(&inbox, 5, &fail, governed, || {
        let flag = vect_db::job_flag().expect("the job flag");
        let mut held: Vec<Vec<u8>> = Vec::new();
        loop {
            held.push(vec![1u8; 32 << 20]);
            if flag.load(Ordering::Relaxed) {
                vect_db::unwind_cancelled();
            }
            assert!(t.elapsed() < Duration::from_secs(60), "the leak was not stopped");
            std::thread::sleep(Duration::from_millis(10));
        }
    });
    let Some(Msg::Failed { err, .. }) = msg else { panic!("not a memory_ceiling refusal") };
    assert!(err.starts_with(&format!("memory_ceiling: {root} stopped")), "{err}");
    assert!(
        matches!(toasts.lock().unwrap().as_slice(), [Msg::MemoryRefusal { text }] if *text == err),
        "the toast says the same"
    );
    // Автоматический повтор того же корня — отказ сразу, тело не идёт.
    let ran = std::cell::Cell::new(false);
    let governed = Governed { gov: Some(&gov), root: Some((root.into(), false)), notify: &notify };
    let again = try_cancellable(&inbox, 5, &fail, governed, || {
        ran.set(true);
        Msg::WorkerPanicked { err: String::new() }
    });
    assert!(!ran.get());
    assert!(
        matches!(&again, Some(Msg::Failed { err, .. }) if err.contains("not repeated automatically"))
    );
    // Пользователь повторил — исполняется.
    let governed = Governed { gov: Some(&gov), root: Some((root.into(), true)), notify: &notify };
    let retried = try_cancellable(&inbox, 5, &fail, governed, || Msg::ImageClosed { image_id: 1 });
    assert!(matches!(retried, Some(Msg::ImageClosed { image_id: 1 })));
}
