//! MG-7 (спек MG §10): единственный экземпляр GUI — замок, канал, протокол
//! и решение запуска (`vect_ui::launch::start`) на настоящих объектах ОС.
//!
//! - второй захват того же имени — «запущен» (Windows: тот же
//!   `CreateMutexW` в процессе даёт `ERROR_ALREADY_EXISTS`);
//! - доставка: относительный путь — от `cwd` второго;
//! - канал создаётся заново после каждого клиента (два подряд);
//! - негодное, чужой версии и сверх предела сообщение — отказ этому
//!   клиенту, следующий доставлен;
//! - `--new-instance` замка не берёт;
//! - гонки: первый закрывается — второй становится первым; UI не принял за
//!   срок — «не отвечает» и путь уже не откроется; шесть одновременных
//!   стартов — ровно один GUI;
//! - пересланный путь открывает вкладку App тем же путём, что «Открыть».

mod common;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex, mpsc};
use std::thread;
use std::time::Duration;

use common::{HANG, corpus};
use vect_ui::harness::{GuiHarness, HarnessOptions};
use vect_ui::launch::{self, LaunchArgs, LaunchError, Start};
use vect_ui::single_instance::{
    self, Acquired, Delivery, Forwarded, InstanceName, Listener, MAX_MESSAGE,
};

/// Своё имя каждому тесту: тесты идут параллельно в одном процессе.
fn name(tag: &str) -> InstanceName {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    InstanceName::new(&format!("VectRE.Test.{}.{n}.{tag}", std::process::id())).unwrap()
}

fn first(name: &InstanceName) -> Listener {
    match single_instance::acquire(name).expect("acquire") {
        Acquired::First(l) => l,
        Acquired::Running(_) => panic!("{} is already held", name.key()),
    }
}

fn client(name: &InstanceName) -> single_instance::Client {
    match single_instance::acquire(name).expect("acquire") {
        Acquired::Running(c) => c,
        Acquired::First(_) => panic!("{} was free", name.key()),
    }
}

/// Слушатель, отдающий принятые пути в канал теста.
fn serve_to_channel(listener: &mut Listener) -> mpsc::Receiver<Vec<PathBuf>> {
    let (tx, rx) = mpsc::channel();
    listener.serve(move |fwd: Forwarded| {
        if let Some(paths) = fwd.accept() {
            let _ = tx.send(paths);
        }
        true
    });
    rx
}

fn cwd() -> PathBuf {
    std::env::temp_dir()
}

const WAIT: Duration = Duration::from_secs(30);

#[test]
fn a_second_acquire_of_the_same_name_finds_it_running() {
    let n = name("busy");
    let held = first(&n);
    let c = client(&n);
    if cfg!(windows) {
        assert_eq!(c.server_pid(), Some(std::process::id()), "the pipe server is this process");
    }
    drop(c);
    drop(held);
    // Отпущенный замок берётся снова.
    drop(first(&n));
}

#[test]
fn a_relative_path_resolves_against_the_cwd_of_the_second_launch() {
    let n = name("cwd");
    let mut held = first(&n);
    let rx = serve_to_channel(&mut held);
    let abs = cwd().join("abs.exe");
    let got = client(&n).forward(&cwd(), &[PathBuf::from("rel.dll"), abs.clone()]).unwrap();
    assert_eq!(got, Delivery::Accepted);
    assert_eq!(rx.recv_timeout(WAIT).unwrap(), vec![cwd().join("rel.dll"), abs]);
}

#[test]
fn the_channel_is_recreated_after_every_client() {
    let n = name("again");
    let mut held = first(&n);
    let rx = serve_to_channel(&mut held);
    for i in 0..3 {
        let p = cwd().join(format!("{i}.exe"));
        assert_eq!(
            client(&n).forward(&cwd(), std::slice::from_ref(&p)).unwrap(),
            Delivery::Accepted
        );
        assert_eq!(rx.recv_timeout(WAIT).unwrap(), vec![p]);
    }
    // Без путей — тоже доставка (второй запуск без аргументов поднимает окно).
    assert_eq!(client(&n).forward(&cwd(), &[]).unwrap(), Delivery::Accepted);
    assert_eq!(rx.recv_timeout(WAIT).unwrap(), Vec::<PathBuf>::new());
}

#[test]
fn bad_messages_are_refused_and_the_next_client_is_served() {
    let n = name("bad");
    let mut held = first(&n);
    let rx = serve_to_channel(&mut held);

    let over = vec![b'x'; MAX_MESSAGE + 4096];
    let reply = client(&n).send_raw(&over).unwrap();
    assert!(matches!(&reply, Delivery::Refused(e) if e.contains("exceeds")), "{reply:?}");

    let reply = client(&n).send_raw(b"{not json}\n").unwrap();
    assert!(matches!(&reply, Delivery::Refused(e) if e.contains("malformed")), "{reply:?}");

    let reply = client(&n).send_raw(b"{\"v\":9,\"cwd\":\"/\",\"args\":[]}\n").unwrap();
    assert!(matches!(&reply, Delivery::Refused(e) if e.contains("version 9")), "{reply:?}");

    // Сверх предела второй не собирает вовсе — ничего не отправлено.
    let long = PathBuf::from("y".repeat(MAX_MESSAGE));
    let e = client(&n).forward(&cwd(), &[long]).unwrap_err();
    assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput);

    assert!(rx.try_recv().is_err(), "nothing reached the UI");
    let p = cwd().join("ok.exe");
    assert_eq!(client(&n).forward(&cwd(), std::slice::from_ref(&p)).unwrap(), Delivery::Accepted);
    assert_eq!(rx.recv_timeout(WAIT).unwrap(), vec![p]);
}

#[test]
fn new_instance_does_not_take_the_lock() {
    let args = LaunchArgs { new_instance: true, help: false, paths: vec![] };

    // Ничего не запущено: `--new-instance` не становится держателем.
    let n = name("solo");
    assert!(matches!(launch::start(&args, &n, &cwd()), Ok(Start::Standalone)));
    drop(first(&n));

    // Запущен основной: `--new-instance` не отдаёт ему пути и не трогает
    // его замок.
    let n = name("beside");
    let mut held = first(&n);
    let rx = serve_to_channel(&mut held);
    let with_path = LaunchArgs { paths: vec![cwd().join("x.exe")], ..args };
    assert!(matches!(launch::start(&with_path, &n, &cwd()), Ok(Start::Standalone)));
    assert!(rx.try_recv().is_err());
    drop(client(&n));
}

#[test]
fn a_launch_forwards_to_the_running_instance() {
    let n = name("fwd");
    let mut held = first(&n);
    let rx = serve_to_channel(&mut held);
    let p = cwd().join("sample.exe");
    let args = LaunchArgs { paths: vec![p.clone()], ..LaunchArgs::default() };
    assert!(matches!(launch::start(&args, &n, &cwd()), Ok(Start::Forwarded)));
    assert_eq!(rx.recv_timeout(WAIT).unwrap(), vec![p]);
}

/// Первый закрывается (цикл UI роняет пересылки) и уходит — второй не
/// выходит молча и не ждёт вечно: становится первым.
#[test]
fn a_launch_during_shutdown_becomes_the_first() {
    let n = name("closing");
    let mut held = first(&n);
    held.serve(|_fwd| false);
    let leaving = thread::spawn(move || {
        thread::sleep(Duration::from_millis(300));
        held.shutdown();
    });
    let args = LaunchArgs { paths: vec![cwd().join("late.exe")], ..LaunchArgs::default() };
    let start = launch::start(&args, &n, &cwd());
    leaving.join().unwrap();
    match start {
        Ok(Start::Primary(_)) => {}
        Ok(Start::Forwarded) => panic!("forwarded to a closing instance"),
        Ok(Start::Standalone) => panic!("standalone"),
        Err(e) => panic!("{e}"),
    }
}

/// UI не принял пути за срок: второй слышит «не отвечает», а поздний UI
/// пути уже не откроет — не «ошибка и всё же вкладка».
#[test]
fn a_busy_ui_is_reported_and_the_late_paths_are_not_opened() {
    let n = name("slow");
    let mut held = first(&n);
    let parked: Arc<Mutex<Vec<Forwarded>>> = Arc::default();
    {
        let parked = Arc::clone(&parked);
        held.serve_with(
            move |fwd| {
                parked.lock().unwrap().push(fwd);
                true
            },
            Duration::from_millis(200),
        );
    }
    let p = cwd().join("slow.exe");
    let got = client(&n).forward(&cwd(), std::slice::from_ref(&p)).unwrap();
    assert_eq!(got, Delivery::Busy);
    let args = LaunchArgs { paths: vec![p], ..LaunchArgs::default() };
    match launch::start(&args, &n, &cwd()) {
        Err(LaunchError::NotResponding(why)) => assert!(why.contains("did not respond"), "{why}"),
        Err(e) => panic!("{e}"),
        Ok(_) => panic!("a busy UI must not count as delivered"),
    }
    let late: Vec<Forwarded> = std::mem::take(&mut *parked.lock().unwrap());
    assert_eq!(late.len(), 2);
    for fwd in late {
        assert_eq!(fwd.accept(), None, "the listener already answered busy");
    }
}

/// Шесть стартов разом: ровно один GUI, остальные отдали ему пути.
#[test]
fn simultaneous_launches_elect_exactly_one_first() {
    const N: usize = 6;
    let n = name("race");
    let barrier = Arc::new(Barrier::new(N));
    let (tx, rx) = mpsc::channel::<Vec<PathBuf>>();
    let threads: Vec<_> = (0..N)
        .map(|i| {
            let (n, barrier, tx) = (n.clone(), Arc::clone(&barrier), tx.clone());
            thread::spawn(move || {
                let args = LaunchArgs {
                    paths: vec![cwd().join(format!("r{i}.exe"))],
                    ..Default::default()
                };
                barrier.wait();
                match launch::start(&args, &n, &cwd()) {
                    Ok(Start::Primary(mut l)) => {
                        l.serve(move |fwd| {
                            if let Some(p) = fwd.accept() {
                                let _ = tx.send(p);
                            }
                            true
                        });
                        Some(l)
                    }
                    Ok(Start::Forwarded) => None,
                    Ok(Start::Standalone) => panic!("standalone"),
                    Err(e) => panic!("{e}"),
                }
            })
        })
        .collect();
    drop(tx);
    let firsts: Vec<Listener> = threads.into_iter().filter_map(|t| t.join().unwrap()).collect();
    assert_eq!(firsts.len(), 1, "exactly one first");
    let mut got: Vec<PathBuf> = Vec::new();
    for _ in 0..N - 1 {
        got.extend(rx.recv_timeout(WAIT).expect("every other launch was delivered"));
    }
    assert_eq!(got.len(), N - 1);
}

/// Пересланный (относительный) путь — вкладка App тем же путём, что
/// аргументы старта и «Файл → Открыть».
#[test]
fn a_forwarded_path_opens_a_tab() {
    let Some(sample) = corpus("calls-x64-O2.exe") else { return };
    let dir = sample.parent().unwrap().to_path_buf();
    let file = PathBuf::from(sample.file_name().unwrap());
    let h = GuiHarness::start_with(HarnessOptions { host: false, ..HarnessOptions::default() });

    let n = name("tab");
    let mut held = first(&n);
    let rx = serve_to_channel(&mut held);
    assert_eq!(client(&n).forward(&dir, &[file]).unwrap(), Delivery::Accepted);
    let paths = rx.recv_timeout(WAIT).unwrap();
    assert_eq!(paths, vec![dir.join(sample.file_name().unwrap())]);
    h.forward(paths);
    assert!(h.wait_tab(&sample, HANG).is_some(), "{} never opened", sample.display());
    assert_eq!(h.tab_count(Path::new(&sample)), 1);
}

// ---- настоящий `vect-ui.exe` (окна не открывает: замок держит тест) ----

/// Замок собранного бинаря — у теста. Занят кем-то ещё (запущенный
/// отладочный GUI) — `None`: тест пропускается, чужой GUI не трогается.
fn hold_the_binary_lock() -> Option<(Listener, PathBuf)> {
    let exe = PathBuf::from(env!("CARGO_BIN_EXE_vect-ui"));
    let n = InstanceName::for_exe(&exe).unwrap();
    match single_instance::acquire(&n).ok()? {
        Acquired::First(l) => Some((l, exe)),
        Acquired::Running(_) => {
            eprintln!("skip: a vect-ui from {} is running", exe.display());
            None
        }
    }
}

/// Второй запуск бинаря: пути — абсолютные от его `cwd`, выход 0.
#[test]
fn the_binary_forwards_its_paths_and_exits_zero() {
    let Some((mut held, exe)) = hold_the_binary_lock() else { return };
    let rx = serve_to_channel(&mut held);
    let dir = cwd();
    let out = vect_perf::app_dir::test_command(&exe)
        .args(["rel.exe", "--", "--odd-name.dll"])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", String::from_utf8_lossy(&out.stderr));
    let got = rx.recv_timeout(WAIT).unwrap();
    let canon = |p: &Path| p.canonicalize().unwrap_or_else(|_| p.to_path_buf());
    let want = [dir.join("rel.exe"), dir.join("--odd-name.dll")];
    assert_eq!(got.len(), 2);
    for (g, w) in got.iter().zip(&want) {
        assert!(g.is_absolute(), "{}", g.display());
        assert_eq!(g.file_name(), w.file_name());
        assert_eq!(canon(g.parent().unwrap()), canon(w.parent().unwrap()));
    }
}

/// Запущенный GUI не принял пути — выход 2 с понятной причиной.
#[test]
fn the_binary_exits_two_when_the_running_instance_does_not_take_the_paths() {
    let Some((mut held, exe)) = hold_the_binary_lock() else { return };
    // UI «завис»: пересылка лежит непринятой.
    let parked: Arc<Mutex<Vec<Forwarded>>> = Arc::default();
    let park = Arc::clone(&parked);
    held.serve_with(
        move |fwd| {
            park.lock().unwrap().push(fwd);
            true
        },
        Duration::from_millis(100),
    );
    let out = vect_perf::app_dir::test_command(&exe).arg("x.exe").output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("did not respond") && err.contains("--new-instance"), "{err}");
    assert_eq!(parked.lock().unwrap().len(), 1);
}

/// Справка и неизвестный флаг — без окна и без замка.
#[test]
fn the_binary_prints_help_and_rejects_unknown_flags() {
    let exe = env!("CARGO_BIN_EXE_vect-ui");
    let out = vect_perf::app_dir::test_command(exe).arg("--help").output().unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out.stdout).contains("--new-instance"));
    let out = vect_perf::app_dir::test_command(exe).arg("--bogus").output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("unknown option --bogus"));
}
