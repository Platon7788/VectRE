use std::sync::atomic::AtomicBool;

use super::*;

#[test]
fn the_default_ceiling_and_its_trip_point_follow_the_design() {
    assert_eq!(Ceiling::default_for(64 * GIB).hard, 64 * GIB / 10 * 6, "0.6 × RAM on 64 GiB");
    assert_eq!(Ceiling::default_for(8 * GIB).hard, 4 * GIB, "RAM − 4 GiB on 8 GiB");
    assert_eq!(Ceiling::default_for(4 * GIB).hard, Ceiling::MIN, "never below 2 GiB");
    assert_eq!(Ceiling::range(64 * GIB), (2 * GIB, 64 * GIB / 10 * 9));
    assert_eq!(Ceiling::clamped(GIB, 64 * GIB).hard, 2 * GIB);
    assert_eq!(Ceiling::clamped(80 * GIB, 64 * GIB).hard, 64 * GIB / 10 * 9);
    // Зазор до потолка — max(1 ГиБ, 10 %).
    assert_eq!(Ceiling { hard: 40 * GIB }.trip_at(), 36 * GIB);
    assert_eq!(Ceiling { hard: 4 * GIB }.trip_at(), 3 * GIB);
    let c = Ceiling { hard: 40 * GIB };
    assert_eq!(c.pressure(20 * GIB), Pressure::Normal);
    assert_eq!(c.pressure(28 * GIB), Pressure::Shrink);
    assert_eq!(c.pressure(32 * GIB), Pressure::Shed);
    assert_eq!(c.pressure(36 * GIB), Pressure::Trip);
}

static FAKE: AtomicU64 = AtomicU64::new(0);

fn fake() -> Option<u64> {
    Some(FAKE.load(Ordering::Relaxed))
}

struct Levels(Mutex<Vec<Pressure>>);

impl Shedder for Levels {
    fn level(&self, p: Pressure) {
        lock(&self.0).push(p);
    }
}

fn wait_until(what: &str, f: impl Fn() -> bool) {
    let t = Instant::now();
    while !f() {
        assert!(t.elapsed() < Duration::from_secs(30), "{what}");
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Срыв останавливает работу с наибольшим ростом с её начала, отказ
/// называет её и числа; тот же корень потом отказывает сразу, пока не
/// повтор или новый потолок; ступени доходят до сбрасывателей.
#[test]
fn a_trip_stops_the_largest_grower_and_remembers_its_root() {
    FAKE.store(GIB, Ordering::Relaxed);
    let g = Governor::with_source(Ceiling { hard: 10 * GIB }, Duration::from_millis(1), None, fake);
    let levels = Arc::new(Levels(Mutex::new(Vec::new())));
    g.register(0, levels.clone());
    let flag = |f: &Arc<AtomicBool>| {
        let f = Arc::clone(f);
        Box::new(move || f.store(true, Ordering::SeqCst)) as Stop
    };
    let (old, young) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false)));
    let t_old = g.enter("warm signatures (a.exe)", false, flag(&old)).expect("enters");
    FAKE.store(5 * GIB, Ordering::Relaxed);
    let t_young = g.enter("listing chunk (a.exe)", false, flag(&young)).expect("enters");
    FAKE.store(9 * GIB + GIB / 2, Ordering::Relaxed);
    wait_until("the old work stopped", || old.load(Ordering::SeqCst));
    assert!(!young.load(Ordering::SeqCst), "one at a time, the largest grower first");
    let r = t_old.tripped().expect("a refusal");
    assert_eq!(r.root, "warm signatures (a.exe)");
    assert!(!r.repeat);
    let text = r.to_string();
    assert!(text.starts_with("memory_ceiling: warm signatures (a.exe) stopped"), "{text}");
    assert!(text.contains("of the 10.0 GiB"), "{text}");
    assert!(t_young.tripped().is_none());
    assert_eq!(g.pressure(), Pressure::Trip);
    wait_until("the shedders saw the ladder", || lock(&levels.0).last() == Some(&Pressure::Trip));
    // Память отпущена: следующая не останавливается.
    drop(t_old);
    FAKE.store(GIB, Ordering::Relaxed);
    wait_until("back to normal", || g.pressure() == Pressure::Normal);
    assert!(!young.load(Ordering::SeqCst));
    // Повтор того же корня — отказ сразу; явный повтор — идёт.
    let again = g.enter("warm signatures (a.exe)", false, Box::new(|| {}));
    let r = again.err().expect("refused at once");
    assert!(r.repeat && r.to_string().contains("not repeated automatically"), "{r}");
    let retried = g.enter("warm signatures (a.exe)", true, Box::new(|| {}));
    assert!(retried.is_ok(), "an explicit retry runs");
    drop(retried);
    // Сорвался снова — новый потолок забывает корни.
    lock(&g.0.tripped_roots).insert("census (a.exe)".into());
    g.set_ceiling(Ceiling { hard: 20 * GIB });
    assert!(g.enter("census (a.exe)", false, Box::new(|| {})).is_ok());
    drop(t_young);
}

#[test]
fn without_a_governor_the_ticket_is_inert() {
    let t = Ticket::inert();
    assert!(t.tripped().is_none());
}

/// C6: процесс в Job Object сторожа не получает памяти сверх потолка —
/// выделение отказано, машина не исчерпывается. Ребёнок — этот же
/// тест-бинарь (предел ставится на процесс навсегда, родителю он не нужен);
/// заодно — вложенность: `cargo test` уже держит процессы в своём задании.
#[cfg(all(windows, feature = "measure"))]
#[test]
fn the_job_object_refuses_memory_past_the_ceiling() {
    const NAME: &str = "governor::tests::the_job_object_refuses_memory_past_the_ceiling";
    if std::env::var_os("VECT_GOVERNOR_JOB_CHILD").is_some() {
        limit_process_memory(512 << 20).expect("the Job Object");
        let mut small = Vec::<u8>::new();
        let small_ok = small.try_reserve_exact(64 << 20).is_ok();
        let mut big = Vec::<u8>::new();
        let refused = big.try_reserve_exact(1 << 30).is_err();
        println!("JOB-CHILD small_ok={small_ok} refused={refused}");
        return;
    }
    let exe = std::env::current_exe().expect("the test binary");
    let out = std::process::Command::new(exe)
        .args([NAME, "--exact", "--nocapture", "--test-threads=1"])
        .env("VECT_GOVERNOR_JOB_CHILD", "1")
        .output()
        .expect("the child runs");
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains("JOB-CHILD small_ok=true refused=true"),
        "{text}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// MEM-2: подмена ступени для тестов и замеров — видна всем хостам
/// процесса через [`current_pressure`], снимается `None`.
#[test]
fn the_pressure_override_is_seen_and_lifted() {
    override_pressure(Some(Pressure::Shed));
    assert_eq!(current_pressure(), Pressure::Shed);
    override_pressure(None);
    assert_eq!(current_pressure(), global().map_or(Pressure::Normal, Governor::pressure));
}
