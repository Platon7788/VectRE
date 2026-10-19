//! MG-3 (спек MG §5.1–5.2): чтения агента MCP в пуле GUI.
//!
//! - очередь: High ▸ Agent (доля `max(1, N/2)`) ▸ Mid ▸ Bulk (одна) ▸ Low ▸
//!   Background;
//! - **клик пользователя не ждёт агента**: при занятой доле и очереди
//!   агента задание High стартует на свободном потоке сразу (замер — в
//!   выводе теста, `--nocapture`);
//! - вкладку закрыли — ждущее и идущее чтение агента отвечают «closed in the
//!   GUI»; хост остановлен — «VectRE GUI is closing».
//!
//! Задания — настоящие [`vect_mcp::AgentJob`] (`testkit::agent_job`) или
//! поставленные настоящим GUI-бэкендом vect-mcp (`Workspace::gui` →
//! `ImageSlot::with_db`) через связь хоста ([`crate::mcp_host::UiLink`]).

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

use tokio_util::sync::CancellationToken;
use vect_mcp::testkit::{JobOutcome, agent_job};
use vect_mcp::{AgentPriority, GuiContext, ReadError, TabInfo, TabRef, TabState, Workspace};

use super::queue::{agent_limit, quick_extra};
use super::{Job, JobPriority, Msg, PriQueues, Worker};
use crate::mcp_host::{Bridge, UiLink};

/// Предохранитель ожиданий по сигналу — не мера скорости.
const HANG: Duration = Duration::from_secs(120);

/// Предел старта клика при занятой доле агента (спек MG §5.2: «клик
/// пользователя всегда находит свободный поток»). Замер — единицы
/// миллисекунд; предел — с запасом на загруженную машину.
const CLICK_BOUND: Duration = Duration::from_millis(250);

fn corpus(name: &str) -> Option<PathBuf> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build").join(name);
    if path.is_file() {
        Some(path)
    } else {
        vect_image::test_input::missing(format_args!("{}: not present", path.display()));
        None
    }
}

/// Задание агента с меткой `label` (в поле `image_id`) — только для очереди.
fn queued_agent(label: u64, prio: AgentPriority) -> Job {
    let (job, _) = agent_job(|_, _| {});
    Job::Agent { image_id: label, prio, job }
}

fn label(job: Option<(u64, Job)>) -> Option<&'static str> {
    job.map(|(_, j)| match j {
        Job::Agent { image_id: 1, .. } => "A1",
        Job::Agent { image_id: 2, .. } => "A2",
        Job::Agent { image_id: 3, .. } => "A3",
        Job::Agent { image_id: 21, .. } => "Q1",
        Job::Agent { image_id: 22, .. } => "Q2",
        Job::Agent { image_id: 11, .. } => "B1",
        Job::Agent { image_id: 12, .. } => "B2",
        Job::DataNames { .. } => "M",
        Job::LoadStrings { .. } => "M2",
        Job::CloseImage { .. } => "H",
        Job::Snapshot { light: true, .. } => "L",
        _ => "?",
    })
}

#[test]
fn the_agent_queue_sits_between_high_and_mid_within_its_share() {
    use AgentPriority::{Bulk, Interactive};
    assert!(JobPriority::High < JobPriority::Agent);
    assert!(JobPriority::Agent < JobPriority::Mid);
    assert!(JobPriority::Mid < JobPriority::Bulk);
    assert!(JobPriority::Bulk < JobPriority::Low);
    assert_eq!(agent_limit(2), 1);
    assert_eq!(agent_limit(3), 1);
    assert_eq!(agent_limit(8), 4);

    let mut q = PriQueues::with_agent_limit(2, 0);
    q.push_tagged(0, light_snapshot());
    q.push_tagged(0, queued_agent(11, Bulk));
    q.push_tagged(0, queued_agent(12, Bulk));
    q.push_tagged(0, Job::DataNames { image_id: 9 });
    for a in 1..=3 {
        q.push_tagged(0, queued_agent(a, Interactive));
    }
    q.push_tagged(0, Job::CloseImage { image_id: 9 });
    assert_eq!(job_priority_of(&queued_agent(1, Interactive)), JobPriority::Agent);
    assert_eq!(job_priority_of(&queued_agent(1, Bulk)), JobPriority::Bulk);

    // Пользователь первым, затем агент в своей доле (2), затем Mid, одна
    // перепись, Low; третий агент и вторая перепись ждут своего места.
    let order: Vec<_> = std::iter::from_fn(|| label(q.pop_tagged())).collect();
    assert_eq!(order, ["H", "A1", "A2", "M", "B1", "L"]);
    q.agent_finished(Interactive);
    assert_eq!(label(q.pop_tagged()), Some("A3"));
    assert_eq!(label(q.pop_tagged()), None, "the bulk share is still taken");
    q.agent_finished(Bulk);
    assert_eq!(label(q.pop_tagged()), Some("B2"));

    // Mid за агентом, пока есть место в доле; на пределе — Mid идёт вперёд.
    let mut q = PriQueues::with_agent_limit(1, 0);
    q.push_tagged(0, Job::DataNames { image_id: 9 });
    q.push_tagged(0, queued_agent(1, Interactive));
    q.push_tagged(0, queued_agent(2, Interactive));
    q.push_tagged(0, Job::LoadStrings { image_id: 9 });
    let order: Vec<_> = std::iter::from_fn(|| label(q.pop_tagged())).collect();
    assert_eq!(order, ["A1", "M", "M2"]);
}

/// MCP-1 (остаток 7c): короткое чтение агента не ждёт за длинными —
/// декомпиляции соседей заняли долю, `disasm` идёт на месте сверх неё;
/// длинные это место не берут никогда.
#[test]
fn a_quick_agent_read_does_not_wait_behind_long_ones() {
    use AgentPriority::{Interactive, Quick};
    assert!(JobPriority::High < JobPriority::AgentQuick);
    assert!(JobPriority::AgentQuick < JobPriority::Agent);
    assert_eq!((quick_extra(2), quick_extra(3), quick_extra(4), quick_extra(16)), (0, 0, 1, 1));
    assert_eq!(job_priority_of(&queued_agent(21, Quick)), JobPriority::AgentQuick);

    let mut q = PriQueues::with_agent_limit(2, 1);
    for a in 1..=3 {
        q.push_tagged(0, queued_agent(a, Interactive));
    }
    let order: Vec<_> = std::iter::from_fn(|| label(q.pop_tagged())).collect();
    assert_eq!(order, ["A1", "A2"], "long reads stay within the share");
    q.push_tagged(0, queued_agent(21, Quick));
    q.push_tagged(0, queued_agent(22, Quick));
    assert_eq!(label(q.pop_tagged()), Some("Q1"), "the place above the share");
    assert_eq!(label(q.pop_tagged()), None, "the share and its extra place are taken");
    q.agent_finished(Quick);
    assert_eq!(label(q.pop_tagged()), Some("Q2"), "quick before the waiting long read");
    q.agent_finished(Interactive);
    assert_eq!(label(q.pop_tagged()), Some("A3"));
}

fn light_snapshot() -> Job {
    Job::Snapshot {
        image_id: 9,
        addr: 0x1000,
        rva: 0x1000,
        names: Arc::default(),
        display: vect_db::NameDisplay::default(),
        frame_names: false,
        prev_addr: None,
        next_addr: None,
        light: true,
        background: false,
        generation: 0,
        open_gen: 0,
        names_version: 0,
    }
}

fn job_priority_of(job: &Job) -> JobPriority {
    super::job_priority(job)
}

/// Засов: чтения агента держатся в нём, пока тест не откроет; считает
/// одновременные.
#[derive(Default)]
struct Gate {
    open: Mutex<bool>,
    cv: Condvar,
    running: AtomicUsize,
    peak: AtomicUsize,
    entered: AtomicUsize,
}

impl Gate {
    fn hold(&self) {
        let now = self.running.fetch_add(1, Ordering::SeqCst) + 1;
        self.peak.fetch_max(now, Ordering::SeqCst);
        self.entered.fetch_add(1, Ordering::SeqCst);
        let open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
        let _open =
            self.cv.wait_timeout_while(open, HANG, |o| !*o).unwrap_or_else(PoisonError::into_inner);
        self.running.fetch_sub(1, Ordering::SeqCst);
    }

    fn release(&self) {
        *self.open.lock().unwrap_or_else(PoisonError::into_inner) = true;
        self.cv.notify_all();
    }

    fn wait_entered(&self, n: usize) {
        let deadline = Instant::now() + HANG;
        while self.entered.load(Ordering::SeqCst) < n {
            assert!(Instant::now() < deadline, "agent reads never started");
            std::thread::sleep(Duration::from_millis(1));
        }
    }
}

/// Пул из `threads` потоков, слот образа корпуса `name` под эпохой
/// `epoch`, связь хоста и GUI-бэкенд vect-mcp над ней.
struct Fixture {
    worker: Worker,
    link: Arc<UiLink>,
    ws: Arc<Workspace>,
    tab: TabRef,
}

const IMAGE: u64 = 7;

fn fixture(threads: usize, name: &str, epoch: u64) -> Option<Fixture> {
    let path = corpus(name)?;
    let worker = Worker::spawn_with_threads(threads, || {});
    worker.send_tagged(
        epoch,
        Job::LoadFunctions {
            image_id: IMAGE,
            path: path.clone(),
            pdb: None,
            overlay: BTreeMap::new(),
            project: None,
            sha: None,
            identity: None,
        },
    );
    let deadline = Instant::now() + HANG;
    loop {
        assert!(Instant::now() < deadline, "the slot never opened");
        match worker.recv_tagged_within(Duration::from_millis(50)) {
            Some((_, Msg::Functions { .. })) => break,
            Some((_, Msg::Failed { err, .. })) => panic!("{err}"),
            _ => {}
        }
    }
    let image = worker.with_slot(IMAGE, |db, img| Arc::clone(img.parsed(db))).expect("slot");
    let (bridge, _rx) = Bridge::new(Arc::new(|| {}), Arc::default());
    let tab = TabRef { gui_id: IMAGE, epoch };
    bridge.ctx.publish(GuiContext {
        version: 0,
        view_version: 0,
        projects: Vec::new(),
        active_project: None,
        following: Vec::new(),
        close_requests: Vec::new(),
        samples_dir: None,
        tabs: vec![TabInfo {
            tab,
            path: vect_project::canonical_path(&path).unwrap_or(path),
            state: TabState::Ready,
            functions: None,
            analyzed: 0,
            names_version: 0,
            project: None,
            store: None,
            highlights: 0,
            image: Some(image),
            open_report: None,
            analysis: vect_mcp::TabAnalysis::default(),
        }],
        current: None,
    });
    let link = UiLink::new(worker.port(), bridge);
    let ws = Arc::new(Workspace::gui(Arc::clone(&link) as Arc<dyn vect_mcp::GuiLink>));
    Some(Fixture { worker, link, ws, tab })
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap()
}

/// Ждать ответа пула `want` (другие — мимо); время до него.
fn time_to(worker: &Worker, want: impl Fn(&Msg) -> bool) -> Duration {
    let t0 = Instant::now();
    loop {
        assert!(t0.elapsed() < HANG, "no reply");
        if let Some((_, msg)) = worker.recv_tagged_within(Duration::from_millis(50))
            && want(&msg)
        {
            return t0.elapsed();
        }
    }
}

/// Спек MG §5.2: доля агента занята долгими чтениями, ещё четыре ждут в
/// очереди агента — клик пользователя (High) и поиск (Mid) стартуют на
/// свободных потоках сразу; одновременно у агента — не больше доли.
#[test]
fn a_user_click_starts_while_the_agent_share_is_busy() {
    let Some(fx) = fixture(4, "calls-x64-O2.exe", 5) else { return };
    let port = fx.worker.port();
    let gate = Arc::new(Gate::default());
    let mut outcomes = Vec::new();
    for _ in 0..6 {
        let gate = Arc::clone(&gate);
        let (job, out) = agent_job(move |_, _| gate.hold());
        port.run_agent(fx.tab, AgentPriority::Interactive, job).expect("the tab is open");
        outcomes.push(out);
    }
    gate.wait_entered(2);
    std::thread::sleep(Duration::from_millis(50));
    assert_eq!(gate.entered.load(Ordering::SeqCst), 2, "the agent share of 4 threads is 2");

    let click = {
        fx.worker.send(Job::CloseImage { image_id: 999 });
        time_to(&fx.worker, |m| matches!(m, Msg::ImageClosed { image_id: 999 }))
    };
    let search = {
        fx.worker.send_tagged(5, Job::DataNames { image_id: IMAGE });
        time_to(&fx.worker, |m| matches!(m, Msg::DataNames { .. }))
    };
    println!(
        "MG-3 responsiveness: 2 agent reads running, 4 queued — a High job answered in {:.2} ms, \
         a Mid job in {:.2} ms (bound {} ms)",
        click.as_secs_f64() * 1e3,
        search.as_secs_f64() * 1e3,
        CLICK_BOUND.as_millis(),
    );
    assert!(click < CLICK_BOUND, "a user click waited {click:?} behind the agent");
    assert!(search < CLICK_BOUND, "a search waited {search:?} behind the agent");

    gate.release();
    for out in outcomes {
        assert_eq!(out.wait(), JobOutcome::Ran);
    }
    assert_eq!(gate.peak.load(Ordering::SeqCst), 2, "never more than the agent share");
}

/// Перепись агента — одна одновременно, в долю интерактивных не входит:
/// при занятой переписи чтение агента идёт.
#[test]
fn agent_census_runs_one_at_a_time_beside_interactive_reads() {
    let Some(fx) = fixture(4, "calls-x64-O2.exe", 6) else { return };
    let port = fx.worker.port();
    let bulk = Arc::new(Gate::default());
    let mut outcomes = Vec::new();
    for _ in 0..3 {
        let bulk = Arc::clone(&bulk);
        let (job, out) = agent_job(move |_, _| bulk.hold());
        port.run_agent(fx.tab, AgentPriority::Bulk, job).unwrap();
        outcomes.push(out);
    }
    bulk.wait_entered(1);
    let (job, read) = agent_job(|_, _| {});
    port.run_agent(fx.tab, AgentPriority::Interactive, job).unwrap();
    assert_eq!(read.wait(), JobOutcome::Ran, "an interactive read passes a busy census");
    std::thread::sleep(Duration::from_millis(30));
    assert_eq!(bulk.entered.load(Ordering::SeqCst), 1);
    bulk.release();
    for out in outcomes {
        assert_eq!(out.wait(), JobOutcome::Ran);
    }
    assert_eq!(bulk.peak.load(Ordering::SeqCst), 1);
}

/// Чтение агента, которое крутит запросы salsa, пока его не остановят.
fn spinning_read(
    ws: &Arc<Workspace>,
    started: &Arc<AtomicUsize>,
) -> impl std::future::Future<Output = Result<usize, ReadError>> + Send + 'static {
    let (_, slot) = ws.list().pop().expect("the tab is listed");
    let started = Arc::clone(started);
    async move {
        slot.with_db(CancellationToken::new(), move |db, img| {
            started.fetch_add(1, Ordering::SeqCst);
            loop {
                let n = vect_db::queries::functions(db, img).len();
                std::thread::sleep(Duration::from_millis(1));
                if n == usize::MAX {
                    return n;
                }
            }
        })
        .await
    }
}

/// Спек MG §15: вкладку закрыли, пока агент читает, — и идущее (его запрос
/// salsa остановлен), и ждущее в очереди чтение отвечают «closed in the
/// GUI»; новое — сразу так же.
#[test]
fn closing_the_tab_answers_closed_to_running_and_queued_agent_reads() {
    let Some(fx) = fixture(2, "calls-x64-O2.exe", 8) else { return };
    let rt = runtime();
    let started = Arc::new(AtomicUsize::new(0));
    // Доля 2 потоков — 1: первое чтение идёт, второе ждёт в очереди.
    let running = rt.spawn(spinning_read(&fx.ws, &started));
    let queued = rt.spawn(spinning_read(&fx.ws, &started));
    let deadline = Instant::now() + HANG;
    while started.load(Ordering::SeqCst) < 1 {
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(1));
    }
    let t0 = Instant::now();
    fx.worker.send_tagged(fx.tab.epoch, Job::CloseImage { image_id: IMAGE });
    let closed = ReadError::Closed("calls-x64-O2.exe".into());
    assert_eq!(rt.block_on(running).unwrap(), Err(closed.clone()));
    assert_eq!(rt.block_on(queued).unwrap(), Err(closed.clone()));
    println!("MG-3: a closed tab answered its agent reads in {:?}", t0.elapsed());
    assert_eq!(started.load(Ordering::SeqCst), 1, "the queued read never ran on the closed tab");
    assert_eq!(rt.block_on(spinning_read(&fx.ws, &started)), Err(closed));
}

/// Спек MG §13: хост останавливается — идущее и ждущее чтение агента
/// получают «VectRE GUI is closing», а не обрыв и не вечное ожидание.
#[test]
fn stopping_the_host_answers_gui_is_closing_to_agent_reads() {
    let Some(fx) = fixture(2, "calls-x64-O2.exe", 9) else { return };
    let rt = runtime();
    let started = Arc::new(AtomicUsize::new(0));
    let running = rt.spawn(spinning_read(&fx.ws, &started));
    let queued = rt.spawn(spinning_read(&fx.ws, &started));
    let deadline = Instant::now() + HANG;
    while started.load(Ordering::SeqCst) < 1 {
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(1));
    }
    fx.link.close();
    assert_eq!(rt.block_on(running).unwrap(), Err(ReadError::GuiGone));
    assert_eq!(rt.block_on(queued).unwrap(), Err(ReadError::GuiGone));
    // Пул GUI жив: задание пользователя по-прежнему исполняется.
    fx.worker.send(Job::CloseImage { image_id: 999 });
    let _ = time_to(&fx.worker, |m| matches!(m, Msg::ImageClosed { image_id: 999 }));
}
