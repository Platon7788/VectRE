//! Рабочий поток: открытие образа и salsa-запросы `functions` / listing /
//! decompile / `call_gaph` / поиск.
//!
//! UI-поток этот модуль не зовёт синхронно — только шлёт `Job` и забирает
//! `Msg`. После каждой `Msg` вызывается `wake`, чтобы поднять
//! `ControlFlow::Wait`. Overlay в salsa не пишется: карта имён — аргумент
//! свёртки, ключ overlay — RVA (`addr - image_base`).

use std::collections::BTreeMap;
use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::path::Path;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use vect_db::queries::{Function, cfg as cfg_of, functions as functions_of};
use vect_db::{
    Database, ImageInput, Listing, SearchMode, SearchQuery, call_graph, decompile_with_names,
    listing, search_with as search_db,
};
use vect_print::decompile_text;
#[cfg(test)]
use vect_project::ImageKind;

#[cfg(test)]
use egui_listing::LineKind;
use egui_listing::{Line, Xref, XrefKind};
use vect_disasm::Flow;

use crate::analysis::AnalysisPhase;

#[cfg(test)]
mod agent_test;
mod banner;
#[cfg(test)]
mod barrier_test;
mod chunk;
#[cfg(test)]
mod chunk_probe;
mod discovery;
mod dispatch;
#[cfg(test)]
mod exit_tests;
mod handle;
#[cfg(test)]
mod names_parity_test;
mod opened;
mod perf;
mod project_jobs;
mod protocol;
mod queue;
mod seeds;
mod slots;
#[cfg(test)]
mod tests;
use crate::line_build::{self, NameCtx, hex_bytes};
use crate::listing_doc::DocSection;
use crate::project_writer::{ProjectWriter, WriterHandle};
#[cfg(test)]
use crate::view::SCRATCH_IMAGE_ID;
use crate::view::{
    CSpan, CfgBlock, ExportRow, FunctionRow, FunctionSnapshot, ImportRow, ListingInsn,
    LocalTypeKind, SearchHit, TypeRow, XrefRow, rva_of,
};
pub(crate) use banner::exception_code_label;
#[cfg(test)]
use chunk::build_chunk;
use chunk::data_ref_sets;
#[cfg(test)]
pub(crate) use chunk::doc_sections;
use chunk::slot_sections;
#[cfg(test)]
pub(crate) use chunk_probe::ChunkProbe;
use dispatch::route;
use dispatch::run_one;
use opened::NamesMerge;
use opened::merged_names;
pub(crate) use opened::open_job_image;
#[cfg(test)]
use opened::open_slot;
#[cfg(test)]
use opened::read_hook;
use opened::slot_for;
pub use protocol::{Job, Msg, ProjectFileOp};
use queue::PriQueues;
#[cfg(test)]
pub use queue::{JobPriority, job_priority};
pub use seeds::SeedsOutcome;
use slots::{L2Upkeep, Slots};

/// Stack of every vect-ui background thread that runs analysis: the pool
/// workers and the project writer.
///
/// Rust's default for spawned threads is 2 MiB (or `RUST_MIN_STACK`). The
/// decompiler, structurer and printer recurse over expression and region
/// nesting; a deep-but-legal function (512 nested levels) takes ~1.3 MB in a
/// debug build, uncomfortably close to that default, and a stack overflow is
/// an abort of the whole app, not a caught panic. 8 MiB matches the Linux
/// main-thread default and gives headroom several times over. It is address
/// space, committed only as touched, so eight idle workers cost nothing.
pub(crate) const WORKER_STACK_SIZE: usize = 8 * 1024 * 1024;

/// `thread::Builder` for an analysis thread: named, [`WORKER_STACK_SIZE`].
pub(crate) fn analysis_thread(name: impl Into<String>) -> thread::Builder {
    thread::Builder::new().name(name.into()).stack_size(WORKER_STACK_SIZE)
}

pub struct Worker {
    jobs: Arc<JobInbox>,
    /// LOG-1: потоки пула — их CPU за время автоанализа образа.
    pool: Arc<vect_perf::ThreadGroup>,
    msgs: Receiver<(u64, Msg)>,
    /// Потоки пула — `shutdown` ждёт их на выходе (UI-C-11 / ENG-7).
    threads: Vec<thread::JoinHandle<()>>,
    /// UI-C-2: единственный владелец `.vectre` — задания проекта идут ему,
    /// не в пул.
    writer: ProjectWriter,
    project: ProjectSink,
    /// Images the pool holds open (`LoadFunctions` … `CloseImage`) — tests
    /// check that a closed tab's slot is really gone; MG-3: чтения агента
    /// берут клон отсюда ([`WorkerPort`]).
    opened: Arc<Slots>,
}

#[derive(Clone)]
struct Opened {
    db: Database,
    img: ImageInput,
    path: String,
    bits: u32,
    /// Discovery завершилась и `functions_of` больше не будет пересчитывать
    /// (D3). Пока `false`, `build_chunk` идёт линейной развёрткой без
    /// `functions_of` — тот блокируется в salsa на весь discovery в другом
    /// потоке — и без заголовков функций (кроме entry).
    functions_final: Arc<AtomicBool>,
    /// SHA-256 файла образа (hex, lowercase) — считаем однажды при первой
    /// сборке баннера документа (B5). `Arc<OnceLock>` — все клоны слота
    /// делят один результат; повторные `build_chunk` первого чанка
    /// (например, после rename → `doc.clear_chunks()`) не пересчитывают.
    digest: Arc<OnceLock<String>>,
    /// Карта VA IAT-слота → `Dll!Name` для аннотации операндов
    /// листинга. `parsed().imports()` возвращал fresh `Vec` при каждом
    /// вызове (метода больше нет — `imports_slice`), а `import_labels` строил из него `BTreeMap` заново на
    /// каждый snapshot — на 28k заданий автоанализа это 63 × 28k =
    /// 1.8M бесполезных String-аллокаций (F3, аудит autoanalyze).
    /// `Arc<OnceLock>` — тот же паттерн, что у `digest`: все клоны
    /// слота делят одну инициализацию.
    imports_map: Arc<OnceLock<BTreeMap<u64, String>>>,
    /// Баннер документа (шапка B5): считается ровно один раз на слот и
    /// делится через `Arc<OnceLock>` со всеми клонами. До кэша `build_chunk`
    /// и `xrefs_of` для чанка с первой секцией каждый раз перечитывали
    /// PE-разбор, диагностики и (что дороже всего) поднимали SHA-256 —
    /// `slot.digest` вычисляется лениво, но SHA-256 в него попадает
    /// именно первым вызовом `banner_lines`, значит первый чанк платил
    /// эту цену снова после каждого `snapshots_version` bump'а. Плюс
    /// сборка `Vec<Line>` с обёрткой `header_meta_wrapped` — сотни
    /// формат-вызовов. Теперь всё это один раз.
    banner: Arc<OnceLock<Vec<Line>>>,
    /// Секции листинга по возрастанию начала — один раз на слот: у дампа
    /// их 10^5, а чанк раньше собирал их (и индекс документа) заново.
    doc_sections: Arc<OnceLock<Vec<DocSection>>>,
    /// UI-C-19 (аудит 2026-09-23): карта имён App, дополненная метками
    /// IAT-слотов, — для декомпиляции full-снимков. Раньше каждый full-снимок
    /// клонировал 28k-записную карту целиком. Держим и исходный `Arc`: пока
    /// он жив, его адрес не переиспользуется, и сравнение по указателю
    /// честно отвечает «та же карта».
    merged_names: NamesMerge,
    /// UI-V-1: эпоха вкладки, чьим `LoadFunctions` слот открыт. Id образов
    /// проекта у разных проектов совпадают, а discovery старого проекта
    /// может ещё идти, пока новый открывает свой образ с тем же id: слот
    /// младшей эпохи не вытесняет старшую, задание чужой эпохи слот не
    /// видит, `CloseImage` снимает только свою (или более раннюю) эпоху.
    /// `0` — задание без эпохи (тесты воркера).
    epoch: u64,
    /// BD-11: обслуживание L2 базы (модуль `slots`; назрело ли — по счётчику
    /// базы `l2_pending`) — общее у всех клонов слота.
    l2: Arc<L2Upkeep>,
    /// MG-1: seed'ы «Сделать функцией» живого слота — записанные, ждущие
    /// конца discovery, список UI для разницы (модуль `seeds`); общее у всех
    /// клонов слота.
    seeds: seeds::SharedSeeds,
}

/// Канал ответов задания: каждое `Msg` уходит с эпохой задания, чтобы UI
/// отбросил ответы вкладки, которой уже нет (или которая открыта заново
/// с тем же id — UI-V-1).
#[derive(Clone)]
struct Out {
    tx: Sender<(u64, Msg)>,
    epoch: u64,
}

impl Out {
    /// `Err` — UI закрыл приёмник (приложение выходит).
    fn send(&self, msg: Msg) -> Result<(), UiGone> {
        self.tx.send((self.epoch, msg)).map_err(|_| UiGone)
    }
}

/// Приёмник ответов (UI) уже закрыт.
#[derive(Debug)]
struct UiGone;

/// Shared prioritized inbox (Phase A: 1 consumer; Phase B: N workers).
///
/// Замки — профилируемые (`prof_core::sync`): очередь делят UI (подача) и
/// все потоки пула (выборка), её конкуренция видна в виде Locks (F11).
struct JobInbox {
    q: prof_core::sync::Mutex<PriQueues>,
    cv: prof_core::sync::Condvar,
    /// UI-C-11 / ENG-7: пул остановлен — `pop_wait` больше не отдаёт
    /// заданий, потоки выходят из цикла.
    closed: AtomicBool,
    /// Highest interactive (full) Snapshot generation enqueued; older ones skip.
    latest_interactive_gen: AtomicU64,
    /// UI-C-14: эпохи закрытых вкладок. Их задания в очереди выпалываются
    /// при `CloseImage`, запущенные — сверяются с картой в точках отмены
    /// (`LoadFunctions`: до discovery, после неё, в цикле именования; слот
    /// закрытой эпохи в карту не попадает). Эпохи уникальны за сессию,
    /// поэтому множество только растёт (u64 на закрытую вкладку).
    cancelled: prof_core::sync::Mutex<HashSet<u64>>,
    /// UI-C-14: флаги отмены discovery живых эпох ([`JobInbox::cancel_flag`]).
    /// `CloseImage` эпохи (и [`JobInbox::close`]) поднимает флаг и снимает
    /// его из карты — бегущий `functions` раскручивается с
    /// `salsa::Cancelled`, не дожидаясь конца обхода. Замок берётся только
    /// под замком `cancelled`: проверка «эпоха закрыта» и выдача флага
    /// атомарны относительно закрытия.
    cancel_flags: prof_core::sync::Mutex<HashMap<u64, Arc<AtomicBool>>>,
    /// MG-3: остановки идущих заданий агента (эпоха вкладки, номер,
    /// остановка): закрытие эпохи и остановка хоста гасят их — запрос salsa
    /// клона раскручивается, агент получает «слота нет» / «GUI закрывается».
    agent_stops: prof_core::sync::Mutex<Vec<(u64, u64, vect_db::QueryStop)>>,
    next_agent: AtomicU64,
    /// Purged jobs are reported here so the UI can drop their `Loading` slot.
    msgs: Sender<(u64, Msg)>,
}

impl Worker {
    pub fn spawn(wake: impl Fn() + Send + 'static) -> Self {
        let n = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(2).clamp(2, 8);
        Self::spawn_with_threads(n, wake)
    }

    /// Пул ровно из `n` потоков (тесты доли агента задают `n` сами).
    pub(crate) fn spawn_with_threads(n: usize, wake: impl Fn() + Send + 'static) -> Self {
        let (msg_tx, msg_rx) = mpsc::channel();
        let inbox = JobInbox::with_threads(msg_tx.clone(), n);
        let opened: Arc<Slots> = Arc::default();
        // Mutex so wake need not be Sync (pool threads share one callback).
        let wake = Mutex::new(wake);
        let waker: Waker = Arc::new(move || {
            if let Ok(guard) = wake.lock() {
                (guard)();
            }
        });
        let writer = ProjectWriter::spawn();
        let project =
            ProjectSink { writer: writer.handle(), tx: msg_tx.clone(), wake: Arc::clone(&waker) };
        let mut threads = Vec::with_capacity(n);
        let pool = Arc::new(vect_perf::ThreadGroup::new());
        for i in 0..n {
            let group = Arc::clone(&pool);
            let jobs = Arc::clone(&inbox);
            let msgs = msg_tx.clone();
            let opened = Arc::clone(&opened);
            let wake = Arc::clone(&waker);
            let project = project.clone();
            let handle = analysis_thread(format!("vect-ui-worker-{i}"))
                .spawn(move || {
                    group.register_current();
                    run_one(jobs, opened, msgs, project, move || wake())
                })
                .unwrap_or_else(|e| panic!("vect-ui worker thread {i}: {e}"));
            threads.push(handle);
        }
        Self { jobs: inbox, pool, msgs: msg_rx, threads, writer, project, opened }
    }

    /// MG-3: вход пула для GUI-хоста MCP — чтения агента на слотах
    /// ([`WorkerPort::run_agent`]). Клонируемый, живёт в потоках tokio.
    pub(crate) fn port(&self) -> WorkerPort {
        WorkerPort { jobs: Arc::clone(&self.jobs), slots: Arc::clone(&self.opened) }
    }

    /// Потоки пула (LOG-1: CPU пула за время автоанализа).
    pub(crate) fn pool(&self) -> &Arc<vect_perf::ThreadGroup> {
        &self.pool
    }

    /// Задание без эпохи вкладки (открытие файла, проект, тесты).
    pub fn send(&self, job: Job) {
        self.send_tagged(0, job);
    }

    /// Задание от имени вкладки эпохи `epoch` (см. [`Opened::epoch`]).
    /// Задания проекта уходят писателю `.vectre`, остальные — в пул.
    pub fn send_tagged(&self, epoch: u64, job: Job) {
        route(&self.jobs, &self.project, epoch, job);
    }

    /// Клонируемый sender-handle: держит только `Arc<JobInbox>`, без
    /// receiver'а и pool-state. Нужен для потоков, что живут вне UI
    /// (`ProjectWatcher` — file-watcher `.vectre`, из notify-callback'а
    /// шлёт `Job::ReloadProjectOverlay`).
    pub fn sender(&self) -> WorkerSender {
        WorkerSender { jobs: Arc::clone(&self.jobs), project: self.project.clone() }
    }

    /// The pool still holds this image (its database answers snapshots / chunks).
    #[cfg(test)]
    pub fn is_open(&self, image_id: u64) -> bool {
        self.opened.contains(image_id)
    }

    /// Тесты: `f` на базе слота образа; клон уходит до возврата (держать его
    /// дольше — значит задержать барьер записи seed'ов).
    #[cfg(test)]
    pub(crate) fn with_slot<T>(
        &self,
        image_id: u64,
        f: impl FnOnce(&Database, ImageInput) -> T,
    ) -> Option<T> {
        let slot = self.opened.get(image_id)?;
        Some(f(&slot.db, slot.img))
    }

    /// Блокирующее ожидание ответа (тесты): спим на канале, а не опросом
    /// со `sleep` — под нагрузкой опрос с коротким пределом давал ложные
    /// падения. `None` — предел истёк или пул закрыт.
    #[cfg(test)]
    pub fn recv_tagged_within(&self, bound: Duration) -> Option<(u64, Msg)> {
        self.msgs.recv_timeout(bound).ok()
    }

    /// Ответ вместе с эпохой задания, которое его породило.
    pub fn try_recv_tagged(&self) -> Option<(u64, Msg)> {
        self.msgs.try_recv().ok()
    }

    /// UI-C-11 / ENG-7: остановить пул и дождаться потоков не дольше
    /// `timeout`. Discovery заданий с эпохой прерывается флагом отмены
    /// (UI-C-14); прочий долгий запрос прервать нельзя — такой поток
    /// остаётся отсоединённым и умирает с процессом; очередь при этом
    /// уже пуста, новых заданий он не возьмёт. `true` — все потоки вышли.
    ///
    /// Сначала пул закрывается — флаги отмены discovery поднимаются, и
    /// бегущие обходы раскручиваются, пока писатель проекта дописывает всё,
    /// что уже в его очереди (записи не теряются на выходе; ему — весь
    /// `timeout`). Пул ждём не дольше [`POOL_EXIT_WAIT`]: его задания только
    /// читают, терять в них нечего, а неотменяемый долгий запрос не должен
    /// держать окно на экране.
    pub fn shutdown(&mut self, timeout: Duration) -> bool {
        self.jobs.close();
        let flushed = self.writer.shutdown(timeout);
        let deadline = std::time::Instant::now() + timeout.min(POOL_EXIT_WAIT);
        while self.threads.iter().any(|t| !t.is_finished()) {
            if std::time::Instant::now() >= deadline {
                tracing::warn!("worker pool: a job is still running at shutdown — detached");
                self.threads.clear();
                return false;
            }
            thread::sleep(Duration::from_millis(10));
        }
        for t in self.threads.drain(..) {
            if t.join().is_err() {
                tracing::warn!("worker pool thread ended with a panic");
            }
        }
        flushed
    }
}

/// Сколько выход ждёт потоки пула после писателя проекта: discovery
/// отменяется за миллисекунды (флаг смотрят внутри спуска по CFG), прочее
/// — отсоединяется и умирает с процессом.
const POOL_EXIT_WAIT: Duration = Duration::from_millis(750);

impl Drop for Worker {
    /// Потоки пула не переживают свой `Worker`: очередь закрывается,
    /// ждущие потоки выходят. Не ждём — `shutdown` делает это явно на
    /// выходе из программы.
    fn drop(&mut self) {
        self.jobs.close();
    }
}

/// Sender-only handle к `Worker::jobs`. `Clone` дешёвый (`Arc::clone`),
/// `Send + Sync`, безопасно шлётся в watcher-поток.
#[derive(Clone)]
pub struct WorkerSender {
    jobs: Arc<JobInbox>,
    project: ProjectSink,
}

impl WorkerSender {
    pub fn send(&self, job: Job) {
        route(&self.jobs, &self.project, 0, job);
    }

    /// UI-C-9: файл проекта ровно такой, каким его оставил наш писатель, —
    /// событие watcher'а — эхо нашей же записи.
    pub fn is_own_echo(&self, path: &Path) -> bool {
        self.project.writer.is_own_echo(path)
    }
}

/// MG-3 (спек MG §5.1): вход пула для чтений агента MCP. Держит очередь и
/// карту слотов — не UI: задания агента не проходят через UI-поток и не
/// ждут кадра.
#[derive(Clone)]
pub(crate) struct WorkerPort {
    jobs: Arc<JobInbox>,
    slots: Arc<Slots>,
}

impl WorkerPort {
    /// Поставить чтение агента на слот вкладки `tab` (id образа и эпоха
    /// App). Эпоха закрыта — `Err(SlotGone)`; пул остановлен — задание
    /// уронено (вызов получит «VectRE GUI is closing»). Дальше пул либо
    /// исполнит его на клоне слота, либо ответит «слота нет».
    pub(crate) fn run_agent(
        &self,
        tab: vect_mcp::TabRef,
        prio: vect_mcp::AgentPriority,
        job: vect_mcp::AgentJob,
    ) -> Result<(), vect_mcp::SlotGone> {
        if self.jobs.closed.load(Ordering::Relaxed) {
            drop(job);
            return Ok(());
        }
        if self.jobs.is_cancelled(tab.epoch) {
            return Err(vect_mcp::SlotGone);
        }
        self.jobs.push_tagged(tab.epoch, Job::Agent { image_id: tab.gui_id, prio, job });
        Ok(())
    }

    /// Версия списка функций слота вкладки для курсоров агента (спек MG
    /// §15): эпоха вкладки и число записей seed'ов её слота. Звать из
    /// задания агента, пока клон слота жив.
    pub(crate) fn slot_version(&self, tab: vect_mcp::TabRef) -> u64 {
        (tab.epoch << 32) ^ self.slots.write_generation(tab.gui_id)
    }

    /// Хост MCP останавливается: задания агента в очереди — уронить, идущие
    /// — остановить.
    pub(crate) fn drop_agent_work(&self) {
        self.jobs.drop_agent_work();
    }

    /// Пул остановлен (GUI закрывается).
    pub(crate) fn is_closed(&self) -> bool {
        self.jobs.closed.load(Ordering::Relaxed)
    }
}

/// Задание агента на потоке пула (спек MG §5.1): клон слота своей эпохи,
/// `run` под остановкой (её гасят закрытие эпохи и остановка хоста), место
/// в доле — назад при любом исходе. Паники `run` ловит сам; ответа в канал
/// UI нет.
fn run_agent_job(
    opened: &Slots,
    jobs: &JobInbox,
    epoch: u64,
    image_id: u64,
    prio: vect_mcp::AgentPriority,
    job: vect_mcp::AgentJob,
) {
    struct Finished<'a>(&'a JobInbox, vect_mcp::AgentPriority);
    impl Drop for Finished<'_> {
        fn drop(&mut self) {
            self.0.agent_finished(self.1);
        }
    }
    let _finished = Finished(jobs, prio);
    let _zone = prof_core::profile_scope!("job::agent", category = "job");
    let token = jobs.agent_register(epoch, job.stop_handle().clone());
    // Эпоху закрыли, пока задание стояло: остановка уже не дошла бы до него.
    if jobs.is_cancelled(epoch) {
        job.stop_handle().stop();
    }
    match slot_for(opened, image_id, epoch) {
        Some(slot) if !jobs.is_cancelled(epoch) => job.run(&slot.db, slot.img),
        _ => job.slot_gone(),
    }
    jobs.agent_unregister(token);
}

/// Общий будильник UI (зовётся после каждого ответа).
type Waker = Arc<dyn Fn() + Send + Sync>;

/// Выход заданий проекта: писатель `.vectre` + канал ответов UI.
#[derive(Clone)]
struct ProjectSink {
    writer: WriterHandle,
    tx: Sender<(u64, Msg)>,
    wake: Waker,
}

fn xrefs_of(slot: &Opened, addr: u64, names: &BTreeMap<u64, String>) -> (Vec<Xref>, Vec<Xref>) {
    let dis = vect_db::queries::disassembler(slot.bits);
    // D1-F1 (аудит 2026-09-23): срез вместо clone + sort_unstable.
    let funcs: &[u64] = functions_of(&slot.db, slot.img).as_slice();
    let name_of = |f: u64| names.get(&f).cloned().unwrap_or_else(|| format!("sub_{f:X}"));
    let label_at = |site: u64| -> String {
        let i = funcs.partition_point(|&a| a <= site).checked_sub(1);
        match i.map(|i| funcs[i]) {
            Some(f) if f == site => name_of(f),
            Some(f) => format!("{}+{:X}", name_of(f), site - f),
            None => format!("{site:X}"),
        }
    };
    let kind_of = |flow: Flow| match flow {
        Flow::Call => XrefKind::Call,
        Flow::Jump | Flow::CondJump => XrefKind::Jump,
        _ => XrefKind::Read,
    };
    // Инструкции функции `f`, ссылающиеся ровно на `addr`.
    let sites_in = |f: u64, to: &mut Vec<Xref>| {
        let l = listing(&slot.db, slot.img, Function::new(&slot.db, f));
        for b in &l.blocks {
            for i in &b.insns {
                let d = dis.decode_at(&i.bytes, i.addr);
                if d.target == Some(addr) && i.addr != addr {
                    to.push(Xref {
                        addr: i.addr,
                        kind: kind_of(d.flow),
                        label: label_at(i.addr).into(),
                    });
                }
            }
        }
    };

    let mut to = Vec::new();
    if funcs.binary_search(&addr).is_ok() {
        let graph = call_graph(&slot.db, slot.img);
        for &caller in graph.callers.get(&addr).map(Vec::as_slice).unwrap_or(&[]) {
            let before = to.len();
            sites_in(caller, &mut to);
            if to.len() == before {
                // Вызов есть по графу, а места не нашли (косвенный): хотя бы
                // начало вызывающей функции.
                to.push(Xref { addr: caller, kind: XrefKind::Call, label: name_of(caller).into() });
            }
        }
    } else if let Some(i) = funcs.partition_point(|&a| a <= addr).checked_sub(1) {
        sites_in(funcs[i], &mut to);
    }
    // Ссылки на адрес как на данные: инструкции (`push offset`, `mov
    // eax,[g]`), слоты данных (`dd offset g`) и поля-RVA (`dd rva g`).
    for r in data_ref_sets(slot, addr).into_iter().flatten().flat_map(|refs| refs.to(addr)) {
        let (kind, label) = match r.kind {
            vect_db::DataRefKind::Access => (XrefKind::Read, label_at(r.from)),
            vect_db::DataRefKind::Offset => (XrefKind::Offset, label_at(r.from)),
            vect_db::DataRefKind::Pointer | vect_db::DataRefKind::Rva => {
                (XrefKind::Offset, format!("{:X}", r.from))
            }
        };
        to.push(Xref { addr: r.from, kind, label: label.into() });
    }
    to.sort_by_key(|x| x.addr);
    to.dedup_by_key(|x| x.addr);

    let mut from = Vec::new();
    if let Some(i) = funcs.partition_point(|&a| a <= addr).checked_sub(1) {
        let l = listing(&slot.db, slot.img, Function::new(&slot.db, funcs[i]));
        if let Some(insn) = l.blocks.iter().flat_map(|b| b.insns.iter()).find(|i| i.addr == addr) {
            let d = dis.decode_at(&insn.bytes, insn.addr);
            if let Some(t) = d.target
                && t != addr
            {
                from.push(Xref { addr: t, kind: kind_of(d.flow), label: label_at(t).into() });
            }
        }
    }
    (to, from)
}

/// Итог discovery: слот уже лежит в карте воркера (вставили в
/// `on_slot_open`), здесь только то, что нужно для финального
/// `Msg::Functions`.
struct Loaded {
    rows: Vec<FunctionRow>,
    bits: u32,
    base: u64,
    entry: Option<u64>,
}

fn snapshot_of<F>(
    slot: &Opened,
    addr: u64,
    prev_addr: Option<u64>,
    next_addr: Option<u64>,
    light: bool,
    names: &Arc<BTreeMap<u64, String>>,
    report: &mut F,
) -> Result<FunctionSnapshot, String>
where
    F: FnMut(AnalysisPhase, Option<f32>, String),
{
    let _prof = prof_core::profile_scope!("worker::snapshot_of", "{:#x}", addr);
    let f = Function::new(&slot.db, addr);
    if light {
        // Автоанализ — прогрев L1 (CFG функции в базе), а не снимок для
        // показа: ни листинга, ни hex, ни текста. Их строили на каждую
        // функцию, и снимок с ними жил в кэше `ViewState` — на
        // обфусцированном образе это гигабайты (модель памяти,
        // `docs/architecture/2026-09-25-memory-model.md`). Клик по функции
        // просит полный снимок — он и строит представление.
        report(AnalysisPhase::Cfg, Some(0.78), format!("cfg 0x{addr:X}"));
        let _summary = vect_db::function_summary(&slot.db, slot.img, f);
        return Ok(FunctionSnapshot { light: true, ..FunctionSnapshot::default() });
    }
    report(AnalysisPhase::Listing, Some(0.65), format!("listing 0x{addr:X}"));
    let listing = &listing(&slot.db, slot.img, f);
    let listing_text = listing_text(addr, listing);
    let imports = import_labels(slot);
    let mut listing_insns = listing_insns(listing, imports, slot.bits);
    let (listing_prev, listing_prev_name) = neighbor_listing(slot, prev_addr, imports, names);
    let (listing_next, listing_next_name) = neighbor_listing(slot, next_addr, imports, names);
    report(AnalysisPhase::Cfg, Some(0.78), format!("cfg 0x{addr:X}"));
    let graph = cfg_of(&slot.db, slot.img, f);
    let cfg_entry = graph.entry().map(|id| id.index() as u32);
    let cfg: Vec<CfgBlock> = graph
        .blocks()
        .map(|(id, b)| CfgBlock {
            id: id.index() as u32,
            start: b.start,
            end: b.end,
            succs: b.succs.iter().map(|s| s.index() as u32).collect(),
        })
        .collect();
    let base = slot.img.parsed(&slot.db).base();
    // Stage G: deobf-диагностики из `high()` — только у полного снимка
    // (клик по функции); автоанализ их не строит (см. выше).
    let suspicious_kinds = suspicious_kinds_from_high(&slot.db, slot.img, f);
    // Карта с именами IAT-слотов, чтобы декомпилер подставил `Dll!Name`
    // вместо голого адреса, — собрана один раз на карту имён App (UI-C-19),
    // не клоном на каждый снимок.
    let names = merged_names(slot, names);
    // Тело узлов CFG — токенами листинга.
    attach_cfg_lines(slot, addr, listing, &cfg, &names, imports, &mut listing_insns);
    report(AnalysisPhase::Decompile, Some(0.90), format!("decompile 0x{addr:X}"));
    let printed = decompile_with_names(&slot.db, slot.img, f, Some(&names));
    let mut c = decompile_text(&slot.path, slot.bits, addr, &printed);
    let c_header_lines = 1;
    // RV-H H7: предел печати — текст режется по строке, спаны за срезом
    // отбрасываются (строка тела `line` 1-based, за баннером).
    let c_truncated = crate::c_view::truncate_c(&mut c, crate::c_view::C_PRINT_MAX_BYTES);
    let shown_body = c_truncated.map(|t| t.shown_lines.saturating_sub(c_header_lines));
    let spans = printed
        .value
        .spans
        .iter()
        .filter(|s| shown_body.is_none_or(|n| s.line <= n))
        .map(|s| CSpan { line: s.line, addrs: s.addrs.clone() })
        .collect();
    report(AnalysisPhase::Xrefs, Some(0.96), format!("xrefs 0x{addr:X}"));
    let graph = call_graph(&slot.db, slot.img);
    let xrefs_from =
        xref_rows(graph.callers.get(&addr).map(Vec::as_slice).unwrap_or(&[]), base, &names);
    let xrefs_to =
        xref_rows(graph.callees.get(&addr).map(Vec::as_slice).unwrap_or(&[]), base, &names);
    Ok(FunctionSnapshot {
        listing: listing_text,
        listing_insns,
        listing_prev,
        listing_prev_name,
        listing_next,
        listing_next_name,
        light: false,
        c,
        c_header_lines,
        c_truncated,
        spans,
        cfg,
        cfg_entry,
        xrefs_from,
        xrefs_to,
        suspicious_kinds,
        // Ставит `Job::Snapshot` (версия имён `names`).
        names_version: 0,
        // Ставит `ViewState::set_snapshot`.
        seq: 0,
    })
}

/// Битовая маска [`SuspiciousKind`](crate::view::SuspiciousKind) от `vect_deobf` через
/// `vect_db::high()`. Каждый бит установлен, если хотя бы одна
/// диагностика соответствующего рода найдена. `BudgetExhausted` не
/// считается — это про наш потолок, не про подозрительность кода.
fn suspicious_kinds_from_high(db: &Database, img: ImageInput, f: Function<'_>) -> u8 {
    use crate::view::SuspiciousKind;
    use vect_decomp::DiagnosticKind as K;
    let p = vect_db::high(db, img, f);
    let mut mask: u8 = 0;
    for d in &p.diagnostics {
        let bit = match d.kind {
            K::OpaquePredicate => SuspiciousKind::OpaquePredicate as u8,
            K::Flattening => SuspiciousKind::Flattening as u8,
            K::VmDispatcher => SuspiciousKind::VmDispatcher as u8,
            K::IndirectUnresolved => SuspiciousKind::IndirectUnresolved as u8,
            K::OverlappingInstructions => SuspiciousKind::OverlappingInstructions as u8,
            K::SelfModifying => SuspiciousKind::SelfModifying as u8,
            _ => continue,
        };
        mask |= bit;
    }
    mask
}

/// Listing-only for a neighbor function (no CFG / decompile).
fn neighbor_listing(
    slot: &Opened,
    addr: Option<u64>,
    imports: &BTreeMap<u64, String>,
    names: &BTreeMap<u64, String>,
) -> (Vec<ListingInsn>, String) {
    let Some(addr) = addr else {
        return (Vec::new(), String::new());
    };
    let f = Function::new(&slot.db, addr);
    let insns = listing_insns(&listing(&slot.db, slot.img, f), imports, slot.bits);
    let name = names.get(&addr).cloned().unwrap_or_else(|| format!("{addr:#x}"));
    (insns, name)
}

fn xref_rows(addrs: &[u64], base: u64, names: &BTreeMap<u64, String>) -> Vec<XrefRow> {
    addrs
        .iter()
        .map(|&addr| XrefRow {
            addr,
            rva: rva_of(addr, base),
            name: names
                .get(&addr)
                .cloned()
                .unwrap_or_else(|| vect_print::folded_function_name(addr, None, None, None, None)),
        })
        .collect()
}

/// Карта VA IAT-слота → `Dll!Name` для аннотации операндов листинга.
/// Инициализируется один раз на слот (`Opened::imports_map`) — все
/// повторные вызовы возвращают ту же ссылку. См. поле в [`Opened`].
fn import_labels(slot: &Opened) -> &BTreeMap<u64, String> {
    slot.imports_map.get_or_init(|| {
        slot.img
            .parsed(&slot.db)
            .imports_slice()
            .iter()
            .map(|imp| {
                let token = match (imp.name.as_deref(), imp.ordinal) {
                    (Some(name), _) => format!("{}!{name}", imp.dll),
                    (_, Some(ord)) => format!("{}!Ord{ord}", imp.dll),
                    _ => format!("{}!?", imp.dll),
                };
                (imp.iat_addr, token)
            })
            .collect()
    })
}

fn listing_insns(
    listing: &Listing,
    imports: &BTreeMap<u64, String>,
    bits: u32,
) -> Vec<ListingInsn> {
    let mut out = Vec::new();
    for b in &listing.blocks {
        for i in &b.insns {
            let text = match iat_mem_target(i.addr, &i.bytes, bits).and_then(|at| imports.get(&at))
            {
                Some(tok) if !i.text.contains(tok) => format!("{}  {tok}", i.text),
                _ => i.text.clone(),
            };
            out.push(ListingInsn { addr: i.addr, bytes: hex_bytes(&i.bytes), text, line: None });
        }
    }
    out
}

/// Токенизированные строки инструкций для тела узлов CFG: те же
/// `line_build::instruction`, что у листинга, поэтому граф красит токены
/// как листинг. `insns` — из [`listing_insns`] того же `listing` (порядок
/// совпадает). Прыжок на начало блока — `loc_X` (как заголовок узла), на
/// начало функции — `sub_X`/имя; импорт через IAT, которого нет в
/// операндах, — комментарием, как раньше в тексте.
fn attach_cfg_lines(
    slot: &Opened,
    fn_addr: u64,
    listing: &Listing,
    cfg: &[CfgBlock],
    names: &BTreeMap<u64, String>,
    imports: &BTreeMap<u64, String>,
    insns: &mut [ListingInsn],
) {
    let sections = slot_sections(slot);
    let dis = vect_db::queries::disassembler(slot.bits);
    let labels: std::collections::BTreeSet<u64> =
        cfg.iter().map(|b| b.start).filter(|&s| s != fn_addr).collect();
    let funcs = [fn_addr];
    let ctx = NameCtx { names, sections, funcs: &funcs, labels: &labels, data: None };
    let raw = listing.blocks.iter().flat_map(|b| b.insns.iter());
    for (insn, i) in insns.iter_mut().zip(raw) {
        debug_assert_eq!(insn.addr, i.addr);
        let segment =
            crate::data_items::section_in(sections, i.addr).map_or("", |s| s.name.as_str());
        let d = dis.decode_at(&i.bytes, i.addr);
        let mut line = line_build::instruction(&d, &i.bytes, segment, &ctx);
        if let Some(tok) =
            iat_mem_target(i.addr, &i.bytes, slot.bits).and_then(|at| imports.get(&at))
            && !line.operands.iter().any(|t| t.text.contains(tok.as_str()))
        {
            line.comment = Some(egui_listing::Token::new(tok, egui_listing::TokenClass::Comment));
        }
        insn.line = Some(line);
    }
}

/// `call/jmp [IAT]`: x64 RIP-relative `FF 15/25`, x86 абсолютный disp32.
fn iat_mem_target(addr: u64, bytes: &[u8], bits: u32) -> Option<u64> {
    let mut i = 0;
    if bits == 64 && bytes.first().is_some_and(|b| (0x40..=0x4f).contains(b)) {
        i = 1;
    }
    let op = *bytes.get(i)?;
    let modrm = *bytes.get(i + 1)?;
    if op != 0xFF || (modrm != 0x15 && modrm != 0x25) {
        return None;
    }
    let disp = bytes.get(i + 2..i + 6)?;
    let disp = i32::from_le_bytes(disp.try_into().ok()?);
    if bits == 64 {
        addr.checked_add((i + 6) as u64)?.checked_add_signed(i64::from(disp))
    } else {
        Some(disp as u32 as u64)
    }
}

fn listing_text(addr: u64, listing: &Listing) -> String {
    if listing.blocks.is_empty() {
        return format!("{addr:#x}: не код\n");
    }
    let mut text = format!("{addr:#x}: {} blocks\n", listing.blocks.len());
    for b in &listing.blocks {
        let marker = if b.start == addr { "*" } else { " " };
        let succs: Vec<String> = b.succs.iter().map(|s| format!("{s:#x}")).collect();
        let _ = writeln!(text, "{marker} {:#x}..{:#x} -> [{}]", b.start, b.end, succs.join(", "));
        for i in &b.insns {
            let bytes = hex_bytes(&i.bytes);
            let _ = writeln!(text, "{:#018x}  {bytes:<30}  {}", i.addr, i.text);
        }
    }
    text
}

fn search_of(
    slot: &Opened,
    mode: SearchMode,
    query: &str,
    addr: Option<u64>,
    options: &vect_db::SearchOptions,
    overlay: &BTreeMap<u64, String>,
    names: &BTreeMap<u64, String>,
) -> Result<Vec<SearchHit>, String> {
    let q = SearchQuery { mode, query, insn_addr: addr, names, overlay };
    let hits = search_db(&slot.db, slot.img, &q, options).map_err(|e| e.to_string())?;
    let image = slot.img.parsed(&slot.db);
    Ok(crate::search_window::rows_of(hits, image.base(), image.sections()))
}

struct Catalog {
    imports: Vec<ImportRow>,
    exports: Vec<ExportRow>,
    types: Result<Vec<TypeRow>, String>,
}

fn load_catalog(path: &std::path::Path, pdb: Option<&std::path::Path>) -> Result<Catalog, String> {
    let image = open_job_image(path).map_err(|e| format!("parsing {}: {e}", path.display()))?;
    // IMG-11: срезы образа, без промежуточной копии всего списка.
    let imports: Vec<ImportRow> = image
        .imports_slice()
        .iter()
        .map(|i| ImportRow {
            iat_addr: i.iat_addr,
            ordinal: i.ordinal,
            name: i.name.clone().unwrap_or_else(|| {
                i.ordinal.map(|o| format!("ord_{o}")).unwrap_or_else(|| "ord_?".into())
            }),
            library: i.dll.clone(),
            delay: i.delay,
            importer: i.importer.clone(),
        })
        .collect();
    let entry = image.entry_point();
    let mut exports: Vec<ExportRow> = image
        .exports_slice()
        .iter()
        .map(|e| ExportRow {
            name: e.name.clone(),
            aliases: e.aliases.clone(),
            addr: e.addr,
            ordinal: e.ordinal,
            is_entry: entry == Some(e.addr),
        })
        .collect();
    // IDA-parity: `AddressOfEntryPoint` из PE-заголовка — это не
    // экспорт из EAT, а «main entry» образа. IDA показывает его в
    // панели Exports отдельной строкой (`DllEntryPoint`/`start`) даже
    // у DLL с пустой export directory (типичный сценарий). Добавляем
    // синтетическую строку, если entry не совпадает ни с одним из
    // экспортов; имя выбираем по `IMAGE_FILE_DLL`.
    if let Some(ep) = entry
        && !exports.iter().any(|e| e.addr == ep)
    {
        let name = if image.is_dll() { "DllEntryPoint" } else { "EntryPoint" };
        exports.push(ExportRow {
            name: name.to_string(),
            aliases: Vec::new(),
            addr: ep,
            ordinal: 0,
            is_entry: true,
        });
    }
    let pdb_bytes = match pdb {
        Some(p) if p.is_file() => std::fs::read(p).ok(),
        _ => vect_db::sidecar_pdb(path),
    };
    let types = match pdb_bytes {
        None => Ok(Vec::new()),
        Some(bytes) => match vect_types::TypeStore::from_pdb(&bytes) {
            Ok(store) => Ok(vect_print::local_type_entries(&store)
                .into_iter()
                .map(|(id, name, size, definition)| TypeRow {
                    id: id.0,
                    name,
                    size,
                    kind: LocalTypeKind::Struct,
                    definition,
                })
                .collect()),
            Err(e) => Err(e.to_string()),
        },
    };
    Ok(Catalog { imports, exports, types })
}
