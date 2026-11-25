//! Рабочий поток: открытие образа и salsa-запросы `functions` / listing /
//! decompile / `call_gaph` / поиск.
//!
//! UI-поток этот модуль не зовёт синхронно — только шлёт `Job` и забирает
//! `Msg`. После каждой `Msg` вызывается `wake`, чтобы поднять
//! `ControlFlow::Wait`. Overlay в salsa не пишется: карта имён — аргумент
//! свёртки, ключ overlay — RVA (`addr - image_base`).

#[cfg(test)]
mod agent_test;
mod banner;
#[cfg(test)]
mod barrier_test;
pub(crate) mod cache;
mod chunk;
#[cfg(test)]
mod chunk_probe;
mod data_maps;
mod discovery;
mod dispatch;
#[cfg(test)]
mod exit_tests;
mod facts;
mod handle;
mod heaps;
#[cfg(test)]
mod ida_listing;
mod knowledge_jobs;
mod memory;
mod name_views;
#[cfg(test)]
mod names_parity_test;
mod opened;
mod perf;
mod project_jobs;
mod protocol;
mod queue;
mod regions;
mod seeds;
mod slots;
mod snapshot;
#[cfg(test)]
mod tests;
mod warm;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::Duration;

use egui_listing::Line;
#[cfg(test)]
use egui_listing::LineKind;
use vect_db::queries::functions as functions_of;
use vect_db::{Database, ImageInput};
#[cfg(test)]
use vect_project::ImageKind;

use crate::listing_doc::DocSection;
use crate::project_writer::{ProjectWriter, WriterHandle};
#[cfg(test)]
use crate::view::SCRATCH_IMAGE_ID;
use crate::view::{ExportRow, FunctionRow, ImportRow, TypeRow};
#[cfg(test)]
use chunk::build_chunk;
use dispatch::{route, run_one};
use opened::slot_for;
#[cfg(test)]
use opened::{open_slot, read_hook};
use queue::PriQueues;
use slots::{L2Upkeep, Slots};

pub(crate) use banner::exception_code_label;
#[cfg(any(test, feature = "test-harness"))]
pub(crate) use chunk::FIRST_SHOW_NOTE;
#[cfg(test)]
pub(crate) use chunk::doc_sections;
#[cfg(test)]
pub(crate) use chunk_probe::ChunkProbe;
pub(crate) use opened::open_job_image;
pub(crate) use protocol::OwnerKey;
pub use protocol::{Job, KnowledgeOp, ListingMarksOp, Msg, ProjectFileOp, StoreRead};
#[cfg(test)]
pub use queue::{JobPriority, job_priority};
pub use seeds::SeedsOutcome;

/// Stack of every vect-ui background thread that runs analysis: the pool
/// workers and the project writer.
///
/// Rust's default for spawned threads is 2 MiB (or `RUST_MIN_STACK`). The
/// decompiler, structurer and printer recurse over expression and region
/// nesting; a deep-but-legal function (512 nested levels) takes ~1.3 MB in a
/// debug build, uncomfortably close to that default, and a stack overflow is
/// an abort of the whole app, not a caught panic. MEM-1a: `signature` recurses
/// over the call graph up to `DEPTH_BAND + SCC_MAX` levels when nothing is
/// warmed yet, so the pool takes `vect_db::ANALYSIS_STACK` (256 MiB). It is
/// address space, committed only as touched, so idle workers cost nothing.
pub(crate) const WORKER_STACK_SIZE: usize = vect_db::ANALYSIS_STACK;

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
    /// IAT-слотов, — для декомпиляции full-снимков: раз на карту App, а не
    /// клоном 28k-записной карты на каждый снимок. LST-1: и все виды имён в
    /// режиме показа (`name_views`) — раз на карту App и режим.
    name_views: name_views::NameViews,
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
    /// MEM-1a: функции, чья полная сигнатура прогрета (`Job::WarmSignatures`)
    /// — заголовок листинга показывает её, остальным — локальную. Общее у
    /// всех клонов слота.
    sig_ready: Arc<warm::SigReady>,
    /// MEM-1b: факты всего образа для полного чанка листинга готовы
    /// (`Job::ImageFacts`); до них — первый показ (модуль `facts`). Общее у
    /// всех клонов слота.
    facts: Arc<facts::ImageFacts>,
    /// F21: карты данных модулей, уже построенные (`Job::DataMap`); строки
    /// данных листинга берут типы только у них (модуль `data_maps`). Общее
    /// у всех клонов слота.
    data_maps: Arc<data_maps::DataMaps>,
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
    /// UI-C-14: флаги отмены идущих заданий живых эпох — по флагу на
    /// задание (MEM-1b, [`JobInbox::cancel_flag`]).
    /// `CloseImage` эпохи (и [`JobInbox::close`]) поднимает флаг и снимает
    /// его из карты — бегущий `functions` раскручивается с
    /// `salsa::Cancelled`, не дожидаясь конца обхода. Замок берётся только
    /// под замком `cancelled`: проверка «эпоха закрыта» и выдача флага
    /// атомарны относительно закрытия.
    cancel_flags: prof_core::sync::Mutex<HashMap<u64, Vec<vect_db::QueryStop>>>,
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

    /// REDB5: миграции старых `.vectre`, сделанные писателем проекта с
    /// прошлого вызова ([`ProjectWriter::take_migrations`]).
    pub(crate) fn take_project_migrations(&self) -> Vec<(PathBuf, vect_project::Migration)> {
        self.writer.take_migrations()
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

    /// MEM-2: слоты пула — у сторожа памяти (зовётся, когда сторож
    /// поставлен: окно GUI, `App::install_memory_governor`).
    pub(crate) fn shed_on_pressure(&self) {
        self.slots.shed_on_pressure();
    }

    /// MEM-2: счёт барьеров вытеснения слотов (замеры харнесса).
    #[cfg(any(test, feature = "test-harness"))]
    pub(crate) fn barrier_stats(&self) -> vect_db::slot::BarrierStats {
        self.slots.barrier_stats()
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

/// Итог discovery: слот уже лежит в карте воркера (вставили в
/// `on_slot_open`), здесь только то, что нужно для финального
/// `Msg::Functions`.
struct Loaded {
    rows: Vec<FunctionRow>,
    bits: u32,
    base: u64,
    entry: Option<u64>,
}

struct Catalog {
    imports: Vec<ImportRow>,
    exports: Vec<ExportRow>,
    types: Result<Vec<TypeRow>, String>,
}
