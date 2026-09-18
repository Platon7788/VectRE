//! Рабочий поток: открытие образа и salsa-запросы `functions` / listing /
//! decompile / `call_graph` / поиск.
//!
//! UI-поток этот модуль не зовёт синхронно — только шлёт `Job` и забирает
//! `Msg`. После каждой `Msg` вызывается `wake`, чтобы поднять
//! `ControlFlow::Wait`. Overlay в salsa не пишется: карта имён — аргумент
//! свёртки, ключ overlay — RVA (`addr - image_base`).

use std::collections::BTreeMap;
use std::collections::VecDeque;
use std::fmt::Write as _;
#[cfg(test)]
use std::io::Read;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;

use sha2::{Digest, Sha256};
use vect_db::queries::{Function, cfg as cfg_of, functions as functions_of};
use vect_db::{
    Database, ImageInput, Listing, SearchMode, SearchQuery, call_graph, decompile_with_names,
    listing, open_path_with_pdb, search as search_db,
};
use vect_print::decompile_text;
use vect_project::{ImageKind, Project};

use crate::analysis::{AnalysisPhase, AnalysisTask};
use crate::listing_doc::{DocSection, Line, ListingDoc};
use crate::sample_probe::SampleProbe;
#[cfg(test)]
use crate::view::SCRATCH_IMAGE_ID;
use crate::view::{
    CSpan, CfgBlock, ExportRow, FunctionRow, FunctionSnapshot, HexRow, ImageTab, ImportRow,
    ListingInsn, LocalTypeKind, SearchHit, TypeRow, XrefRow, rva_of, scratch_image_id,
};

pub struct Worker {
    jobs: Arc<JobInbox>,
    msgs: Receiver<Msg>,
    /// Images the pool holds open (`LoadFunctions` … `CloseImage`) — tests
    /// check that a closed tab's slot is really gone.
    #[cfg(test)]
    opened: Arc<Mutex<BTreeMap<u64, Opened>>>,
}

pub enum Job {
    /// Открыть `.vectre` или PE/minidump. I/O только здесь, не в `App::new`.
    Open {
        path: PathBuf,
    },
    /// Persist a PE/minidump into an open `.vectre` and return its tab.
    AddImage {
        project: PathBuf,
        path: PathBuf,
    },
    RemoveImage {
        project: PathBuf,
        image_id: u64,
    },
    /// Вкладка закрыта: забыть образ (salsa `Database` + `ImageInput`).
    /// Id теперь на файл, и без этого каждый когда-либо открытый образец
    /// сидел бы в памяти до конца сессии; `LoadFunctions` открывает заново.
    CloseImage {
        image_id: u64,
    },
    /// Fast PE/minidump header probe — no function discovery.
    ProbeSample {
        image_id: u64,
        path: PathBuf,
    },
    LoadFunctions {
        image_id: u64,
        path: PathBuf,
        pdb: Option<PathBuf>,
        overlay: BTreeMap<u64, String>,
        /// When set, try `.vectre` function_index before full discovery.
        project: Option<PathBuf>,
    },
    /// Persist function index into an open `.vectre` (fire-and-forget).
    PersistFunctionIndex {
        project: PathBuf,
        image_id: u64,
        index: vect_project::FunctionIndex,
    },
    Snapshot {
        image_id: u64,
        addr: u64,
        rva: u64,
        names: BTreeMap<u64, String>,
        /// Optional neighbor function entry VAs for listing context (MVP).
        prev_addr: Option<u64>,
        next_addr: Option<u64>,
        /// Skip decompile/xrefs — used by autoanalyze map fill.
        light: bool,
        /// Light snapshot of a tab the user is not looking at: served after
        /// everything else (see [`job_priority`]). The job carries this
        /// itself, so no shared «current tab» state can lag behind the UI.
        background: bool,
        /// Interactive generation; light/autoanalyze uses 0. An older full job
        /// still queued when a newer one arrives is purged and reported as
        /// `Msg::Superseded`; a completed result is always applied.
        generation: u64,
    },
    Search {
        image_id: u64,
        seq: u64,
        mode: SearchMode,
        query: String,
        addr: Option<u64>,
        overlay: BTreeMap<u64, String>,
        names: BTreeMap<u64, String>,
    },
    /// Imports + exports + Local Types for one image. Independent of salsa.
    LoadCatalog {
        image_id: u64,
        path: PathBuf,
        pdb: Option<PathBuf>,
    },
    /// Имя функции в `.vectre` (overlay + журнал ops). Без проекта не шлётся.
    RenameFunction {
        project: PathBuf,
        image_id: u64,
        rva: u64,
        name: String,
    },
    /// Чанк непрерывного листинга: строки для адресов чанка `key`
    /// (spec `2026-09-18-continuous-listing-design.md` §2).
    ListingChunk {
        image_id: u64,
        key: u64,
        names: BTreeMap<u64, String>,
    },
}

pub enum Msg {
    OpenedProject {
        path: PathBuf,
        images: Vec<ImageTab>,
        overlay: BTreeMap<(u64, u64), String>,
    },
    OpenedScratch {
        image: ImageTab,
    },
    OpenFailed {
        err: String,
    },
    AddedImage {
        image: ImageTab,
    },
    RemovedImage {
        image_id: u64,
    },
    /// `Job::CloseImage` done: the worker no longer holds the image.
    ImageClosed {
        image_id: u64,
    },
    Functions {
        image_id: u64,
        bits: u32,
        base: u64,
        entry: Option<u64>,
        rows: Vec<FunctionRow>,
    },
    /// Incremental function list while discovery / naming is still running.
    FunctionsPartial {
        image_id: u64,
        #[allow(dead_code)]
        bits: u32,
        #[allow(dead_code)]
        base: u64,
        #[allow(dead_code)]
        entry: Option<u64>,
        rows: Vec<FunctionRow>,
    },
    SampleProbed {
        image_id: u64,
        probe: Result<SampleProbe, String>,
    },
    Snapshot {
        image_id: u64,
        rva: u64,
        snap: FunctionSnapshot,
    },
    /// Full `Job::Snapshot` for this function was dropped before or during
    /// work because a newer interactive generation arrived. The UI must
    /// clear `Loading` / `full_upgrade_pending` for `(image_id, rva)`, or
    /// `needs_snapshot()` never asks again when the user comes back.
    Superseded {
        image_id: u64,
        rva: u64,
    },
    Search {
        image_id: u64,
        seq: u64,
        hits: Vec<SearchHit>,
    },
    SearchFailed {
        image_id: u64,
        seq: u64,
        err: String,
    },
    Failed {
        image_id: u64,
        rva: Option<u64>,
        err: String,
    },
    /// Intermediate phase while a job is still running.
    Progress {
        task: AnalysisTask,
        phase: AnalysisPhase,
        frac: Option<f32>,
        detail: String,
    },
    /// `.vectre` function_index write finished (ok or logged failure).
    FunctionIndexSaved {
        image_id: u64,
    },
    Catalog {
        image_id: u64,
        imports: Vec<ImportRow>,
        exports: Vec<ExportRow>,
        types: Result<Vec<TypeRow>, String>,
    },
    CatalogFailed {
        image_id: u64,
        err: String,
    },
    /// Чанк непрерывного листинга. Пустой `lines` — чанк вне секций.
    ListingChunk {
        image_id: u64,
        key: u64,
        lines: Vec<Line>,
    },
    /// Имя записано в `.vectre` — или не записано, с причиной.
    Renamed {
        image_id: u64,
        rva: u64,
        result: Result<(), String>,
    },
    /// Чанк не посчитан (образ ещё не открыт у воркера, паника): UI
    /// забывает, что просил, и переспрашивает, когда снова понадобится.
    ListingChunkFailed {
        image_id: u64,
        key: u64,
        err: String,
    },
}

struct Opened {
    db: Database,
    img: ImageInput,
    path: String,
    bits: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum JobPriority {
    High = 0,
    Mid = 1,
    Low = 2,
    /// Autoanalyze of a tab the user is not looking at: after everything
    /// else, so the foreground tab's map fills first.
    Background = 3,
}

/// Светлые снимки (автоанализ) текущей вкладки идут раньше снимков
/// остальных вкладок (`background`), но по-прежнему после интерактивной
/// работы (High) и поиска / каталога (Mid).
pub fn job_priority(job: &Job) -> JobPriority {
    match job {
        Job::Snapshot { light: true, generation: 0, background, .. } => {
            if *background {
                JobPriority::Background
            } else {
                JobPriority::Low
            }
        }
        Job::PersistFunctionIndex { .. } => JobPriority::Low,
        Job::Search { .. } | Job::LoadCatalog { .. } | Job::ProbeSample { .. } => JobPriority::Mid,
        Job::ListingChunk { .. } | Job::RenameFunction { .. } => JobPriority::High,
        _ => JobPriority::High,
    }
}

struct PriQueues {
    high: VecDeque<Job>,
    mid: VecDeque<Job>,
    low: VecDeque<Job>,
    background: VecDeque<Job>,
}

impl PriQueues {
    fn new() -> Self {
        Self {
            high: VecDeque::new(),
            mid: VecDeque::new(),
            low: VecDeque::new(),
            background: VecDeque::new(),
        }
    }

    fn push(&mut self, job: Job) {
        match job_priority(&job) {
            JobPriority::High => self.high.push_back(job),
            JobPriority::Mid => self.mid.push_back(job),
            JobPriority::Low => self.low.push_back(job),
            JobPriority::Background => self.background.push_back(job),
        }
    }

    fn pop(&mut self) -> Option<Job> {
        self.high
            .pop_front()
            .or_else(|| self.mid.pop_front())
            .or_else(|| self.low.pop_front())
            .or_else(|| self.background.pop_front())
    }
}

/// Shared prioritized inbox (Phase A: 1 consumer; Phase B: N workers).
struct JobInbox {
    q: Mutex<PriQueues>,
    cv: Condvar,
    closed: Mutex<bool>,
    /// Highest interactive (full) Snapshot generation enqueued; older ones skip.
    latest_interactive_gen: AtomicU64,
    /// Purged jobs are reported here so the UI can drop their `Loading` slot.
    msgs: Sender<Msg>,
}

impl JobInbox {
    fn new(msgs: Sender<Msg>) -> Arc<Self> {
        Arc::new(Self {
            q: Mutex::new(PriQueues::new()),
            cv: Condvar::new(),
            closed: Mutex::new(false),
            latest_interactive_gen: AtomicU64::new(0),
            msgs,
        })
    }

    fn push(&self, job: Job) {
        {
            let mut q = self.q.lock().expect("job inbox");
            if let Job::Snapshot { light: false, generation, .. } = &job {
                self.latest_interactive_gen.store(*generation, Ordering::Relaxed);
                // Older full Snapshot jobs still waiting in High would only burn
                // CPU; drop them, but tell the UI which slots just lost their job.
                let mut purged = Vec::new();
                q.high.retain(|j| match j {
                    Job::Snapshot { light: false, generation: g, image_id, rva, .. }
                        if *g < *generation =>
                    {
                        purged.push((*image_id, *rva));
                        false
                    }
                    _ => true,
                });
                for (image_id, rva) in purged {
                    let _ = self.msgs.send(Msg::Superseded { image_id, rva });
                }
            }
            q.push(job);
        }
        self.cv.notify_all();
    }

    fn pop_wait(&self) -> Option<Job> {
        let mut q = self.q.lock().expect("job inbox");
        loop {
            if let Some(job) = q.pop() {
                return Some(job);
            }
            if *self.closed.lock().expect("job closed") {
                return None;
            }
            q = self.cv.wait(q).expect("job wait");
        }
    }
}

impl Worker {
    pub fn spawn(wake: impl Fn() + Send + 'static) -> Self {
        let (msg_tx, msg_rx) = mpsc::channel();
        let inbox = JobInbox::new(msg_tx.clone());
        let n = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(2).clamp(2, 8);
        let opened: Arc<Mutex<BTreeMap<u64, Opened>>> = Arc::new(Mutex::new(BTreeMap::new()));
        // Mutex so wake need not be Sync (pool threads share one callback).
        let wake = Arc::new(Mutex::new(wake));
        for i in 0..n {
            let jobs = Arc::clone(&inbox);
            let msgs = msg_tx.clone();
            let opened = Arc::clone(&opened);
            let wake = Arc::clone(&wake);
            thread::Builder::new()
                .name(format!("vect-ui-worker-{i}"))
                .spawn(move || {
                    run_one(jobs, opened, msgs, move || {
                        if let Ok(guard) = wake.lock() {
                            (guard)();
                        }
                    })
                })
                .unwrap_or_else(|e| panic!("vect-ui worker thread {i}: {e}"));
        }
        Self {
            jobs: inbox,
            msgs: msg_rx,
            #[cfg(test)]
            opened,
        }
    }

    pub fn send(&self, job: Job) {
        self.jobs.push(job);
    }

    /// The pool still holds this image (its database answers snapshots / chunks).
    #[cfg(test)]
    pub fn is_open(&self, image_id: u64) -> bool {
        self.opened.lock().expect("opened").contains_key(&image_id)
    }

    pub fn try_recv(&self) -> Option<Msg> {
        self.msgs.try_recv().ok()
    }
}

fn run_one(
    jobs: Arc<JobInbox>,
    opened: Arc<Mutex<BTreeMap<u64, Opened>>>,
    msgs: Sender<Msg>,
    wake: impl Fn(),
) {
    while let Some(job) = jobs.pop_wait() {
        let fail = panic_fallback(&job);
        let msg = match catch_unwind(AssertUnwindSafe(|| {
            handle_job(&opened, &jobs, job, &msgs, &wake)
        })) {
            Ok(msg) => msg,
            Err(payload) => {
                let err =
                    format!("worker panicked: {}", crate::panic_hook::payload_as_str(&*payload));
                tracing::error!("{err}");
                fail.into_msg(err)
            }
        };
        if msgs.send(msg).is_err() {
            break;
        }
        wake();
    }
}

fn handle_job(
    opened: &Arc<Mutex<BTreeMap<u64, Opened>>>,
    jobs: &JobInbox,
    job: Job,
    msgs: &Sender<Msg>,
    wake: &impl Fn(),
) -> Msg {
    match job {
        Job::Open { path } => {
            let _ = emit_progress(
                msgs,
                &wake,
                AnalysisTask::Open,
                AnalysisPhase::Reading,
                Some(0.1),
                path.display().to_string(),
            );
            open_path(&path)
        }
        Job::AddImage { project, path } => {
            let _ = emit_progress(
                msgs,
                &wake,
                AnalysisTask::Open,
                AnalysisPhase::Reading,
                Some(0.2),
                path.display().to_string(),
            );
            match add_image_to_project(&project, &path) {
                Ok(image) => Msg::AddedImage { image },
                Err(err) => Msg::OpenFailed { err },
            }
        }
        Job::RemoveImage { project, image_id } => {
            match remove_image_from_project(&project, image_id) {
                Ok(()) => Msg::RemovedImage { image_id },
                Err(err) => Msg::OpenFailed { err },
            }
        }
        Job::CloseImage { image_id } => {
            // Drop outside the lock: the database may be large.
            let slot = opened.lock().expect("opened").remove(&image_id);
            drop(slot);
            Msg::ImageClosed { image_id }
        }
        Job::ProbeSample { image_id, path } => {
            let _ = emit_progress(
                msgs,
                &wake,
                AnalysisTask::Open,
                AnalysisPhase::Parsing,
                Some(0.15),
                path.display().to_string(),
            );
            Msg::SampleProbed { image_id, probe: SampleProbe::probe(&path) }
        }
        Job::LoadFunctions { image_id, path, pdb, overlay, project } => {
            let task = AnalysisTask::Functions { image_id };
            let mut report = |phase: AnalysisPhase, frac: Option<f32>, detail: String| {
                let _ = emit_progress(msgs, &wake, task, phase, frac, detail);
            };
            if let Some(project_path) = project.as_ref() {
                match try_load_function_index(project_path, image_id) {
                    Ok(Some(cached)) => {
                        // Кэш экономит discovery, но не открытие: без `Opened`
                        // у воркера каждый снимок/чанк/поиск отвечал бы
                        // «image is not loaded» (8a9bb21).
                        // Индекс хранит имя и адрес; сегмент и длина — из
                        // заголовков открытого образа, как и при discovery.
                        let place = match open_slot(&path, pdb.as_deref()) {
                            Ok(slot) => {
                                let place = Place::of(slot.img.parsed(&slot.db));
                                opened.lock().expect("opened").insert(image_id, slot);
                                place
                            }
                            Err(err) => return Msg::Failed { image_id, rva: None, err },
                        };
                        let _ = emit_progress(
                            msgs,
                            &wake,
                            task,
                            AnalysisPhase::Symbols,
                            Some(1.0),
                            format!("{} cached functions", cached.rows.len()),
                        );
                        let rows: Vec<FunctionRow> = cached
                            .rows
                            .into_iter()
                            .map(|r| {
                                let (segment, len) = place.place(r.addr);
                                FunctionRow {
                                    addr: r.addr,
                                    rva: r.rva,
                                    name: r.name,
                                    segment,
                                    len,
                                    bits: cached.bits,
                                }
                            })
                            .collect();
                        Msg::Functions {
                            image_id,
                            bits: cached.bits,
                            base: cached.base,
                            entry: cached.entry,
                            rows,
                        }
                    }
                    Ok(None) | Err(_) => {
                        match load_functions(
                            &path,
                            pdb.as_deref(),
                            &overlay,
                            &mut report,
                            |partial| {
                                let _ = msgs.send(Msg::FunctionsPartial {
                                    image_id,
                                    bits: 0,
                                    base: 0,
                                    entry: None,
                                    rows: partial.to_vec(),
                                });
                                wake();
                            },
                        ) {
                            Ok(loaded) => {
                                let msg = Msg::Functions {
                                    image_id,
                                    bits: loaded.bits,
                                    base: loaded.base,
                                    entry: loaded.entry,
                                    rows: loaded.rows,
                                };
                                opened.lock().expect("opened").insert(image_id, loaded.opened);
                                msg
                            }
                            Err(err) => Msg::Failed { image_id, rva: None, err },
                        }
                    }
                }
            } else {
                match load_functions(&path, pdb.as_deref(), &overlay, &mut report, |partial| {
                    let _ = msgs.send(Msg::FunctionsPartial {
                        image_id,
                        bits: 0,
                        base: 0,
                        entry: None,
                        rows: partial.to_vec(),
                    });
                    wake();
                }) {
                    Ok(loaded) => {
                        let msg = Msg::Functions {
                            image_id,
                            bits: loaded.bits,
                            base: loaded.base,
                            entry: loaded.entry,
                            rows: loaded.rows,
                        };
                        opened.lock().expect("opened").insert(image_id, loaded.opened);
                        msg
                    }
                    Err(err) => Msg::Failed { image_id, rva: None, err },
                }
            }
        }
        Job::PersistFunctionIndex { project, image_id, index } => {
            match persist_function_index(&project, image_id, &index) {
                Ok(()) => {
                    tracing::info!(image_id, path = %project.display(), "function index saved");
                }
                Err(err) => {
                    tracing::warn!(image_id, error = %err, "function index save failed");
                }
            }
            Msg::FunctionIndexSaved { image_id }
        }
        Job::Snapshot {
            image_id,
            addr,
            rva,
            names,
            prev_addr,
            next_addr,
            light,
            background: _,
            generation,
        } => {
            if !light && generation < jobs.latest_interactive_gen.load(Ordering::Relaxed) {
                return Msg::Superseded { image_id, rva };
            }
            let task = AnalysisTask::Snapshot { image_id };
            // Interactive (full) snapshots must not drive the IDA progress strip -
            // that made the bar restart on every address click after autoanalyze.
            let mut report = |phase: AnalysisPhase, frac: Option<f32>, detail: String| {
                if light {
                    let _ = emit_progress(msgs, &wake, task, phase, frac, detail);
                }
            };
            let out = {
                let map = opened.lock().expect("opened");
                match map.get(&image_id) {
                    Some(slot) => {
                        snapshot_of(slot, addr, prev_addr, next_addr, light, &names, &mut report)
                    }
                    None => Err("image is not loaded".into()),
                }
            };
            match out {
                Ok(snap) => Msg::Snapshot { image_id, rva, snap },
                Err(err) => Msg::Failed { image_id, rva: Some(rva), err },
            }
        }
        Job::LoadCatalog { image_id, path, pdb } => match load_catalog(&path, pdb.as_deref()) {
            Ok(cat) => Msg::Catalog {
                image_id,
                imports: cat.imports,
                exports: cat.exports,
                types: cat.types,
            },
            Err(err) => Msg::CatalogFailed { image_id, err },
        },
        Job::RenameFunction { project, image_id, rva, name } => {
            let result = Project::open(&project)
                .and_then(|p| p.rename_function(image_id, rva, &name))
                .map_err(|e| e.to_string());
            Msg::Renamed { image_id, rva, result }
        }
        Job::ListingChunk { image_id, key, names } => {
            let map = opened.lock().expect("opened");
            match map.get(&image_id) {
                Some(slot) => {
                    Msg::ListingChunk { image_id, key, lines: build_chunk(slot, key, &names) }
                }
                None => {
                    Msg::ListingChunkFailed { image_id, key, err: "image is not loaded".into() }
                }
            }
        }
        Job::Search { image_id, seq, mode, query, addr, overlay, names } => {
            let task = AnalysisTask::Search { image_id };
            let _ =
                emit_progress(msgs, &wake, task, AnalysisPhase::Search, Some(0.3), query.clone());
            let out = {
                let map = opened.lock().expect("opened");
                match map.get(&image_id) {
                    Some(slot) => search_of(slot, mode, &query, addr, &overlay, &names),
                    None => Err("image is not loaded".into()),
                }
            };
            match out {
                Ok(hits) => Msg::Search { image_id, seq, hits },
                Err(err) => Msg::SearchFailed { image_id, seq, err },
            }
        }
    }
}

enum PanicFallback {
    ImageClosed { image_id: u64 },
    ListingChunkFailed { image_id: u64, key: u64 },
    Renamed { image_id: u64, rva: u64 },
    OpenFailed,
    SampleProbed(u64),
    Failed { image_id: u64, rva: Option<u64> },
    SearchFailed { image_id: u64, seq: u64 },
    CatalogFailed { image_id: u64 },
    FunctionIndexSaved { image_id: u64 },
}

/// Секции образа как их видит непрерывный листинг.
pub(crate) fn doc_sections(image: &vect_image::Image) -> Vec<DocSection> {
    image
        .sections()
        .iter()
        .map(|s| DocSection {
            name: s.name.clone(),
            start: s.start,
            end: s.end,
            executable: s.executable,
        })
        .collect()
}

/// Строки чанка `key` (spec §2): инструкции функций, начинающихся в чанке
/// (и последней перед ним — она может заходить внутрь), линейная развёртка
/// непокрытого кода, `db`-строки данных, разделители секций, точка входа,
/// заголовки функций; страниц нет — `Gap`. Каждый байт `[start, end)`
/// принадлежит ровно одной строке `Insn`/`Data`/`Gap`.
fn build_chunk(slot: &Opened, key: u64, names: &BTreeMap<u64, String>) -> Vec<Line> {
    let parsed = slot.img.parsed(&slot.db);
    let sections = doc_sections(parsed);
    let doc = ListingDoc::new(sections.clone());
    let Some((start, end)) = doc.chunk_range(key) else {
        return Vec::new();
    };
    let entry = parsed.entry_point();
    let dis = vect_db::queries::disassembler(slot.bits);

    let mut funcs = functions_of(&slot.db, slot.img).clone();
    funcs.sort_unstable();
    let first = funcs.partition_point(|&a| a < start);
    let mut consider: Vec<u64> = Vec::new();
    if first > 0 {
        consider.push(funcs[first - 1]);
    }
    consider.extend(funcs[first..].iter().take_while(|&&a| a < end).copied());

    // Инструкции известных функций в диапазоне чанка, по адресу.
    let mut owned: Vec<(u64, Vec<u8>, String)> = Vec::new();
    for &f in &consider {
        let l = listing(&slot.db, slot.img, Function::new(&slot.db, f));
        for b in &l.blocks {
            for i in &b.insns {
                if i.addr >= start && i.addr < end {
                    owned.push((i.addr, i.bytes.clone(), i.text.clone()));
                }
            }
        }
    }
    owned.sort_by_key(|o| o.0);
    owned.dedup_by_key(|o| o.0);

    let section_of = |addr: u64| sections.iter().find(|s| (s.start..s.end).contains(&addr));
    let func_name =
        |addr: u64| names.get(&addr).cloned().unwrap_or_else(|| format!("sub_{addr:X}"));

    let mut lines = Vec::new();
    let mut at = start;
    let mut oi = 0usize;
    let mut fi = first;
    while at < end {
        // Метки, стоящие ровно на `at`: секция, точка входа, функция.
        for s in &sections {
            if s.start == at {
                lines.push(Line::Section {
                    name: s.name.clone(),
                    start: s.start,
                    end: s.end,
                    executable: s.executable,
                });
            }
        }
        if entry == Some(at) {
            lines.push(Line::Entry { addr: at });
        }
        while fi < funcs.len() && funcs[fi] < at {
            fi += 1;
        }
        if fi < funcs.len() && funcs[fi] == at {
            lines.push(Line::Function { addr: at, name: func_name(at) });
        }

        while oi < owned.len() && owned[oi].0 < at {
            oi += 1;
        }
        if oi < owned.len() && owned[oi].0 == at {
            let (_, bytes, text) = &owned[oi];
            let len = (bytes.len() as u64).max(1);
            lines.push(Line::Insn {
                addr: at,
                bytes: hex_bytes(bytes),
                text: name_targets(text, names),
                owned: true,
            });
            at = at.saturating_add(len).min(end);
            oi += 1;
            continue;
        }

        // Промежуток до ближайшей границы: следующая известная инструкция,
        // начало секции, точка входа, начало функции или конец чанка.
        let mut stop = end.min(owned.get(oi).map(|o| o.0).unwrap_or(end));
        if let Some(s) = sections.iter().map(|s| s.start).filter(|&x| x > at).min() {
            stop = stop.min(s);
        }
        if let Some(e) = entry.filter(|&e| e > at) {
            stop = stop.min(e);
        }
        if fi < funcs.len() && funcs[fi] > at {
            stop = stop.min(funcs[fi]);
        }
        let executable = section_of(at).is_some_and(|s| s.executable);
        let want = usize::try_from(stop - at).unwrap_or(usize::MAX);
        if executable {
            let Some(bytes) = parsed
                .bytes_at(at, want.min(dis.max_insn_len()))
                .or_else(|| parsed.bytes_at(at, 1))
            else {
                lines.push(Line::Gap { start: at, end: stop });
                at = stop;
                continue;
            };
            let d = dis.decode_at(bytes, at);
            let len = usize::from(d.len).clamp(1, bytes.len());
            if at.saturating_add(len as u64) > stop {
                // Инструкция вылезла за границу — это не инструкция, а байты.
                lines.push(Line::Data { addr: at, bytes: bytes[..want.min(bytes.len())].to_vec() });
                at = stop;
            } else {
                lines.push(Line::Insn {
                    addr: at,
                    bytes: hex_bytes(&bytes[..len]),
                    text: name_targets(&d.text, names),
                    owned: false,
                });
                at = at.saturating_add(len as u64);
            }
        } else {
            let n = want.min(16);
            match parsed.bytes_at(at, n) {
                Some(bytes) => {
                    lines.push(Line::Data { addr: at, bytes: bytes.to_vec() });
                    at = at.saturating_add(n as u64);
                }
                None => {
                    lines.push(Line::Gap { start: at, end: stop });
                    at = stop;
                }
            }
        }
    }
    lines
}

/// `call 0000000140001280h` → `call busy`: hex-адрес с суффиксом `h`,
/// совпадающий с началом известной функции, заменяется её именем. Только
/// целые токены, только точные совпадения — `[rsp+50h]` не трогается.
pub(crate) fn name_targets(text: &str, names: &BTreeMap<u64, String>) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(pos) = rest.find(|c: char| c.is_ascii_hexdigit()) {
        out.push_str(&rest[..pos]);
        let tail = &rest[pos..];
        let len = tail.chars().take_while(|c| c.is_ascii_hexdigit()).count();
        let token = &tail[..len];
        let after = &tail[len..];
        let is_addr = after.starts_with('h')
            && len >= 8
            && !after[1..].starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
            && (pos == 0
                || !rest[..pos].ends_with(|c: char| c.is_ascii_alphanumeric() || c == '_'));
        if is_addr
            && let Ok(addr) = u64::from_str_radix(token, 16)
            && let Some(name) = names.get(&addr)
        {
            out.push_str(name);
            rest = &after[1..];
        } else {
            out.push_str(token);
            rest = after;
        }
    }
    out.push_str(rest);
    out
}

fn panic_fallback(job: &Job) -> PanicFallback {
    match job {
        Job::Open { .. } | Job::AddImage { .. } | Job::RemoveImage { .. } => {
            PanicFallback::OpenFailed
        }
        Job::CloseImage { image_id } => PanicFallback::ImageClosed { image_id: *image_id },
        Job::ProbeSample { image_id, .. } => PanicFallback::SampleProbed(*image_id),
        Job::LoadFunctions { image_id, .. } => {
            PanicFallback::Failed { image_id: *image_id, rva: None }
        }
        Job::PersistFunctionIndex { image_id, .. } => {
            PanicFallback::FunctionIndexSaved { image_id: *image_id }
        }
        Job::Snapshot { image_id, rva, .. } => {
            PanicFallback::Failed { image_id: *image_id, rva: Some(*rva) }
        }
        Job::Search { image_id, seq, .. } => {
            PanicFallback::SearchFailed { image_id: *image_id, seq: *seq }
        }
        Job::LoadCatalog { image_id, .. } => PanicFallback::CatalogFailed { image_id: *image_id },
        Job::ListingChunk { image_id, key, .. } => {
            PanicFallback::ListingChunkFailed { image_id: *image_id, key: *key }
        }
        Job::RenameFunction { image_id, rva, .. } => {
            PanicFallback::Renamed { image_id: *image_id, rva: *rva }
        }
    }
}

impl PanicFallback {
    fn into_msg(self, err: String) -> Msg {
        match self {
            Self::ImageClosed { image_id } => Msg::ImageClosed { image_id },
            Self::ListingChunkFailed { image_id, key } => {
                Msg::ListingChunkFailed { image_id, key, err }
            }
            Self::Renamed { image_id, rva } => Msg::Renamed { image_id, rva, result: Err(err) },
            Self::OpenFailed => Msg::OpenFailed { err },
            Self::SampleProbed(image_id) => Msg::SampleProbed { image_id, probe: Err(err) },
            Self::Failed { image_id, rva } => Msg::Failed { image_id, rva, err },
            Self::SearchFailed { image_id, seq } => Msg::SearchFailed { image_id, seq, err },
            Self::CatalogFailed { image_id } => Msg::CatalogFailed { image_id, err },
            Self::FunctionIndexSaved { image_id } => Msg::FunctionIndexSaved { image_id },
        }
    }
}

fn emit_progress(
    msgs: &Sender<Msg>,
    wake: &impl Fn(),
    task: AnalysisTask,
    phase: AnalysisPhase,
    frac: Option<f32>,
    detail: String,
) -> bool {
    if msgs.send(Msg::Progress { task, phase, frac, detail }).is_err() {
        return false;
    }
    wake();
    true
}

fn try_load_function_index(
    project: &Path,
    image_id: u64,
) -> Result<Option<vect_project::FunctionIndex>, String> {
    let project = Project::open(project).map_err(|e| e.to_string())?;
    project.function_index(image_id).map_err(|e| e.to_string())
}

fn persist_function_index(
    project: &Path,
    image_id: u64,
    index: &vect_project::FunctionIndex,
) -> Result<(), String> {
    let project = Project::open(project).map_err(|e| e.to_string())?;
    project.set_function_index(image_id, index).map_err(|e| e.to_string())
}

fn open_path(path: &Path) -> Msg {
    if path.extension().and_then(|e| e.to_str()) == Some("vectre") {
        match open_project_msg(path) {
            Ok(msg) => msg,
            Err(err) => Msg::OpenFailed { err },
        }
    } else {
        match open_scratch(path) {
            Ok(image) => Msg::OpenedScratch { image },
            Err(err) => Msg::OpenFailed { err },
        }
    }
}

fn open_project_msg(path: &Path) -> Result<Msg, String> {
    let project = Project::open(path).map_err(|e| e.to_string())?;
    let records = project.images().map_err(|e| e.to_string())?;
    let overlay = project.names().map_err(|e| e.to_string())?;
    let images = records
        .iter()
        .map(|r| ImageTab::from_path_with_hash(r.id, &r.path, r.kind, r.sha256))
        .collect();
    Ok(Msg::OpenedProject { path: path.to_path_buf(), images, overlay })
}

fn open_scratch(path: &Path) -> Result<ImageTab, String> {
    let shown = path.display().to_string();
    let bytes = std::fs::read(path).map_err(|e| format!("reading {shown}: {e}"))?;
    let kind = sniff_kind_bytes(&bytes).ok_or_else(|| format!("not a PE or minidump: {shown}"))?;
    let digest: [u8; 32] = Sha256::digest(&bytes).into();
    // Id по содержимому: тот же файл — та же вкладка, другой — своя.
    Ok(ImageTab::from_path_with_hash(scratch_image_id(&digest), path, kind, digest))
}

fn remove_image_from_project(project_path: &Path, image_id: u64) -> Result<(), String> {
    let project = Project::open(project_path).map_err(|e| e.to_string())?;
    project.remove_image(image_id).map_err(|e| e.to_string())
}

fn add_image_to_project(project_path: &Path, image_path: &Path) -> Result<ImageTab, String> {
    let project = Project::open(project_path).map_err(|e| e.to_string())?;
    let id = project.add_image(image_path, None).map_err(|e| e.to_string())?;
    let records = project.images().map_err(|e| e.to_string())?;
    let rec = records
        .iter()
        .find(|r| r.id == id)
        .ok_or_else(|| format!("image {id} missing after add"))?;
    tracing::info!(
        image_id = id,
        path = %rec.path.display(),
        kind = rec.kind.as_str(),
        "sample added to project (metadata only; analysis locked)"
    );
    Ok(ImageTab::from_path_with_hash(id, &rec.path, rec.kind, rec.sha256))
}

fn sniff_kind_bytes(bytes: &[u8]) -> Option<ImageKind> {
    if bytes.starts_with(b"MDMP") {
        Some(ImageKind::Minidump)
    } else if bytes.starts_with(b"MZ") {
        Some(ImageKind::Pe)
    } else {
        None
    }
}

/// Только magic (до 4 байт). Не `std::fs::read` всего файла.
#[cfg(test)]
fn sniff_magic(file: &mut std::fs::File) -> Option<ImageKind> {
    let mut magic = [0u8; 4];
    let n = file.read(&mut magic).ok()?;
    let head = &magic[..n];
    if head.starts_with(b"MDMP") {
        Some(ImageKind::Minidump)
    } else if head.starts_with(b"MZ") {
        Some(ImageKind::Pe)
    } else {
        None
    }
}

struct Loaded {
    opened: Opened,
    rows: Vec<FunctionRow>,
    bits: u32,
    base: u64,
    entry: Option<u64>,
}

/// Сегмент и длина строки Функций из заголовков образа: секции по VA и
/// границы `.pdata`. Один на образ — и для discovery, и для кэшированного
/// индекса `.vectre`, где строки собираются без salsa.
struct Place {
    sections: Vec<(u64, u64, String)>,
    bounds: BTreeMap<u64, u64>,
}

impl Place {
    fn of(image: &vect_image::Image) -> Self {
        let sections = image.sections().iter().map(|s| (s.start, s.end, s.name.clone())).collect();
        let bounds = image.function_bounds().into_iter().map(|b| (b.start, b.end)).collect();
        Self { sections, bounds }
    }

    /// Секция, содержащая `addr` (пусто вне секций), и длина из `.pdata`
    /// (`None`, когда границ нет или они пусты).
    fn place(&self, addr: u64) -> (String, Option<u64>) {
        let seg = self
            .sections
            .iter()
            .find(|(s, e, _)| (*s..*e).contains(&addr))
            .map(|(_, _, n)| n.clone())
            .unwrap_or_default();
        let len = self.bounds.get(&addr).and_then(|&e| e.checked_sub(addr)).filter(|&l| l > 0);
        (seg, len)
    }
}

fn load_functions<F, P>(
    path: &std::path::Path,
    pdb: Option<&std::path::Path>,
    overlay: &BTreeMap<u64, String>,
    report: &mut F,
    mut on_partial: P,
) -> Result<Loaded, String>
where
    F: FnMut(AnalysisPhase, Option<f32>, String),
    P: FnMut(&[FunctionRow]),
{
    let shown = path.display().to_string();
    report(AnalysisPhase::Reading, Some(0.08), shown.clone());
    let pdb_bytes = match pdb {
        Some(p) => std::fs::read(p).ok(),
        None => vect_db::sidecar_pdb(path),
    };
    report(AnalysisPhase::Parsing, Some(0.18), shown.clone());
    let (db, img) = open_path_with_pdb(path, pdb_bytes.as_deref())
        .map_err(|e| format!("parsing {shown}: {e}"))?;
    let parsed = img.parsed(&db);
    for d in parsed.diagnostics() {
        // Тост + консоль: образ открыт, но не как лежит — аналитик должен это видеть.
        tracing::warn!(image = %shown, "{d}");
    }
    let bits = parsed.bits();
    let base = parsed.base();
    let entry = parsed.entry_point();
    report(AnalysisPhase::Functions, Some(0.40), shown.clone());
    let found = functions_of(&db, img);
    let exports: BTreeMap<u64, String> =
        parsed.exports().into_iter().map(|e| (e.addr, e.name)).collect();
    report(AnalysisPhase::Symbols, Some(0.55), format!("{} functions", found.len()));
    let pdb_names = pdb_names(&db, img);
    let place = Place::of(parsed);
    let mut rows: Vec<FunctionRow> = Vec::with_capacity(found.len());
    const PARTIAL_EVERY: usize = 128;
    for (i, &addr) in found.iter().enumerate() {
        let rva = crate::view::rva_of(addr, base);
        let (segment, len) = place.place(addr);
        rows.push(
            FunctionRow::folded(
                addr,
                base,
                overlay.get(&rva).map(String::as_str),
                exports.get(&addr).map(String::as_str),
                pdb_names.get(&addr).map(String::as_str),
            )
            .with_place(&segment, len)
            .with_bits(bits),
        );
        if (i + 1) % PARTIAL_EVERY == 0 {
            on_partial(&rows);
            let frac = 0.55 + 0.40 * ((i + 1) as f32 / found.len().max(1) as f32);
            report(
                AnalysisPhase::Symbols,
                Some(frac),
                format!("{} / {} functions", i + 1, found.len()),
            );
        }
    }
    Ok(Loaded { opened: Opened { db, img, path: shown, bits }, rows, bits, base, entry })
}

/// Открыть образ базой без discovery — для пути с кэшированным индексом.
fn open_slot(path: &std::path::Path, pdb: Option<&std::path::Path>) -> Result<Opened, String> {
    let shown = path.display().to_string();
    let pdb_bytes = match pdb {
        Some(p) => std::fs::read(p).ok(),
        None => vect_db::sidecar_pdb(path),
    };
    let (db, img) = open_path_with_pdb(path, pdb_bytes.as_deref())
        .map_err(|e| format!("parsing {shown}: {e}"))?;
    let bits = img.parsed(&db).bits();
    Ok(Opened { db, img, path: shown, bits })
}

fn pdb_names(db: &Database, img: ImageInput) -> BTreeMap<u64, String> {
    let Some(bytes) = img.pdb(db) else {
        return BTreeMap::new();
    };
    match vect_symbols::pdb_functions(bytes, img.parsed(db).base()) {
        Ok(fns) => fns.into_iter().map(|f| (f.addr, f.name)).collect(),
        Err(_) => BTreeMap::new(),
    }
}

fn snapshot_of<F>(
    slot: &Opened,
    addr: u64,
    prev_addr: Option<u64>,
    next_addr: Option<u64>,
    light: bool,
    names: &BTreeMap<u64, String>,
    report: &mut F,
) -> Result<FunctionSnapshot, String>
where
    F: FnMut(AnalysisPhase, Option<f32>, String),
{
    let f = Function::new(&slot.db, addr);
    report(AnalysisPhase::Listing, Some(0.65), format!("listing 0x{addr:X}"));
    let listing = listing(&slot.db, slot.img, f);
    let listing_text = listing_text(addr, listing);
    let imports = import_labels(slot);
    let listing_insns = listing_insns(listing, &imports, slot.bits);
    let (listing_prev, listing_prev_name) = neighbor_listing(slot, prev_addr, &imports, names);
    let (listing_next, listing_next_name) = neighbor_listing(slot, next_addr, &imports, names);
    let hex_rows = hex_rows(listing);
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
    // Длина функции для таблицы, когда `.pdata` её не дал: конец последнего блока.
    let end = cfg.iter().map(|b| b.end).max().unwrap_or(addr);
    let mut names = names.clone();
    for (iat, token) in &imports {
        names.entry(*iat).or_insert_with(|| token.clone());
    }
    let base = slot.img.parsed(&slot.db).base();
    let (c, c_header_lines, spans, xrefs_from, xrefs_to) = if light {
        report(AnalysisPhase::Xrefs, Some(0.96), format!("xrefs 0x{addr:X}"));
        (String::new(), 0, Vec::new(), Vec::new(), Vec::new())
    } else {
        report(AnalysisPhase::Decompile, Some(0.90), format!("decompile 0x{addr:X}"));
        let printed = decompile_with_names(&slot.db, slot.img, f, Some(&names));
        let c = decompile_text(&slot.path, slot.bits, addr, &printed);
        let spans = printed
            .value
            .spans
            .iter()
            .map(|s| CSpan { line: s.line, addrs: s.addrs.clone() })
            .collect();
        report(AnalysisPhase::Xrefs, Some(0.96), format!("xrefs 0x{addr:X}"));
        let graph = call_graph(&slot.db, slot.img);
        let xrefs_from =
            xref_rows(graph.callers.get(&addr).map(Vec::as_slice).unwrap_or(&[]), base, &names);
        let xrefs_to =
            xref_rows(graph.callees.get(&addr).map(Vec::as_slice).unwrap_or(&[]), base, &names);
        (c, 1, spans, xrefs_from, xrefs_to)
    };
    Ok(FunctionSnapshot {
        listing: listing_text,
        listing_insns,
        listing_prev,
        listing_prev_name,
        listing_next,
        listing_next_name,
        light,
        c,
        c_header_lines,
        spans,
        hex_rows,
        cfg,
        cfg_entry,
        end,
        xrefs_from,
        xrefs_to,
    })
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
    let listing = listing(&slot.db, slot.img, f);
    let insns = listing_insns(listing, imports, slot.bits);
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
                .unwrap_or_else(|| vect_print::folded_function_name(addr, None, None, None)),
        })
        .collect()
}

fn import_labels(slot: &Opened) -> BTreeMap<u64, String> {
    slot.img
        .parsed(&slot.db)
        .imports()
        .into_iter()
        .map(|imp| {
            let token = match (imp.name.as_deref(), imp.ordinal) {
                (Some(name), _) => format!("{}!{name}", imp.dll),
                (_, Some(ord)) => format!("{}!Ord{ord}", imp.dll),
                _ => format!("{}!?", imp.dll),
            };
            (imp.iat_addr, token)
        })
        .collect()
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
            out.push(ListingInsn { addr: i.addr, bytes: hex_bytes(&i.bytes), text });
        }
    }
    out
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
    overlay: &BTreeMap<u64, String>,
    names: &BTreeMap<u64, String>,
) -> Result<Vec<SearchHit>, String> {
    let q = SearchQuery { mode, query, insn_addr: addr, names, overlay };
    let hits = search_db(&slot.db, slot.img, &q).map_err(|e| e.to_string())?;
    let base = slot.img.parsed(&slot.db).base();
    Ok(hits
        .into_iter()
        .map(|h| SearchHit {
            addr: h.addr,
            rva: rva_of(h.addr, base),
            preview: h.preview,
            func_rva: h.func.map(|a| rva_of(a, base)),
        })
        .collect())
}

fn hex_rows(listing: &Listing) -> Vec<HexRow> {
    let mut map = BTreeMap::new();
    for b in &listing.blocks {
        for i in &b.insns {
            for (k, byte) in i.bytes.iter().enumerate() {
                map.insert(i.addr + k as u64, *byte);
            }
        }
    }
    let Some((&first, _)) = map.first_key_value() else {
        return Vec::new();
    };
    let last = *map.last_key_value().map(|(k, _)| k).unwrap_or(&first);
    let mut rows = Vec::new();
    let mut at = first & !0xf;
    while at <= last {
        let mut hex = String::new();
        let mut ascii = String::new();
        let mut n = 0u8;
        for i in 0..16u64 {
            if i > 0 {
                hex.push(' ');
            }
            if let Some(&b) = map.get(&(at + i)) {
                let _ = write!(hex, "{b:02X}");
                ascii.push(if (0x20..=0x7e).contains(&b) { char::from(b) } else { '.' });
                n += 1;
            } else {
                hex.push_str("  ");
                ascii.push(' ');
            }
        }
        if n > 0 {
            rows.push(HexRow { addr: at, n, hex, ascii });
        }
        at += 16;
    }
    rows
}

struct Catalog {
    imports: Vec<ImportRow>,
    exports: Vec<ExportRow>,
    types: Result<Vec<TypeRow>, String>,
}

fn load_catalog(path: &std::path::Path, pdb: Option<&std::path::Path>) -> Result<Catalog, String> {
    let shown = path.display().to_string();
    let image = vect_image::Image::open_path(path).map_err(|e| format!("parsing {shown}: {e}"))?;
    let imports: Vec<ImportRow> = image
        .imports()
        .into_iter()
        .map(|i| ImportRow {
            iat_addr: i.iat_addr,
            ordinal: i.ordinal,
            name: i.name.unwrap_or_else(|| {
                i.ordinal.map(|o| format!("ord_{o}")).unwrap_or_else(|| "ord_?".into())
            }),
            library: i.dll,
        })
        .collect();
    let entry = image.entry_point();
    let exports: Vec<ExportRow> = image
        .exports()
        .into_iter()
        .map(|e| ExportRow {
            name: e.name,
            addr: e.addr,
            ordinal: e.ordinal,
            is_entry: entry == Some(e.addr),
        })
        .collect();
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

fn hex_bytes(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 3);
    for (i, b) in bytes.iter().enumerate() {
        if i != 0 {
            s.push(' ');
        }
        let _ = write!(s, "{b:02X}");
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    fn full_snapshot(rva: u64, generation: u64) -> Job {
        Job::Snapshot {
            image_id: 1,
            addr: 0x1400_0000 + rva,
            rva,
            names: BTreeMap::new(),
            prev_addr: None,
            next_addr: None,
            light: false,
            background: false,
            generation,
        }
    }

    /// First message that is not `Progress` and satisfies `want`.
    fn recv_until(worker: &Worker, timeout: Duration, want: impl Fn(&Msg) -> bool) -> Option<Msg> {
        let deadline = Instant::now() + timeout;
        loop {
            match recv_timeout(worker, deadline.saturating_duration_since(Instant::now())) {
                Some(msg) if want(&msg) => return Some(msg),
                Some(_) => continue,
                None => return None,
            }
        }
    }

    #[test]
    fn closing_an_image_releases_the_workers_slot() {
        // Ids are per digest now: without a close, every sample ever opened
        // would keep its salsa database resident for the whole session.
        let path =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build/calls-x64-Od.exe");
        if !path.is_file() {
            eprintln!("skipping {}: not present", path.display());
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
        });
        recv_until(&worker, Duration::from_secs(30), |m| matches!(m, Msg::Functions { .. }))
            .expect("functions");
        assert!(worker.is_open(id), "LoadFunctions keeps the image open for snapshots and chunks");

        worker.send(Job::CloseImage { image_id: id });
        let closed =
            recv_until(&worker, Duration::from_secs(10), |m| matches!(m, Msg::ImageClosed { .. }))
                .expect("ImageClosed");
        assert!(matches!(closed, Msg::ImageClosed { image_id } if image_id == id));
        assert!(!worker.is_open(id), "the slot (salsa db + image) is released");

        worker.send(Job::ListingChunk { image_id: id, key: 0, names: BTreeMap::new() });
        let reply = recv_timeout(&worker, Duration::from_secs(10)).expect("chunk reply");
        assert!(
            matches!(&reply, Msg::ListingChunkFailed { err, .. } if err == "image is not loaded"),
            "a closed image answers like one never opened"
        );
    }

    #[test]
    fn a_newer_full_snapshot_reports_the_older_queued_one_as_superseded() {
        let (tx, rx) = mpsc::channel();
        let inbox = JobInbox::new(tx);
        inbox.push(full_snapshot(0x10, 1));
        inbox.push(full_snapshot(0x20, 2));
        assert!(
            matches!(rx.try_recv(), Ok(Msg::Superseded { image_id: 1, rva: 0x10 })),
            "the purged gen-1 job must be reported, not dropped silently"
        );
        assert!(rx.try_recv().is_err(), "exactly one Superseded");
        let mut q = inbox.q.lock().expect("inbox");
        assert!(matches!(q.pop(), Some(Job::Snapshot { generation: 2, rva: 0x20, .. })));
        assert!(q.pop().is_none(), "gen 1 is gone from the queue");
    }

    #[test]
    fn a_light_snapshot_never_purges_or_gets_purged() {
        let (tx, rx) = mpsc::channel();
        let inbox = JobInbox::new(tx);
        let mut light = full_snapshot(0x30, 0);
        if let Job::Snapshot { light: l, .. } = &mut light {
            *l = true;
        }
        inbox.push(light);
        inbox.push(full_snapshot(0x40, 5));
        assert!(rx.try_recv().is_err(), "light jobs are not part of the generation race");
        let mut q = inbox.q.lock().expect("inbox");
        assert!(matches!(q.pop(), Some(Job::Snapshot { generation: 5, .. })), "High first");
        assert!(matches!(q.pop(), Some(Job::Snapshot { light: true, .. })), "then Low");
    }

    fn recv_timeout(worker: &Worker, timeout: Duration) -> Option<Msg> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(msg) = worker.try_recv() {
                if matches!(msg, Msg::Progress { .. }) {
                    continue;
                }
                return Some(msg);
            }
            if Instant::now() >= deadline {
                return None;
            }
            thread::sleep(Duration::from_millis(5));
        }
    }

    /// Сколько байт занимает строка: `Insn` — по hex-байтам, `Data` — по
    /// байтам, `Gap` — по диапазону; метки — 0.
    fn line_bytes(l: &Line) -> u64 {
        match l {
            Line::Insn { bytes, .. } => bytes.split(' ').filter(|b| !b.is_empty()).count() as u64,
            Line::Data { bytes, .. } => bytes.len() as u64,
            Line::Gap { start, end } | Line::Pending { start, end } => end - start,
            Line::Section { .. } | Line::Entry { .. } | Line::Function { .. } => 0,
        }
    }

    #[test]
    fn a_text_chunk_covers_every_byte_exactly_once_with_function_headers_and_entry() {
        let path =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build/calls-x64-Od.exe");
        if !path.is_file() {
            eprintln!("skipping {}: not present", path.display());
            return;
        }
        let file = std::fs::read(&path).expect("read exe");
        let image = vect_image::Image::open(&file).expect("valid PE");
        let entry = image.entry_point().expect("exe has an entry point");
        let text = image.sections().iter().find(|s| s.name == ".text").expect(".text");
        let worker = Worker::spawn(|| {});
        worker.send(Job::LoadFunctions {
            image_id: SCRATCH_IMAGE_ID,
            path: path.clone(),
            pdb: Some(path.with_extension("pdb")),
            overlay: BTreeMap::new(),
            project: None,
        });
        let Msg::Functions { rows, .. } =
            recv_timeout(&worker, Duration::from_secs(30)).expect("functions")
        else {
            panic!("LoadFunctions");
        };
        let names: BTreeMap<u64, String> = rows.iter().map(|r| (r.addr, r.name.clone())).collect();

        // Чанк с точкой входа: каждый байт — ровно в одной строке, адреса
        // растут, перед первой инструкцией функции стоит её заголовок.
        let key = ListingDoc::chunk_key(entry);
        worker.send(Job::ListingChunk { image_id: SCRATCH_IMAGE_ID, key, names: names.clone() });
        let Msg::ListingChunk { lines, key: got, .. } =
            recv_timeout(&worker, Duration::from_secs(30)).expect("chunk")
        else {
            panic!("ListingChunk");
        };
        assert_eq!(got, key);
        let doc = ListingDoc::new(doc_sections(&image));
        let (start, end) = doc.chunk_range(key).expect("entry chunk is inside a section");
        let covered: u64 = lines.iter().map(line_bytes).sum();
        assert_eq!(covered, end - start, "every byte of the chunk belongs to exactly one line");
        let mut at = start;
        for l in &lines {
            assert!(l.addr() >= at, "addresses must not go back: {l:?} after {at:#x}");
            at = l.addr().max(at);
        }
        assert!(lines.iter().any(|l| matches!(l, Line::Entry { addr } if *addr == entry)));
        let entry_fn = names.get(&entry).cloned().expect("entry is a function");
        let pos = lines
            .iter()
            .position(|l| matches!(l, Line::Function { addr, name } if *addr == entry && *name == entry_fn))
            .expect("function header for the entry function");
        assert!(
            matches!(&lines[pos + 1], Line::Insn { addr, owned: true, .. } if *addr == entry),
            "the header is followed by the function's first owned instruction: {:?}",
            lines.get(pos + 1)
        );
        if text.start == start {
            assert!(matches!(&lines[0], Line::Section { name, .. } if name == ".text"));
        }

        // Чанк `.rdata`: только данные по 16 байт (кроме последней строки) и разделитель.
        let rdata = image.sections().iter().find(|s| s.name == ".rdata").expect(".rdata");
        let key = ListingDoc::chunk_key(rdata.start);
        worker.send(Job::ListingChunk { image_id: SCRATCH_IMAGE_ID, key, names });
        let Msg::ListingChunk { lines, .. } =
            recv_timeout(&worker, Duration::from_secs(30)).expect("chunk")
        else {
            panic!("ListingChunk");
        };
        let (start, end) = doc.chunk_range(key).unwrap();
        assert_eq!(lines.iter().map(line_bytes).sum::<u64>(), end - start);
        let data: Vec<&Line> = lines.iter().filter(|l| matches!(l, Line::Data { .. })).collect();
        assert!(!data.is_empty());
        for l in &data[..data.len() - 1] {
            assert_eq!(line_bytes(l), 16, "{l:?}");
        }
        assert!(
            lines.iter().all(|l| matches!(
                l,
                Line::Data { .. } | Line::Section { .. } | Line::Entry { .. }
            )),
            "no code in .rdata: {lines:?}"
        );
    }

    #[test]
    fn call_targets_are_named_only_for_whole_known_addresses() {
        let names: BTreeMap<u64, String> = [(0x1_4000_1280u64, "busy".to_string())].into();
        assert_eq!(name_targets("call 0000000140001280h", &names), "call busy");
        assert_eq!(name_targets("jmp 0000000140001280h  ; tail", &names), "jmp busy  ; tail");
        assert_eq!(
            name_targets("mov [rsp+50h],edx", &names),
            "mov [rsp+50h],edx",
            "short hex is not an address"
        );
        assert_eq!(
            name_targets("call 0000000140001284h", &names),
            "call 0000000140001284h",
            "unknown address stays"
        );
        assert_eq!(name_targets("lea rax,[0000000140001280h]", &names), "lea rax,[busy]");
    }

    #[test]
    fn a_chunk_for_an_image_the_worker_has_not_opened_is_refused_by_name_not_as_functions() {
        let worker = Worker::spawn(|| {});
        worker.send(Job::ListingChunk { image_id: 77, key: 0x1000, names: BTreeMap::new() });
        let msg = recv_timeout(&worker, Duration::from_secs(5)).expect("reply");
        assert!(
            matches!(msg, Msg::ListingChunkFailed { image_id: 77, key: 0x1000, .. }),
            "a chunk failure must not masquerade as a functions failure"
        );
    }

    #[test]
    fn a_cached_function_index_still_opens_the_image_at_the_worker() {
        // 8a9bb21: the cached branch answered Functions from .vectre and never
        // opened the database — every snapshot/search/chunk then failed with
        // «image is not loaded». Snapshot after a cached load must succeed.
        let path =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build/calls-x64-Od.exe");
        if !path.is_file() {
            eprintln!("skipping {}: not present", path.display());
            return;
        }
        let dir = std::env::temp_dir().join(format!("vect-ui-cached-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let project = dir.join("cached.vectre");
        let _ = std::fs::remove_file(&project);
        let p = vect_project::Project::create(&project).expect("create project");
        let image_id = p.add_image(&path, None).expect("add image");
        p.set_function_index(
            image_id,
            &vect_project::FunctionIndex {
                bits: 64,
                base: 0x1_4000_0000,
                entry: None,
                rows: vec![vect_project::FunctionIndexRow {
                    rva: 0x1000,
                    addr: 0x1_4000_1000,
                    name: "busy".into(),
                }],
            },
        )
        .expect("save index");
        drop(p);

        let worker = Worker::spawn(|| {});
        worker.send(Job::LoadFunctions {
            image_id,
            path: path.clone(),
            pdb: None,
            overlay: BTreeMap::new(),
            project: Some(project.clone()),
        });
        let Msg::Functions { rows, .. } =
            recv_timeout(&worker, Duration::from_secs(30)).expect("functions")
        else {
            panic!("LoadFunctions");
        };
        assert_eq!(rows.len(), 1, "served from the cache");
        worker.send(Job::Snapshot {
            image_id,
            addr: 0x1_4000_1000,
            rva: 0x1000,
            names: BTreeMap::new(),
            prev_addr: None,
            next_addr: None,
            light: true,
            background: false,
            generation: 0,
        });
        let msg = recv_timeout(&worker, Duration::from_secs(60)).expect("snapshot reply");
        assert!(
            matches!(msg, Msg::Snapshot { .. }),
            "the image must be open at the worker after a cached load"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn job_completion_wakes_parked_loop() {
        let wakes = Arc::new(AtomicUsize::new(0));
        let count = wakes.clone();
        let worker = Worker::spawn(move || {
            count.fetch_add(1, Ordering::Relaxed);
        });
        worker.send(Job::Open { path: PathBuf::from("no-such-vect-ui-wake-test.exe") });
        let msg = recv_timeout(&worker, Duration::from_secs(2)).expect("worker Msg");
        assert!(matches!(msg, Msg::OpenFailed { .. }));
        assert!(wakes.load(Ordering::Relaxed) >= 1, "wake after Msg");
    }

    #[test]
    fn iat_mem_target_rip_relative_call_and_x86_absolute() {
        let addr = 0x1400_1000;
        let mut bytes = vec![0xFF, 0x15, 0, 0, 0, 0];
        let disp = 0x2000i32 - 6;
        bytes[2..6].copy_from_slice(&disp.to_le_bytes());
        assert_eq!(iat_mem_target(addr, &bytes, 64), Some(addr + 0x2000));
        let rex = {
            let mut b = vec![0x48];
            b.extend_from_slice(&bytes);
            b
        };
        assert_eq!(iat_mem_target(addr, &rex, 64), Some(addr + 7 + (0x2000 - 6)));
        let abs = vec![0xFF, 0x15, 0x00, 0x20, 0x40, 0x00];
        assert_eq!(iat_mem_target(0x401000, &abs, 32), Some(0x402000));
    }

    #[test]
    fn sniff_magic_reads_four_bytes_not_the_whole_file() {
        let n = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path =
            std::env::temp_dir().join(format!("vect-ui-magic-{}-{n}.bin", std::process::id()));
        std::fs::write(&path, b"MZ\0\0").expect("write MZ stub");
        let mut file = std::fs::File::open(&path).expect("open MZ stub");
        assert_eq!(sniff_magic(&mut file), Some(ImageKind::Pe));
        std::fs::write(&path, b"MDMP").expect("write MDMP stub");
        let mut file = std::fs::File::open(&path).expect("open MDMP stub");
        assert_eq!(sniff_magic(&mut file), Some(ImageKind::Minidump));
        std::fs::write(&path, b"XXXX").expect("write junk stub");
        let mut file = std::fs::File::open(&path).expect("open junk stub");
        assert_eq!(sniff_magic(&mut file), None);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn snapshot_from_cfg_query_has_edges() {
        let path =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build/cond-x64-Od.exe");
        if !path.is_file() {
            eprintln!("skipping {}: not present", path.display());
            return;
        }
        let worker = Worker::spawn(|| {});
        worker.send(Job::LoadFunctions {
            image_id: SCRATCH_IMAGE_ID,
            path: path.clone(),
            pdb: Some(path.with_extension("pdb")),
            overlay: BTreeMap::new(),
            project: None,
        });
        let Msg::Functions { rows, .. } =
            recv_timeout(&worker, Duration::from_secs(30)).expect("functions")
        else {
            panic!("LoadFunctions");
        };
        let row =
            rows.iter().find(|r| r.name == "sign").or_else(|| rows.first()).expect("a function");
        worker.send(Job::Snapshot {
            image_id: SCRATCH_IMAGE_ID,
            addr: row.addr,
            rva: row.rva,
            names: BTreeMap::new(),
            prev_addr: None,
            next_addr: None,
            light: false,
            background: false,
            generation: 0,
        });
        let Msg::Snapshot { snap, .. } =
            recv_timeout(&worker, Duration::from_secs(60)).expect("snapshot")
        else {
            panic!("Snapshot");
        };
        assert!(
            snap.cfg.iter().any(|b| !b.succs.is_empty()),
            "cfg query snapshot has edges: {:?}",
            snap.cfg
        );
    }

    #[test]
    fn snapshot_of_busy_has_code_xrefs() {
        let path =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build/calls-x64-Od.exe");
        if !path.is_file() {
            eprintln!("skipping {}: not present", path.display());
            return;
        }
        let worker = Worker::spawn(|| {});
        worker.send(Job::LoadFunctions {
            image_id: SCRATCH_IMAGE_ID,
            path: path.clone(),
            pdb: Some(path.with_extension("pdb")),
            overlay: BTreeMap::new(),
            project: None,
        });
        let Msg::Functions { rows, .. } =
            recv_timeout(&worker, Duration::from_secs(30)).expect("functions")
        else {
            panic!("LoadFunctions");
        };
        let busy = rows.iter().find(|r| r.name == "busy").expect("busy");
        worker.send(Job::Snapshot {
            image_id: SCRATCH_IMAGE_ID,
            addr: busy.addr,
            rva: busy.rva,
            names: rows.iter().map(|r| (r.addr, r.name.clone())).collect(),
            prev_addr: None,
            next_addr: None,
            light: false,
            background: false,
            generation: 0,
        });
        let Msg::Snapshot { snap, .. } =
            recv_timeout(&worker, Duration::from_secs(60)).expect("snapshot")
        else {
            panic!("Snapshot");
        };
        assert!(
            snap.xrefs_to.iter().any(|x| x.name == "one"),
            "busy calls one: {:?}",
            snap.xrefs_to
        );
        assert!(
            snap.xrefs_from.iter().any(|x| x.name == "main"),
            "main calls busy: {:?}",
            snap.xrefs_from
        );
        assert!(!snap.hex_rows.is_empty(), "hex table of busy");
        assert!(snap.hex_rows.iter().all(|r| !r.ascii.is_empty()), "{:?}", snap.hex_rows);
    }

    #[test]
    fn search_string_and_hex_on_strings_corpus() {
        let path =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build/strings-x64-Od.exe");
        if !path.is_file() {
            eprintln!("skipping {}: not present", path.display());
            return;
        }
        let worker = Worker::spawn(|| {});
        worker.send(Job::LoadFunctions {
            image_id: SCRATCH_IMAGE_ID,
            path: path.clone(),
            pdb: Some(path.with_extension("pdb")),
            overlay: BTreeMap::new(),
            project: None,
        });
        let Msg::Functions { rows, .. } =
            recv_timeout(&worker, Duration::from_secs(30)).expect("functions")
        else {
            panic!("LoadFunctions");
        };
        worker.send(Job::Search {
            image_id: SCRATCH_IMAGE_ID,
            seq: 1,
            mode: SearchMode::String,
            query: "hello, world".into(),
            addr: None,
            overlay: BTreeMap::new(),
            names: rows.iter().map(|r| (r.addr, r.name.clone())).collect(),
        });
        let Msg::Search { hits, .. } =
            recv_timeout(&worker, Duration::from_secs(30)).expect("search")
        else {
            panic!("Search");
        };
        let hit = hits.iter().find(|h| h.preview.contains("hello, world")).expect("string hit");
        worker.send(Job::Search {
            image_id: SCRATCH_IMAGE_ID,
            seq: 2,
            mode: SearchMode::Hex,
            query: "68656c6c6f2c20776f726c64".into(),
            addr: None,
            overlay: BTreeMap::new(),
            names: BTreeMap::new(),
        });
        let Msg::Search { hits, .. } =
            recv_timeout(&worker, Duration::from_secs(30)).expect("hex search")
        else {
            panic!("hex Search");
        };
        assert!(hits.iter().any(|h| h.addr == hit.addr), "hex {hits:?} missing {:#x}", hit.addr);
    }

    #[test]
    fn priority_queue_pops_high_before_low() {
        let mut q = PriQueues::new();
        q.push(light_snapshot_of(99, 0, false));
        q.push(Job::ProbeSample { image_id: 1, path: PathBuf::from("no-such-probe.bin") });
        q.push(Job::Open { path: PathBuf::from("no-such-open-priority.exe") });
        let kinds: Vec<_> = (0..3)
            .map(|_| match q.pop().expect("job") {
                Job::Open { .. } => "open",
                Job::ProbeSample { .. } => "probe",
                Job::Snapshot { .. } => "snap",
                _ => "other",
            })
            .collect();
        assert_eq!(kinds, vec!["open", "probe", "snap"], "got {kinds:?}");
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
        worker.send(Job::Open { path: PathBuf::from("no-such-pool-open.exe") });
        let mut got = 0;
        let deadline = Instant::now() + Duration::from_secs(5);
        while got < 2 && Instant::now() < deadline {
            if let Some(msg) = worker.try_recv() {
                if matches!(msg, Msg::Progress { .. }) {
                    continue;
                }
                got += 1;
            } else {
                thread::sleep(Duration::from_millis(5));
            }
        }
        assert_eq!(got, 2, "pool should complete both jobs");
    }

    #[test]
    fn job_priority_mapping() {
        let low = light_snapshot_of(1, 0, false);
        assert_eq!(job_priority(&low), JobPriority::Low);
        let mid = Job::Search {
            image_id: 1,
            seq: 1,
            mode: SearchMode::Name,
            query: "a".into(),
            addr: None,
            overlay: BTreeMap::new(),
            names: BTreeMap::new(),
        };
        assert_eq!(job_priority(&mid), JobPriority::Mid);
        let high = Job::Open { path: PathBuf::from("a.exe") };
        assert_eq!(job_priority(&high), JobPriority::High);
        let high_snap = Job::Snapshot {
            image_id: 1,
            addr: 0,
            rva: 0,
            names: BTreeMap::new(),
            prev_addr: None,
            next_addr: None,
            light: false,
            background: true,
            generation: 1,
        };
        assert_eq!(job_priority(&high_snap), JobPriority::High, "only light jobs rank by tab");
        assert_eq!(job_priority(&Job::CloseImage { image_id: 1 }), JobPriority::High);
    }

    fn light_snapshot_of(image_id: u64, rva: u64, background: bool) -> Job {
        Job::Snapshot {
            image_id,
            addr: 0x1400_0000 + rva,
            rva,
            names: BTreeMap::new(),
            prev_addr: None,
            next_addr: None,
            light: true,
            background,
            generation: 0,
        }
    }

    #[test]
    fn background_light_snapshots_go_after_the_foreground_ones() {
        // Several samples at once: the tab the user looks at fills its map
        // first; other tabs' autoanalyze runs after it — and never ahead of
        // interactive work (High) or user-initiated search/catalog (Mid).
        // The job itself says which it is: no shared «current tab» state
        // that could lag a frame behind the UI.
        assert_eq!(job_priority(&light_snapshot_of(1, 0x10, false)), JobPriority::Low);
        assert_eq!(job_priority(&light_snapshot_of(2, 0x10, true)), JobPriority::Background);
        assert!(JobPriority::Low < JobPriority::Background, "Background is the last queue");

        let (tx, _rx) = mpsc::channel();
        let inbox = JobInbox::new(tx);
        inbox.push(light_snapshot_of(1, 0x10, true));
        inbox.push(light_snapshot_of(2, 0x20, false));
        inbox.push(Job::PersistFunctionIndex {
            project: PathBuf::from("p.vectre"),
            image_id: 1,
            index: vect_project::FunctionIndex { bits: 64, base: 0, entry: None, rows: vec![] },
        });
        inbox.push(full_snapshot(0x30, 7));
        let mut q = inbox.q.lock().expect("inbox");
        let order: Vec<String> = std::iter::from_fn(|| q.pop())
            .map(|j| match j {
                Job::Snapshot { image_id, rva, light, .. } => {
                    format!("{}snap {image_id}:{rva:#x}", if light { "light " } else { "" })
                }
                Job::PersistFunctionIndex { .. } => "persist".into(),
                _ => "other".into(),
            })
            .collect();
        assert_eq!(
            order,
            vec!["snap 1:0x30", "light snap 2:0x20", "persist", "light snap 1:0x10"],
            "interactive first, then the foreground tab's map, then the rest"
        );
    }

    #[test]
    fn catalog_reads_real_pe_imports_and_exports() {
        let path =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build/calls-x64-Od.exe");
        if !path.is_file() {
            eprintln!("skipping {}: not present", path.display());
            return;
        }
        let worker = Worker::spawn(|| {});
        worker.send(Job::LoadCatalog {
            image_id: SCRATCH_IMAGE_ID,
            path: path.clone(),
            pdb: Some(path.with_extension("pdb")),
        });
        match recv_timeout(&worker, Duration::from_secs(20)).expect("catalog") {
            Msg::Catalog { imports, exports, types, .. } => {
                assert!(
                    !imports.is_empty() || !exports.is_empty(),
                    "PE catalog should have imports or exports"
                );
                assert!(imports.iter().all(|i| !i.library.is_empty()));
                match types {
                    Ok(rows) => {
                        for r in &rows {
                            assert!(!r.name.is_empty());
                            assert!(!r.definition.is_empty(), "{}", r.name);
                        }
                    }
                    Err(e) => panic!("sidecar PDB should parse: {e}"),
                }
            }
            Msg::CatalogFailed { err, .. } => panic!("LoadCatalog failed: {err}"),
            _ => panic!("LoadCatalog: unexpected message"),
        }
    }
}
