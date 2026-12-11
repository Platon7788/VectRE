//! Маршрут и запуск заданий: проект или пул, отмена, паника, повтор копии, зоны профиля.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::mpsc::{self, Sender};

use vect_project::Project;

use super::handle::handle_job;
use super::project_jobs::handle_project_job;
use super::protocol::{Job, Msg, ProjectFileOp};
use super::seeds::SeedsOutcome;
use super::slots::Slots;
use super::{JobInbox, Out, ProjectSink, run_agent_job, seeds};
use crate::analysis::{AnalysisPhase, AnalysisTask};
use crate::project_writer::Session;

/// Задание читает или пишет `.vectre` — его выполняет писатель проекта.
pub(super) fn is_project_job(job: &Job) -> bool {
    match job {
        Job::Open { path } => is_vectre_path(path),
        // `AddImage(s)` — на пуле: хеш образа не держит ни файл, ни писателя
        // (RV-D 15); запись — короткий вызов писателя.
        Job::RemoveImage { .. }
        | Job::MoveImage { .. }
        | Job::PersistFunctionIndex { .. }
        | Job::ReloadProjectOverlay { .. }
        | Job::PeekProjectImages { .. }
        | Job::ProjectFile { .. }
        | Job::RenameFunction { .. }
        | Job::SetComment { .. }
        | Job::ListingMarks { .. }
        | Job::SampleStore { .. }
        | Job::Knowledge { .. }
        | Job::ReadOwners { .. }
        | Job::UndoOrigin { .. }
        | Job::MakeFunction { .. } => true,
        _ => false,
    }
}

fn is_vectre_path(path: &Path) -> bool {
    path.extension().and_then(|e| e.to_str()) == Some("vectre")
}

pub(super) fn route(jobs: &JobInbox, project: &ProjectSink, epoch: u64, job: Job) {
    if is_project_job(&job) {
        project.submit(epoch, job);
    } else {
        jobs.push_tagged(epoch, job);
    }
}

impl ProjectSink {
    /// Поставить задание проекта в очередь писателя; ответ придёт в канал
    /// UI, как у задания пула. Писатель остановлен — ответ-отказ сразу.
    fn submit(&self, epoch: u64, job: Job) {
        let out = Out { tx: self.tx.clone(), epoch };
        let wake = Arc::clone(&self.wake);
        let fail = panic_fallback(&job);
        let queued = self.writer.submit({
            let out = out.clone();
            move |session| {
                let msg = run_project_job(session, job, &out, &*wake);
                let _ = out.send(msg);
                wake();
            }
        });
        if !queued {
            let _ = out.send(fail.into_msg("project writer is stopped".into()));
            (self.wake)();
        }
    }

    /// То же синхронно — для задания проекта, попавшего в пул в обход
    /// маршрута (не бывает, но ответ обязан прийти).
    pub(super) fn run_sync(&self, job: Job, out: &Out) -> Msg {
        let fail = panic_fallback(&job);
        let out2 = out.clone();
        let wake = Arc::clone(&self.wake);
        let (tx, rx) = mpsc::channel();
        let queued = self.writer.submit(move |session| {
            let _ = tx.send(run_project_job(session, job, &out2, &*wake));
        });
        if !queued {
            return fail.into_msg("project writer is stopped".into());
        }
        rx.recv().unwrap_or_else(|_| fail.into_msg("project writer dropped the job".into()))
    }

    /// Прочитать из проекта на рабочем потоке (ждёт писателя). Только
    /// чтение: файл не меняется.
    pub(super) fn read<T: Send + 'static>(
        &self,
        project: &Path,
        f: impl FnOnce(&Project) -> Result<T, vect_project::Error> + Send + 'static,
    ) -> Result<T, String> {
        self.writer.read(project.to_path_buf(), f)
    }

    /// Записать в проект с рабочего потока (ждёт писателя).
    pub(super) fn write<T: Send + 'static>(
        &self,
        project: &Path,
        f: impl FnOnce(&Project) -> Result<T, vect_project::Error> + Send + 'static,
    ) -> Result<T, String> {
        self.writer.call(project.to_path_buf(), f)
    }
}

/// Задание проекта на потоке писателя: паника не роняет писателя и даёт
/// честный ответ-отказ.
fn run_project_job(session: &mut Session, job: Job, out: &Out, wake: &dyn Fn()) -> Msg {
    let fail = panic_fallback(&job);
    match catch_unwind(AssertUnwindSafe(|| {
        crate::panic_hook::catching(|| handle_project_job(session, job, out, wake))
    })) {
        Ok(msg) => msg,
        Err(payload) => {
            let err = format!(
                "project writer panicked: {}",
                crate::panic_hook::payload_as_str(&*payload)
            );
            tracing::error!("{err}");
            let _ = out.send(Msg::WorkerPanicked { err: err.clone() });
            fail.into_msg(err)
        }
    }
}

pub(super) fn run_one(
    jobs: Arc<JobInbox>,
    opened: Arc<Slots>,
    msgs: Sender<(u64, Msg)>,
    project: ProjectSink,
    wake: impl Fn(),
) {
    let upkeep = || {
        // BD-11: ответ ушёл — теперь вытеснить L2 слотов, у которых оно
        // назрело и чью базу никто не держит (модуль `slots`).
        let _upkeep = prof_core::profile_scope!("worker::upkeep", category = "worker");
        if let Err(payload) = catch_unwind(AssertUnwindSafe(|| opened.upkeep())) {
            tracing::error!("L2 upkeep panicked: {}", crate::panic_hook::payload_as_str(&*payload));
        }
    };
    while let Some((epoch, job)) = jobs.pop_wait() {
        // MG-3: чтение агента MCP — своим путём: ответа в канал UI нет, итог
        // уходит в задание; вытеснение L2 после него — общее (спек MG §5.3).
        let job = match job {
            Job::Agent { image_id, prio, job } => {
                if let Err(payload) = catch_unwind(AssertUnwindSafe(|| {
                    run_agent_job(&opened, &jobs, epoch, image_id, prio, job);
                })) {
                    tracing::error!(
                        "agent job panicked: {}",
                        crate::panic_hook::payload_as_str(&*payload)
                    );
                }
                upkeep();
                continue;
            }
            other => other,
        };
        let fail = panic_fallback(&job);
        let out = Out { tx: msgs.clone(), epoch };
        let zone = job_zone(&job);
        // MG-1: ждущее конец discovery множество seed'ов ставится после того,
        // как список функций ушёл в UI (модуль `seeds`).
        let kick = match &job {
            Job::LoadFunctions { image_id, .. } => Some(*image_id),
            _ => None,
        };
        // MEM-1b: факты образа для полного листинга — после discovery и
        // после пересчёта списка функций записью seed'ов (модуль `facts`).
        let facts = match &job {
            Job::LoadFunctions { image_id, .. } | Job::RefreshFunctions { image_id } => {
                Some(*image_id)
            }
            _ => None,
        };
        // MG-1: лёгкое чтение, отменённое записью seed'ов своего образа,
        // повторяется один раз (модуль `slots`, барьер записи). Число записей
        // образа снимается до того, как задание возьмёт слот.
        let spare = retry_copy(&job).map(|(id, again)| (id, opened.write_generation(id), again));
        // MEM-1b: корень задания для сторожа памяти (модуль `memory`).
        let root = super::memory::job_root(&job, &opened);
        let notify = |msg: Msg| {
            let _ = out.send(msg);
        };
        let attempt = |job: Job| {
            catch_unwind(AssertUnwindSafe(|| {
                crate::panic_hook::catching(|| {
                    let governed = Governed {
                        gov: vect_perf::governor::global(),
                        root: root.clone(),
                        notify: &notify,
                    };
                    try_cancellable(&jobs, epoch, &fail, governed, || {
                        handle_job(&opened, &jobs, &project, job, &out, &wake)
                    })
                })
            }))
        };
        let mut ran = attempt(job);
        if let Ok(None) = &ran
            && let Some((image_id, before, again)) = spare
            && opened.write_generation(image_id) != before
        {
            tracing::debug!(image_id, "a read cancelled by a seed write — retried once");
            ran = attempt(again);
        }
        let msg = match ran {
            Ok(Some(msg)) => msg,
            Ok(None) => fail.clone().into_msg("query cancelled".into()),
            Err(payload) => {
                let err =
                    format!("worker panicked: {}", crate::panic_hook::payload_as_str(&*payload));
                tracing::error!("{err}");
                // UI-C-7: пойманная паника — тост, не модальное окно.
                let _ = out.send(Msg::WorkerPanicked { err: err.clone() });
                fail.into_msg(err)
            }
        };
        drop(zone);
        // MEM-1b: задание фактов — до ответа: чанк, посланный по нему, уже
        // видит его и ждёт (модуль `facts`).
        if let Some(image_id) = facts {
            super::facts::kick(&opened, &jobs, epoch, image_id);
        }
        if out.send(msg).is_err() {
            break;
        }
        wake();
        if let Some(image_id) = kick
            && let Err(payload) =
                catch_unwind(AssertUnwindSafe(|| seeds::kick(&opened, &jobs, epoch, image_id)))
        {
            tracing::error!("seed kick panicked: {}", crate::panic_hook::payload_as_str(&*payload));
        }
        upkeep();
    }
}

/// MG-1: копия лёгкого чтения для повтора после отмены записью seed'ов
/// (`Slots::write`) — с образом, чьи записи сверяются. Чтения безопасно
/// повторять: они ничего не пишут. Остальные задания — `None`: запись
/// проекта, открытие, discovery (её запись не отменяет — seed'ы ждут её
/// конца), свои задания seed'ов.
fn retry_copy(job: &Job) -> Option<(u64, Job)> {
    let again = match job {
        Job::Snapshot {
            image_id,
            addr,
            rva,
            names,
            display,
            frame_names,
            prev_addr,
            next_addr,
            light,
            background,
            generation,
            open_gen,
            names_version,
        } => Job::Snapshot {
            image_id: *image_id,
            addr: *addr,
            rva: *rva,
            names: Arc::clone(names),
            display: *display,
            frame_names: *frame_names,
            prev_addr: *prev_addr,
            next_addr: *next_addr,
            light: *light,
            background: *background,
            generation: *generation,
            open_gen: *open_gen,
            names_version: *names_version,
        },
        Job::ListingChunk { image_id, key, names, display, look, comments, generation } => {
            Job::ListingChunk {
                image_id: *image_id,
                key: *key,
                names: Arc::clone(names),
                display: *display,
                look: *look,
                comments: Arc::clone(comments),
                generation: *generation,
            }
        }
        Job::Xrefs { image_id, addr, names, display, names_version, request_id } => Job::Xrefs {
            image_id: *image_id,
            addr: *addr,
            names: Arc::clone(names),
            display: *display,
            names_version: *names_version,
            request_id: *request_id,
        },
        Job::Search { image_id, seq, mode, query, addr, options, overlay, names } => Job::Search {
            image_id: *image_id,
            seq: *seq,
            mode: *mode,
            query: query.clone(),
            addr: *addr,
            options: options.clone(),
            overlay: overlay.clone(),
            names: Arc::clone(names),
        },
        Job::DataNames { image_id } => Job::DataNames { image_id: *image_id },
        Job::Diagnostics { image_id } => Job::Diagnostics { image_id: *image_id },
        Job::Triage { image_id } => Job::Triage { image_id: *image_id },
        Job::WarmSignatures { image_id, from } => {
            Job::WarmSignatures { image_id: *image_id, from: *from }
        }
        Job::ImageFacts { image_id } => Job::ImageFacts { image_id: *image_id },
        Job::LoadStrings { image_id } => Job::LoadStrings { image_id: *image_id },
        Job::StringXrefs { image_id, functions_version } => {
            Job::StringXrefs { image_id: *image_id, functions_version: *functions_version }
        }
        _ => return None,
    };
    let image_id = match &again {
        Job::Snapshot { image_id, .. }
        | Job::ListingChunk { image_id, .. }
        | Job::Xrefs { image_id, .. }
        | Job::Search { image_id, .. }
        | Job::DataNames { image_id }
        | Job::Diagnostics { image_id }
        | Job::Triage { image_id }
        | Job::WarmSignatures { image_id, .. }
        | Job::ImageFacts { image_id }
        | Job::LoadStrings { image_id }
        | Job::StringXrefs { image_id, .. } => *image_id,
        _ => return None,
    };
    Some((image_id, again))
}

/// Зона профайлера на задание пула — по виду задания, чтобы статистика и
/// «найти зону» делили автоанализ, клики, чанки листинга и поиск.
/// Выключенная запись — одна загрузка флага на задание.
fn job_zone(job: &Job) -> prof_core::Guard<'static> {
    use prof_core::profile_scope as zone;
    match job {
        Job::Open { .. } => zone!("job::open", category = "job"),
        Job::AddImage { .. } => zone!("job::add_image", category = "job"),
        Job::AddImages { .. } => zone!("job::add_images", category = "job"),
        Job::RelocateImage { .. } => zone!("job::relocate_image", category = "job"),
        Job::RemoveImage { .. } => zone!("job::remove_image", category = "job"),
        Job::MoveImage { .. } => zone!("job::move_image", category = "job"),
        Job::CloseImage { .. } => zone!("job::close_image", category = "job"),
        Job::ProbeSample { .. } => zone!("job::probe_sample", category = "job"),
        Job::LoadFunctions { .. } => zone!("job::load_functions", category = "job"),
        Job::PersistFunctionIndex { .. } => zone!("job::persist_index", category = "job"),
        Job::ReloadProjectOverlay { .. } => zone!("job::reload_overlay", category = "job"),
        Job::ProjectFile { .. } => zone!("job::project_file", category = "job"),
        Job::PeekProjectImages { .. } => zone!("job::peek_project", category = "job"),
        Job::Snapshot { light: true, .. } => zone!("job::snapshot_light", category = "job"),
        Job::Snapshot { .. } => zone!("job::snapshot", category = "job"),
        Job::Search { .. } => zone!("job::search", category = "job"),
        Job::LoadCatalog { .. } => zone!("job::load_catalog", category = "job"),
        Job::LoadStrings { .. } => zone!("job::load_strings", category = "job"),
        Job::LoadVtables { .. } => zone!("job::load_vtables", category = "job"),
        Job::StringXrefs { .. } => zone!("job::string_xrefs", category = "job"),
        Job::DataNames { .. } => zone!("job::data_names", category = "job"),
        Job::Diagnostics { .. } => zone!("job::diagnostics", category = "job"),
        Job::Triage { .. } => zone!("job::triage", category = "job"),
        Job::DataMap { .. } => zone!("job::data_map", category = "job"),
        Job::Heaps { .. } => zone!("job::heaps", category = "job"),
        Job::HeapCensus { .. } => zone!("job::heap_census", category = "job"),
        Job::HeapObject { .. } => zone!("job::heap_object", category = "job"),
        Job::WarmSignatures { .. } => zone!("job::warm_signatures", category = "job"),
        Job::ImageFacts { .. } => zone!("job::image_facts", category = "job"),
        Job::Regions { .. } => zone!("job::regions", category = "job"),
        Job::SetRegionPolicy { .. } => zone!("job::set_region_policy", category = "job"),
        Job::RenameFunction { .. } => zone!("job::rename", category = "job"),
        Job::SampleStore { .. } => zone!("job::sample_store", category = "job"),
        Job::Knowledge { .. } => zone!("job::knowledge", category = "job"),
        Job::SetComment { .. } => zone!("job::comment", category = "job"),
        Job::ListingMarks { .. } => zone!("job::listing_marks", category = "job"),
        Job::MakeFunction { .. } => zone!("job::make_function", category = "job"),
        Job::ReadOwners { .. } => zone!("job::read_owners", category = "job"),
        Job::UndoOrigin { .. } => zone!("job::undo_origin", category = "job"),
        Job::ApplySeeds { .. } => zone!("job::apply_seeds", category = "job"),
        Job::RefreshFunctions { .. } => zone!("job::refresh_functions", category = "job"),
        Job::ListingChunk { .. } => zone!("job::listing_chunk", category = "job"),
        Job::Xrefs { .. } => zone!("job::xrefs", category = "job"),
        Job::VerifySampleChecksum { .. } => zone!("job::verify_checksum", category = "job"),
        Job::Agent { .. } => zone!("job::agent", category = "job"),
    }
}

/// UI-C-14: задание эпохи идёт с её флагом отмены discovery на потоке —
/// закрытие вкладки прерывает `functions` (и всё, что его ждёт) раскруткой
/// с `salsa::Cancelled`: memo не пишется, следующий вызов считает заново.
/// Отмена — не паника: ответ-отказ задания (UI отбросит его по эпохе), без
/// тоста. У задания без эпохи флага нет, но отмену salsa оно ловит так же.
#[cfg(test)]
pub(super) fn run_cancellable(
    jobs: &JobInbox,
    epoch: u64,
    fail: &PanicFallback,
    body: impl FnOnce() -> Msg,
) -> Msg {
    let governed = Governed { gov: None, root: None, notify: &|_| {} };
    try_cancellable(jobs, epoch, fail, governed, body)
        .unwrap_or_else(|| fail.clone().into_msg("query cancelled".into()))
}

/// `run_cancellable` без ответа на отмену, которая пришла не закрытием
/// эпохи: `None` — запрос отменила salsa (запись seed'ов в другом клоне,
/// `Slots::write`), решать вызывающему — повторить или отказать.
///
/// MEM-1b: задание с корнем (`root`: что считается и действие ли это
/// пользователя, модуль `memory`) идёт под сторожем памяти процесса: на
/// срыве он поднимает флаг этого задания, и ответ — отказ `memory_ceiling`
/// с числами (и тост через `notify`), не «query cancelled».
pub(super) fn try_cancellable(
    jobs: &JobInbox,
    epoch: u64,
    fail: &PanicFallback,
    governed: Governed<'_>,
    body: impl FnOnce() -> Msg,
) -> Option<Msg> {
    let Governed { gov, root, notify } = governed;
    // Свой флаг у каждого задания: закрытие эпохи поднимает флаги всех её
    // заданий, сторож — одного. Задание без эпохи закрытием не отменяют,
    // но флаг для сторожа получает и оно; отмена salsa (патч в другом
    // клоне, ожидающая запись) доходит до любого — ловить её надо всегда,
    // иначе она всплывает тостом «worker panicked» (RV-C 19). Остановка
    // доходит и до снимков базы, взятых заданием (`opened::slot_for`):
    // остановленный пул не ждёт чтения, которое флаг не опрашивает.
    let job_flag = jobs.cancel_flag(epoch);
    let flag = std::sync::Arc::clone(job_flag.flag());
    let _current = job_flag.stop().enter();
    let ticket = match (gov, root) {
        (Some(gov), Some((root, retry))) => {
            let raise = job_flag.stop().clone();
            let stop = Box::new(move || raise.stop());
            match gov.enter(&root, retry, stop) {
                Ok(ticket) => Some(ticket),
                Err(refusal) => {
                    notify(super::memory::refusal_msg(&refusal));
                    return Some(fail.clone().into_msg(refusal.to_string()));
                }
            }
        }
        _ => None,
    };
    let caught = vect_db::catch_cancelled(|| vect_db::queries::with_discovery_cancel(flag, body));
    if let Some(refusal) = ticket.and_then(|t| t.tripped()) {
        notify(super::memory::refusal_msg(&refusal));
        return Some(fail.clone().into_msg(refusal.to_string()));
    }
    drop(job_flag);
    match caught {
        Some(msg) => Some(msg),
        None if jobs.is_cancelled(epoch) => {
            tracing::debug!(epoch, "job of a closed tab cancelled");
            Some(fail.clone().into_msg("image closed while loading".into()))
        }
        None => None,
    }
}

/// MEM-1b: сторож задания (модуль `memory`): чей (процесса — `global`,
/// тест — свой), корень и действие ли пользователя, куда тост отказа.
pub(super) struct Governed<'a> {
    pub(super) gov: Option<&'a vect_perf::governor::Governor>,
    pub(super) root: Option<(String, bool)>,
    pub(super) notify: &'a dyn Fn(Msg),
}

#[derive(Clone)]
pub(super) enum PanicFallback {
    ImageClosed { image_id: u64 },
    DataNames { image_id: u64 },
    Diagnostics { image_id: u64 },
    Triage { image_id: u64 },
    DataMap { image_id: u64, base: u64 },
    Heaps { image_id: u64 },
    HeapCensus { image_id: u64 },
    HeapObject { image_id: u64, addr: u64 },
    SignaturesWarmed { image_id: u64 },
    ImageFacts { image_id: u64 },
    Regions { image_id: u64 },
    RegionPolicySet { image_id: u64 },
    ListingChunkFailed { image_id: u64, key: u64, generation: u64 },
    Xrefs { image_id: u64, addr: u64, names_version: u64, request_id: u64 },
    Renamed { image_id: u64, rva: u64, ticket: u64 },
    CommentSet { image_id: u64, rva: u64, ticket: u64 },
    ListingMarks { image_id: u64 },
    UserFunctionAdded { image_id: u64, rva: u64, ticket: u64 },
    Seeds { image_id: u64, rev: u64 },
    Owners(PathBuf),
    SampleStore { image_id: u64, restore: bool },
    Knowledge(super::protocol::KnowledgeOp),
    OriginUndone { ticket: u64 },
    OpenFailed,
    SampleProbed(u64),
    Failed { image_id: u64, rva: Option<u64> },
    SearchFailed { image_id: u64, seq: u64 },
    CatalogFailed { image_id: u64 },
    StringsFailed { image_id: u64 },
    Vtables { image_id: u64, addr: u64 },
    StringXrefs { image_id: u64, functions_version: u64 },
    FunctionIndexSaved { image_id: u64 },
    OverlayReloadFailed(PathBuf),
    ProjectImages(PathBuf),
    ProjectFile(ProjectFileOp),
    ChecksumVerified { image_id: u64 },
    Agent,
}

pub(super) fn panic_fallback(job: &Job) -> PanicFallback {
    match job {
        Job::Open { .. }
        | Job::AddImage { .. }
        | Job::AddImages { .. }
        | Job::RelocateImage { .. }
        | Job::RemoveImage { .. }
        | Job::MoveImage { .. } => PanicFallback::OpenFailed,
        Job::CloseImage { image_id } => PanicFallback::ImageClosed { image_id: *image_id },
        Job::ProbeSample { image_id, .. } => PanicFallback::SampleProbed(*image_id),
        Job::LoadFunctions { image_id, .. } => {
            PanicFallback::Failed { image_id: *image_id, rva: None }
        }
        Job::PersistFunctionIndex { image_id, .. } => {
            PanicFallback::FunctionIndexSaved { image_id: *image_id }
        }
        Job::ReloadProjectOverlay { project } => {
            PanicFallback::OverlayReloadFailed(project.clone())
        }
        Job::PeekProjectImages { project } => PanicFallback::ProjectImages(project.clone()),
        Job::ProjectFile { op } => PanicFallback::ProjectFile(op.clone()),
        Job::Snapshot { image_id, rva, .. } => {
            PanicFallback::Failed { image_id: *image_id, rva: Some(*rva) }
        }
        Job::Search { image_id, seq, .. } => {
            PanicFallback::SearchFailed { image_id: *image_id, seq: *seq }
        }
        Job::LoadCatalog { image_id, .. } => PanicFallback::CatalogFailed { image_id: *image_id },
        Job::LoadStrings { image_id } => PanicFallback::StringsFailed { image_id: *image_id },
        Job::LoadVtables { image_id, addr } => {
            PanicFallback::Vtables { image_id: *image_id, addr: *addr }
        }
        Job::StringXrefs { image_id, functions_version } => PanicFallback::StringXrefs {
            image_id: *image_id,
            functions_version: *functions_version,
        },
        Job::DataNames { image_id } => PanicFallback::DataNames { image_id: *image_id },
        Job::Diagnostics { image_id } => PanicFallback::Diagnostics { image_id: *image_id },
        Job::Triage { image_id } => PanicFallback::Triage { image_id: *image_id },
        Job::Heaps { image_id, .. } => PanicFallback::Heaps { image_id: *image_id },
        Job::HeapCensus { image_id, .. } => PanicFallback::HeapCensus { image_id: *image_id },
        Job::HeapObject { image_id, addr, .. } => {
            PanicFallback::HeapObject { image_id: *image_id, addr: *addr }
        }
        Job::DataMap { image_id, base } => {
            PanicFallback::DataMap { image_id: *image_id, base: *base }
        }
        Job::WarmSignatures { image_id, .. } => {
            PanicFallback::SignaturesWarmed { image_id: *image_id }
        }
        Job::ImageFacts { image_id } => PanicFallback::ImageFacts { image_id: *image_id },
        Job::Regions { image_id } => PanicFallback::Regions { image_id: *image_id },
        Job::SetRegionPolicy { image_id, .. } => {
            PanicFallback::RegionPolicySet { image_id: *image_id }
        }
        Job::ListingChunk { image_id, key, generation, .. } => PanicFallback::ListingChunkFailed {
            image_id: *image_id,
            key: *key,
            generation: *generation,
        },
        Job::Xrefs { image_id, addr, names_version, request_id, .. } => PanicFallback::Xrefs {
            image_id: *image_id,
            addr: *addr,
            names_version: *names_version,
            request_id: *request_id,
        },
        Job::RenameFunction { image_id, rva, ticket, .. } => {
            PanicFallback::Renamed { image_id: *image_id, rva: *rva, ticket: *ticket }
        }
        Job::SetComment { image_id, rva, ticket, .. } => {
            PanicFallback::CommentSet { image_id: *image_id, rva: *rva, ticket: *ticket }
        }
        Job::ListingMarks { image_id, .. } => PanicFallback::ListingMarks { image_id: *image_id },
        Job::MakeFunction { image_id, rva, ticket, .. } => {
            PanicFallback::UserFunctionAdded { image_id: *image_id, rva: *rva, ticket: *ticket }
        }
        Job::ApplySeeds { image_id, rev, .. } => {
            PanicFallback::Seeds { image_id: *image_id, rev: *rev }
        }
        Job::ReadOwners { project } => PanicFallback::Owners(project.clone()),
        Job::SampleStore { image_id, create, .. } => {
            PanicFallback::SampleStore { image_id: *image_id, restore: create.is_none() }
        }
        Job::UndoOrigin { ticket, .. } => PanicFallback::OriginUndone { ticket: *ticket },
        Job::Knowledge { op } => PanicFallback::Knowledge(op.clone()),
        Job::RefreshFunctions { image_id } => PanicFallback::Seeds { image_id: *image_id, rev: 0 },
        Job::VerifySampleChecksum { image_id, .. } => {
            PanicFallback::ChecksumVerified { image_id: *image_id }
        }
        // Задание агента отвечает само (`AgentJob::run` ловит панику).
        Job::Agent { .. } => PanicFallback::Agent,
    }
}

impl PanicFallback {
    pub(super) fn into_msg(self, err: String) -> Msg {
        match self {
            Self::ImageClosed { image_id } => Msg::ImageClosed { image_id },
            Self::DataNames { image_id } => {
                tracing::warn!(image_id, %err, "data names not computed");
                Msg::DataNames { image_id, names: Arc::default() }
            }
            Self::Diagnostics { image_id } => Msg::Diagnostics { image_id, groups: Err(err) },
            Self::Triage { image_id } => Msg::Triage { image_id, rows: Err(err) },
            Self::Heaps { image_id } => {
                Msg::Heaps { image_id, walk: crate::heaps_window::HeapsReply::Failed(err) }
            }
            Self::HeapCensus { image_id } => Msg::HeapCensus { image_id, census: Err(err) },
            Self::HeapObject { image_id, addr } => {
                tracing::warn!(image_id, addr, %err, "heap block object not read");
                Msg::HeapObject {
                    image_id,
                    addr,
                    object: crate::heaps_window::HeapObject {
                        word: None,
                        answer: crate::heaps_window::ObjectAnswer::NoWord,
                    },
                }
            }
            Self::DataMap { image_id, base } => {
                tracing::warn!(image_id, base, %err, "data map not built");
                Msg::DataMapReady { image_id, base, groups: None }
            }
            // Порция упала — прогрев образа кончается: листинг остаётся на
            // локальных сигнатурах (помечены), паника — в журнале.
            Self::SignaturesWarmed { image_id } => Msg::SignaturesWarmed {
                image_id,
                warmed: Vec::new(),
                next: None,
                done: 0,
                total: 0,
            },
            // Факты не посчитаны — листинг остаётся на первом показе.
            Self::ImageFacts { image_id } => {
                tracing::warn!(image_id, %err, "image facts not computed");
                Msg::ImageFacts { image_id, ready: false }
            }
            Self::Regions { image_id } => Msg::Regions { image_id, regions: Err(err) },
            Self::RegionPolicySet { image_id } => {
                Msg::RegionPolicySet { image_id, result: Err(err) }
            }
            Self::ListingChunkFailed { image_id, key, generation } => {
                Msg::ListingChunkFailed { image_id, key, generation, err }
            }
            Self::Xrefs { image_id, addr, names_version, request_id } => {
                tracing::warn!(image_id, addr, %err, "xrefs not computed");
                Msg::XrefsFailed { image_id, addr, names_version, request_id, err }
            }
            Self::Renamed { image_id, rva, ticket } => {
                Msg::Renamed { image_id, rva, result: Err(err), ticket }
            }
            Self::CommentSet { image_id, rva, ticket } => {
                Msg::CommentSet { image_id, rva, result: Err(err), ticket }
            }
            Self::ListingMarks { image_id } => Msg::ListingMarks { image_id, result: Err(err) },
            Self::UserFunctionAdded { image_id, rva, ticket } => {
                Msg::UserFunctionAdded { image_id, rva, result: Err(err), ticket }
            }
            Self::Seeds { image_id, rev } => {
                Msg::SeedsApplied { image_id, rev, outcome: SeedsOutcome::Failed(err) }
            }
            Self::Owners(path) => Msg::ProjectOwners { path, owners: Err(err) },
            Self::SampleStore { image_id, restore } => {
                Msg::SampleStore { image_id, restore, result: Err(err) }
            }
            Self::OriginUndone { ticket } => Msg::OriginUndone { ticket, result: Err(err) },
            Self::Knowledge(op) => Msg::KnowledgeDone { op, result: Err(err) },
            Self::OpenFailed => Msg::OpenFailed { err },
            Self::Agent => Msg::WorkerPanicked { err },
            Self::SampleProbed(image_id) => Msg::SampleProbed { image_id, probe: Err(err) },
            Self::Failed { image_id, rva } => Msg::Failed { image_id, rva, err },
            Self::SearchFailed { image_id, seq } => Msg::SearchFailed { image_id, seq, err },
            Self::CatalogFailed { image_id } => Msg::CatalogFailed { image_id, err },
            Self::StringsFailed { image_id } => Msg::StringsFailed { image_id, err },
            Self::Vtables { image_id, addr } => Msg::Vtables { image_id, addr, answer: Err(err) },
            Self::StringXrefs { image_id, functions_version } => {
                tracing::warn!(image_id, %err, "string xref counts not computed");
                Msg::StringXrefs { image_id, functions_version, counts: None, rows: None }
            }
            Self::FunctionIndexSaved { image_id } => {
                Msg::FunctionIndexSaved { image_id, result: Err(err) }
            }
            Self::OverlayReloadFailed(path) => Msg::ProjectOverlayFailed { path, err },
            Self::ProjectImages(path) => Msg::ProjectImages { path, result: Err(err) },
            Self::ProjectFile(op) => {
                Msg::ProjectFileDone { op, result: Err(err), released: Vec::new() }
            }
            Self::ChecksumVerified { image_id } => {
                tracing::warn!(image_id, %err, "sample checksum verify panicked");
                Msg::ChecksumVerified {
                    image_id,
                    warning: Some(format!("не удалось проверить контрольную сумму: {err}")),
                    verified: None,
                }
            }
        }
    }
}

pub(super) fn emit_progress(
    msgs: &Out,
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
