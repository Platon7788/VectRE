//! Задания проекта на писателе: открытие, перезагрузка оверлея, файловые операции, образы проекта.

use std::collections::BTreeMap;
#[cfg(test)]
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[cfg(test)]
use vect_project::ImageKind;
use vect_project::Project;

use super::dispatch::{emit_progress, panic_fallback};
use super::knowledge_jobs::{from_project, store_for};
use super::project_delete::delete_project;
use super::protocol::{Job, Kept, ListingMarksOp, Msg, ProjectFileOp};
use super::{Out, ProjectSink};
use crate::analysis::{AnalysisPhase, AnalysisTask};
use crate::project_writer::Session;
use crate::view::{ImageTab, is_scratch, record_of, scratch_image_id};

/// Сохранённый индекс функций вкладки `image_id` из её файла знаний
/// (проект или хранилище образца, SCR-2). `file` — открытый файл вкладки:
/// сверяется он, а не путь, записанный в файле знаний.
pub(super) fn try_load_function_index(
    io: &ProjectSink,
    project: &Path,
    image_id: u64,
    file: &Path,
) -> Result<Option<vect_project::FunctionIndex>, String> {
    // RV-D 15: хеш образа (если размер/mtime сдвинулись) — на этом потоке,
    // без открытого проекта: писатель UI и MCP в это время пишут.
    let out = io
        .read(project, move |p| {
            p.function_index_candidate(file_image_id(p, image_id)?, vect_db::DISCOVERY_ANALYZER)
        })
        .and_then(|candidate| match candidate.and_then(|c| c.check_file(file)) {
            Some(checked) => io.read(project, move |p| p.confirm_function_index(checked)),
            None => Ok(None),
        });
    if let Err(err) = &out {
        tracing::warn!(image_id, %err, "function index not read — full discovery");
    }
    out
}

/// Задание проекта на потоке писателя `.vectre` (UI-C-2): все чтения и
/// записи проекта — здесь, по одному, через одну открытую сессию.
pub(super) fn handle_project_job(
    session: &mut Session,
    job: Job,
    msgs: &Out,
    wake: &dyn Fn(),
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
            match open_project_msg(session, &path) {
                Ok(msg) => {
                    session.mark_synced();
                    msg
                }
                Err(err) => Msg::OpenFailed { err },
            }
        }
        Job::ProjectFile { op } => {
            let (result, released) = match project_file_op(session, &op, msgs) {
                Ok(released) => (Ok(()), released),
                Err(err) => (Err(err), Vec::new()),
            };
            Msg::ProjectFileDone { op, result, released }
        }
        Job::PeekProjectImages { project } => {
            let result = session.read(&project, |p| p.images()).map(|records| {
                records
                    .iter()
                    .map(|r| ImageTab::from_path_with_hash(r.id, &r.path, r.kind, r.sha256))
                    .collect()
            });
            Msg::ProjectImages { path: project, result }
        }
        Job::RemoveImage { project, image_id, samples_dir } => {
            let kept = samples_dir.as_deref();
            match remove_image_from_project(session, &project, record_of(image_id), kept, msgs) {
                Ok(()) => Msg::RemovedImage { image_id },
                Err(err) => Msg::OpenFailed { err },
            }
        }
        Job::MoveImage { from, image_id, to } => {
            match move_image(session, &from, record_of(image_id), &to) {
                Ok(new_id) => Msg::MovedImage { from, image_id, to, new_id },
                Err(err) => Msg::OpenFailed { err },
            }
        }
        Job::PersistFunctionIndex { project, image_id, index, source } => {
            // D3-C1 / D4-D3 (аудит 2026-09-23): раньше только `warn!` в
            // журнал — ошибка сохранения индекса функций терялась. Теперь
            // `Result` едет в `Msg::FunctionIndexSaved`, App показывает
            // toast (`Msg::FunctionIndexSaved` handler + Key::IndexNotSaved).
            let result = session.with(&project, |p| {
                p.set_function_index(file_image_id(p, image_id)?, &index, &source)
            });
            if let Err(err) = &result {
                tracing::warn!(image_id, error = %err, "function index save failed");
            } else {
                tracing::info!(image_id, path = %project.display(), "function index saved");
            }
            Msg::FunctionIndexSaved { image_id, result }
        }
        Job::ReloadProjectOverlay { project } => match reload_project_overlay(session, &project) {
            Ok((overlay, comments, user_functions)) => {
                session.mark_synced();
                Msg::ProjectOverlayReloaded { path: project, overlay, comments, user_functions }
            }
            Err(err) => Msg::ProjectOverlayFailed { path: project, err },
        },
        // MCP-1: происхождение — в журнал проекта. Правило «имена человека
        // агент не перезаписывает» App проверил на UI-потоке (его вид — то,
        // что видел пользователь); писатель только записывает.
        Job::Knowledge { op } => {
            let result = super::knowledge_jobs::run(session, &op);
            Msg::KnowledgeDone { op, result }
        }
        Job::SampleStore { store, image_id, create } => {
            let restore = create.is_none();
            let result = sample_store(session, &store, create.as_ref());
            Msg::SampleStore { image_id, restore, result }
        }
        Job::RenameFunction { project, image_id, rva, name, origin, ticket } => {
            let edit = vect_project::Edit { origin: &origin, expect: None, over_human: true };
            let result = session.with(&project, |p| {
                p.rename_function_by(file_image_id(p, image_id)?, rva, &name, &edit)?
                    .map(drop)
                    .map_err(vect_project::Error::Refused)
            });
            Msg::Renamed { image_id, rva, result, ticket }
        }
        Job::SetComment { project, image_id, rva, text, origin, ticket } => {
            let edit = vect_project::Edit { origin: &origin, expect: None, over_human: true };
            let result = session.with(&project, |p| {
                p.set_comment_by(file_image_id(p, image_id)?, rva, &text, &edit)?
                    .map(drop)
                    .map_err(vect_project::Error::Refused)
            });
            Msg::CommentSet { image_id, rva, result, ticket }
        }
        Job::ListingMarks { project, image_id, op } => {
            let result = listing_marks(session, &project, image_id, op);
            Msg::ListingMarks { image_id, result }
        }
        Job::MakeFunction { project, image_id, rva, origin, ticket } => {
            // Только файл: живой слот получает seed своим заданием пула
            // (`Job::ApplySeeds`, барьер записи — модуль `seeds`), которое App
            // шлёт вместе с этим (MG-1).
            let result = session.with(&project, |p| {
                p.add_user_function_by(file_image_id(p, image_id)?, rva, &origin)
            });
            Msg::UserFunctionAdded { image_id, rva, result, ticket }
        }
        Job::ReadOwners { project } => {
            let owners = session.read(&project, |p| {
                Ok(p.owners()?.into_iter().map(|(k, o)| (k, o.origin)).collect())
            });
            Msg::ProjectOwners { path: project, owners }
        }
        Job::UndoOrigin { project, origin, ticket } => {
            let result = session.with(&project, |p| p.undo_origin(&origin));
            Msg::OriginUndone { ticket, result }
        }
        other => {
            // `is_project_job` и этот match описывают один список.
            let fail = panic_fallback(&other);
            fail.into_msg("not a project job".into())
        }
    }
}

/// SCR-1: id образа в файле правки: у вкладки без проекта (scratch id) —
/// единственный образ её хранилища образца, иначе — номер записи проекта
/// (MP-1: id вкладки несёт ещё и слот проекта, [`record_of`]).
pub(super) fn file_image_id(p: &Project, image_id: u64) -> Result<u64, vect_project::Error> {
    if is_scratch(image_id) { p.sample_image_id() } else { Ok(record_of(image_id)) }
}

/// [`Job::ListingMarks`] на писателе: чтение — без записи, запись —
/// порция изменений виджета.
fn listing_marks(
    session: &mut Session,
    project: &Path,
    image_id: u64,
    op: ListingMarksOp,
) -> Result<Option<vect_project::ListingMarks>, String> {
    match op {
        ListingMarksOp::Read => session
            .read(project, |p| p.listing_marks_of_image(file_image_id(p, image_id)?))
            .map(Some),
        ListingMarksOp::Marks { rvas, mark } => session
            .with(project, |p| {
                p.set_listing_marks(file_image_id(p, image_id)?, &rvas, mark.as_ref())
            })
            .map(|()| None),
        ListingMarksOp::Bookmark { rva, bookmark } => session
            .with(project, |p| {
                p.set_listing_bookmark(file_image_id(p, image_id)?, rva, bookmark.as_ref())
            })
            .map(|()| None),
    }
}

/// SCR-1: [`Job::SampleStore`] на писателе — через ту же сессию, что и
/// проект (терпение к чужому замку, уступка заявке `vectre-mcp`).
fn sample_store(
    session: &mut Session,
    store: &Path,
    create: Option<&vect_project::PreparedImage>,
) -> Result<Option<super::StoreRead>, String> {
    match create {
        Some(image) => {
            vect_project::samples::create(store, image).map_err(|e| e.to_string())?;
            session.with(store, |p| p.check_sample(&image.sha256()))?;
            Ok(None)
        }
        None if !store.is_file() => Ok(None),
        None => session
            .read(store, |p| {
                let knowledge = p.sample_knowledge()?;
                let owners = p
                    .owners_of_image(p.sample_image_id()?)?
                    .into_iter()
                    .map(|(key, o)| (key, o.origin))
                    .collect();
                Ok(super::StoreRead { knowledge, owners })
            })
            .map(Some),
    }
}

/// One (image_id, rva) → text map, keyed by the same tuple both the
/// overlay (names) and the comments journal use.
type OverlayMap = BTreeMap<(u64, u64), String>;

/// B9b: `image_id → RVA-list` пользовательских seed'ов проекта.
type UserFunctionsMap = BTreeMap<u64, Vec<u64>>;

/// Тройка, которую отдаёт `reload_project_overlay` — вынесено в alias
/// ради читаемости (clippy пожаловался на «very complex type»).
type OverlayReload = (OverlayMap, OverlayMap, UserFunctionsMap);

/// Read just the overlay tables (`names`, `comments`) of an open project
/// so the UI can refresh what an external writer (an MCP tool in another
/// process, a hand-edit) changed since the tab was opened. Cheap: two
/// redb reads and no image parsing.
fn reload_project_overlay(session: &mut Session, path: &Path) -> Result<OverlayReload, String> {
    session.read(path, |project| {
        let overlay = project.names()?;
        let comments = project.comments()?;
        let user_functions = project.user_functions()?;
        Ok((overlay, comments, user_functions))
    })
}

/// B9b: пользовательские seed'ы вкладки `image_id` из её файла знаний
/// (проект или хранилище образца, SCR-2; RVA — в VA их переводит загрузка
/// по свежей `base`). UI-C-12: ошибка чтения — `Err`, не пустой список:
/// вызывающий сообщает UI, что индекс функций без seed'ов сохранять нельзя.
pub(super) fn load_user_seeds(
    io: &ProjectSink,
    project_path: &Path,
    image_id: u64,
) -> Result<Arc<[u64]>, String> {
    io.read(project_path, move |p| p.user_functions_of_image(file_image_id(p, image_id)?))
        .map(Arc::from)
}

/// Файловая операция хаба; ответ — образцы, ставшие свободными.
fn project_file_op(
    session: &mut Session,
    op: &ProjectFileOp,
    msgs: &Out,
) -> Result<Vec<ImageTab>, String> {
    match op {
        ProjectFileOp::Create(path) => {
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("creating {}: {e}", parent.display()))?;
            }
            Project::create(path).map_err(|e| e.to_string())?;
        }
        // RV-H 12: хаб проверяет `to` при постановке в план, но файл мог
        // появиться до «Принять» — проверка здесь, в той же операции ФС,
        // что и переименование (`std::fs::rename` молча заменил бы его).
        ProjectFileOp::Rename { from, to } => {
            // Файл не должен быть открыт нами на время переименования.
            session.close();
            if vect_project::samples::is_store_path(from) {
                return Err(vect_project::Error::SavedAnalysis.to_string());
            }
            crate::file_moves::rename_no_clobber(from, to).map_err(|e| {
                if e.kind() == std::io::ErrorKind::AlreadyExists {
                    format!("{} already exists — not replaced, nothing renamed", to.display())
                } else {
                    format!("rename: {e}")
                }
            })?;
        }
        // RV-H 11: семплы удаляемого проекта читаются там же, на писателе,
        // прямо перед удалением: план хаба мог устареть.
        ProjectFileOp::Delete { path, samples_dir } => {
            return delete_project(session, path, samples_dir.as_deref(), msgs);
        }
    }
    Ok(Vec::new())
}

fn open_project_msg(session: &mut Session, path: &Path) -> Result<Msg, String> {
    // Только чтение: файл не меняется (файл другой схемы — отказ).
    let (records, overlay, comments, user_functions) = session.read(path, |project| {
        let records = project.images()?;
        let overlay = project.names()?;
        // B9a: комментарии проекта — сразу в состояние UI при открытии.
        let comments = project.comments()?;
        // B9b: пользовательские seed-адреса. Empty для проектов до B9b:
        // `user_functions()` не паникует, если таблицы нет.
        let user_functions = project.user_functions()?;
        Ok((records, overlay, comments, user_functions))
    })?;
    let images = records
        .iter()
        .map(|r| ImageTab::from_path_with_hash(r.id, &r.path, r.kind, r.sha256))
        .collect();
    Ok(Msg::OpenedProject { path: path.to_path_buf(), images, overlay, comments, user_functions })
}

/// Почему файл не открылся (не добавился): сырому региону нужен ответ «база
/// и разрядность» (RGN-3) — App спросит или возьмёт запомненный — или
/// обычная ошибка.
pub(super) enum OpenRefusal {
    NeedsRegion { why: String, file_sha256: [u8; 32] },
    Failed(String),
}

impl From<String> for OpenRefusal {
    fn from(err: String) -> Self {
        Self::Failed(err)
    }
}

impl From<vect_project::Error> for OpenRefusal {
    fn from(err: vect_project::Error) -> Self {
        match err {
            vect_project::Error::RegionNeedsParams { why, file_sha256 } => {
                Self::NeedsRegion { why, file_sha256 }
            }
            other => Self::Failed(other.to_string()),
        }
    }
}

impl OpenRefusal {
    /// Ответ App: вопрос о регионе (что повторить — открытие `path` или
    /// добавление в `project`) или `OpenFailed`.
    pub(super) fn into_msg(self, path: PathBuf, project: Option<PathBuf>) -> Msg {
        match self {
            Self::NeedsRegion { why, file_sha256 } => {
                Msg::RegionAsk { path, project, file_sha256, why }
            }
            Self::Failed(err) => Msg::OpenFailed { err },
        }
    }
}

pub(super) fn open_scratch(path: &Path) -> Result<ImageTab, OpenRefusal> {
    // RGN-1: манифест папки дампа открывает саму папку — вкладка одна.
    let folder = vect_image::snapshot_folder(path);
    let path = folder.as_deref().unwrap_or(path);
    // Хеш потоком: многогигабайтный дамп ради id вкладки в память не читается.
    let prepared = vect_project::prepare_image(path, None)?;
    let digest = prepared.sha256();
    // Id по содержимому: тот же файл — та же вкладка, другой — своя.
    Ok(ImageTab::from_path_with_hash(scratch_image_id(&digest), path, prepared.kind(), digest))
}

/// Образ `image_id` (номер записи) уходит из проекта: с `samples_dir` — его
/// знания целиком ложатся в хранилище образца, и только тогда уходит запись.
/// Хранить негде, не сохранились или в хранилище уже другие значения — отказ, и
/// не меняется ни хранилище, ни запись. Оба файла заперты вместе
/// ([`Session::with_two`]): правка другого процесса ложится либо до переноса и
/// едет с ним, либо после — и записи уже нет.
fn remove_image_from_project(
    session: &mut Session,
    project_path: &Path,
    image_id: u64,
    samples_dir: Option<&Path>,
    msgs: &Out,
) -> Result<(), String> {
    let not_detached = |why: String| {
        format!("{}: image #{image_id} is not detached — {why}", project_path.display())
    };
    let no_image = || vect_project::Error::MissingPath(format!("image id {image_id}"));
    let record = session
        .with(project_path, |p| {
            if p.is_sample_store()? {
                return Err(vect_project::Error::SavedAnalysis);
            }
            let record = p.image(image_id)?.ok_or_else(no_image)?;
            if p.image_knowledge(image_id)?.is_empty() {
                return p.remove_image(image_id).map(|()| None);
            }
            Ok(Some(record))
        })
        .map_err(not_detached)?;
    let Some(record) = record else { return Ok(()) };
    let Some(samples_dir) = samples_dir else {
        return Err(not_detached(
            "it has names, comments or other knowledge, and there is no folder for saved analyses \
             to keep them in"
                .to_owned(),
        ));
    };
    let store = store_for(&record, samples_dir).map_err(|err| {
        not_detached(format!("its knowledge was not kept in its saved analysis ({err})"))
    })?;
    let from = from_project(project_path);
    let report = session
        .with_two(&store, project_path, |store, p| {
            store.check_sample(&record.sha256)?;
            let knowledge = p.image_knowledge(image_id)?;
            let report = store.import_all_knowledge(store.sample_image_id()?, &knowledge, &from)?;
            if report.kept == 0 {
                p.remove_image(image_id)?;
            }
            Ok(report)
        })
        .map_err(not_detached)?;
    if report.kept > 0 {
        return Err(not_detached(format!(
            "its saved analysis already holds {} other value(s) than the project, and the \
             project's would be lost; make them the same or clear them in the project or in the \
             saved analysis (or clear the saved analysis), then detach it again",
            report.kept
        )));
    }
    // Ответ удаления идёт следом и будит UI; этот — до него, по порядку.
    let _ = msgs.send(Msg::KnowledgeKept {
        project: project_path.to_path_buf(),
        deleted: false,
        kept: Kept { report, ..Kept::default() },
    });
    Ok(())
}

/// RV-D 14: перенос образа между проектами без потери аннотаций. Сначала образ
/// со всеми аннотациями одной транзакцией ложится в `to`, и только потом уходит
/// из `from`; оба файла заперты вместе, и правка другого процесса между ними не
/// вклинится. Не удалось удалить из `from` (диск) — образ есть в обоих, и ошибка
/// это говорит.
fn move_image(session: &mut Session, from: &Path, image_id: u64, to: &Path) -> Result<u64, String> {
    let (new_id, removed) = session.with_two(to, from, |to, from| {
        if from.is_sample_store()? {
            return Err(vect_project::Error::SavedAnalysis);
        }
        let new_id = to.import_image(&from.export_image(image_id)?)?;
        Ok((new_id, from.remove_image(image_id)))
    })?;
    removed.map(|()| new_id).map_err(|why| {
        format!(
            "image #{image_id} copied to {} (#{new_id}) but not removed from {}: {why}",
            to.display(),
            from.display()
        )
    })
}

/// Добавить образ в проект: хеш — на этом (рабочем) потоке, без открытого
/// проекта; в писателя уходит только короткая запись.
///
/// DUP-1: образец с тем же хешем уже записан в проекте — второй записи нет,
/// ответ — прежняя (`true`): две записи одного образца дали бы две вкладки
/// и два набора имён одного файла.
pub(super) fn add_image_to_project(
    io: &ProjectSink,
    project_path: &Path,
    image_path: &Path,
) -> Result<(ImageTab, bool), OpenRefusal> {
    add_image_by(io, project_path, image_path, &vect_project::same_image_path)
}

/// Записать в проект путь файла, который указал пользователь: хеш — без
/// открытого проекта, как у добавления.
pub(super) fn relocate_image(
    io: &ProjectSink,
    project: &Path,
    image_id: u64,
    file: &Path,
) -> Result<PathBuf, String> {
    let prepared = vect_project::prepare_image(file, None).map_err(|e| e.to_string())?;
    let path = prepared.path().to_path_buf();
    io.write(project, move |p| p.relocate_image(image_id, &prepared))?;
    Ok(path)
}

/// [`add_image_to_project`] со сравнением путей `same`: оно может ждать диск
/// (отключённый сетевой диск — десятки секунд), поэтому идёт **без** открытого
/// проекта, а запись проверяет, что список образов с тех пор не изменился.
pub(super) fn add_image_by(
    io: &ProjectSink,
    project_path: &Path,
    image_path: &Path,
    same: &dyn Fn(&Path, &Path) -> bool,
) -> Result<(ImageTab, bool), OpenRefusal> {
    let prepared = vect_project::prepare_image(image_path, None)?;
    let sha = prepared.sha256();
    let mut seen = io.read(project_path, |p| p.images())?;
    let (id, existed, records) = loop {
        // DUP-1: образец уже записан — пути не важны.
        if !seen.iter().any(|r| r.sha256 == sha) {
            refuse_other_answer(&prepared, &seen, same)?;
        }
        let (image, checked) = (prepared.clone(), std::mem::take(&mut seen));
        let written = io.write(project_path, move |project| {
            let records = project.images()?;
            if let Some(id) = records.iter().find(|r| r.sha256 == sha).map(|r| r.id) {
                return Ok(Ok((id, true, records)));
            }
            if records != checked {
                return Ok(Err(records));
            }
            let id = project.add_prepared(&image)?;
            Ok(Ok((id, false, project.images()?)))
        })?;
        match written {
            Ok(done) => break done,
            // Список поправил другой процесс — сверить новый.
            Err(changed) => seen = changed,
        }
    };
    let rec = records
        .iter()
        .find(|r| r.id == id)
        .ok_or_else(|| format!("image {id} missing after add"))?;
    tracing::info!(
        image_id = id,
        existed,
        path = %rec.path.display(),
        kind = rec.kind.as_str(),
        "sample added to project (metadata only; analysis locked)"
    );
    Ok((ImageTab::from_path_with_hash(id, &rec.path, rec.kind, rec.sha256), existed))
}

/// Запись проекта с тем же путём, но другим ответом, — отказ. Пути сверяются
/// только у записей, чей ответ другой: у PE и минидампов он один.
fn refuse_other_answer(
    prepared: &vect_project::PreparedImage,
    records: &[vect_project::ImageRecord],
    same: &dyn Fn(&Path, &Path) -> bool,
) -> Result<(), vect_project::Error> {
    for r in records {
        // NOMIGR-R2: та же папка дампа с другим ключом — не вторая запись.
        if let Err(other_key) = prepared.check_same_folder_key(r)
            && same(&r.path, prepared.path())
        {
            return Err(other_key);
        }
        // RGN-3: процесс держит один ответ на путь — тот же файл региона с
        // другим ответом в одном проекте переоткрывался бы чужим ответом.
        if let Some(region) = r.region
            && prepared.region() != Some(region)
            && same(&r.path, prepared.path())
        {
            return Err(vect_project::Error::NotAnImage(format!(
                "{}: the project already holds this region file as {} (#{}); remove it first",
                prepared.path().display(),
                region.to_text(),
                r.id
            )));
        }
    }
    Ok(())
}

/// Только magic (до 4 байт). Не `std::fs::read` всего файла.
#[cfg(test)]
pub(super) fn sniff_magic(file: &mut std::fs::File) -> Option<ImageKind> {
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
