//! SCR-2: [`super::KnowledgeOp`] на писателе — перенос знаний образа между
//! хранилищем образца и проектом (`vect_project::Project::import_knowledge`:
//! дополняет, не перезаписывает, правки с происхождением `import:…`) и
//! удаление хранилища. Через ту же сессию писателя, что и правки: файл,
//! который писатель держит открытым, перед удалением отпускается.

use std::path::Path;

use vect_project::samples::Knowledge;
use vect_project::{ImportReport, PreparedImage, origin, samples};

use super::protocol::KnowledgeOp;
use crate::project_writer::Session;

/// Происхождение импорта из хранилища образца: `import:sample:<sha256[..16]>`.
#[must_use]
pub(crate) fn from_sample(sha256: &[u8; 32]) -> String {
    let hex: String = sha256[..8].iter().map(|b| format!("{b:02x}")).collect();
    origin::import(&format!("sample:{hex}"))
}

/// Происхождение экспорта из проекта: `import:project:<имя файла>`.
#[must_use]
pub(crate) fn from_project(project: &Path) -> String {
    let name = project.file_name().map_or_else(String::new, |n| n.to_string_lossy().into_owned());
    origin::import(&format!("project:{name}"))
}

pub(super) fn run(session: &mut Session, op: &KnowledgeOp) -> Result<ImportReport, String> {
    match op {
        KnowledgeOp::Import { store, project, image_id } => {
            if !store.is_file() {
                return Ok(ImportReport::default());
            }
            let (knowledge, sha) = session.read(store, |p| {
                let id = p.sample_image_id()?;
                let sha = p.image(id)?.map(|r| r.sha256).unwrap_or_default();
                Ok((p.sample_knowledge()?, sha))
            })?;
            if knowledge.is_empty() {
                return Ok(ImportReport::default());
            }
            let from = from_sample(&sha);
            session.with(project, |p| {
                // Хранилище — того же образца, что запись проекта.
                match p.image(*image_id)? {
                    Some(rec) if rec.sha256 == sha => {}
                    _ => {
                        return Err(vect_project::Error::NotAVectre(format!(
                            "the sample store {} holds another sample than image {image_id}",
                            store.display()
                        )));
                    }
                }
                p.import_knowledge(*image_id, &knowledge, &from)
            })
        }
        KnowledgeOp::Export { project, image_id, samples_dir } => {
            export(session, project, *image_id, samples_dir)
        }
        KnowledgeOp::ExportProject { project, samples_dir } => {
            let ids: Vec<u64> =
                session.read(project, |p| p.images())?.iter().map(|r| r.id).collect();
            export_project(session, project, &ids, samples_dir)
        }
        KnowledgeOp::Clear { store } => {
            // Писатель мог держать файл (правка вкладки без проекта) —
            // Windows не удалит открытый.
            session.close();
            samples::remove(store).map_err(|e| format!("{}: {e}", store.display()))?;
            Ok(ImportReport::default())
        }
    }
}

/// Знания образа `image_id` (номер записи) проекта `project` → его хранилище
/// в `samples_dir` (создаётся, если знания есть).
pub(super) fn export(
    session: &mut Session,
    project: &Path,
    image_id: u64,
    samples_dir: &Path,
) -> Result<ImportReport, String> {
    export_knowledge(session, project, image_id, samples_dir).map(|(report, _)| report)
}

/// [`export`], и какими знания были, когда их прочли: уход образца из
/// проекта сверяет с ними файл прямо перед удалением записи.
pub(super) fn export_knowledge(
    session: &mut Session,
    project: &Path,
    image_id: u64,
    samples_dir: &Path,
) -> Result<(ImportReport, Knowledge), String> {
    let (rec, knowledge) = session.read(project, |p| {
        let rec = p
            .image(image_id)?
            .ok_or_else(|| vect_project::Error::MissingPath(format!("image id {image_id}")))?;
        Ok((rec, p.image_knowledge(image_id)?))
    })?;
    if knowledge.is_empty() {
        return Ok((ImportReport::default(), knowledge));
    }
    let store = samples::store_path(samples_dir, &rec.sha256);
    // Хранилище другого формата знаний не примет и не меняется: отказ словами
    // хранилища (его очищают), с именем образца — не «пересоздайте проект».
    if let Err(e) = vect_project::check_format(&store)
        && e.format_note().is_some()
    {
        let name =
            rec.path.file_name().map_or_else(String::new, |n| n.to_string_lossy().into_owned());
        return Err(format!("the saved analysis of «{name}» is not usable: {e}"));
    }
    let prepared =
        PreparedImage::known(&rec.path, rec.kind, rec.sha256).map_err(|e| e.to_string())?;
    samples::create(&store, &prepared).map_err(|e| e.to_string())?;
    let from = from_project(project);
    let report = session.with(&store, |p| {
        p.check_sample(&rec.sha256)?;
        p.import_knowledge(p.sample_image_id()?, &knowledge, &from)
    })?;
    Ok((report, knowledge))
}

/// [`export`] по каждому из образов `ids` проекта `project`, отчёт — сумма.
/// Первая ошибка останавливает: удаление проекта (SCR-2b) по ней отменяется
/// — уже перенесённое остаётся в хранилищах (импорт дополняет, повтор
/// ничего не задвоит).
pub(super) fn export_project(
    session: &mut Session,
    project: &Path,
    ids: &[u64],
    samples_dir: &Path,
) -> Result<ImportReport, String> {
    let mut total = ImportReport::default();
    for &id in ids {
        let r = export(session, project, id, samples_dir)?;
        total.names += r.names;
        total.comments += r.comments;
        total.seeds += r.seeds;
        total.regions += r.regions;
        total.kept += r.kept;
    }
    Ok(total)
}
