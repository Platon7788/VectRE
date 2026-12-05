//! SCR-2: [`super::KnowledgeOp`] на писателе — перенос знаний образа между
//! хранилищем образца и проектом (`vect_project::Project::import_knowledge`:
//! дополняет, не перезаписывает, правки с происхождением `import:…`) и
//! удаление хранилища. Обратный перенос — при уходе образца из проекта
//! (`project_jobs`) и удалении проекта (`project_delete`). Через ту же сессию писателя, что и правки: файл,
//! который писатель держит открытым, перед удалением отпускается.

use std::path::{Path, PathBuf};

use vect_project::{ImageRecord, ImportReport, PreparedImage, origin, samples};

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
        KnowledgeOp::Clear { store } => {
            // Писатель мог держать файл (правка вкладки без проекта) —
            // Windows не удалит открытый.
            session.close();
            samples::remove(store).map_err(|e| format!("{}: {e}", store.display()))?;
            Ok(ImportReport::default())
        }
    }
}

/// Хранилище образца записи `record` в `samples_dir`; нет его — создаётся по
/// записи (файл образца не нужен).
pub(super) fn store_for(record: &ImageRecord, samples_dir: &Path) -> Result<PathBuf, String> {
    let store = samples::store_path(samples_dir, &record.sha256);
    // Хранилище другого формата знаний не примет и не меняется: отказ словами
    // хранилища (его очищают), не «пересоздайте проект».
    if let Err(e) = vect_project::check_format(&store)
        && e.format_note().is_some()
    {
        return Err(format!("its saved analysis is not usable: {e}"));
    }
    let prepared = PreparedImage::of_record(record).map_err(|e| e.to_string())?;
    samples::create(&store, &prepared).map_err(|e| e.to_string())?;
    Ok(store)
}
