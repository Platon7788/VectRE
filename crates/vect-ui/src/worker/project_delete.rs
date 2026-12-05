//! Удаление проекта (`ProjectFileOp::Delete`): файл уходит в корзину Windows,
//! откуда его можно вернуть, — поэтому терять при удалении нечего.
//!
//! Сначала корзина: не взяла файл — отказ, и не изменилось ничего
//! ([`crate::file_moves::recycle`]). Потом уже прочитанные знания образцов
//! ложатся в их сохранённый анализ: он нужен, когда образец откроют без проекта.
//! Импорт только дополняет; что не легло, названо в ответе — оно есть в файле в
//! корзине.

use std::path::Path;

use vect_project::samples::{self, Knowledge};
use vect_project::{Error, ImageRecord, open_patiently};

use super::Out;
use super::knowledge_jobs::{from_project, store_for};
use super::protocol::{Kept, Msg};
use crate::file_moves;
use crate::project_writer::{LOCK_WAIT, Session};
use crate::view::ImageTab;

/// Удалить проект `path`; ответ — его образцы (станут свободными).
pub(super) fn delete_project(
    session: &mut Session,
    path: &Path,
    samples_dir: Option<&Path>,
    msgs: &Out,
) -> Result<Vec<ImageTab>, String> {
    let refused = |why: String| format!("{}: not deleted — {why}", path.display());
    session.close();
    let samples = match contents(path) {
        Ok(samples) => Ok(samples),
        // Занятый — не «нечитаемый»: его знания ещё прочтутся.
        Err(err) if err.is_locked() || matches!(err, Error::SavedAnalysis) => {
            return Err(refused(err.to_string()));
        }
        Err(err) => Err(err.to_string()),
    };
    file_moves::recycle(path).map_err(refused)?;
    let mut kept = Kept::default();
    match (&samples, samples_dir) {
        (Ok(samples), Some(dir)) => keep(session, path, samples, dir, &mut kept),
        // Каталога нет — знания остаются только в файле: об этом сказал диалог.
        (Ok(_), None) => {}
        (Err(err), _) => kept.failed.push(err.clone()),
    }
    // Ответ удаления идёт следом и будит UI; этот — до него, по порядку.
    let _ = msgs.send(Msg::KnowledgeKept { project: path.to_path_buf(), deleted: true, kept });
    let released = samples.unwrap_or_default();
    Ok(released
        .iter()
        .map(|(r, _)| ImageTab::from_path_with_hash(r.id, &r.path, r.kind, r.sha256))
        .collect())
}

/// Образы проекта и знания о каждом. У копии сохранённого анализа переносить
/// нечего: её знания — знания самого анализа.
fn contents(path: &Path) -> Result<Vec<(ImageRecord, Knowledge)>, Error> {
    if samples::is_store_path(path) {
        return Err(Error::SavedAnalysis);
    }
    let p = open_patiently(path, true, LOCK_WAIT)?;
    let copy = p.is_sample_store()?;
    let told = |id| if copy { Ok(Knowledge::default()) } else { p.image_knowledge(id) };
    p.images()?.into_iter().map(|r| told(r.id).map(|k| (r, k))).collect()
}

/// SCR-2b: знания образов `samples` проекта `path` — в их хранилища в `dir`.
fn keep(
    session: &mut Session,
    path: &Path,
    samples: &[(ImageRecord, Knowledge)],
    dir: &Path,
    kept: &mut Kept,
) {
    let from = from_project(path);
    for (record, knowledge) in samples.iter().filter(|(_, k)| !k.is_empty()) {
        let name = record.path.file_name().unwrap_or_default().to_string_lossy();
        let done = store_for(record, dir).and_then(|store| {
            session.with(&store, |s| {
                s.check_sample(&record.sha256)?;
                s.import_knowledge(s.sample_image_id()?, knowledge, &from)
            })
        });
        match done {
            Ok(r) => {
                if r.kept > 0 {
                    kept.clashing.push(format!("«{name}»"));
                }
                kept.report += r;
            }
            Err(err) => kept.failed.push(format!("«{name}»: {err}")),
        }
    }
}
