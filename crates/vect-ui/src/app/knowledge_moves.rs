//! SCR-2: знания образа между хранилищем образца и проектом (дизайн
//! 2026-10-05 §8.1). Проект самодостаточен; перенос — явным действием
//! пользователя и с происхождением (`import:sample:…` / `import:project:…`),
//! дополняет и не перезаписывает то, что уже есть в цели:
//!
//! - образец становится образцом проекта — «В проект» в хабе, перетаскивание
//!   в проект, «Открыть в проекте» вкладки без проекта — сохранённый анализ
//!   образца переносится в проект;
//! - образец уходит из проекта в свободные — знания проекта о нём ложатся в
//!   его хранилище, и запись удаляется только после этого (одно задание
//!   писателя, `Job::RemoveImage`) и только если ничего не теряется: в
//!   хранилище по тем же адресам другие значения или проект поправили во
//!   время переноса — отказ, запись остаётся; так же — у каждого образца удаляемого
//!   проекта (SCR-2b: писатель перед удалением файла, см.
//!   `ProjectFileOp::Delete`);
//! - «Импортировать сохранённый анализ» у образца проекта и «Очистить
//!   сохранённый анализ» у любого образца с хранилищем — меню хаба
//!   (хранилище другого формата так и убирают: оно не открывается и не
//!   принимает знания; уход образца из проекта и удаление проекта с этим
//!   образцом до того — отказ, запись и знания остаются).
//!
//! Всё — заданиями писателя ([`Job::Knowledge`]) по порядку с правками.

use std::path::{Path, PathBuf};

use super::App;
use crate::i18n::Key;
use crate::project_hub;
use crate::view::{ImageTab, record_of};
use crate::worker::{Job, KnowledgeOp};

impl App {
    /// Хранилище образца с sha256 `sha` (каталог хранилищ известен).
    pub(crate) fn store_of_sha(&self, sha: &[u8; 32]) -> Option<PathBuf> {
        let dir = self.sample_store_dir()?;
        Some(vect_project::samples::store_path(&dir, sha))
    }

    /// Перенести сохранённый анализ образца `sha` в запись `record` проекта
    /// `project`, если хранилище есть.
    pub(crate) fn import_stored(&mut self, project: PathBuf, record: u64, sha: &[u8; 32]) {
        let Some(store) = self.store_of_sha(sha).filter(|s| s.is_file()) else { return };
        self.send_job(Job::Knowledge {
            op: KnowledgeOp::Import { store, project, image_id: record },
        });
    }

    /// Образ добавлен в проект (`Msg::AddedImage`): новая запись получает
    /// сохранённый анализ образца; уже бывшая (DUP-1) — нет: её знания в
    /// проекте уже свои (явный импорт — меню хаба).
    pub(super) fn on_added_image(&mut self, project: PathBuf, image: &ImageTab, existed: bool) {
        if !existed {
            self.import_stored(project, image.image_id, &image.sha256);
        }
    }

    /// «Очистить сохранённый анализ» образца `path` (`sha`) — свободного или
    /// образца проекта; хранилище находится по `sha` и не открывается (файл
    /// другого формата убирается так же).
    /// Вкладка без проекта этого образца открыта — отказ тостом: её правки
    /// создали бы файл снова, а вид остался бы со старыми знаниями.
    pub(crate) fn clear_stored(&mut self, path: &Path, sha: &[u8; 32]) {
        let Some(store) = self.store_of_sha(sha) else { return };
        let name = path.file_name().map_or_else(String::new, |n| n.to_string_lossy().into_owned());
        if self.store_tab(&store).is_some() {
            let text = self.locale().t(Key::StoreClearOpenTab).replace("{name}", &name);
            self.toasts.push_warn(text);
            return;
        }
        self.sample_stores.remove(&store);
        self.send_job(Job::Knowledge { op: KnowledgeOp::Clear { store } });
    }

    /// Ответ писателя на перенос знаний.
    pub(super) fn on_knowledge_done(
        &mut self,
        op: KnowledgeOp,
        result: Result<vect_project::ImportReport, String>,
    ) {
        self.project_modal.stores_changed();
        let loc = self.locale();
        let report = match result {
            Ok(r) => r,
            Err(err) => {
                tracing::warn!(?op, %err, "knowledge move failed");
                self.toasts.push_warn(loc.t(Key::KnowledgeFailed).replace("{err}", &err));
                return;
            }
        };
        let counts = |text: &str| {
            text.replace("{names}", &report.names.to_string())
                .replace("{comments}", &report.comments.to_string())
                .replace("{seeds}", &report.seeds.to_string())
                .replace("{regions}", &report.regions.to_string())
                .replace("{kept}", &report.kept.to_string())
        };
        match op {
            KnowledgeOp::Import { project, .. } => {
                if report.imported() == 0 {
                    return;
                }
                // Проект открыт — вид, seed'ы живых слотов и владельцы заново.
                if self.view.project_slot(&project).is_some() {
                    self.request_owners(&project);
                    self.send_job(Job::ReloadProjectOverlay { project: project.clone() });
                }
                let text = counts(loc.t(Key::KnowledgeImported))
                    .replace("{project}", &project_hub::project_label(&project));
                self.toasts.push_info(text);
            }
            KnowledgeOp::Export { ref project, .. }
            | KnowledgeOp::ExportProject { ref project, .. } => {
                // Другие значения в хранилище — всегда словами тоста, даже
                // когда переносить было нечего.
                if report.imported() == 0 && report.kept == 0 {
                    return;
                }
                let key = if matches!(op, KnowledgeOp::ExportProject { .. }) {
                    Key::KnowledgeExportedProject
                } else {
                    Key::KnowledgeExported
                };
                let mut text =
                    counts(loc.t(key)).replace("{project}", &project_hub::project_label(project));
                if report.kept > 0 {
                    text.push_str(&counts(loc.t(Key::KnowledgeExportKept)));
                    self.toasts.push_warn(text);
                } else {
                    self.toasts.push_info(text);
                }
            }
            KnowledgeOp::Clear { store } => {
                tracing::info!(store = %store.display(), "sample store cleared");
                self.toasts.push_info(loc.t(Key::StoreCleared).to_owned());
            }
        }
    }

    /// «Открыть в проекте» вкладки без проекта (DUP-1): её сохранённый
    /// анализ — в запись проекта до открытия вкладки проекта.
    pub(super) fn import_loose_into_project(&mut self, loose_id: u64, project_image_id: u64) {
        let Some(project) = self.view.project_of_tab(project_image_id).map(Path::to_path_buf)
        else {
            return;
        };
        let Some(store) = self.sample_store_path(loose_id) else { return };
        if store.is_file() || self.sample_stores.contains_key(&store) {
            let op = KnowledgeOp::Import { store, project, image_id: record_of(project_image_id) };
            self.send_job(Job::Knowledge { op });
        }
    }
}
