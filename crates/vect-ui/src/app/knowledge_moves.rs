//! SCR-2: знания образа между хранилищем образца и проектом (дизайн
//! 2026-10-05 §8.1). Проект самодостаточен; перенос — явным действием
//! пользователя и с происхождением (`import:sample:…` / `import:project:…`),
//! дополняет и не перезаписывает то, что уже есть в цели:
//!
//! - образец становится образцом проекта — «В проект» в хабе, перетаскивание
//!   в проект, «Открыть в проекте» вкладки без проекта — сохранённый анализ
//!   образца переносится в проект;
//! - образец уходит из проекта в свободные — знания проекта о нём целиком
//!   ложатся в его хранилище, и только тогда уходит запись
//!   (`Job::RemoveImage`); в хранилище другие значения — отказ, всё на месте;
//! - проект удаляется — файл уходит в корзину Windows, и знания каждого его
//!   образца дополняют его хранилище (SCR-2b, `worker::project_delete`);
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
use crate::view::{ImageTab, project_tab_id, record_of};
use crate::worker::{Job, Kept, KnowledgeOp};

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
            // Файл выбрал пользователь; записан его настоящий путь.
            self.project_modal.choose(&image.path);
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
        match op {
            KnowledgeOp::Import { project, image_id, .. } => {
                if report.imported() == 0 {
                    return;
                }
                // Проект открыт — вид, seed'ы живых слотов и владельцы заново;
                // вкладка образца открыта — и её маркеры с закладками.
                if let Some(slot) = self.view.project_slot(&project) {
                    self.request_owners(&project);
                    self.send_job(Job::ReloadProjectOverlay { project: project.clone() });
                    let tab = project_tab_id(slot, image_id).filter(|&id| self.tab_open(id));
                    if let Some(tab) = tab {
                        self.request_listing_marks(tab);
                    }
                }
                let text = counts(loc.t(Key::KnowledgeImported), &report)
                    .replace("{project}", &project_hub::project_label(&project));
                self.toasts.push_info(text);
            }
            KnowledgeOp::Clear { store } => {
                tracing::info!(store = %store.display(), "sample store cleared");
                self.toasts.push_info(loc.t(Key::StoreCleared).to_owned());
            }
        }
    }

    /// Знания проекта легли в хранилища образцов ([`crate::worker::Msg::KnowledgeKept`]).
    pub(super) fn on_knowledge_kept(&mut self, project: &Path, deleted: bool, kept: &Kept) {
        self.project_modal.stores_changed();
        let loc = self.locale();
        let label = project_hub::project_label(project);
        if !kept.failed.is_empty() {
            let err = kept.failed.join("; ");
            tracing::warn!(project = %project.display(), %err, "knowledge not copied");
            let text = loc.t(Key::KnowledgeNotCopied).replace("{err}", &err);
            self.toasts.push_warn(text.replace("{project}", &label));
        }
        // Другие значения в хранилище — всегда словами тоста, даже когда
        // переносить было нечего.
        let report = &kept.report;
        if report.imported() == 0 && report.kept == 0 && !report.other_pdb {
            return;
        }
        let key = if deleted { Key::KnowledgeExportedProject } else { Key::KnowledgeExported };
        let mut text = counts(loc.t(key), report).replace("{project}", &label);
        if report.other_pdb {
            text.push_str(loc.t(Key::KnowledgeOtherPdb));
        }
        if report.kept > 0 {
            let tail = counts(loc.t(Key::KnowledgeExportKept), report);
            text.push_str(&tail.replace("{samples}", &kept.clashing.join(", ")));
        }
        if report.kept > 0 || report.other_pdb {
            self.toasts.push_warn(text);
        } else {
            self.toasts.push_info(text);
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

/// Текст с числами отчёта переноса.
fn counts(text: &str, report: &vect_project::ImportReport) -> String {
    text.replace("{names}", &report.names.to_string())
        .replace("{comments}", &report.comments.to_string())
        .replace("{seeds}", &report.seeds.to_string())
        .replace("{regions}", &report.regions.to_string())
        .replace("{other}", &report.other.to_string())
        .replace("{kept}", &report.kept.to_string())
}
