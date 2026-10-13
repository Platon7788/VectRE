//! MP-1: несколько открытых проектов — открытие, перечитывание и владельцы по проекту, перевод номеров записей в id вкладок.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use super::App;
use super::project_io::seeds_by_image;
use crate::i18n::Key;
use crate::project_hub;
use crate::view::{ImageTab, project_tab_id};
use crate::worker::{Job, OwnerKey};

/// Карта проекта, ключённая `(номер записи, rva)`, — в ключи `(id вкладки,
/// rva)` слота `slot`. Запись, чей номер не помещается в id вкладки, —
/// отброшена (такой проект не открывается, [`App::opened_project`]).
pub(super) fn to_tab_keys<V>(slot: u32, map: BTreeMap<(u64, u64), V>) -> BTreeMap<(u64, u64), V> {
    map.into_iter().filter_map(|((r, rva), v)| Some(((project_tab_id(slot, r)?, rva), v))).collect()
}

/// То же для карты, ключённой номером записи.
pub(super) fn to_tab_ids<V>(slot: u32, map: BTreeMap<u64, V>) -> BTreeMap<u64, V> {
    map.into_iter().filter_map(|(r, v)| Some((project_tab_id(slot, r)?, v))).collect()
}

impl App {
    /// `Msg::OpenedProject`: проект прочитан писателем. MP-1: он
    /// добавляется к открытым (вкладки других проектов и без проекта не
    /// трогаются), получает слот id вкладок и свой наблюдатель файла.
    /// Уже открытый проект (повторное «Открыть», второй запуск) не
    /// закрывается: его имена, комментарии и seed'ы перечитываются на месте,
    /// как Ctrl+R, — вкладки и их анализ остаются.
    pub(super) fn opened_project(
        &mut self,
        path: PathBuf,
        images: Vec<ImageTab>,
        overlay: BTreeMap<(u64, u64), String>,
        comments: BTreeMap<(u64, u64), String>,
        user_functions: BTreeMap<u64, Vec<u64>>,
    ) {
        // Номер записи — младшие 32 бита id вкладки: проект с большим
        // номером открыть вкладками нельзя, не угадывая (MP-1).
        if let Some(big) = images.iter().find(|i| project_tab_id(0, i.image_id).is_none()) {
            let loc = self.locale();
            self.toasts.push_error(
                loc.t(Key::ProjectRecordTooLarge)
                    .replace("{project}", &path.display().to_string())
                    .replace("{id}", &big.image_id.to_string()),
            );
            return;
        }
        self.settings.remember_project(&path);
        let reopened = self.view.project_slot(&path).is_some();
        let slot = self.view.open_project(path.clone());
        tracing::info!(
            path = %path.display(),
            slot,
            reopened,
            samples = images.len(),
            user_seed_images = user_functions.len(),
            open_projects = self.view.projects().len(),
            "project opened — working tabs stay empty until a sample is opened"
        );
        // Live-watcher: MCP-tool в другом процессе перезаписал `.vectre` —
        // UI сам перечитывает имена/комменты/user-функции; на отказ notify
        // (WSL без inotify, права fs) молчим — ручной Ctrl+R остаётся.
        if !reopened {
            self.spawn_project_watcher(path.clone());
        }
        self.project_modal.forget_peeks();
        self.project_modal.set_peek(path.clone(), project_hub::SamplesPeek::Ready(images));
        let overlay = to_tab_keys(slot, overlay);
        let comments = to_tab_keys(slot, comments);
        let user_functions = to_tab_ids(slot, user_functions);
        if reopened {
            self.apply_project_reload(&path, overlay, comments);
            self.apply_seeds_reload(slot, user_functions);
        } else {
            for ((id, rva), name) in overlay {
                self.view.set_overlay_name(id, rva, name);
            }
            // B9a: комментарии проекта — в очередь ожидания открытия образов.
            // `ViewState::set_image_meta` (по `Msg::Opened`) сам разгрузит
            // относящиеся к образу.
            self.view.queue_pending_comments(comments);
            // B9b / MG-1: seed'ы «Сделать функцией». В discovery образа они
            // входят через `Job::LoadFunctions` (воркер читает их из
            // `.vectre`); копия App — база сравнения reload'а и множество
            // для живого слота (`push_seeds`).
            self.project_seeds.extend(seeds_by_image(user_functions));
        }
        self.invalidate_search();
        self.save_settings();
        // DUP-1: тем же путём, что выбор в хабе, — образец, уже открытый
        // вкладкой без проекта, не получает второй.
        match self.pending_hub_sample.take() {
            Some((p, record)) if project_hub::same_path(&p, &path) => {
                if let Some(id) = project_tab_id(slot, record) {
                    self.open_project_sample(id);
                }
            }
            other => self.pending_hub_sample = other,
        }
        // MCP-1: кто поставил имена и комментарии проекта.
        self.request_owners(&path);
    }

    /// Проект `path` перечитан (внешний писатель, Ctrl+R): имена,
    /// комментарии и seed'ы — только его вкладкам (MP-1). Не открытый
    /// (закрыт, пока шло чтение) — ответ не про нас.
    pub(super) fn project_reloaded(
        &mut self,
        path: &Path,
        overlay: BTreeMap<(u64, u64), String>,
        comments: BTreeMap<(u64, u64), String>,
        user_functions: BTreeMap<u64, Vec<u64>>,
    ) {
        let Some(slot) = self.view.project_slot(path) else {
            tracing::info!(arrived = %path.display(), "overlay reload ignored: project is not open");
            return;
        };
        self.apply_project_reload(path, to_tab_keys(slot, overlay), to_tab_keys(slot, comments));
        // MG-1 (спек MG §6.4): seed'ы внешнего писателя (CLI, MCP) — в
        // живой слот без переоткрытия образа.
        self.apply_seeds_reload(slot, to_tab_ids(slot, user_functions));
        // Внешний писатель мог добавить / удалить образ.
        self.project_modal.forget_peeks();
        // MCP-1: и владельцы его правок.
        self.request_owners(path);
    }

    /// Владельцы проекта `path` (`Msg::ProjectOwners`): номера записей — в
    /// id вкладок его слота; владельцы других проектов не трогаются.
    pub(super) fn project_owners_loaded(
        &mut self,
        path: &Path,
        owners: Result<Vec<(OwnerKey, String)>, String>,
    ) {
        let Some(slot) = self.view.project_slot(path) else {
            return;
        };
        let owners = owners.map(|rows| {
            rows.into_iter()
                .filter_map(|((r, kind, rva), who)| {
                    Some(((project_tab_id(slot, r)?, kind, rva), who))
                })
                .collect()
        });
        self.agent_owners_loaded(slot, owners);
    }

    /// Проект открыт или перечитан — его владельцев заново.
    pub(in crate::app) fn request_owners(&mut self, path: &Path) {
        if let Some(slot) = self.view.project_slot(path) {
            // Правки до этой точки — в очереди писателя раньше чтения.
            self.agent
                .owners_since_read
                .retain(|&(id, _, _), _| crate::view::slot_of(id) != Some(slot));
            self.send_job(Job::ReadOwners { project: path.to_path_buf() });
        }
    }
}
