//! MP-1: открытые проекты — слоты id вкладок, активный проект, открытие и закрытие одного.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use super::{ImageTab, OpenProject, ViewState, project_tab_id, slot_of};
use crate::project_hub::same_path;

impl ViewState {
    /// Ни одного проекта не открыто — колонка библиотеки свёрнута.
    pub fn library_collapsed(&self) -> bool {
        self.projects.is_empty()
    }

    /// Открытые проекты по слоту.
    pub fn projects(&self) -> &[OpenProject] {
        &self.projects
    }

    /// Пути открытых проектов по слоту.
    pub fn project_paths(&self) -> Vec<PathBuf> {
        self.projects.iter().map(|p| p.path.clone()).collect()
    }

    /// Слот открытого проекта `path`.
    #[must_use]
    pub fn project_slot(&self, path: &Path) -> Option<u32> {
        self.projects.iter().find(|p| same_path(&p.path, path)).map(|p| p.slot)
    }

    /// Файл открытого проекта слота `slot`.
    #[must_use]
    pub fn project_at(&self, slot: u32) -> Option<&Path> {
        self.projects.iter().find(|p| p.slot == slot).map(|p| p.path.as_path())
    }

    /// Проект вкладки `image_id` (по слоту её id): `None` — вкладка без
    /// проекта или её проект уже закрыт.
    #[must_use]
    pub fn project_of_tab(&self, image_id: u64) -> Option<&Path> {
        self.project_at(slot_of(image_id)?)
    }

    /// Слот активного проекта: проект текущей вкладки, иначе выбранный
    /// последним (открытием или вкладкой).
    #[must_use]
    pub fn active_slot(&self) -> Option<u32> {
        let of_tab = self
            .current_tab
            .and_then(slot_of)
            .filter(|s| self.projects.iter().any(|p| p.slot == *s));
        of_tab.or(self.last_project)
    }

    /// Активный проект ([`Self::active_slot`]): хаб, строка состояния,
    /// перечитывание (Ctrl+R), контекст агента.
    #[must_use]
    pub fn active_project(&self) -> Option<&Path> {
        self.project_at(self.active_slot()?)
    }

    /// Id вкладки записи `record` открытого проекта `project`.
    #[must_use]
    pub fn tab_id_in(&self, project: &Path, record: u64) -> Option<u64> {
        project_tab_id(self.project_slot(project)?, record)
    }

    /// Открыть проект `path`: он уже открыт — тот же слот, иначе наименьший
    /// свободный. Вкладки других проектов и без проекта не трогаются;
    /// проект становится активным.
    pub fn open_project(&mut self, path: PathBuf) -> u32 {
        let slot = match self.project_slot(&path) {
            Some(slot) => slot,
            None => {
                let used: BTreeSet<u32> = self.projects.iter().map(|p| p.slot).collect();
                let slot = (0u32..).find(|s| !used.contains(s)).unwrap_or(u32::MAX);
                self.projects.push(OpenProject { slot, path });
                self.projects.sort_by_key(|p| p.slot);
                slot
            }
        };
        self.last_project = Some(slot);
        slot
    }

    /// Проект `path` открыт — сделать его активным (`true`); не открыт —
    /// ничего (`false`).
    pub fn activate_project(&mut self, path: &Path) -> bool {
        let slot = self.project_slot(path);
        if slot.is_some() {
            self.last_project = slot;
        }
        slot.is_some()
    }

    /// Открыть проект и поставить готовые вкладки (тесты, снимки): их id —
    /// уже id вкладок этого проекта; первая из них — текущая. Вкладки
    /// других проектов и без проекта остаются, новые — в конце полосы.
    pub fn set_project(&mut self, path: PathBuf, images: Vec<ImageTab>) {
        let _ = self.open_project(path);
        let first = images.first().map(|img| img.image_id);
        for image in images {
            self.push_image_ex(image, false);
        }
        if let Some(id) = first {
            let _ = self.select_tab(id);
        }
    }

    /// Закрыть проект `path`: его вкладки и всё, что вид помнит по его
    /// образам (UI-V-1: и проектные аннотации), уходят; другие проекты и
    /// вкладки без проекта остаются. Слот освобождается. Ответ — слот.
    pub fn close_project(&mut self, path: &Path) -> Option<u32> {
        let slot = self.project_slot(path)?;
        let mine = |id: u64| slot_of(id) == Some(slot);
        let stale: BTreeSet<u64> =
            self.known_image_ids().into_iter().filter(|&id| mine(id)).collect();
        for id in stale {
            self.forget_image(id);
            self.drop_image_annotations(id);
        }
        self.pending_comments.retain(|&(id, _), _| !mine(id));
        self.images.retain(|img| !mine(img.image_id));
        self.projects.retain(|p| p.slot != slot);
        if self.last_project == Some(slot) {
            self.last_project = self.projects.last().map(|p| p.slot);
        }
        if self.current_tab.is_some_and(mine) {
            self.current_tab = self.images.first().map(|img| img.image_id);
            self.clear_sync();
        }
        self.status = None;
        Some(slot)
    }

    /// Файл открытого проекта переименован на диске: слот тот же.
    pub fn set_project_path_only(&mut self, from: &Path, to: PathBuf) {
        if let Some(p) = self.projects.iter_mut().find(|p| same_path(&p.path, from)) {
            p.path = to;
        }
    }

    /// Проект вкладки выбран (вкладка стала текущей): он активный и тогда,
    /// когда потом выбрана вкладка без проекта.
    pub(super) fn note_tab_project(&mut self, image_id: u64) {
        if let Some(slot) = slot_of(image_id).filter(|s| self.project_at(*s).is_some()) {
            self.last_project = Some(slot);
        }
    }

    /// Вкладки проекта слота `slot` (id).
    #[must_use]
    pub fn tabs_of_slot(&self, slot: u32) -> Vec<u64> {
        self.images.iter().map(|img| img.image_id).filter(|&id| slot_of(id) == Some(slot)).collect()
    }
}
