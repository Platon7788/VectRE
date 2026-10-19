//! Каталоги образа (импорты, экспорты, типы, имена данных) и окно строк: загрузка, версии, ссылки.

use std::sync::Arc;

use super::{ExportRow, ImportRow, LoadState, StrRow, TypeRow, ViewState};

impl ViewState {
    /// Версия каталога образа (см. поле). `0`, пока каталог не запрашивали.
    pub fn catalog_version(&self, image_id: u64) -> u64 {
        self.catalog_version.get(&image_id).copied().unwrap_or(0)
    }

    pub(super) fn touch_catalog(&mut self, image_id: u64) {
        let v = self.catalog_version.entry(image_id).or_insert(0);
        *v = v.wrapping_add(1);
    }

    pub fn set_catalog_loading(&mut self, image_id: u64) {
        self.imports.insert(image_id, LoadState::Loading);
        self.exports.insert(image_id, LoadState::Loading);
        self.types.insert(image_id, LoadState::Loading);
        self.touch_catalog(image_id);
    }

    pub fn set_catalog(
        &mut self,
        image_id: u64,
        imports: Vec<ImportRow>,
        exports: Vec<ExportRow>,
        types: Result<Vec<TypeRow>, String>,
    ) {
        self.imports.insert(image_id, LoadState::Ready(imports));
        self.exports.insert(image_id, LoadState::Ready(exports));
        self.types.insert(
            image_id,
            match types {
                Ok(rows) => LoadState::Ready(rows),
                Err(err) => LoadState::Failed(err),
            },
        );
        self.touch_catalog(image_id);
    }

    pub fn set_catalog_failed(&mut self, image_id: u64, err: impl Into<String>) {
        let err = err.into();
        self.imports.insert(image_id, LoadState::Failed(err.clone()));
        self.exports.insert(image_id, LoadState::Failed(err.clone()));
        self.types.insert(image_id, LoadState::Failed(err));
        self.touch_catalog(image_id);
    }

    pub fn imports_of(&self, image_id: u64) -> Option<&LoadState<Vec<ImportRow>>> {
        self.imports.get(&image_id)
    }

    /// Ответ воркера `Msg::DataNames` для образа.
    pub(crate) fn set_data_names(
        &mut self,
        image_id: u64,
        names: std::sync::Arc<crate::listing_source::DataNames>,
    ) {
        self.data_names.insert(image_id, names);
        let version = self.data_names_versions.entry(image_id).or_default();
        *version = version.checked_add(1).expect("data-name version exhausted");
    }

    /// Дешёвый ключ C-кэша: меняется также при Some → Some.
    pub(crate) fn data_names_version(&self, image_id: u64) -> u64 {
        self.data_names_versions.get(&image_id).copied().unwrap_or(0)
    }

    /// LST-4: ответ воркера `Msg::Diagnostics` для образа.
    pub(crate) fn set_diagnostics(
        &mut self,
        image_id: u64,
        groups: Result<std::sync::Arc<[vect_db::DiagGroup]>, String>,
    ) {
        self.diagnostics.insert(image_id, groups);
    }

    /// Диагностики образа группами; `None` — воркер ещё не ответил.
    pub(crate) fn diagnostics_of(
        &self,
        image_id: u64,
    ) -> Option<&Result<std::sync::Arc<[vect_db::DiagGroup]>, String>> {
        self.diagnostics.get(&image_id)
    }

    /// Имена данных и экспортов образа; `None` — воркер ещё не ответил.
    pub(crate) fn data_names_of(&self, image_id: u64) -> Option<&crate::listing_source::DataNames> {
        self.data_names.get(&image_id).map(|n| &**n)
    }

    pub fn exports_of(&self, image_id: u64) -> Option<&LoadState<Vec<ExportRow>>> {
        self.exports.get(&image_id)
    }

    pub fn types_of(&self, image_id: u64) -> Option<&LoadState<Vec<TypeRow>>> {
        self.types.get(&image_id)
    }

    /// B6 / STR-UI: строки образа для окна «Строки» — своя LoadState-карта,
    /// заполняется на `Msg::Strings` после `Job::LoadStrings`.
    pub fn strings_of(&self, image_id: u64) -> Option<&LoadState<Arc<[StrRow]>>> {
        self.strings.get(&image_id)
    }

    /// Версия данных окна строк (см. поле `strings_version`); `0` — не
    /// запрашивали.
    pub fn strings_version(&self, image_id: u64) -> u64 {
        self.strings_version.get(&image_id).copied().unwrap_or(0)
    }

    pub(super) fn touch_strings(&mut self, image_id: u64) {
        let v = self.strings_version.entry(image_id).or_insert(0);
        *v = v.wrapping_add(1);
    }

    pub fn set_strings_loading(&mut self, image_id: u64) {
        self.strings.insert(image_id, LoadState::Loading);
        self.string_xrefs.remove(&image_id);
        self.touch_strings(image_id);
    }

    /// Новые строки образа; прежний счёт ссылок к ним не относится.
    pub fn set_strings(&mut self, image_id: u64, rows: Vec<StrRow>) {
        self.strings.insert(image_id, LoadState::Ready(rows.into()));
        self.string_xrefs.remove(&image_id);
        self.touch_strings(image_id);
    }

    pub fn set_strings_failed(&mut self, image_id: u64, err: impl Into<String>) {
        self.strings.insert(image_id, LoadState::Failed(err.into()));
        self.string_xrefs.remove(&image_id);
        self.touch_strings(image_id);
    }

    /// Счёт ссылок на строки образа (`counts[i]` — строка `i`) и версия
    /// функций, с которой он посчитан.
    pub fn string_xrefs_of(&self, image_id: u64) -> Option<(u64, &Arc<[u32]>)> {
        self.string_xrefs.get(&image_id).map(|(v, c)| (*v, c))
    }

    /// Ответ `Msg::StringXrefs`. Принимается, только если строки образа
    /// готовы и счёт им по длине (иначе он о другом наборе строк). Тот же
    /// счёт, что уже есть, лишь переносит отметку версии — окно не
    /// пересортировывает таблицу впустую после каждого переименования.
    /// STR-2: `fresh` — строки окна после анализа (и найденные ссылкой):
    /// они заменяют строки скана, счёт — в их порядке.
    pub fn set_string_xrefs(
        &mut self,
        image_id: u64,
        functions_version: u64,
        counts: Vec<u32>,
        fresh: Option<Vec<StrRow>>,
    ) {
        let Some(LoadState::Ready(rows)) = self.strings.get(&image_id) else {
            return;
        };
        if let Some(fresh) = fresh
            && (fresh.len() != rows.len() || fresh.iter().zip(rows.iter()).any(|(a, b)| a != b))
        {
            if fresh.len() != counts.len() {
                return;
            }
            self.strings.insert(image_id, LoadState::Ready(fresh.into()));
            self.string_xrefs.insert(image_id, (functions_version, counts.into()));
            self.touch_strings(image_id);
            return;
        }
        let Some(LoadState::Ready(rows)) = self.strings.get(&image_id) else {
            return;
        };
        if rows.len() != counts.len() {
            return;
        }
        if let Some((v, old)) = self.string_xrefs.get_mut(&image_id)
            && **old == counts[..]
        {
            *v = functions_version;
            return;
        }
        self.string_xrefs.insert(image_id, (functions_version, counts.into()));
        self.touch_strings(image_id);
    }

    /// True, если для образа ещё не запрашивали строки — App диспатчит
    /// `Job::LoadStrings` в этом случае, при первом открытии окна.
    pub fn needs_strings_load(&self, image_id: u64) -> bool {
        !self.strings.contains_key(&image_id)
            && self.images.iter().any(|img| img.image_id == image_id)
    }

    pub fn current_imports(&self) -> Option<&LoadState<Vec<ImportRow>>> {
        self.imports_of(self.current_tab?)
    }

    pub fn current_exports(&self) -> Option<&LoadState<Vec<ExportRow>>> {
        self.exports_of(self.current_tab?)
    }

    pub fn current_types(&self) -> Option<&LoadState<Vec<TypeRow>>> {
        self.types_of(self.current_tab?)
    }

    pub fn needs_catalog_load(&self, image_id: u64) -> bool {
        !self.imports.contains_key(&image_id)
            && self.images.iter().any(|img| img.image_id == image_id)
    }
}
