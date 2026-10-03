//! Режим показа имён (LST-1): короткое как у IDA, полный демангл, сырое.

use vect_db::NameDisplay;

use super::ViewState;

impl ViewState {
    /// Как сейчас показываются имена.
    #[must_use]
    pub fn name_display(&self) -> NameDisplay {
        self.name_display
    }

    /// Сменить режим показа имён; `true` — сменился. Версия имён каждого
    /// образа растёт ([`Self::names_version`]): листинг, C, граф, перекрёстки,
    /// поиск и таблица Функций пересобираются по ней, без нового анализа.
    pub fn set_name_display(&mut self, mode: NameDisplay) -> bool {
        if self.name_display == mode {
            return false;
        }
        self.name_display = mode;
        // Карта навигатора и статусы снимков от имён не зависят — их
        // версии не трогаем.
        self.name_epoch = self.name_epoch.wrapping_add(1);
        true
    }

    /// Версия строк таблицы Функций: список и режим показа — сортировка и
    /// фильтр идут по показанному имени.
    #[must_use]
    pub fn function_rows_version(&self, image_id: u64) -> u64 {
        self.names_version(image_id)
    }

    /// Слагаемое режима в [`Self::names_version`].
    pub(super) fn name_epoch(&self) -> u64 {
        self.name_epoch
    }
}
