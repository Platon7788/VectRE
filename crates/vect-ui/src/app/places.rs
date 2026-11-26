//! APPDIR: где лежат файлы — тосты о первом хранилище образца вкладки без
//! проекта и о хранилищах, оставшихся в прежнем каталоге артефактов после
//! его смены в Настройках.

use std::path::Path;

use super::App;
use crate::i18n::Key;

impl App {
    /// Писатель создал хранилище образца вкладки `image_id`, которого до
    /// этой правки не было — один раз сказать, где оно.
    pub(super) fn announce_new_sample_store(&mut self, image_id: u64) {
        let Some(store) = self.sample_store_path(image_id) else { return };
        let Some(fresh) = self.sample_stores.get_mut(&store) else { return };
        if !std::mem::replace(fresh, false) {
            return;
        }
        let name = self
            .view
            .images()
            .iter()
            .find(|i| i.image_id == image_id)
            .map(|i| i.name.clone())
            .unwrap_or_default();
        let text = self
            .locale()
            .t(Key::SampleStoreCreated)
            .replace("{name}", &name)
            .replace("{path}", &store.display().to_string());
        tracing::info!(image_id, store = %store.display(), "sample store created");
        self.toasts.push_info(text);
    }

    /// Каталог хранилищ образцов сменился с `old` на `new` (Настройки): в
    /// старом что-то есть — сказать, что оно само не переезжает.
    pub(super) fn warn_stores_left_behind(&mut self, old: &Path, new: &Path) {
        if stores_left_behind(old, new) {
            let text = self
                .locale()
                .t(Key::SettingsStoresLeftBehind)
                .replace("{old}", &old.display().to_string())
                .replace("{new}", &new.display().to_string());
            self.toasts.push_warn(text);
        }
    }
}

/// Другой каталог и в старом есть хоть один файл или подкаталог.
pub(crate) fn stores_left_behind(old: &Path, new: &Path) -> bool {
    let same = crate::project_hub::same_path(old, new);
    !same && std::fs::read_dir(old).is_ok_and(|mut d| d.next().is_some())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_non_empty_other_dir_is_left_behind() {
        let dir = vect_perf::app_dir::for_tests();
        let (old, new) = (dir.join("old"), dir.join("new"));
        assert!(!stores_left_behind(&old, &new), "absent");
        std::fs::create_dir_all(&old).unwrap();
        assert!(!stores_left_behind(&old, &new), "empty");
        std::fs::create_dir_all(old.join("ab")).unwrap();
        assert!(stores_left_behind(&old, &new));
        assert!(!stores_left_behind(&old, &old), "the same dir");
        let _ = std::fs::remove_dir_all(dir);
    }
}
