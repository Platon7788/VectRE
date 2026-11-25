//! APPDIR: где лежат файлы — тосты о переезде прежнего каталога приложения
//! (`%LOCALAPPDATA%\VectRE` → рядом с программой), о первом хранилище
//! образца вкладки без проекта и о хранилищах, оставшихся в прежнем
//! каталоге артефактов после его смены в Настройках.

use std::path::Path;

use vect_perf::app_dir::Migration;

use super::App;
use crate::i18n::{Key, Locale};
use crate::toast::ToastLevel;

impl App {
    /// Переезд этого процесса (`vect_ui::run` → `migrate_legacy`) — тостами.
    pub(super) fn announce_app_dir_move(&mut self) {
        if let Some(m) = vect_perf::app_dir::last_migration() {
            for (level, text) in migration_toasts(self.locale(), m) {
                match level {
                    ToastLevel::Warn => self.toasts.push_warn(text),
                    _ => self.toasts.push_info(text),
                }
            }
        }
    }

    /// REDB5: писатель один раз переписал старый `.vectre` в текущую схему
    /// — сказать, где копия прежнего файла.
    pub(super) fn announce_project_migrations(&mut self) {
        for (path, m) in self.worker.take_project_migrations() {
            let text = project_migrated_toast(self.locale(), &path, &m);
            self.toasts.push_info(text);
        }
    }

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

/// Тост миграции старого `.vectre` (REDB5).
pub(crate) fn project_migrated_toast(
    loc: Locale,
    path: &Path,
    m: &vect_project::Migration,
) -> String {
    loc.t(Key::ProjectMigrated)
        .replace("{path}", &path.display().to_string())
        .replace("{from}", &m.from.to_string())
        .replace("{to}", &vect_project::SCHEMA_VERSION.to_string())
        .replace("{backup}", &m.backup.display().to_string())
}

/// Тосты переезда: итог (сведения), конфликты и перенаправленный каталог
/// артефактов (сведения), неудачи (предупреждения).
pub(crate) fn migration_toasts(loc: Locale, m: &Migration) -> Vec<(ToastLevel, String)> {
    let mut out = vec![(
        ToastLevel::Info,
        loc.t(Key::AppDirMoved)
            .replace("{n}", &m.moved.to_string())
            .replace("{from}", &m.from.display().to_string())
            .replace("{to}", &m.to.display().to_string()),
    )];
    for (kept, bak) in &m.kept_both {
        out.push((
            ToastLevel::Info,
            loc.t(Key::AppDirMoveKept)
                .replace("{kept}", &kept.display().to_string())
                .replace("{bak}", &bak.display().to_string()),
        ));
    }
    if let Some((from, to)) = &m.artifacts_rebased {
        out.push((
            ToastLevel::Info,
            loc.t(Key::AppDirMoveRebased)
                .replace("{from}", &from.display().to_string())
                .replace("{to}", &to.display().to_string()),
        ));
    }
    for e in &m.errors {
        out.push((ToastLevel::Warn, loc.t(Key::AppDirMoveFailed).replace("{err}", e)));
    }
    out
}

/// Другой каталог и в старом есть хоть один файл или подкаталог.
pub(crate) fn stores_left_behind(old: &Path, new: &Path) -> bool {
    let same = crate::project_hub::same_path(old, new);
    !same && std::fs::read_dir(old).is_ok_and(|mut d| d.next().is_some())
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    #[test]
    fn a_move_reads_as_one_line_per_fact_and_failures_warn() {
        let m = Migration {
            from: PathBuf::from(r"C:\Users\u\AppData\Local\VectRE"),
            to: PathBuf::from(r"D:\Новая папка"),
            moved: 4,
            kept_both: vec![(
                PathBuf::from(r"D:\Новая папка\locations.txt"),
                PathBuf::from(r"D:\Новая папка\locations.txt.bak"),
            )],
            artifacts_rebased: None,
            errors: vec!["crumbs\\9: denied".into()],
        };
        let toasts = migration_toasts(Locale::En, &m);
        assert_eq!(toasts.len(), 3);
        assert_eq!(toasts[0].0, ToastLevel::Info);
        assert!(toasts[0].1.contains("(4)") && toasts[0].1.contains(r"D:\Новая папка"));
        assert!(toasts[1].1.contains("locations.txt.bak"));
        assert_eq!(toasts[2].0, ToastLevel::Warn);
        assert!(toasts[2].1.contains("denied"));
    }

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

    #[test]
    fn a_project_migration_names_the_file_the_schemas_and_the_backup() {
        let m = vect_project::Migration { from: 6, backup: PathBuf::from(r"D:\p\a.vectre.bak") };
        let text = project_migrated_toast(Locale::En, Path::new(r"D:\p\a.vectre"), &m);
        assert!(text.contains(r"D:\p\a.vectre "), "{text}");
        assert!(text.contains("schema 6 → 7") && text.contains(r"D:\p\a.vectre.bak"), "{text}");
        let ru = project_migrated_toast(Locale::Ru, Path::new(r"D:\p\a.vectre"), &m);
        assert!(ru.contains("схема 6 → 7"), "{ru}");
    }
}
