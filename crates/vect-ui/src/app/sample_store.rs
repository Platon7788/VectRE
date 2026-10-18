//! SCR-1: знания вкладки без проекта (scratch) — в хранилище образца
//! (`vect_project::samples`, `<каталог артефактов>\samples\…\<sha256>.vectre`):
//! имена и комментарии пишутся туда тем же писателем и тем же журналом, что
//! и в проект, а открытие того же образца без проекта возвращает их.
//!
//! Каталог — [`App::sample_store_dir`]: у настоящего окна — из настроек
//! (общий `locations.txt`, тот же у `vectre-mcp`); у безоконного App (тесты,
//! харнесс) — только если каталог артефактов задан явно, иначе вкладка без
//! проекта, как прежде, помнит правки только в сессии.

use std::collections::BTreeMap;
use std::path::PathBuf;

use crate::worker::Job;

use super::App;
use crate::i18n::Key;
use crate::view::is_scratch;

impl App {
    /// Каталог хранилищ образцов: у окна — из настроек (каталог артефактов
    /// из общего `locations.txt`); у безоконного App и в модульных тестах
    /// (там и `App::new` — не окно владельца: каталог приложения теста —
    /// папка тестового exe или `VECTRE_APP_DIR`) — только заданный явно.
    pub(crate) fn sample_store_dir(&self) -> Option<PathBuf> {
        let explicit = !self.settings.application.artifacts_dir.trim().is_empty();
        let window = self.persist_settings && !cfg!(test);
        (window || explicit).then(|| self.settings.resolved_samples_dir())
    }

    /// Хранилище образца вкладки `image_id`: только у вкладки без проекта
    /// и только если каталог хранилищ известен.
    pub(crate) fn sample_store_path(&self, image_id: u64) -> Option<PathBuf> {
        if !is_scratch(image_id) {
            return None;
        }
        let dir = self.sample_store_dir()?;
        let img = self.view.images().iter().find(|i| i.image_id == image_id)?;
        Some(vect_project::samples::store_path(&dir, &img.sha256))
    }

    /// SCR-2: файл знаний вкладки — проект её слота или хранилище образца
    /// (вкладка без проекта, каталог хранилищ известен), создан он уже или
    /// нет. Им пишутся имена, комментарии, seed'ы, решения об областях и
    /// индекс функций («Сохранить»).
    pub(crate) fn knowledge_file(&self, image_id: u64) -> Option<PathBuf> {
        self.annotation_project(image_id).or_else(|| self.sample_store_path(image_id))
    }

    /// SCR-2: файл знаний вкладки для чтения при загрузке (seed'ы, области,
    /// индекс функций): хранилище — только если оно есть на диске или его
    /// создание уже ушло писателю (задания писателя идут по порядку).
    pub(crate) fn readable_knowledge_file(&self, image_id: u64) -> Option<PathBuf> {
        if let Some(project) = self.annotation_project(image_id) {
            return Some(project);
        }
        let store = self.sample_store_path(image_id)?;
        (self.sample_stores.contains_key(&store) || store.is_file()).then_some(store)
    }

    /// Куда писать правку аннотации образа: проект (образ — его) или
    /// хранилище образца (вкладка без проекта). Перед первой правкой
    /// вкладки писателю уходит создание хранилища — задания писателя идут по
    /// порядку, правка ляжет уже в созданный файл.
    pub(crate) fn annotation_target(&mut self, image_id: u64) -> Option<PathBuf> {
        if let Some(project) = self.annotation_project(image_id) {
            return Some(project);
        }
        let store = self.sample_store_path(image_id)?;
        if !self.sample_stores.contains_key(&store) {
            let img = self.view.images().iter().find(|i| i.image_id == image_id)?;
            let image = match vect_project::PreparedImage::known(&img.path, img.kind, img.sha256) {
                Ok(image) => image,
                Err(err) => {
                    tracing::warn!(image_id, %err, "sample store unavailable");
                    return None;
                }
            };
            self.sample_stores.insert(store.clone(), !store.is_file());
            self.send_job(Job::SampleStore { store: store.clone(), image_id, create: Some(image) });
        }
        Some(store)
    }

    /// Открыта вкладка без проекта: знания её образца — из хранилища, если
    /// оно есть (ответ — `Msg::SampleStore` с `restore`).
    pub(crate) fn restore_sample_store(&mut self, image_id: u64) {
        if let Some(store) = self.sample_store_path(image_id) {
            self.send_job(Job::SampleStore { store, image_id, create: None });
        }
    }

    /// SCR-2: открытая вкладка без проекта, чьё хранилище образца — `store`.
    pub(crate) fn store_tab(&self, store: &std::path::Path) -> Option<u64> {
        self.view.images().iter().map(|i| i.image_id).find(|&id| {
            self.sample_store_path(id).is_some_and(|p| crate::project_hub::same_path(&p, store))
        })
    }

    /// SCR-2: перечитать хранилище вкладки и **заменить** её знания в виде
    /// (после отмены по происхождению: снятые имена, комментарии и seed'ы
    /// уходят из вида), а не дополнить, как при открытии.
    pub(crate) fn reload_sample_store(&mut self, image_id: u64) {
        if let Some(store) = self.sample_store_path(image_id) {
            self.store_reloads.insert(image_id);
            self.send_job(Job::SampleStore { store, image_id, create: None });
        }
    }

    /// Снимок хранилища — вместо знаний вкладки `image_id` в виде, seed'ах
    /// и владельцах (неподтверждённые правки — поверх, как у проекта).
    fn replace_sample_knowledge(&mut self, image_id: u64, read: crate::worker::StoreRead) {
        let key = |m: BTreeMap<u64, String>| -> BTreeMap<(u64, u64), String> {
            m.into_iter().map(|(rva, v)| ((image_id, rva), v)).collect()
        };
        let crate::worker::StoreRead { knowledge, owners } = read;
        let mine = move |id: u64| id == image_id;
        self.apply_knowledge_reload(&mine, key(knowledge.names), key(knowledge.comments));
        let mut seeds: std::collections::BTreeSet<u64> = knowledge.seeds.into_iter().collect();
        seeds.extend(self.unacked_seeds.iter().filter(|u| u.image_id == image_id).map(|u| u.rva));
        if self.project_seeds.get(&image_id).cloned().unwrap_or_default() != seeds {
            if seeds.is_empty() {
                self.project_seeds.remove(&image_id);
            } else {
                self.project_seeds.insert(image_id, seeds);
            }
            self.push_seeds(image_id);
        }
        self.agent.owners.retain(|&(id, _, _), _| id != image_id);
        for ((kind, key), origin) in owners {
            self.agent.owners.insert((image_id, kind, key), origin);
        }
        self.agent.mcp2.owners_gen += 1;
    }

    /// Ответ писателя о хранилище образца.
    pub(crate) fn on_sample_store(
        &mut self,
        image_id: u64,
        restore: bool,
        result: Result<Option<crate::worker::StoreRead>, String>,
    ) {
        if restore && self.store_reloads.remove(&image_id) {
            match result {
                Ok(Some(read)) if self.tab_open(image_id) => {
                    self.replace_sample_knowledge(image_id, read);
                }
                Ok(_) => {}
                Err(err) => tracing::warn!(image_id, %err, "sample store not re-read"),
            }
            return;
        }
        match result {
            Ok(Some(crate::worker::StoreRead { knowledge, owners }))
                if restore && self.tab_open(image_id) =>
            {
                if self.view.restore_sample_knowledge(
                    image_id,
                    &knowledge.names,
                    &knowledge.comments,
                ) {
                    self.names_changed(image_id);
                }
                // SCR-2: seed'ы хранилища — множество вкладки (его целиком
                // получает живой слот при следующем «Сделать функцией»);
                // в discovery их кладёт загрузка, читая то же хранилище.
                if !knowledge.seeds.is_empty() {
                    self.project_seeds.entry(image_id).or_default().extend(&knowledge.seeds);
                }
                // SCR-2: кто поставил имена и комментарии хранилища — правило
                // «агент не перезаписывает человека» судит по ним (как у
                // проекта); правки этой сессии, уже ушедшие писателю, — поверх.
                if !owners.is_empty() {
                    for ((kind, key), origin) in owners {
                        self.agent.owners.entry((image_id, kind, key)).or_insert(origin);
                    }
                    self.agent.mcp2.owners_gen += 1;
                }
                tracing::info!(
                    image_id,
                    names = knowledge.names.len(),
                    comments = knowledge.comments.len(),
                    seeds = knowledge.seeds.len(),
                    regions = knowledge.regions.len(),
                    "sample knowledge restored"
                );
            }
            Ok(_) => {
                if !restore {
                    self.announce_new_sample_store(image_id);
                }
            }
            Err(err) => {
                // Создание не удалось — следующая правка попробует снова.
                if let Some(store) = self.sample_store_path(image_id) {
                    self.sample_stores.remove(&store);
                }
                tracing::warn!(image_id, %err, restore, "sample store failed");
                let loc = self.locale();
                self.toasts.push_warn(loc.t(Key::SampleStoreFailed).replace("{err}", &err));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::worker::Msg;

    /// Ответы пула — в App, пока `until` не скажет «готово» (не дольше 60 с).
    fn pump(app: &mut App, until: &dyn Fn(&App) -> bool) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        while !until(app) {
            assert!(std::time::Instant::now() < deadline, "timed out waiting for the writer");
            app.poll_worker();
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }

    fn app_with_store(dir: &std::path::Path) -> App {
        let mut settings = crate::settings::Settings::default();
        settings.application.artifacts_dir = dir.display().to_string();
        App::headless(settings, || {})
    }

    /// Приёмка SCR-1: имя и комментарий вкладки без проекта ложатся в
    /// хранилище образца, и новое открытие того же образца (другой App)
    /// возвращает их в вид.
    #[test]
    fn reopening_a_sample_without_a_project_restores_names_and_comments() {
        let dir = vect_perf::app_dir::for_tests();
        let img = dir.join("solo.dmp");
        std::fs::write(&img, b"MDMP\0\0").unwrap();
        let sha = vect_project::hash_file(&img).unwrap();
        let id = crate::view::scratch_image_id(&sha);
        let base = 0x1400_0000u64;
        let open = |app: &mut App| {
            let tab = crate::view::ImageTab::from_path_with_hash(
                id,
                &img,
                vect_project::ImageKind::Minidump,
                sha,
            );
            app.handle_msg(Msg::OpenedScratch { image: tab });
            app.view.set_image_meta(id, 64, base);
        };

        let mut app = app_with_store(&dir);
        open(&mut app);
        app.write_rename(id, 0x1000, "solo_main".into(), vect_project::origin::HUMAN);
        app.apply_comment(id, base + 0x1004, "solo note", false, vect_project::origin::HUMAN);
        pump(&mut app, &|a| a.unacked_renames.is_empty() && a.unacked_comments.is_empty());
        let store = app.sample_store_path(id).expect("store path");
        assert!(store.is_file(), "the store was created by the first edit");
        assert!(store.starts_with(dir.join("samples")));
        assert!(app.shutdown());

        let mut again = app_with_store(&dir);
        open(&mut again);
        pump(&mut again, &|a| a.view.overlay_name(id, 0x1000).is_some());
        assert_eq!(again.view.overlay_name(id, 0x1000), Some("solo_main"));
        assert_eq!(again.view.comment(id, base + 0x1004), Some("solo note"));
        assert!(again.shutdown());
        let _ = std::fs::remove_dir_all(dir);
    }

    /// SCR-2: «Сделать функцией» вкладки без проекта — seed в хранилище
    /// образца (тот же писатель, что и у проекта); новое открытие отдаёт его
    /// множеству вкладки, загрузка читает его из того же файла, а
    /// «Сохранить» у такой вкладки есть куда писать.
    #[test]
    fn a_projectless_tab_keeps_its_seeds_and_can_save_its_index() {
        let dir = vect_perf::app_dir::for_tests();
        let img = dir.join("seeded.dmp");
        std::fs::write(&img, b"MDMP\0\x01").unwrap();
        let sha = vect_project::hash_file(&img).unwrap();
        let id = crate::view::scratch_image_id(&sha);
        let base = 0x1400_0000u64;
        let open = |app: &mut App| {
            let tab = crate::view::ImageTab::from_path_with_hash(
                id,
                &img,
                vect_project::ImageKind::Minidump,
                sha,
            );
            app.handle_msg(Msg::OpenedScratch { image: tab });
            app.view.set_image_meta(id, 64, base);
        };

        let mut app = app_with_store(&dir);
        open(&mut app);
        let store = app.sample_store_path(id).expect("store path");
        assert_eq!(app.knowledge_file(id).as_deref(), Some(store.as_path()));
        assert_eq!(app.readable_knowledge_file(id), None, "no store yet: nothing to read");
        app.dirty_tabs.insert(id);
        assert!(app.has_unsaved(id), "the index of a projectless tab has a place to go");
        assert!(app.save_chip().0);
        // Путь «Сделать функцией» (P и агент): файл знаний, затем seed.
        let target = app.annotation_target(id).expect("the store is the target");
        assert_eq!(target, store);
        let written =
            app.write_user_function(target, id, base + 0x2000, true, vect_project::origin::HUMAN);
        assert!(written.is_some());
        pump(&mut app, &|a| a.unacked_seeds.is_empty());
        // Писатель держит файл — читаем с заявкой, как `vectre-mcp`.
        let held = vect_project::open_patiently(&store, true, vect_project::PEER_WAIT).unwrap();
        assert_eq!(held.sample_knowledge().unwrap().seeds, [0x2000]);
        drop(held);
        assert_eq!(app.readable_knowledge_file(id).as_deref(), Some(store.as_path()));
        assert!(app.shutdown());

        let mut again = app_with_store(&dir);
        open(&mut again);
        pump(&mut again, &|a| a.project_seeds.get(&id).is_some_and(|s| s.contains(&0x2000)));
        assert!(again.shutdown());

        // Без каталога хранилищ — как прежде: файла знаний нет.
        let mut bare = App::headless(crate::settings::Settings::default(), || {});
        open(&mut bare);
        assert_eq!(bare.knowledge_file(id), None);
        bare.dirty_tabs.insert(id);
        assert!(!bare.has_unsaved(id));
        assert!(bare.shutdown());
        let _ = std::fs::remove_dir_all(dir);
    }
}
