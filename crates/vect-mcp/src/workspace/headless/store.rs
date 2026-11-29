//! SCR-2: хранилище образца у отдельного сервера (дизайн 2026-10-05 §8.1):
//! без открытого проекта знания образа — имена, комментарии, seed'ы, решения
//! об областях — читаются из его хранилища и пишутся туда с происхождением
//! агента, как у GUI-хоста во вкладке без проекта. Одна правда: файл тот же
//! (`<каталог артефактов>\samples\…\<sha256>.vectre`), писатель GUI уступает
//! его по заявке ожидания (`open_patiently`).
//!
//! Каталог задаёт `vectre-mcp` из общего `locations.txt`
//! ([`crate::Workspace::set_sample_store`]); не задан (сервер в тестах, без каталога
//! приложения) — записи без проекта отказываются, как прежде. Ключ —
//! sha256 файла образа: считается один раз на слот (потоком, как у GUI при
//! открытии вкладки) и помнится, пока размер и mtime файла те же.

use std::collections::HashMap;

use vect_project::samples;

use super::*;
use crate::workspace::{Knowledge, KnownItem};

/// Кэш хранилищ отдельного сервера.
#[derive(Default)]
pub(super) struct Stores {
    dir: Mutex<Option<PathBuf>>,
    /// Ключ слота → (штамп файла образа, подготовленный образ с sha256).
    prepared: Mutex<HashMap<PathBuf, (FileMeta, PreparedImage)>>,
    /// Путь хранилища → (штамп файла, прочитанное).
    read: Mutex<HashMap<PathBuf, (FileMeta, Arc<StoreCache>)>>,
    /// Хранилище другого формата → штамп файла, о котором уже сказано в
    /// журнале (раз на файл и штамп, не на каждый вызов).
    refused: Mutex<HashMap<PathBuf, FileMeta>>,
}

/// Прочитанное из хранилища образца.
#[derive(Default)]
pub(super) struct StoreCache {
    names: Arc<BTreeMap<u64, String>>,
    seeds: Vec<u64>,
    regions: BTreeMap<u64, String>,
    knowledge: Knowledge,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Знания образа `id` файла `p` с владельцами — адреса как у агента (VA;
/// у дампа ключ — сам адрес).
pub(super) fn read_knowledge(
    p: &Project,
    id: u64,
    dump: bool,
    base: u64,
) -> Result<Knowledge, vect_project::Error> {
    let va = |key: u64| if dump { key } else { annotation_va(key, base) };
    let owners = p.owners_of_image(id)?;
    let item = |kind: vect_project::ItemKind, key: u64, text: String| {
        let owner = owners.get(&(kind, key));
        KnownItem {
            addr: va(key),
            text,
            origin: owner
                .map_or_else(|| vect_project::origin::HUMAN.to_owned(), |o| o.origin.clone()),
            at_ms: owner.map(|o| o.at_ms),
        }
    };
    Ok(Knowledge {
        names: p
            .names_of_image(id)?
            .into_iter()
            .map(|(k, v)| item(vect_project::ItemKind::Name, k, v))
            .collect(),
        comments: p
            .comments_of_image(id)?
            .into_iter()
            .map(|(k, v)| item(vect_project::ItemKind::Comment, k, v))
            .collect(),
    })
}

impl Headless {
    /// Каталог хранилищ образцов (`None` — записи без проекта отказываются).
    pub(in crate::workspace) fn set_samples_dir(&self, dir: Option<PathBuf>) {
        *lock(&self.stores.dir) = dir;
    }

    pub(in crate::workspace) fn samples_dir(&self) -> Option<PathBuf> {
        lock(&self.stores.dir).clone()
    }

    /// Запись в образ слота возможна: открыт проект или известен каталог
    /// хранилищ.
    pub(in crate::workspace) fn can_write(&self, _slot: &ImageSlot) -> Result<(), ProjectFailure> {
        if self.project_path().is_some() || self.samples_dir().is_some() {
            Ok(())
        } else {
            Err(ProjectFailure::NoProject)
        }
    }

    /// Образ слота, подготовленный к хранилищу (sha256 — один раз, пока
    /// файл тот же). Блокирующий: хеш потоком.
    pub(super) fn prepared(&self, slot: &ImageSlot) -> Result<PreparedImage, ProjectFailure> {
        let stamp = FileMeta::of(&slot.key).ok();
        if let Some(stamp) = &stamp
            && let Some((seen, image)) = lock(&self.stores.prepared).get(&slot.key)
            && seen == stamp
        {
            return Ok(image.clone());
        }
        let image = prepare_image(&slot.key, None)?;
        if let Some(stamp) = stamp {
            lock(&self.stores.prepared).insert(slot.key.clone(), (stamp, image.clone()));
        }
        Ok(image)
    }

    /// Путь хранилища образца слота; каталог не задан — `None`.
    fn store_of(
        &self,
        slot: &ImageSlot,
    ) -> Result<Option<(PathBuf, PreparedImage)>, ProjectFailure> {
        let Some(dir) = self.samples_dir() else { return Ok(None) };
        let image = self.prepared(slot)?;
        Ok(Some((samples::store_path(&dir, &image.sha256()), image)))
    }

    /// Прочитанное из хранилища слота: нет каталога или файла — `None`
    /// (как без проекта: имён нет, вывод тот же, что у `vectre` без
    /// проекта). Сверяется по штампу файла хранилища.
    ///
    /// Хранилище другого формата (`format_note`) — тоже `None`: оно лишь
    /// добавка к анализу, и чтение образа без него идёт как без хранилища;
    /// файл не меняется, предупреждение — раз на файл и штамп. Запись в него
    /// ([`Self::write_store`], [`Self::undo_store`]) по-прежнему отказ.
    fn store_cache(&self, slot: &ImageSlot) -> Result<Option<Arc<StoreCache>>, ProjectFailure> {
        let Some((path, prepared)) = self.store_of(slot)? else { return Ok(None) };
        let Ok(stamp) = FileMeta::of(&path) else { return Ok(None) };
        if let Some((seen, cache)) = lock(&self.stores.read).get(&path)
            && *seen == stamp
        {
            return Ok(Some(Arc::clone(cache)));
        }
        let held = match open_patiently(&path, true, PEER_WAIT) {
            Ok(held) => held,
            Err(e) if e.format_note().is_some() => {
                if lock(&self.stores.refused).insert(path.clone(), stamp) != Some(stamp) {
                    tracing::warn!(store = %path.display(), %e,
                        "sample store not read: another format — analysed without it");
                }
                return Ok(None);
            }
            Err(e) => return Err(e.into()),
        };
        held.check_sample(&prepared.sha256())?;
        let id = held.sample_image_id()?;
        let image = slot.image();
        let cache = Arc::new(StoreCache {
            names: Arc::new(held.names_of_image(id)?),
            seeds: held.user_functions_of_image(id)?,
            regions: held.region_policies_of_image(id)?,
            knowledge: read_knowledge(&held, id, image.is_dump(), image.base())?,
        });
        lock(&self.stores.read).insert(path, (stamp, Arc::clone(&cache)));
        Ok(Some(cache))
    }

    /// Overlay образа без проекта — из его хранилища, и попутно его seed'ы
    /// и решения об областях во вход базы слота. `None` — каталога или
    /// хранилища нет.
    pub(super) fn store_overlay(
        &self,
        slot: &ImageSlot,
    ) -> Result<Option<Arc<BTreeMap<u64, String>>>, ProjectFailure> {
        let Some(cache) = self.store_cache(slot)? else { return Ok(None) };
        slot.set_user_seeds(&cache.seeds);
        slot.set_region_policy(&cache.regions);
        Ok(Some(Arc::clone(&cache.names)))
    }

    /// Знания образа без проекта из его хранилища (`None` — каталога или
    /// хранилища нет).
    pub(super) fn store_knowledge(
        &self,
        slot: &ImageSlot,
    ) -> Result<Option<Knowledge>, ProjectFailure> {
        Ok(self.store_cache(slot)?.map(|c| c.knowledge.clone()))
    }

    /// Отмена правок `origin` в хранилище образца слота; файла нет — нечего
    /// отменять. Каталога нет — `NoProject`.
    pub(in crate::workspace) fn undo_store(
        &self,
        slot: &ImageSlot,
        origin: &str,
    ) -> Result<(vect_project::UndoReport, PathBuf), ProjectFailure> {
        let Some((path, prepared)) = self.store_of(slot)? else {
            return Err(ProjectFailure::NoProject);
        };
        if !path.is_file() {
            return Ok((vect_project::UndoReport::default(), path));
        }
        let report = {
            let held = open_patiently(&path, false, PEER_WAIT)?;
            held.check_sample(&prepared.sha256())?;
            held.undo_origin(origin)?
        };
        lock(&self.stores.read).remove(&path);
        Ok((report, path))
    }

    /// Запись в хранилище образца слота (создаётся, если его нет): та же
    /// транзакция и правила, что у проекта. Каталога нет — `NoProject`.
    pub(super) fn write_store<T>(
        &self,
        slot: &ImageSlot,
        write: impl FnOnce(&Project, u64, u64) -> Result<T, vect_project::Error>,
        addr: u64,
    ) -> Result<T, ProjectFailure> {
        let Some((path, prepared)) = self.store_of(slot)? else {
            return Err(ProjectFailure::NoProject);
        };
        samples::create(&path, &prepared)?;
        let out = {
            let held = open_patiently(&path, false, PEER_WAIT)?;
            held.check_sample(&prepared.sha256())?;
            let id = held.sample_image_id()?;
            let image = slot.image();
            write(&held, id, input_annotation_key(addr, image.base(), kind_of(image)))?
        };
        lock(&self.stores.read).remove(&path);
        Ok(out)
    }
}
