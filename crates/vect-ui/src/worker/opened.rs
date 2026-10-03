//! Слот открытого образа: открытие базы и образа, выдача слота заданию, слияние карты имён.

use std::collections::BTreeMap;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use vect_db::{Database, ImageInput, set_user_seeds};

use super::slots::Slots;
use super::snapshot::import_labels;
use super::{Opened, seeds};

/// Кэш слияния имён (см. [`Opened::merged_names`]): `(исходная, слитая)`.
pub(super) type NamesMerge =
    Arc<Mutex<Option<(Arc<BTreeMap<u64, String>>, Arc<BTreeMap<u64, String>>)>>>;

/// Карта имён для декомпиляции: имена App + метки IAT-слотов (имя App
/// приоритетнее). Собирается один раз на карту имён App, не на снимок.
pub(super) fn merged_names(
    slot: &Opened,
    names: &Arc<BTreeMap<u64, String>>,
) -> Arc<BTreeMap<u64, String>> {
    let mut cache = slot.merged_names.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some((src, merged)) = cache.as_ref()
        && Arc::ptr_eq(src, names)
    {
        return Arc::clone(merged);
    }
    let mut merged = BTreeMap::clone(names);
    for (iat, token) in import_labels(slot) {
        merged.entry(*iat).or_insert_with(|| token.clone());
    }
    let merged = Arc::new(merged);
    *cache = Some((Arc::clone(names), Arc::clone(&merged)));
    merged
}

/// Слот образа для задания эпохи `epoch`: `None`, если слота нет или он
/// открыт другой эпохой (другой вкладкой с тем же id). Эпоха `0` — без
/// проверки.
pub(super) fn slot_for(opened: &Slots, image_id: u64, epoch: u64) -> Option<Opened> {
    let slot = opened.get(image_id)?;
    let slot = (epoch == 0 || slot.epoch == 0 || slot.epoch == epoch).then_some(slot)?;
    #[cfg(test)]
    read_hook::run(image_id, &slot);
    Some(slot)
}

/// R8: открыть базу образа в задании. Разбор (таблицы указателей, семена
/// EH, скрытые модули и директории модулей дампа — секунды на большом
/// образе) идёт с флагом отмены задания на потоке (`run_cancellable`):
/// закрытая вкладка или остановленный пул прерывают его, и отмена уходит
/// раскруткой `salsa::Cancelled` — тем же путём, что отмена запроса
/// («image closed while loading»), а не строкой ошибки разбора.
pub(super) fn open_job_db(
    path: &std::path::Path,
    pdb: Option<&[u8]>,
) -> Result<(Database, ImageInput), String> {
    match vect_db::open_path_with(path, pdb, &vect_db::job_cancel()) {
        Ok(opened) => Ok(opened),
        Err(e) if e.is_cancelled() => vect_db::unwind_cancelled(),
        Err(e) => Err(format!("parsing {}: {e}", path.display())),
    }
}

/// [`open_job_db`] без базы: разобранный образ для задания, которому
/// запросы не нужны (каталог, проба образца).
pub(crate) fn open_job_image(
    path: &std::path::Path,
) -> Result<vect_image::Image, vect_image::ImageError> {
    match vect_image::Image::open_path_with(path, &vect_db::job_cancel()) {
        Err(vect_image::ImageError::Cancelled) => vect_db::unwind_cancelled(),
        other => other,
    }
}

/// Открыть образ базой без discovery — для пути с кэшированным индексом.
/// `user_seeds` — B9b «Make function here» из `.vectre`; закладываем ДО
/// возврата, чтобы будущие `functions_of` (например, из `Job::MakeFunction`
/// на этом же слоте) их включали.
pub(super) fn open_slot(
    path: &std::path::Path,
    pdb: Option<&std::path::Path>,
    user_seeds: Arc<[u64]>,
) -> Result<Opened, String> {
    let shown = path.display().to_string();
    let pdb_bytes = match pdb {
        Some(p) => std::fs::read(p).ok(),
        None => vect_db::sidecar_pdb(path),
    };
    let (mut db, img) = open_job_db(path, pdb_bytes.as_deref())?;
    // UI телеметрию запросов не читает (см. load_functions).
    db.set_telemetry(false);
    // BD-11: слой L2 конвейера декомпиляции — рабочий набор; вытесняет
    // `Slots::upkeep` между заданиями. Сейчас, пока клонов нет.
    db.set_decomp_working_set(vect_db::INTERACTIVE_WORKING_SET);
    // B9b (см. load_functions): RVA → VA конвертация по свежей base.
    if !user_seeds.is_empty() {
        let base = img.parsed(&db).base();
        let seeds_va: Arc<[u64]> =
            user_seeds.iter().map(|&key| vect_project::annotation_va(key, base)).collect();
        set_user_seeds(&mut db, img, seeds_va);
    }
    let bits = img.parsed(&db).bits();
    // functions_final=false: discovery ещё не запускалась. Кэш-путь
    // (`try_load_function_index`) сразу поднимает флаг у своего клона.
    Ok(Opened {
        db,
        img,
        path: shown,
        bits,
        functions_final: Arc::new(AtomicBool::new(false)),
        digest: Arc::new(OnceLock::new()),
        imports_map: Arc::new(OnceLock::new()),
        banner: Arc::new(OnceLock::new()),
        doc_sections: Arc::new(OnceLock::new()),
        merged_names: Arc::new(Mutex::new(None)),
        epoch: 0,
        l2: Arc::default(),
        seeds: Arc::new(Mutex::new(seeds::SeedState::opened_with(&user_seeds))),
    })
}

/// Тесты: крючок на клон слота, выданный заданию (`slot_for`), — по образу,
/// чтобы параллельные тесты с другими образами его не задели. Так тест
/// ставит запись (или отмену) ровно посреди чтения, без гонки по часам.
#[cfg(test)]
pub(super) mod read_hook {
    use std::sync::{Mutex, PoisonError};

    use super::Opened;

    type Hook = Box<dyn FnMut(&Opened) + Send>;
    static HOOKS: Mutex<Vec<(u64, Hook)>> = Mutex::new(Vec::new());

    pub(in crate::worker) fn set(image_id: u64, hook: impl FnMut(&Opened) + Send + 'static) {
        let mut hooks = HOOKS.lock().unwrap_or_else(PoisonError::into_inner);
        hooks.retain(|(id, _)| *id != image_id);
        hooks.push((image_id, Box::new(hook)));
    }

    pub(in crate::worker) fn clear(image_id: u64) {
        HOOKS.lock().unwrap_or_else(PoisonError::into_inner).retain(|(id, _)| *id != image_id);
    }

    /// Крючок зовётся вне замка списка: он может ждать другого потока,
    /// которому нужен свой крючок.
    pub(super) fn run(image_id: u64, slot: &Opened) {
        let taken = {
            let mut hooks = HOOKS.lock().unwrap_or_else(PoisonError::into_inner);
            let at = hooks.iter().position(|(id, _)| *id == image_id);
            at.map(|i| hooks.swap_remove(i))
        };
        if let Some((id, mut hook)) = taken {
            hook(slot);
            let mut hooks = HOOKS.lock().unwrap_or_else(PoisonError::into_inner);
            if !hooks.iter().any(|(other, _)| *other == id) {
                hooks.push((id, hook));
            }
        }
    }
}
