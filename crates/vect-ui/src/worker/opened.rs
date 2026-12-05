//! Слот открытого образа: открытие базы и образа, выдача слота заданию.

use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, OnceLock};

use vect_db::{Database, ImageInput, set_user_seeds};

use super::slots::Slots;
use super::{Opened, seeds};

/// Слот образа для задания эпохи `epoch`: `None`, если слота нет или он
/// открыт другой эпохой (другой вкладкой с тем же id). Эпоха `0` — без
/// проверки.
///
/// Снимок, взятый внутри задания пула, учтён его остановкой
/// ([`vect_db::QueryStop::enter`]): закрытие эпохи и остановка пула
/// отменяют его запросы на входе в salsa.
pub(super) fn slot_for(opened: &Slots, image_id: u64, epoch: u64) -> Option<Opened> {
    let slot = opened.get(image_id)?;
    let slot = (epoch == 0 || slot.epoch == 0 || slot.epoch == epoch).then_some(slot)?;
    vect_db::QueryStop::attach_current(&slot.db);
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

/// Тесты: [`open_slot_with`] без решений об областях кода.
#[cfg(test)]
pub(super) fn open_slot(
    path: &std::path::Path,
    pdb: Option<&std::path::Path>,
    user_seeds: Arc<[u64]>,
) -> Result<Opened, String> {
    open_slot_with(path, pdb, user_seeds, &std::collections::BTreeMap::new(), None)
}

/// Открыть образ базой без discovery — для пути с кэшированным индексом и
/// перед discovery. `user_seeds` — B9b «Make function here» из `.vectre`;
/// закладываем ДО возврата, чтобы будущие `functions_of` (например, из
/// `Job::MakeFunction` на этом же слоте) их включали. `regions` — решения
/// пользователя об областях кода из проекта (MEM-1b, `worker::regions`;
/// ключ — `vect_project::annotation_key` начала области) — во вход базы,
/// пока клонов нет.
pub(super) fn open_slot_with(
    path: &std::path::Path,
    pdb: Option<&std::path::Path>,
    user_seeds: Arc<[u64]>,
    regions: &std::collections::BTreeMap<u64, String>,
    identity: Option<[u8; 32]>,
) -> Result<Opened, String> {
    let shown = path.display().to_string();
    let pdb_bytes = match pdb {
        Some(p) => vect_perf::recorded_path::read_own(p).ok(),
        None => None,
    };
    let (mut db, img) = if pdb.is_some() {
        open_job_db(path, pdb_bytes.as_deref())?
    } else {
        match vect_db::open_path_with_sidecar(path, &vect_db::job_cancel()) {
            Ok(opened) => opened,
            Err(e) if e.is_cancelled() => vect_db::unwind_cancelled(),
            Err(e) => return Err(format!("parsing {}: {e}", path.display())),
        }
    };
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
    if !regions.is_empty() {
        let base = img.parsed(&db).base();
        let policy = super::regions::policy_from_project(regions, base);
        vect_db::set_region_policy(&mut db, img, policy);
    }
    // CAS-1: кэш анализа — после семян и областей (эпоха считается по
    // ним), пока клонов нет.
    super::cache::enable(&mut db, img, path, identity);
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
        name_views: Arc::default(),
        epoch: 0,
        l2: Arc::default(),
        seeds: Arc::new(Mutex::new(seeds::SeedState::opened_with(&user_seeds))),
        sig_ready: Arc::default(),
        facts: Arc::default(),
        data_maps: Arc::default(),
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
