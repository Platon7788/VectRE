//! Открытые образы пула и обслуживание слоя L2 их баз (BD-11, модель
//! памяти `docs/architecture/2026-09-25-memory-model.md`).
//!
//! Клик по функции и заголовки функций в чанке листинга считают конвейер
//! декомпиляции (`high`, `signature`, `frame`, …), и его мемо — слой L2 —
//! без вытеснения жили бы весь сеанс: 200 кликов по combase держали 1,75 ГБ.
//! База слота открыта с рабочим набором
//! ([`vect_db::Database::set_decomp_working_set`]), а вытесняет её
//! [`Slots::upkeep`] — после каждого задания пула, если задание считало
//! конвейер ([`Opened::l2`] назрел) и базу больше никто не держит.
//!
//! **Почему не под замком карты.** Вытеснение освобождает память
//! замыкания клика — 0,8–1,9 с на самом тяжёлом клике combase. Под замком
//! карты это остановило бы задания всех вкладок; поэтому слот на время
//! обслуживания *вынимается* из карты («в отлучке»), вытесняется без замка
//! и возвращается. Задание этой вкладки, пришедшее за слотом в это время,
//! ждёт его возврата ([`Slots::get`]) — считать на базе посреди вытеснения
//! оно не могло бы в любом случае; остальные вкладки не ждут.
//!
//! **Почему вытеснение не ждёт и не отменяет.** Исключительный доступ salsa
//! ждёт, пока все клоны базы отпустят её, и отменяет их запросы.
//! [`vect_db::Database::try_evict_l2`] вытесняет, только когда клонов нет, а
//! клоны берутся только через [`Slots::get`] под замком карты: пока замок
//! взят и ручка одна, новых не появится.
//!
//! **Фоновые задания уступают.** В насыщенном пуле (автоанализ) хоть одно
//! задание держит клон почти всегда, и вытеснение не наступило бы, пока
//! автоанализ не кончится. Поэтому light-снимок, пока у слота назрело
//! вытеснение, сначала ждёт его ([`Slots::yield_to_upkeep`]) — не дольше
//! [`YIELD_BOUND`]: долгое интерактивное задание (декомпиляция огромной
//! функции) держит клон секунды, и пул тогда не стоит.

use std::collections::BTreeMap;
use std::sync::PoisonError;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

// Замок карты и его условие — профилируемые (`prof_core::sync`): ожидание
// слота в отлучке и конкуренция заданий за карту видны в виде Locks панели
// (F11). Без записи — `std` плюс одна загрузка флага.
use prof_core::sync::{Condvar, Mutex, MutexGuard};

use super::{JobInbox, Opened};

/// Сколько фоновое задание ждёт вытеснения L2 своего слота, прежде чем
/// взять клон всё равно: легкие задания в полёте отпускают базу за
/// миллисекунды, и ожидание дольше значит, что базу держит долгое
/// интерактивное задание.
pub(super) const YIELD_BOUND: Duration = Duration::from_millis(200);

/// Шаг ожидания: вытеснение будит ждущих само, а шаг ловит момент, когда
/// последний клон отпустило задание, чей поток до обслуживания ещё не дошёл.
const YIELD_STEP: Duration = Duration::from_millis(10);

/// Состояние L2 слота; общее у всех клонов слота.
#[derive(Default)]
pub(super) struct L2Upkeep {
    /// Задание на этом слоте считало конвейер декомпиляции, а вытеснения с
    /// тех пор не было.
    due: AtomicBool,
}

impl L2Upkeep {
    /// Задание посчитало конвейер: после него вытеснить L2.
    pub(super) fn mark_due(&self) {
        self.due.store(true, Ordering::Release);
    }

    fn is_due(&self) -> bool {
        self.due.load(Ordering::Acquire)
    }
}

/// Слот на обслуживании: вынут из карты, пока вытесняется.
struct Away {
    epoch: u64,
    /// Вкладку закрыли (или открыли заново младшей эпохой), пока слот был в
    /// отлучке: он не возвращается.
    dropped: bool,
}

#[derive(Default)]
struct SlotMap {
    open: BTreeMap<u64, Opened>,
    away: BTreeMap<u64, Away>,
}

/// Открытые образы пула: слот на `image_id`.
pub(super) struct Slots {
    map: Mutex<SlotMap>,
    /// Слот вернулся с обслуживания — будит [`Slots::get`] и
    /// [`Slots::yield_to_upkeep`].
    returned: Condvar,
}

impl Default for Slots {
    fn default() -> Self {
        Self { map: Mutex::named("worker.slots", SlotMap::default()), returned: Condvar::new() }
    }
}

impl Slots {
    fn lock(&self) -> MutexGuard<'_, SlotMap> {
        self.map.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Клон слота (снимок базы для задания). Слот в отлучке — ждать его
    /// возврата: столько, сколько идёт вытеснение, — до 0,8–1,9 с на самом
    /// тяжёлом клике combase (см. модульный комментарий), обычно меньше; без
    /// базы задание всё равно не посчитать.
    pub(super) fn get(&self, image_id: u64) -> Option<Opened> {
        let mut map = self.lock();
        loop {
            if let Some(slot) = map.open.get(&image_id) {
                return Some(slot.clone());
            }
            if !map.away.contains_key(&image_id) {
                return None;
            }
            map = self.returned.wait(map).unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// Держит ли пул образ (в карте или в отлучке).
    #[cfg(test)]
    pub(super) fn contains(&self, image_id: u64) -> bool {
        let map = self.lock();
        map.open.contains_key(&image_id) || map.away.get(&image_id).is_some_and(|a| !a.dropped)
    }

    /// Положить слот в карту. Отказ (`false`), если его эпоха уже закрыта
    /// (`CloseImage` пришёл, пока шло открытие) или пул держит слот более
    /// поздней эпохи. Проверка и вставка — под одним замком карты, поэтому
    /// `CloseImage`, выставивший флаг до вставки, её не пропустит. Слот той
    /// же вкладки в отлучке младшей эпохи больше не вернётся.
    pub(super) fn insert(&self, jobs: &JobInbox, image_id: u64, slot: Opened) -> bool {
        let mut map = self.lock();
        if slot.epoch != 0 && jobs.is_cancelled(slot.epoch) {
            return false;
        }
        if map.open.get(&image_id).is_some_and(|cur| cur.epoch > slot.epoch)
            || map.away.get(&image_id).is_some_and(|a| !a.dropped && a.epoch > slot.epoch)
        {
            return false;
        }
        if let Some(away) = map.away.get_mut(&image_id) {
            away.dropped = true;
        }
        let old = map.open.insert(image_id, slot);
        drop(map);
        drop(old);
        true
    }

    /// Снять слот вкладки эпохи `epoch`: `exact` — ровно этой (отменённое
    /// открытие убирает за собой), иначе этой или более ранней
    /// (`CloseImage`; эпоха `0` — любой). База уходит вне замка.
    pub(super) fn remove(&self, image_id: u64, epoch: u64, exact: bool) {
        let matches = |slot_epoch: u64| {
            if exact { slot_epoch == epoch } else { epoch == 0 || slot_epoch <= epoch }
        };
        let mut map = self.lock();
        let slot = if map.open.get(&image_id).is_some_and(|s| matches(s.epoch)) {
            map.open.remove(&image_id)
        } else {
            None
        };
        if let Some(away) = map.away.get_mut(&image_id)
            && matches(away.epoch)
        {
            away.dropped = true;
        }
        drop(map);
        drop(slot);
    }

    /// Обслужить L2 всех слотов, у которых оно назрело и чью базу сейчас
    /// никто не держит: вынуть из карты, вытеснить без замка, вернуть.
    /// Зовётся после каждого задания пула.
    pub(super) fn upkeep(&self) {
        for (id, mut slot) in self.take_due() {
            // Клонов нет: взяты они могли быть только из карты, а слот вынут
            // под тем же замком, где ручка была одна.
            if slot.db.try_evict_l2() {
                slot.l2.due.store(false, Ordering::Release);
            }
            self.give_back(id, slot);
        }
    }

    /// Вынуть в отлучку слоты с назревшим L2, чью базу никто не держит.
    fn take_due(&self) -> Vec<(u64, Opened)> {
        let mut map = self.lock();
        let ready: Vec<u64> = map
            .open
            .iter()
            .filter(|(_, s)| s.l2.is_due() && s.db.handles() == 1)
            .map(|(&id, _)| id)
            .collect();
        let mut taken = Vec::with_capacity(ready.len());
        for id in ready {
            if let Some(slot) = map.open.remove(&id) {
                map.away.insert(id, Away { epoch: slot.epoch, dropped: false });
                taken.push((id, slot));
            }
        }
        taken
    }

    /// Вернуть слот из отлучки — если за это время вкладку не закрыли и не
    /// открыли заново; иначе база уходит (вне замка). Будит ждущих.
    fn give_back(&self, id: u64, slot: Opened) {
        let mut map = self.lock();
        let back = map.away.remove(&id).is_some_and(|a| !a.dropped);
        let gone = if back && !map.open.contains_key(&id) {
            map.open.insert(id, slot);
            None
        } else {
            Some(slot)
        };
        drop(map);
        self.returned.notify_all();
        drop(gone);
    }

    /// Фоновое задание уступает вытеснению L2 своего слота (см. модульный
    /// комментарий): пока оно назрело, дискавери кончилась, а база занята
    /// заданиями в полёте, — ждать не дольше [`YIELD_BOUND`], обслуживая
    /// слот самому, как только клонов не станет.
    pub(super) fn yield_to_upkeep(&self, image_id: u64) {
        let deadline = Instant::now() + YIELD_BOUND;
        loop {
            {
                let map = self.lock();
                let Some(slot) = map.open.get(&image_id) else { return };
                if !slot.l2.is_due() || !slot.functions_final.load(Ordering::Relaxed) {
                    return;
                }
                if slot.db.handles() != 1 {
                    let now = Instant::now();
                    if now >= deadline {
                        return;
                    }
                    let step = (deadline - now).min(YIELD_STEP);
                    drop(self.returned.wait_timeout(map, step));
                    continue;
                }
            }
            self.upkeep();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroUsize;
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::sync::mpsc;

    use vect_db::queries::{Function, functions};

    use super::*;
    use crate::worker::open_slot;

    /// Слот корпуса с рабочим набором в одну функцию и телеметрией — чтобы
    /// вытеснение было видно по пересчёту `high`. Нет корпуса — `None`.
    fn corpus_slot() -> Option<Opened> {
        let path =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build/calls-x64-Od.exe");
        if !path.is_file() {
            vect_image::test_input::missing(format_args!("{}: not present", path.display()));
            return None;
        }
        let mut slot = open_slot(&path, None, Arc::from(Vec::<u64>::new())).expect("corpus");
        slot.db.set_decomp_working_set(NonZeroUsize::MIN);
        slot.db.set_telemetry(true);
        slot.functions_final.store(true, Ordering::Relaxed);
        Some(slot)
    }

    fn inbox() -> Arc<JobInbox> {
        JobInbox::new(mpsc::channel().0)
    }

    /// «Клик» по двум функциям на клоне; `high` первой — вытеснится ли.
    fn click_two(slots: &Slots) -> u64 {
        let snap = slots.get(1).expect("slot");
        let found = functions(&snap.db, snap.img).clone();
        assert!(found.len() >= 2);
        for &a in &found[..2] {
            let _ = vect_db::high(&snap.db, snap.img, Function::new(&snap.db, a));
        }
        snap.l2.mark_due();
        let _ = snap.db.take_executed();
        found[0]
    }

    fn high_reexecuted(slots: &Slots, entry: u64) -> bool {
        let snap = slots.get(1).expect("slot");
        let _ = vect_db::high(&snap.db, snap.img, Function::new(&snap.db, entry));
        snap.db.take_executed().iter().any(|q| q.starts_with("high("))
    }

    #[test]
    fn upkeep_evicts_only_when_no_job_holds_the_database() {
        let Some(slot) = corpus_slot() else { return };
        let slots = Slots::default();
        assert!(slots.insert(&inbox(), 1, slot));
        let first = click_two(&slots);

        // Задание в полёте держит клон: вытеснение ждёт, не отменяет его.
        let busy = slots.get(1).expect("slot");
        slots.upkeep();
        assert!(busy.l2.is_due(), "evicted under a live clone");
        drop(busy);

        slots.upkeep();
        assert!(!slots.get(1).expect("slot").l2.is_due());
        assert!(high_reexecuted(&slots, first), "L2 beyond the working set was not evicted");
        assert!(slots.contains(1), "the slot came back after upkeep");
    }

    #[test]
    fn a_job_waits_for_a_slot_away_on_upkeep() {
        let Some(slot) = corpus_slot() else { return };
        let slots = Arc::new(Slots::default());
        assert!(slots.insert(&inbox(), 1, slot));
        slots.get(1).expect("slot").l2.mark_due();
        let mut away = slots.take_due();
        assert_eq!(away.len(), 1);
        assert!(slots.contains(1), "a slot on upkeep is still open");

        let waiter = {
            let slots = Arc::clone(&slots);
            std::thread::spawn(move || slots.get(1).is_some())
        };
        std::thread::sleep(Duration::from_millis(50));
        assert!(!waiter.is_finished(), "a job must wait for the slot, not see it closed");
        let (id, slot) = away.pop().expect("slot");
        slots.give_back(id, slot);
        assert!(waiter.join().expect("waiter"), "the job got the slot once it came back");
    }

    #[test]
    fn a_slot_closed_while_away_does_not_come_back() {
        let Some(slot) = corpus_slot() else { return };
        let slots = Slots::default();
        assert!(slots.insert(&inbox(), 1, slot));
        slots.get(1).expect("slot").l2.mark_due();
        let (id, slot) = slots.take_due().pop().expect("slot");

        slots.remove(1, 0, false);
        assert!(!slots.contains(1));
        slots.give_back(id, slot);
        assert!(!slots.contains(1), "CloseImage while on upkeep — the slot must stay closed");
        assert!(slots.get(1).is_none());
    }

    #[test]
    fn background_jobs_yield_to_upkeep_but_not_forever() {
        let Some(slot) = corpus_slot() else { return };
        let slots = Slots::default();
        assert!(slots.insert(&inbox(), 1, slot));
        let first = click_two(&slots);

        // Долгое интерактивное задание держит клон: фон ждёт не дольше
        // `YIELD_BOUND` и идёт дальше без вытеснения.
        // Нижняя граница — по часам `yield_to_upkeep` и потому точна; «не
        // навсегда» — просто возврат: верхней границы времени нет (RV-A,
        // прежние `< 2 с` зависели от нагрузки машины). Против зависания —
        // поток и предел ожидания, заведомо далёкий от `YIELD_BOUND`.
        let busy = slots.get(1).expect("slot");
        let slots = Arc::new(slots);
        let (done, returned) = mpsc::channel();
        let t = Instant::now();
        {
            let slots = Arc::clone(&slots);
            std::thread::spawn(move || {
                slots.yield_to_upkeep(1);
                let _ = done.send(t.elapsed());
            });
        }
        let took = returned
            .recv_timeout(Duration::from_secs(60))
            .expect("a background job waited for the upkeep forever");
        assert!(took >= YIELD_BOUND, "yielded only {took:?}");
        assert!(busy.l2.is_due());
        drop(busy);

        // Клонов нет — фоновое задание обслуживает слот само.
        slots.yield_to_upkeep(1);
        assert!(!slots.get(1).expect("slot").l2.is_due());
        assert!(high_reexecuted(&slots, first));
    }
}
