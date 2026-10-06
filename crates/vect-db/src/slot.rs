//! Слоты открытых образов интерактивного хоста: клоны базы для заданий,
//! барьер записи, барьер вытеснения и обслуживание слоя L2 (BD-11, MG-1,
//! MEM-2). Общий код GUI-пула (`vect-ui::worker::slots`) и отдельного
//! сервера `vectre-mcp` (`workspace::headless`) — дизайн 2026-10-05 §3.2
//! п. 1, 5.
//!
//! **Слот** — то, что хост держит на образ ([`SlotDb`]): база с рабочим
//! набором L2 ([`crate::Database::set_decomp_working_set`]) и что угодно
//! ещё; задание берёт клон слота ([`Slots::get`]) и считает на клоне базы.
//!
//! **Обслуживание L2.** salsa вытесняет только под исключительным доступом
//! к базе, а исключительный доступ ждёт, пока все клоны отпустят её, и
//! отменяет их запросы. Поэтому вытесняет [`Slots::upkeep`] — после
//! задания, когда клонов нет: слот *вынимается* из карты («в отлучке»),
//! вытесняется без замка карты и возвращается. Задание этого образа,
//! пришедшее за слотом в это время, ждёт возврата; остальные образы не
//! ждут. Значения L2 освобождает поток-утилизатор ([`crate::reclaim`]),
//! поэтому отлучка — миллисекунды, а не секунды.
//!
//! **Барьер вытеснения (MEM-2, INV-2 п. 1).** Под непрерывной нагрузкой
//! (8 агентов MCP параллельно) хоть один клон жив всегда, «клонов нет» не
//! наступает, и L2 рос без предела (127 МБ → 3 ГБ, затем одно вытеснение
//! на 13,6 с). Теперь, когда исполнений L2 с прошлого вытеснения больше
//! [`EVICT_FACTOR`] × рабочий набор или давление памяти — `Shrink` и выше,
//! [`Slots::get`] этого образа поднимает барьер: новых клонов не выдаёт,
//! клоны в полёте сливаются (не дольше [`EVICT_DRAIN`]), ждущий вытесняет
//! сам и выдаёт клон. Долгое задание, не слившееся за [`EVICT_DRAIN`], не
//! отменяется: барьер снимается, клон выдаётся, повтор барьера — не раньше
//! [`EVICT_COOLDOWN`].
//!
//! **Барьер записи (MG-1).** Вход базы меняет [`Slots::write`]: слот
//! помечается «ждёт записи» — новые [`Slots::get`] ждут, клоны сливаются не
//! дольше [`WRITE_DRAIN`] (не слившиеся salsa отменяет — хост повторяет
//! чтение), слот вынимается, вход пишется, слот возвращается.
//!
//! **Модель бюджета (дизайн §3.1).** Ступень сторожа памяти
//! ([`vect_perf::governor`]) `Shrink` и выше сужает рабочий набор до
//! [`SHRUNK_WORKING_SET`] и поднимает барьер при любом исполнении L2;
//! [`Slots::shed_on_pressure`] регистрирует слоты у сторожа: на переходе в
//! `Shrink` они вытесняются сразу, не дожидаясь задания.
//!
//! **Паника вытеснения (RV-C 6).** Слот в отлучке держит страж: что бы ни
//! случилось, он возвращается; вытеснение слота после паники выключено
//! ([`L2Upkeep`]) — повтор паниковал бы после каждого задания.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroUsize;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, PoisonError, Weak};
use std::time::{Duration, Instant};

// Замок карты — профилируемый (`prof_core::sync`): ожидание слота в
// отлучке и конкуренция заданий видны в виде «Замки» профайлера.
use prof_core::sync::{Condvar, Mutex, MutexGuard};
use vect_perf::governor::{Pressure, Shedder};

use crate::{Database, INTERACTIVE_WORKING_SET};

/// Сколько фоновое задание ждёт назревшего вытеснения своего слота
/// ([`Slots::yield_to_upkeep`]), прежде чем взять клон всё равно.
pub const YIELD_BOUND: Duration = Duration::from_millis(200);

/// Шаг ожидания: вытеснение будит ждущих само, а шаг ловит момент, когда
/// последний клон отпустило задание, не дошедшее до обслуживания.
const YIELD_STEP: Duration = Duration::from_millis(10);

/// Сколько барьер записи ждёт, пока клоны уйдут сами; дольше держит только
/// долгое задание, и его запрос отменяет сама запись.
pub const WRITE_DRAIN: Duration = Duration::from_millis(200);

/// Сколько барьер вытеснения ждёт слива клонов — как [`WRITE_DRAIN`]: вместе
/// с вытеснением (миллисекунды, `reclaim`) пауза `get` меньше 250 мс (дизайн
/// §3.2 п. 1: ни одной паузы > 250 мс; при 250 замер дал 264,5 мс).
pub const EVICT_DRAIN: Duration = Duration::from_millis(200);

/// Барьер вытеснения не слился (долгое задание держит клон) — следующий не
/// раньше этого: иначе каждое `get` ждало бы по [`EVICT_DRAIN`].
pub const EVICT_COOLDOWN: Duration = Duration::from_secs(1);

/// Барьер вытеснения поднимается, когда исполнений L2 с прошлого
/// вытеснения больше `EVICT_FACTOR × рабочий набор` (дизайн §3.2 п. 1).
pub const EVICT_FACTOR: usize = 4;

/// Рабочий набор под давлением памяти `Shrink` и выше (дизайн §3.1).
pub const SHRUNK_WORKING_SET: NonZeroUsize = NonZeroUsize::new(16).unwrap();

/// Состояние обслуживания L2 слота; общее у всех клонов слота.
#[derive(Debug, Default)]
pub struct L2Upkeep {
    /// Вытеснение однажды паниковало — больше не пробовать.
    broken: AtomicBool,
    /// Рабочий набор, стоящий в базе (`0` — каким база открыта: тем, что
    /// задан картой).
    applied: AtomicUsize,
}

impl L2Upkeep {
    #[must_use]
    pub fn is_broken(&self) -> bool {
        self.broken.load(Ordering::Acquire)
    }
}

/// Что хост держит на образ: клонируемый слот с базой.
pub trait SlotDb: Clone + Send + 'static {
    fn database(&self) -> &Database;
    fn database_mut(&mut self) -> &mut Database;
    /// Эпоха слота (вкладка GUI); `0` — без эпох.
    fn epoch(&self) -> u64 {
        0
    }
    /// Общее у клонов состояние обслуживания L2.
    fn l2(&self) -> &L2Upkeep;
    /// Уступает ли фон вытеснению (GUI: только после discovery).
    fn yields_to_upkeep(&self) -> bool {
        true
    }
}

/// Назрело ли вытеснение L2 слота: с прошлого исполнялись запросы L2, и
/// вытеснение не выключено паникой.
pub fn is_due<S: SlotDb>(slot: &S) -> bool {
    slot.database().l2_pending() > 0 && !slot.l2().is_broken()
}

/// Слот в отлучке: вернётся в карту при `drop`, что бы ни случилось.
pub struct AwayGuard<'a, S: SlotDb> {
    slots: &'a Slots<S>,
    id: u64,
    slot: Option<S>,
    write: bool,
    /// Когда слот вынут — счёт самой долгой отлучки.
    since: Instant,
}

impl<S: SlotDb> AwayGuard<'_, S> {
    pub fn slot(&mut self) -> &mut S {
        self.slot.as_mut().expect("the slot is here until drop")
    }
}

impl<S: SlotDb> Drop for AwayGuard<'_, S> {
    fn drop(&mut self) {
        if let Some(slot) = self.slot.take() {
            let us = u64::try_from(self.since.elapsed().as_micros()).unwrap_or(u64::MAX);
            let mut st = self.slots.stats.lock().unwrap_or_else(PoisonError::into_inner);
            let longest =
                if self.write { &mut st.longest_write_us } else { &mut st.longest_away_us };
            *longest = (*longest).max(us);
            drop(st);
            self.slots.give_back(self.id, slot, self.write);
        }
    }
}

struct Away {
    epoch: u64,
    /// Слот закрыли (или открыли заново младшей эпохой), пока он был в
    /// отлучке: не возвращается.
    dropped: bool,
}

struct SlotMap<S> {
    open: BTreeMap<u64, S>,
    away: BTreeMap<u64, Away>,
    /// Образы с записью в пути — [`Slots::get`] их ждёт.
    writing: BTreeSet<u64>,
    /// Счётчик записей образа, начатых барьером: +1 в начале каждой.
    write_gens: BTreeMap<u64, u64>,
    /// Барьер вытеснения поднят: до какого момента ждать слива.
    evicting: BTreeMap<u64, Instant>,
    /// Барьер не слился — до какого момента не поднимать снова.
    cooldown: BTreeMap<u64, Instant>,
}

impl<S> Default for SlotMap<S> {
    fn default() -> Self {
        Self {
            open: BTreeMap::new(),
            away: BTreeMap::new(),
            writing: BTreeSet::new(),
            write_gens: BTreeMap::new(),
            evicting: BTreeMap::new(),
            cooldown: BTreeMap::new(),
        }
    }
}

/// Счёт барьеров вытеснения (замеры и тесты).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct BarrierStats {
    /// Барьеров, слившихся и вытеснивших.
    pub evicted: u64,
    /// Барьеров, не слившихся за [`EVICT_DRAIN`].
    pub undrained: u64,
    /// Самое долгое ожидание `get` за барьером, мкс.
    pub longest_wait_us: u64,
    /// Самая долгая отлучка слота на вытеснении (столько ждёт `get` этого
    /// образа), мкс.
    pub longest_away_us: u64,
    /// Самая долгая отлучка слота на записи (барьер записи), мкс.
    pub longest_write_us: u64,
}

/// Открытые образы хоста: слот на id.
pub struct Slots<S: SlotDb> {
    map: Mutex<SlotMap<S>>,
    /// Слот вернулся с обслуживания — будит ждущих.
    returned: Condvar,
    /// Рабочий набор при нормальном давлении.
    working_set: NonZeroUsize,
    stats: std::sync::Mutex<BarrierStats>,
    /// Куда хост пишет панику вытеснения (журнал).
    report: Box<dyn Fn(&str) + Send + Sync>,
}

impl<S: SlotDb> Default for Slots<S> {
    fn default() -> Self {
        Self::new("slots", INTERACTIVE_WORKING_SET)
    }
}

/// Давление памяти процесса по сторожу (нет сторожа — норма).
fn pressure() -> Pressure {
    vect_perf::governor::current_pressure()
}

impl<S: SlotDb> Slots<S> {
    /// Карта с именем замка `name` (вид «Замки» профайлера) и рабочим
    /// набором `working_set` при нормальном давлении.
    #[must_use]
    pub fn new(name: &'static str, working_set: NonZeroUsize) -> Self {
        Self {
            map: Mutex::named(name, SlotMap::default()),
            returned: Condvar::new(),
            working_set,
            stats: std::sync::Mutex::default(),
            report: Box::new(|_| {}),
        }
    }

    /// Паника вытеснения — в `report` хоста (журнал), один раз на слот.
    #[must_use]
    pub fn with_panic_report(mut self, report: impl Fn(&str) + Send + Sync + 'static) -> Self {
        self.report = Box::new(report);
        self
    }

    fn lock(&self) -> MutexGuard<'_, SlotMap<S>> {
        self.map.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Рабочий набор сейчас: под давлением `Shrink` и выше — сужен.
    #[must_use]
    pub fn target_working_set(&self) -> NonZeroUsize {
        if pressure() >= Pressure::Shrink {
            SHRUNK_WORKING_SET.min(self.working_set)
        } else {
            self.working_set
        }
    }

    /// Пора ли поднять барьер вытеснения у слота.
    fn pressing(&self, slot: &S) -> bool {
        if !is_due(slot) {
            return false;
        }
        pressure() >= Pressure::Shrink
            || slot.database().l2_pending() > EVICT_FACTOR * self.target_working_set().get()
    }

    /// Счёт барьеров вытеснения.
    #[must_use]
    pub fn barrier_stats(&self) -> BarrierStats {
        *self.stats.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn note_wait(&self, started: Instant, outcome: Option<bool>) {
        let mut s = self.stats.lock().unwrap_or_else(PoisonError::into_inner);
        let us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
        s.longest_wait_us = s.longest_wait_us.max(us);
        match outcome {
            Some(true) => s.evicted += 1,
            Some(false) => s.undrained += 1,
            None => {}
        }
    }

    /// Клон слота для задания. Ждёт слот в отлучке, записи этого образа и
    /// барьер вытеснения (модульный комментарий); `None` — слота нет.
    pub fn get(&self, id: u64) -> Option<S> {
        let mut map = self.lock();
        let mut waited: Option<Instant> = None;
        loop {
            if map.writing.contains(&id) {
                map = self.returned.wait(map).unwrap_or_else(PoisonError::into_inner);
                continue;
            }
            let Some(slot) = map.open.get(&id) else {
                if !map.away.contains_key(&id) {
                    return None;
                }
                map = self.returned.wait(map).unwrap_or_else(PoisonError::into_inner);
                continue;
            };
            if let Some(&deadline) = map.evicting.get(&id) {
                let started = *waited.get_or_insert_with(Instant::now);
                if slot.database().handles() == 1 {
                    // Клонов нет: вытеснить самому (слот — в отлучку).
                    let slot = map.open.remove(&id).expect("checked under the same lock");
                    map.away.insert(id, Away { epoch: slot.epoch(), dropped: false });
                    drop(map);
                    let mut away = AwayGuard {
                        slots: self,
                        id,
                        slot: Some(slot),
                        write: false,
                        since: Instant::now(),
                    };
                    self.evict(away.slot());
                    drop(away);
                    self.note_wait(started, Some(true));
                    waited = None;
                    map = self.lock();
                    continue;
                }
                let now = Instant::now();
                if now >= deadline {
                    // Долгое задание держит клон — не отменять его.
                    map.evicting.remove(&id);
                    map.cooldown.insert(id, now + EVICT_COOLDOWN);
                    self.note_wait(started, Some(false));
                    return map.open.get(&id).cloned();
                }
                let step = (deadline - now).min(YIELD_STEP);
                map =
                    self.returned.wait_timeout(map, step).unwrap_or_else(PoisonError::into_inner).0;
                continue;
            }
            let cooling = map.cooldown.get(&id).is_some_and(|&t| Instant::now() < t);
            if !cooling && self.pressing(slot) {
                map.evicting.insert(id, Instant::now() + EVICT_DRAIN);
                continue;
            }
            if let Some(started) = waited {
                self.note_wait(started, None);
            }
            return Some(slot.clone());
        }
    }

    /// Слот без клона базы: `f` над ним под замком карты.
    pub fn peek<R>(&self, id: u64, f: impl FnOnce(&S) -> R) -> Option<R> {
        self.lock().open.get(&id).map(f)
    }

    /// Держит ли карта образ (открыт или в отлучке).
    #[must_use]
    pub fn contains(&self, id: u64) -> bool {
        let map = self.lock();
        map.open.contains_key(&id) || map.away.get(&id).is_some_and(|a| !a.dropped)
    }

    /// Id открытых образов (без отлучки).
    #[must_use]
    pub fn ids(&self) -> Vec<u64> {
        self.lock().open.keys().copied().collect()
    }

    /// Положить слот. Отказ (`false`), если его эпоха закрыта
    /// (`cancelled(epoch)`, проверка под замком карты) или карта держит слот
    /// более поздней эпохи. Слот той же вкладки в отлучке младшей эпохи
    /// больше не вернётся.
    pub fn insert(&self, id: u64, slot: S, cancelled: impl FnOnce(u64) -> bool) -> bool {
        let mut map = self.lock();
        let epoch = slot.epoch();
        if epoch != 0 && cancelled(epoch) {
            return false;
        }
        if map.open.get(&id).is_some_and(|cur| cur.epoch() > epoch)
            || map.away.get(&id).is_some_and(|a| !a.dropped && a.epoch > epoch)
        {
            return false;
        }
        if let Some(away) = map.away.get_mut(&id) {
            away.dropped = true;
        }
        let old = map.open.insert(id, slot);
        drop(map);
        self.returned.notify_all();
        drop(old);
        true
    }

    /// Снять слот эпохи `epoch`: `exact` — ровно этой, иначе этой или более
    /// ранней (`0` — любой). База уходит вне замка.
    pub fn remove(&self, id: u64, epoch: u64, exact: bool) {
        let matches = |slot_epoch: u64| {
            if exact { slot_epoch == epoch } else { epoch == 0 || slot_epoch <= epoch }
        };
        let mut map = self.lock();
        let slot = if map.open.get(&id).is_some_and(|s| matches(s.epoch())) {
            map.open.remove(&id)
        } else {
            None
        };
        if let Some(away) = map.away.get_mut(&id)
            && matches(away.epoch)
        {
            away.dropped = true;
        }
        map.evicting.remove(&id);
        map.cooldown.remove(&id);
        drop(map);
        self.returned.notify_all();
        drop(slot);
    }

    /// Вытеснить L2 слота в отлучке: сначала рабочий набор по давлению, затем
    /// вытеснение; паника выключает вытеснение слота (RV-C 6).
    fn evict(&self, slot: &mut S) {
        self.evict_with(slot, |db| db.try_evict_l2());
    }

    fn evict_with(&self, slot: &mut S, evict: impl Fn(&mut Database) -> bool) {
        let target = self.target_working_set();
        let applied = slot.l2().applied.load(Ordering::Relaxed);
        let current = if applied == 0 { self.working_set.get() } else { applied };
        let outcome = catch_unwind(AssertUnwindSafe(|| {
            if current != target.get() {
                slot.database_mut().set_decomp_working_set(target);
            }
            evict(slot.database_mut())
        }));
        match outcome {
            Ok(_) => slot.l2().applied.store(target.get(), Ordering::Relaxed),
            Err(payload) => {
                slot.l2().broken.store(true, Ordering::Release);
                let why = payload
                    .downcast_ref::<&str>()
                    .map(|s| (*s).to_owned())
                    .or_else(|| payload.downcast_ref::<String>().cloned())
                    .unwrap_or_default();
                (self.report)(&why);
            }
        }
    }

    /// Обслужить L2 всех слотов, у которых оно назрело и чью базу никто не
    /// держит: вынуть, вытеснить без замка, вернуть. Зовётся после задания.
    pub fn upkeep(&self) {
        self.upkeep_with(|db| db.try_evict_l2());
    }

    /// [`Self::upkeep`] с вытеснением `evict` — тесты подставляют панику.
    #[doc(hidden)]
    pub fn upkeep_with(&self, evict: impl Fn(&mut Database) -> bool) {
        for mut away in self.take_due() {
            self.evict_with(away.slot(), &evict);
        }
    }

    /// Вынуть в отлучку слоты с назревшим L2 (или с рабочим набором не по
    /// давлению), чью базу никто не держит.
    #[doc(hidden)]
    pub fn take_due(&self) -> Vec<AwayGuard<'_, S>> {
        let target = self.target_working_set().get();
        let mut map = self.lock();
        let ready: Vec<u64> = map
            .open
            .iter()
            .filter(|(id, s)| {
                let applied = s.l2().applied.load(Ordering::Relaxed);
                let resize = applied != 0 && applied != target && !s.l2().is_broken();
                (is_due(*s) || resize) && s.database().handles() == 1 && !map.writing.contains(id)
            })
            .map(|(&id, _)| id)
            .collect();
        let mut taken = Vec::with_capacity(ready.len());
        for id in ready {
            if let Some(slot) = map.open.remove(&id) {
                map.away.insert(id, Away { epoch: slot.epoch(), dropped: false });
                taken.push(AwayGuard {
                    slots: self,
                    id,
                    slot: Some(slot),
                    write: false,
                    since: Instant::now(),
                });
            }
        }
        taken
    }

    /// Вернуть слот из отлучки — если его не закрыли и не открыли заново;
    /// иначе база уходит (вне замка). Снимает барьер вытеснения образа
    /// (вытеснение случилось) и, у барьера записи, пометку записи.
    fn give_back(&self, id: u64, slot: S, write: bool) {
        let mut map = self.lock();
        if write {
            map.writing.remove(&id);
        }
        map.evicting.remove(&id);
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

    /// Фоновое задание уступает назревшему вытеснению своего слота: пока
    /// клоны держат базу — ждать не дольше [`YIELD_BOUND`], обслуживая слот
    /// самому, как только клонов не станет.
    pub fn yield_to_upkeep(&self, id: u64) {
        let deadline = Instant::now() + YIELD_BOUND;
        loop {
            {
                let map = self.lock();
                if map.writing.contains(&id) {
                    return;
                }
                let Some(slot) = map.open.get(&id) else { return };
                if !is_due(slot) || !slot.yields_to_upkeep() {
                    return;
                }
                if slot.database().handles() != 1 {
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

    /// Сколько записей барьер начал на образе `id`: задание запоминает число
    /// до того, как взять слот; другое число после отмены — отменила запись.
    #[must_use]
    pub fn write_generation(&self, id: u64) -> u64 {
        self.lock().write_gens.get(&id).copied().unwrap_or(0)
    }

    /// Барьер записи: исключительный доступ к базе слота `id` эпохи `epoch`
    /// (`0` — любой) для `f`. `None` — слота нет; `f` тогда не звана.
    ///
    /// Блокирует поток, пока остальные клоны не отпустят базу: звать **не
    /// держа клона этого образа** и не с UI-потока.
    pub fn write<T>(&self, id: u64, epoch: u64, f: impl FnOnce(&mut S) -> T) -> Option<T> {
        let matches = |slot: &S| epoch == 0 || slot.epoch() == 0 || slot.epoch() == epoch;
        let mut map = self.lock();
        while map.writing.contains(&id)
            || (!map.open.contains_key(&id) && map.away.get(&id).is_some_and(|a| !a.dropped))
        {
            map = self.returned.wait(map).unwrap_or_else(PoisonError::into_inner);
        }
        if !map.open.get(&id).is_some_and(matches) {
            return None;
        }
        map.writing.insert(id);
        *map.write_gens.entry(id).or_default() += 1;
        let deadline = Instant::now() + WRITE_DRAIN;
        loop {
            let Some(slot) = map.open.get(&id).filter(|s| matches(s)) else {
                map.writing.remove(&id);
                drop(map);
                self.returned.notify_all();
                return None;
            };
            let now = Instant::now();
            if slot.database().handles() == 1 || now >= deadline {
                break;
            }
            let step = (deadline - now).min(YIELD_STEP);
            map = self.returned.wait_timeout(map, step).unwrap_or_else(PoisonError::into_inner).0;
        }
        let slot = map.open.remove(&id).expect("checked under the same lock");
        map.away.insert(id, Away { epoch: slot.epoch(), dropped: false });
        drop(map);
        let mut away =
            AwayGuard { slots: self, id, slot: Some(slot), write: true, since: Instant::now() };
        let _prof = prof_core::profile_scope!("slot::write_barrier", category = "db");
        Some(f(away.slot()))
    }
}

/// Слоты у сторожа памяти (модель бюджета, дизайн §3.1): на переходе в
/// `Shrink` и выше — вытеснить сразу до сужённого рабочего набора; на
/// возврате в `Normal` — вернуть набор при следующем обслуживании.
struct SlotsShedder<S: SlotDb>(Weak<Slots<S>>);

impl<S: SlotDb> Shedder for SlotsShedder<S> {
    fn level(&self, p: Pressure) {
        if let Some(slots) = self.0.upgrade()
            && p >= Pressure::Shrink
        {
            slots.upkeep();
        }
    }
}

impl<S: SlotDb> Slots<S> {
    /// Зарегистрировать слоты у сторожа процесса (если он поставлен) с
    /// приоритетом `prio` (меньше — раньше).
    pub fn shed_on_pressure(self: &Arc<Self>, prio: u8) {
        if let Some(g) = vect_perf::governor::global() {
            g.register(prio, Arc::new(SlotsShedder(Arc::downgrade(self))));
        }
    }
}
