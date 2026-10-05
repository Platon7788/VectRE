//! Открытые образы пула и обслуживание слоя L2 их баз (BD-11, модель
//! памяти `docs/architecture/2026-09-25-memory-model.md`).
//!
//! Клик по функции и заголовки функций в чанке листинга считают конвейер
//! декомпиляции (`high`, `signature`, `frame`, …), и его мемо — слой L2 —
//! без вытеснения жили бы весь сеанс: 200 кликов по combase держали 1,75 ГБ.
//! База слота открыта с рабочим набором
//! ([`vect_db::Database::set_decomp_working_set`]), а вытесняет её
//! [`Slots::upkeep`] — после каждого задания пула, если с прошлого
//! вытеснения исполнялся хоть один запрос L2
//! ([`vect_db::Database::l2_pending`]) и базу больше никто не держит.
//!
//! **Почему по исполнению, а не по виду задания (RV-C 5).** Раньше каждый
//! чанк листинга и полный снимок помечали L2 к вытеснению — даже когда всё
//! уже было в мемо. Вытеснение — исключительное обращение к базе: слот
//! уходит в отлучку, фон уступает ему до [`YIELD_BOUND`], а каждое 256-е
//! открывает у salsa новую ревизию. Счётчик базы видит ровно исполнения
//! L2, какое бы задание их ни вызвало.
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
//!
//! **Паника вытеснения (RV-C 6).** Слот в отлучке держит [`AwayGuard`]:
//! что бы ни случилось между выемкой и возвратом, слот возвращается
//! (иначе [`Slots::get`] ждал бы его вечно, и потоки пула вставали бы один
//! за другим). База после паники вытеснения остаётся — ответы заданий от
//! значений мемо не зависят, — но вытеснение слота выключается
//! ([`L2Upkeep::broken`]): повтор паниковал бы после каждого задания. Слот
//! живёт без рабочего набора, как до BD-11; ошибка — в журнал, один раз.
//!
//! **Барьер записи (MG-1, спек MG §5.5).** Вход базы в сеансе меняют только
//! seed'ы «Сделать функцией» ([`vect_db::set_user_seeds`]); сеттер salsa
//! ждёт, пока все клоны базы отпустят её, и отменяет их запросы. Без
//! барьера каждый seed отменял бы чанки и снимки в полёте («query
//! cancelled»), а новые клоны, взятые во время ожидания, продлевали бы его.
//! [`Slots::write`]: слот помечается «ждёт записи» — новые [`Slots::get`]
//! этого образа ждут (как слот в отлучке), обслуживание его не трогает;
//! клоны в полёте сливаются сами не дольше [`WRITE_DRAIN`]; затем слот
//! вынимается в отлучку (под тем же [`AwayGuard`]), вход пишется, слот
//! возвращается, ждущие будятся. Не слившиеся за [`WRITE_DRAIN`] клоны
//! (долгая декомпиляция) salsa отменяет — лёгкое чтение, отменённое
//! записью, пул повторяет один раз (`worker::dispatch::run_one`, по
//! [`Slots::write_generation`]). UI-поток барьера не ждёт никогда: запись
//! идёт заданием пула (`Job::ApplySeeds`).

use std::collections::{BTreeMap, BTreeSet};
use std::panic::{AssertUnwindSafe, catch_unwind};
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

/// Сколько барьер записи ждёт, пока клоны базы уйдут сами (модульный
/// комментарий): как [`YIELD_BOUND`] — лёгкие задания в полёте отпускают
/// базу за миллисекунды; дольше держит только долгое задание, и его запрос
/// отменяет сама запись.
pub(super) const WRITE_DRAIN: Duration = Duration::from_millis(200);

/// Состояние обслуживания L2 слота; общее у всех клонов слота.
#[derive(Default)]
pub(super) struct L2Upkeep {
    /// Вытеснение этого слота однажды паниковало — больше не пробовать
    /// (модульный комментарий).
    broken: AtomicBool,
}

impl L2Upkeep {
    fn is_broken(&self) -> bool {
        self.broken.load(Ordering::Acquire)
    }
}

/// Назрело ли вытеснение L2 слота: с прошлого исполнялись запросы L2, и
/// вытеснение не выключено паникой.
fn is_due(slot: &Opened) -> bool {
    slot.db.l2_pending() > 0 && !slot.l2.is_broken()
}

/// Слот в отлучке: вернётся в карту при `drop`, что бы ни случилось между
/// выемкой и возвратом, — в том числе паника (RV-C 6).
struct AwayGuard<'a> {
    slots: &'a Slots,
    id: u64,
    slot: Option<Opened>,
    /// Слот вынут барьером записи: возврат снимает и пометку «ждёт записи».
    write: bool,
}

impl AwayGuard<'_> {
    fn slot(&mut self) -> &mut Opened {
        self.slot.as_mut().expect("the slot is here until drop")
    }
}

impl Drop for AwayGuard<'_> {
    fn drop(&mut self) {
        if let Some(slot) = self.slot.take() {
            self.slots.give_back(self.id, slot, self.write);
        }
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
    /// Образы с записью в пути (барьер: слив клонов или сама запись) —
    /// [`Slots::get`] их ждёт, обслуживание L2 не берёт.
    writing: BTreeSet<u64>,
    /// Счётчик записей образа, начатых барьером: +1 в начале каждой.
    /// Задание, отменённое salsa, чей образ за время задания получил
    /// запись, отменено ею — и только оно повторяется
    /// ([`Slots::write_generation`]).
    write_gens: BTreeMap<u64, u64>,
}

/// Открытые образы пула: слот на `image_id`.
pub(super) struct Slots {
    map: Mutex<SlotMap>,
    /// Слот вернулся с обслуживания — будит [`Slots::get`] и
    /// [`Slots::yield_to_upkeep`].
    returned: Condvar,
}

/// Не `#[derive(Default)]`, хотя `prof_core::sync::Condvar` теперь `Default`
/// (egui-prof, 2026-09-26): замок карты — именованный (`worker.slots` в виде
/// «Замки» профайлера, как `worker.jobs` / `worker.cancelled` у очереди), а
/// `Mutex::default()` назвал бы его местом вызова в этом файле (EXT-1).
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
    ///
    /// Слот, ждущий записи ([`Self::write`]), — тоже ждать: новый клон
    /// продлил бы слив барьера, а запрос на нём отменила бы та же запись.
    pub(super) fn get(&self, image_id: u64) -> Option<Opened> {
        let mut map = self.lock();
        loop {
            if map.writing.contains(&image_id) {
                map = self.returned.wait(map).unwrap_or_else(PoisonError::into_inner);
                continue;
            }
            if let Some(slot) = map.open.get(&image_id) {
                return Some(slot.clone());
            }
            if !map.away.contains_key(&image_id) {
                return None;
            }
            map = self.returned.wait(map).unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// Имя файла образа открытого слота (MEM-1b: корень задания для
    /// сторожа памяти) — без клона базы.
    pub(super) fn name_of(&self, image_id: u64) -> Option<String> {
        let map = self.lock();
        let path = &map.open.get(&image_id)?.path;
        Some(vect_perf::image_name(std::path::Path::new(path)))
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
        // Задание, ждавшее слот младшей эпохи в отлучке, берёт новый сразу,
        // а не после возврата старого.
        self.returned.notify_all();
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
        self.upkeep_with(|db| db.try_evict_l2());
    }

    /// [`Self::upkeep`] с вытеснением `evict` — тесты подставляют панику.
    fn upkeep_with(&self, evict: impl Fn(&mut vect_db::Database) -> bool) {
        // Все вынутые слоты — под стражами: паника на одном вернёт и
        // остальные, ещё не обслуженные.
        for mut away in self.take_due() {
            // Клонов нет: взяты они могли быть только из карты, а слот вынут
            // под тем же замком, где ручка была одна.
            let slot = away.slot();
            if let Err(payload) = catch_unwind(AssertUnwindSafe(|| evict(&mut slot.db))) {
                slot.l2.broken.store(true, Ordering::Release);
                tracing::error!(
                    image = %slot.path,
                    "L2 eviction panicked, eviction is off for this image: {}",
                    crate::panic_hook::payload_as_str(&*payload)
                );
            }
        }
    }

    /// Вынуть в отлучку слоты с назревшим L2, чью базу никто не держит.
    fn take_due(&self) -> Vec<AwayGuard<'_>> {
        let mut map = self.lock();
        // Слот, ждущий записи, — барьеру: вынутый на вытеснение, он пропал
        // бы у барьера из карты посреди слива.
        let ready: Vec<u64> = map
            .open
            .iter()
            .filter(|(id, s)| is_due(s) && s.db.handles() == 1 && !map.writing.contains(id))
            .map(|(&id, _)| id)
            .collect();
        let mut taken = Vec::with_capacity(ready.len());
        for id in ready {
            if let Some(slot) = map.open.remove(&id) {
                map.away.insert(id, Away { epoch: slot.epoch, dropped: false });
                taken.push(AwayGuard { slots: self, id, slot: Some(slot), write: false });
            }
        }
        taken
    }

    /// Вернуть слот из отлучки — если за это время вкладку не закрыли и не
    /// открыли заново; иначе база уходит (вне замка). `write` — слот вынимал
    /// барьер записи: пометка «ждёт записи» снимается тем же замком. Будит
    /// ждущих.
    fn give_back(&self, id: u64, slot: Opened, write: bool) {
        let mut map = self.lock();
        if write {
            map.writing.remove(&id);
        }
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
                // Слот ждёт записи — уступает ей сам `get` (задание ждёт
                // возврата слота), обслуживание его до записи не возьмёт.
                if map.writing.contains(&image_id) {
                    return;
                }
                let Some(slot) = map.open.get(&image_id) else { return };
                if !is_due(slot) || !slot.functions_final.load(Ordering::Relaxed) {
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

    /// Сколько записей барьер начал на образе `image_id` (см.
    /// `SlotMap::write_gens`). Задание запоминает число до того, как взять
    /// слот: другое число после отмены — отменила запись.
    pub(super) fn write_generation(&self, image_id: u64) -> u64 {
        self.lock().write_gens.get(&image_id).copied().unwrap_or(0)
    }

    /// Барьер записи (модульный комментарий): исключительный доступ к базе
    /// слота `image_id` эпохи `epoch` (`0` — любой, как у `slot_for`) для
    /// `f`. Ждёт записи этого образа, идущей раньше, и слот в отлучке; затем
    /// новые клоны не выдаются, клоны в полёте сливаются не дольше
    /// [`WRITE_DRAIN`], слот вынимается, `f` пишет, слот возвращается.
    /// `None` — слота нет (не открыт, закрыт по дороге, другая эпоха); `f`
    /// тогда не звана.
    ///
    /// Блокирует поток, пока остальные клоны не отпустят базу: звать с
    /// потока пула, **не держа клона этого образа** (сеттер salsa ждал бы
    /// его вечно) и не с UI-потока.
    pub(super) fn write<T>(
        &self,
        image_id: u64,
        epoch: u64,
        f: impl FnOnce(&mut Opened) -> T,
    ) -> Option<T> {
        let matches = |slot: &Opened| epoch == 0 || slot.epoch == 0 || slot.epoch == epoch;
        let mut map = self.lock();
        // Очередь записей образа и слот на обслуживании — дождаться.
        loop {
            if map.writing.contains(&image_id)
                || (!map.open.contains_key(&image_id)
                    && map.away.get(&image_id).is_some_and(|a| !a.dropped))
            {
                map = self.returned.wait(map).unwrap_or_else(PoisonError::into_inner);
                continue;
            }
            break;
        }
        if !map.open.get(&image_id).is_some_and(matches) {
            return None;
        }
        map.writing.insert(image_id);
        *map.write_gens.entry(image_id).or_default() += 1;
        let deadline = Instant::now() + WRITE_DRAIN;
        loop {
            let Some(slot) = map.open.get(&image_id).filter(|s| matches(s)) else {
                // Вкладку закрыли (или открыли заново) посреди слива.
                map.writing.remove(&image_id);
                drop(map);
                self.returned.notify_all();
                return None;
            };
            let now = Instant::now();
            if slot.db.handles() == 1 || now >= deadline {
                break;
            }
            // Клон, ушедший с потока задания, никого не будит — шаг ловит его.
            let step = (deadline - now).min(YIELD_STEP);
            map = self.returned.wait_timeout(map, step).unwrap_or_else(PoisonError::into_inner).0;
        }
        let slot = map.open.remove(&image_id).expect("checked under the same lock");
        map.away.insert(image_id, Away { epoch: slot.epoch, dropped: false });
        drop(map);
        let mut away = AwayGuard { slots: self, id: image_id, slot: Some(slot), write: true };
        let _prof = prof_core::profile_scope!("worker::write_barrier", category = "worker");
        Some(f(away.slot()))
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
        let mut slot = interactive_slot()?;
        slot.db.set_decomp_working_set(NonZeroUsize::MIN);
        Some(slot)
    }

    /// Слот корпуса с рабочим набором UI (`INTERACTIVE_WORKING_SET`), как
    /// его открывает пул.
    fn interactive_slot() -> Option<Opened> {
        let path =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build/calls-x64-Od.exe");
        if !path.is_file() {
            vect_image::test_input::missing(format_args!("{}: not present", path.display()));
            return None;
        }
        let slot = open_slot(&path, None, Arc::from(Vec::<u64>::new())).expect("corpus");
        slot.db.set_telemetry(true);
        slot.functions_final.store(true, Ordering::Relaxed);
        slot.facts.mark_ready();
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
        assert!(snap.db.l2_pending() > 0, "high ran — L2 executed");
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
        assert!(is_due(&busy), "evicted under a live clone");
        drop(busy);

        slots.upkeep();
        assert!(!is_due(&slots.get(1).expect("slot")));
        assert!(high_reexecuted(&slots, first), "L2 beyond the working set was not evicted");
        assert!(slots.contains(1), "the slot came back after upkeep");
    }

    #[test]
    fn a_job_waits_for_a_slot_away_on_upkeep() {
        let Some(slot) = corpus_slot() else { return };
        let slots = Arc::new(Slots::default());
        assert!(slots.insert(&inbox(), 1, slot));
        let _ = click_two(&slots);
        let mut away = slots.take_due();
        assert_eq!(away.len(), 1);
        assert!(slots.contains(1), "a slot on upkeep is still open");

        let waiter = {
            let slots = Arc::clone(&slots);
            std::thread::spawn(move || slots.get(1).is_some())
        };
        std::thread::sleep(Duration::from_millis(50));
        assert!(!waiter.is_finished(), "a job must wait for the slot, not see it closed");
        drop(away.pop().expect("slot"));
        assert!(waiter.join().expect("waiter"), "the job got the slot once it came back");
    }

    #[test]
    fn a_slot_closed_while_away_does_not_come_back() {
        let Some(slot) = corpus_slot() else { return };
        let slots = Slots::default();
        assert!(slots.insert(&inbox(), 1, slot));
        let _ = click_two(&slots);
        let away = slots.take_due().pop().expect("slot");

        slots.remove(1, 0, false);
        assert!(!slots.contains(1));
        drop(away);
        assert!(!slots.contains(1), "CloseImage while on upkeep — the slot must stay closed");
        assert!(slots.get(1).is_none());
    }

    /// RV-C 5: задания, не исполнившие ни одного запроса L2, вытеснения не
    /// назначают: ни отлучки слота, ни исключительных обращений к базе —
    /// значит, и ревизий salsa. Первый чанк `calls-x64-Od` несёт 72
    /// заголовка функций — больше рабочего набора (64). MEM-1a: заголовок
    /// читает L1 `local_facts` (итог кадра и локальная сигнатура строятся
    /// транзитно), так что L2 не исполняет уже и первый чанк.
    #[test]
    fn chunk_jobs_without_l2_work_cause_no_evictions() {
        let Some(slot) = interactive_slot() else { return };
        let sections = crate::worker::doc_sections(slot.img.parsed(&slot.db));
        let text = sections.iter().find(|s| s.executable).expect("code section");
        let key = crate::listing_doc::ListingDoc::chunk_key(text.start);
        let slots = Slots::default();
        assert!(slots.insert(&inbox(), 1, slot));
        let chunk = || {
            let snap = slots.get(1).expect("slot");
            let (lines, _) = super::super::build_chunk(
                &snap,
                key,
                &std::sync::Arc::default(),
                &BTreeMap::new(),
                Default::default(),
                Default::default(),
            );
            assert!(!lines.is_empty());
        };
        // MEM-1a: первый чанк считает заголовки функций транзитно — L2 нет.
        chunk();
        assert!(!is_due(&slots.get(1).expect("slot")), "the first chunk left L2 memos");
        slots.upkeep();
        let db = slots.get(1).expect("slot").db;
        assert_eq!(db.l2_pending(), 0);
        let accesses = db.exclusive_accesses();
        drop(db);

        for _ in 0..300 {
            chunk();
            slots.upkeep();
        }
        let db = slots.get(1).expect("slot").db;
        assert_eq!(db.l2_pending(), 0, "a chunk over memoized functions executed L2");
        assert_eq!(
            db.exclusive_accesses(),
            accesses,
            "chunks without L2 work still evicted (each eviction is a step to a salsa revision)"
        );
    }

    /// Вкладку открыли заново, пока старый слот в отлучке: ждущее задание
    /// получает новый слот сразу, а не после возврата старого.
    #[test]
    fn a_waiter_gets_a_slot_reopened_while_the_old_one_is_away() {
        let (Some(old), Some(new)) = (corpus_slot(), corpus_slot()) else { return };
        let slots = Arc::new(Slots::default());
        assert!(slots.insert(&inbox(), 1, old));
        let _ = click_two(&slots);
        let away = slots.take_due().pop().expect("slot");
        let (tx, rx) = mpsc::channel();
        {
            let slots = Arc::clone(&slots);
            std::thread::spawn(move || {
                let _ = tx.send(slots.get(1).is_some());
            });
        }
        assert!(slots.insert(&inbox(), 1, new));
        let got = rx.recv_timeout(Duration::from_secs(60));
        drop(away);
        assert_eq!(got, Ok(true), "the waiter slept through the reopen");
    }

    /// RV-C 6: паника вытеснения не оставляет слот в отлучке. Слот
    /// возвращается с базой, задание его получает, а вытеснение слота
    /// выключено — следующее обслуживание паники не повторяет.
    #[test]
    fn a_panicking_eviction_gives_the_slot_back_and_is_not_retried() {
        let Some(slot) = corpus_slot() else { return };
        let slots = Slots::default();
        assert!(slots.insert(&inbox(), 1, slot));
        let first = click_two(&slots);
        let calls = std::sync::atomic::AtomicUsize::new(0);
        let panicking = |_: &mut vect_db::Database| -> bool {
            calls.fetch_add(1, Ordering::Relaxed);
            panic!("injected eviction panic")
        };
        slots.upkeep_with(panicking);
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        assert!(slots.contains(1), "the slot must come back after a panicking eviction");
        let snap = slots.get(1).expect("a job gets the slot, not a wait forever");
        assert!(snap.l2.is_broken());
        drop(snap);
        // L2 не вытеснен — но мемо целы и ответ прежний.
        assert!(!high_reexecuted(&slots, first));

        let _ = click_two(&slots);
        slots.upkeep_with(panicking);
        assert_eq!(calls.load(Ordering::Relaxed), 1, "eviction retried after it panicked");
        slots.yield_to_upkeep(1);
        assert_eq!(calls.load(Ordering::Relaxed), 1);
    }

    /// RV-C 6: паника на первом из нескольких вынутых слотов возвращает и
    /// остальные — стражи у всех, а не только у обслуживаемого.
    #[test]
    fn a_panic_mid_upkeep_returns_every_slot_taken() {
        let (Some(a), Some(b)) = (corpus_slot(), corpus_slot()) else { return };
        let slots = Slots::default();
        assert!(slots.insert(&inbox(), 1, a));
        assert!(slots.insert(&inbox(), 2, b));
        for id in [1, 2] {
            let snap = slots.get(id).expect("slot");
            let f = functions(&snap.db, snap.img)[0];
            let _ = vect_db::high(&snap.db, snap.img, Function::new(&snap.db, f));
        }
        let away = slots.take_due();
        assert_eq!(away.len(), 2);
        let unwound = catch_unwind(AssertUnwindSafe(move || {
            let _held = away;
            panic!("injected panic while slots are away");
        }));
        assert!(unwound.is_err());
        assert!(slots.get(1).is_some() && slots.get(2).is_some(), "a slot stayed away");
    }

    /// Замер (RV-C 5): прокрутка по уже посчитанным чанкам большого образа с
    /// вытеснением L2 после каждого чанка — так, как делал пул, пока каждый
    /// `ListingChunk` помечал L2. Каждое 256-е исключительное обращение
    /// salsa открывает новую ревизию; печатает время чанков и выбросы.
    /// Образ — `VECTRE_STALL_IMAGE` или combase.
    #[test]
    #[ignore = "release measurement: cargo test -p vect-ui --release -- --ignored eviction_stall_measure --nocapture"]
    fn eviction_stall_measure() {
        let path = std::env::var_os("VECTRE_STALL_IMAGE")
            .map_or_else(|| PathBuf::from(r"C:\Windows\System32\combase.dll"), PathBuf::from);
        if !path.is_file() {
            vect_image::test_input::missing(format_args!("{}: not present", path.display()));
            return;
        }
        let mut slot = open_slot(&path, None, Arc::from(Vec::<u64>::new())).expect("open");
        let t = Instant::now();
        let _ = functions(&slot.db, slot.img).len();
        slot.functions_final.store(true, Ordering::Relaxed);
        slot.facts.mark_ready();
        eprintln!("discovery {:?}", t.elapsed());
        let sections = crate::worker::doc_sections(slot.img.parsed(&slot.db));
        let text = sections.iter().find(|s| s.executable).expect("code section");
        let first = crate::listing_doc::ListingDoc::chunk_key(text.start);
        let keys: Vec<u64> = (0..32).map(|k| first + k * crate::listing_doc::CHUNK).collect();
        let t = Instant::now();
        for &k in &keys {
            let _ = super::super::build_chunk(
                &slot,
                k,
                &std::sync::Arc::default(),
                &BTreeMap::new(),
                Default::default(),
                Default::default(),
            );
        }
        eprintln!("first pass over {} chunks {:?}", keys.len(), t.elapsed());
        // (а) как пул до RV-C 5: вытеснение после каждого чанка.
        // (б) как сейчас: только если исполнялся L2 (`l2_pending`).
        for forced in [true, false] {
            let mut times = Vec::new();
            let mut evictions = 0usize;
            for i in 0..600 {
                let t = Instant::now();
                let _ = super::super::build_chunk(
                    &slot,
                    keys[i % keys.len()],
                    &std::sync::Arc::default(),
                    &BTreeMap::new(),
                    Default::default(),
                    Default::default(),
                );
                times.push(t.elapsed());
                if forced || slot.db.l2_pending() > 0 {
                    assert!(slot.db.try_evict_l2());
                    evictions += 1;
                }
            }
            let mut sorted = times.clone();
            sorted.sort();
            let median = sorted[sorted.len() / 2];
            eprintln!(
                "{}: chunk median {median:?}, max {:?}, evictions {evictions}",
                if forced { "evict after every chunk" } else { "evict when L2 ran" },
                sorted[sorted.len() - 1]
            );
            for (i, d) in times.iter().enumerate() {
                if *d > median * 10 {
                    eprintln!("  stall at chunk {i}: {d:?}");
                }
            }
        }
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
        assert!(is_due(&busy));
        drop(busy);

        // Клонов нет — фоновое задание обслуживает слот само.
        slots.yield_to_upkeep(1);
        assert!(!is_due(&slots.get(1).expect("slot")));
        assert!(high_reexecuted(&slots, first));
    }
}
