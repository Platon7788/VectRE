//! Живые seed'ы «Сделать функцией» в слоте пула (MG-1, спек MG §5.5, §6.4).
//!
//! Seed пишется во вход базы слота ([`vect_db::set_user_seeds`]) барьером
//! записи ([`vect_db::slot::Slots::write`]) — заданием пула
//! [`Job::ApplySeeds`], никогда UI-потоком. Задание несёт **всё множество**
//! seed'ов образа (ключи проекта, `VA − база`), не приращение: слияние серии
//! (агент помечает 50 функций) — «последнее множество выигрывает», одна
//! запись — одна новая ревизия salsa; повтор того же множества — ничего.
//! Порядок множеств — по номеру `rev` App: задания бегут на нескольких
//! потоках, и младшее, пришедшее позже, не должно откатить старшее.
//!
//! **Discovery не перезапускается ради seed'а.** Пока discovery слота идёт
//! (`functions_final == false`) или идёт пересчёт списка после прошлой
//! записи ([`SeedState::refreshing`]), множество ждёт в
//! [`SeedState::pending`] и пишется сразу после: конец discovery
//! ([`finish_discovery`] + [`kick`]) и конец пересчёта ([`refresh`]) ставят
//! [`Job::ApplySeeds`] заново. Поэтому запись не отменяет ни одного обхода —
//! а обход, запрос без проб записи, иначе держал бы барьер до своего конца.
//!
//! **Серия пишется, пересчёт — один (MEM-2, дизайн §3.2 п. 7).** Агент
//! помечает функции одну за другой и ждёт ответа на каждую: раньше каждая
//! запись ждала пересчёта прошлой (discovery всего образа — 1,26 с на
//! Engine.dll), и серия из N стоила N пересчётов. Теперь запись — только
//! вход базы (миллисекунды): пока пересчёт ещё не начался, следующая
//! запись идёт сразу, а сам пересчёт ждёт тишины [`REFRESH_QUIET`] после
//! последней записи — серия стоит одного пересчёта. Настоящая
//! инкрементальная discovery — стадия DISC.
//!
//! После записи — [`Job::RefreshFunctions`]: `functions_of` на новой
//! ревизии и разница со списком, который UI уже получил
//! ([`SeedState::known`]), — в [`Msg::FunctionsDelta`] (новые функции —
//! сам seed и вызываемые им, найденные обходом; снятые — функции снятого
//! seed'а, которых обход больше не находит).

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use super::opened::slot_for;
use super::slots::Slots;
use super::{Job, JobInbox, Msg, Opened, functions_of};

/// Пересчёт списка функций ждёт столько тишины после последней записи
/// seed'ов (модульный комментарий): серия записей — один пересчёт.
pub(super) const REFRESH_QUIET: Duration = Duration::from_millis(200);

/// Итог [`Job::ApplySeeds`] (ответ [`Msg::SeedsApplied`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SeedsOutcome {
    /// Множество записано во вход базы; пересчёт списка поставлен.
    Applied,
    /// Слот уже держит это множество.
    Unchanged,
    /// MG-4: пришло множество младше уже пришедшего — его итог скажет
    /// ответ старшего (App ждёт по `rev`, «уже держит» тут было бы неправдой).
    Superseded,
    /// Discovery или пересчёт списка идёт — множество запишется после.
    Deferred,
    /// Образа у пула нет (закрыт или ещё не открыт).
    NotLoaded,
    /// Задание упало (паника) — причина.
    Failed(String),
}

/// Состояние seed'ов слота — общее у всех клонов слота (`Opened::seeds`).
#[derive(Debug, Default)]
pub(super) struct SeedState {
    /// Множество во входе базы (ключи проекта, по возрастанию).
    applied: Arc<[u64]>,
    /// Последнее множество, ещё не записанное (ждёт конца discovery,
    /// пересчёта или идущей записи).
    pending: Option<Arc<[u64]>>,
    /// Старший `rev` из пришедших: задание с младшим — устарело.
    rev: u64,
    /// Барьер записи этого слота в пути.
    writing: bool,
    /// Вход записан, список функций ещё не пересчитан
    /// ([`Job::RefreshFunctions`]).
    stale: bool,
    /// Пересчёт идёт — следующая запись ждёт его конца.
    refreshing: bool,
    /// Когда записана последняя запись — пересчёт ждёт [`REFRESH_QUIET`].
    last_write: Option<Instant>,
    /// [`Job::RefreshFunctions`] уже в очереди — второй не ставится.
    refresh_queued: bool,
    /// Функции, которые UI получил для этого слота (по возрастанию), —
    /// база разницы [`Msg::FunctionsDelta`].
    known: Arc<[u64]>,
}

impl SeedState {
    /// Состояние свежего слота: вход уже держит `applied` (seed'ы проекта,
    /// прочитанные при открытии).
    pub(super) fn opened_with(applied: &[u64]) -> Self {
        Self { applied: sorted(applied), ..Self::default() }
    }
}

pub(super) type SharedSeeds = Arc<Mutex<SeedState>>;

fn lock(state: &SharedSeeds) -> MutexGuard<'_, SeedState> {
    state.lock().unwrap_or_else(PoisonError::into_inner)
}

fn sorted(keys: &[u64]) -> Arc<[u64]> {
    let mut v = keys.to_vec();
    v.sort_unstable();
    v.dedup();
    Arc::from(v)
}

/// Discovery слота кончилась со списком `found` (или слот открыт из
/// сохранённого индекса — `found` его адреса): список UI запомнен, ворота
/// полной сборки чанков (`functions_final`) открыты — под замком состояния,
/// чтобы [`apply`] не положил множество в `pending` после того, как его
/// оттуда уже не заберут. Ждущее множество ставит [`kick`] — когда
/// задание discovery отпустит свой клон слота.
pub(super) fn finish_discovery(slot: &Opened, found: &[u64]) {
    let mut st = lock(&slot.seeds);
    st.known = Arc::from(found);
    slot.functions_final.store(true, std::sync::atomic::Ordering::Relaxed);
}

/// Поставить [`Job::ApplySeeds`] для множества, ждавшего конца discovery
/// слота `image_id` эпохи `epoch`, если оно есть и писать уже можно.
///
/// Зовётся **после** того, как `Msg::Functions` ушёл в UI: иначе разница
/// ([`Msg::FunctionsDelta`]) могла бы обогнать список, к которому она.
pub(super) fn kick(opened: &Slots, jobs: &JobInbox, epoch: u64, image_id: u64) {
    let Some((state, done)) = slot_for(opened, image_id, epoch)
        .map(|s| (Arc::clone(&s.seeds), Arc::clone(&s.functions_final)))
    else {
        return;
    };
    let st = lock(&state);
    if st.writing || st.refreshing || !done.load(std::sync::atomic::Ordering::Relaxed) {
        return;
    }
    if let Some(seeds) = st.pending.clone() {
        let rev = st.rev;
        drop(st);
        jobs.push_tagged(epoch, Job::ApplySeeds { image_id, rev, seeds });
    }
}

/// [`Job::ApplySeeds`]: записать множество `seeds` (ключи проекта) во вход
/// базы слота барьером — или отложить (модульный комментарий).
pub(super) fn apply(
    opened: &Slots,
    jobs: &JobInbox,
    epoch: u64,
    image_id: u64,
    rev: u64,
    seeds: &[u64],
) -> Msg {
    let reply = |outcome| Msg::SeedsApplied { image_id, rev, outcome };
    // Только общие ячейки слота: клон базы на этом потоке барьер ждал бы вечно.
    let Some((state, done)) = slot_for(opened, image_id, epoch)
        .map(|s| (Arc::clone(&s.seeds), Arc::clone(&s.functions_final)))
    else {
        return reply(SeedsOutcome::NotLoaded);
    };
    let keys = {
        let mut st = lock(&state);
        if rev < st.rev {
            return reply(SeedsOutcome::Superseded);
        }
        st.rev = rev;
        st.pending = Some(sorted(seeds));
        // `functions_final` поднимается под этим замком (`finish_discovery`).
        let discovering = !done.load(std::sync::atomic::Ordering::Relaxed);
        if discovering || st.refreshing || st.writing {
            return reply(SeedsOutcome::Deferred);
        }
        let keys = st.pending.take().expect("set above");
        if keys == st.applied {
            return reply(SeedsOutcome::Unchanged);
        }
        st.writing = true;
        keys
    };
    // Барьер — без клона слота на этом потоке (см. `Slots::write`).
    let written = catch_unwind(AssertUnwindSafe(|| {
        opened.write(image_id, epoch, |slot| {
            // MEM-1b: новая ревизия — факты образа считаются заново, чанки
            // до тех пор — первым показом (модуль `facts`).
            slot.facts.invalidate();
            let base = slot.img.parsed(&slot.db).base();
            let vas: Arc<[u64]> =
                keys.iter().map(|&key| vect_project::annotation_va(key, base)).collect();
            vect_db::set_user_seeds(&mut slot.db, slot.img, vas);
        })
    }));
    let mut st = lock(&state);
    st.writing = false;
    let written = match written {
        Ok(written) => written,
        Err(payload) => {
            drop(st);
            std::panic::resume_unwind(payload);
        }
    };
    if written.is_none() {
        return reply(SeedsOutcome::NotLoaded);
    }
    st.applied = keys;
    st.stale = true;
    st.last_write = Some(Instant::now());
    // Множество, пришедшее во время записи, ждёт в `pending`: его поставит
    // конец пересчёта (`refresh`).
    if !st.refresh_queued {
        st.refresh_queued = true;
        drop(st);
        jobs.push_tagged(epoch, Job::RefreshFunctions { image_id });
    }
    reply(SeedsOutcome::Applied)
}

/// Снимает `stale` и ставит ждущее множество, чем бы ни кончился пересчёт
/// (паника, отмена закрытием вкладки): иначе seed'ы слота ждали бы вечно.
struct Unstale<'a> {
    state: &'a SharedSeeds,
    jobs: &'a JobInbox,
    epoch: u64,
    image_id: u64,
    known: Option<Arc<[u64]>>,
}

impl Drop for Unstale<'_> {
    fn drop(&mut self) {
        let mut st = lock(self.state);
        if let Some(known) = self.known.take() {
            st.known = known;
        }
        st.stale = false;
        st.refreshing = false;
        if let Some(seeds) = st.pending.clone() {
            let rev = st.rev;
            drop(st);
            self.jobs
                .push_tagged(self.epoch, Job::ApplySeeds { image_id: self.image_id, rev, seeds });
        }
    }
}

/// [`Job::RefreshFunctions`]: список функций на ревизии после записи
/// seed'ов и разница со списком UI.
pub(super) fn refresh(opened: &Slots, jobs: &JobInbox, epoch: u64, image_id: u64) -> Msg {
    let empty = || Msg::FunctionsDelta { image_id, added: Vec::new(), removed: Vec::new() };
    // Только общие ячейки, без клона: записи серии идут, пока ждём тишины.
    let Some(state) = slot_for(opened, image_id, epoch).map(|s| Arc::clone(&s.seeds)) else {
        return empty();
    };
    let known = loop {
        let mut st = lock(&state);
        if !st.stale {
            st.refresh_queued = false;
            return empty();
        }
        let quiet =
            st.last_write.map_or(Duration::ZERO, |t| REFRESH_QUIET.saturating_sub(t.elapsed()));
        if quiet.is_zero() && !st.writing {
            st.refresh_queued = false;
            st.refreshing = true;
            break Arc::clone(&st.known);
        }
        drop(st);
        std::thread::sleep(quiet.max(Duration::from_millis(1)));
    };
    let mut guard = Unstale { state: &state, jobs, epoch, image_id, known: None };
    let Some(slot) = slot_for(opened, image_id, epoch) else {
        return empty();
    };
    let found = functions_of(&slot.db, slot.img).clone();
    let added: Vec<u64> =
        found.iter().copied().filter(|a| known.binary_search(a).is_err()).collect();
    let removed: Vec<u64> =
        known.iter().copied().filter(|a| found.binary_search(a).is_err()).collect();
    let mut plain = vect_db::plain_function_names(&slot.db, slot.img, &added);
    let added: Vec<(u64, String)> = added
        .into_iter()
        .map(|a| {
            let name = plain.remove(&a).unwrap_or_else(|| format!("sub_{a:X}"));
            (a, name)
        })
        .collect();
    // Клон — прочь до снятия `stale`: ждущее множество пишет барьер, а он
    // ждёт все клоны.
    drop(slot);
    guard.known = Some(Arc::from(found));
    drop(guard);
    Msg::FunctionsDelta { image_id, added, removed }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    use vect_db::queries::{Function, cfg as cfg_of};

    use super::*;
    use crate::worker::open_slot;
    use crate::worker::slots::WRITE_DRAIN;

    /// Предел ожидания в тестах — только против зависания, не мера скорости.
    const HANG: Duration = Duration::from_secs(120);

    /// Слот корпуса; `done` — discovery кончилась (как после `Msg::Functions`).
    fn corpus_slot(done: bool) -> Option<(Opened, Vec<u64>)> {
        let path =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build/calls-x64-Od.exe");
        if !path.is_file() {
            vect_image::test_input::missing(format_args!("{}: not present", path.display()));
            return None;
        }
        let slot = open_slot(&path, None, Arc::from(Vec::<u64>::new())).expect("corpus");
        let found = functions_of(&slot.db, slot.img).clone();
        if done {
            finish_discovery(&slot, &found);
        }
        Some((slot, found))
    }

    /// Начало блока внутри функции, которое само не функция: seed там даёт
    /// новую функцию.
    fn inner_block(db: &vect_db::Database, img: vect_db::ImageInput, found: &[u64]) -> u64 {
        for &f in found {
            let graph = cfg_of(db, img, Function::new(db, f));
            for (_, b) in graph.blocks() {
                if b.start != f && found.binary_search(&b.start).is_err() {
                    return b.start;
                }
            }
        }
        panic!("no inner block in the corpus image");
    }

    fn inbox() -> Arc<JobInbox> {
        JobInbox::new(mpsc::channel().0)
    }

    /// Задания, которые пул поставил сам (без потоков пула).
    fn queued(jobs: &JobInbox) -> Vec<Job> {
        let mut q = jobs.q.lock().unwrap_or_else(PoisonError::into_inner);
        std::iter::from_fn(|| q.pop_tagged().map(|(_, j)| j)).collect()
    }

    fn outcome(msg: Msg) -> SeedsOutcome {
        match msg {
            Msg::SeedsApplied { outcome, .. } => outcome,
            _ => panic!("not a SeedsApplied reply"),
        }
    }

    fn seeds_in_db(slots: &Slots, id: u64) -> Vec<u64> {
        let slot = slots.get(id).expect("slot");
        slot.img.user_seeds(&slot.db).to_vec()
    }

    fn wait_for(what: &str, cond: impl Fn() -> bool) {
        let deadline = Instant::now() + HANG;
        while !cond() {
            assert!(Instant::now() < deadline, "{what}: waited too long");
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    /// Барьер: запись ждёт клона в полёте (его запрос не отменён — он
    /// успел за `WRITE_DRAIN`), новый `get` ждёт записи и видит новый
    /// вход, пересчёт списка находит функцию seed'а.
    #[test]
    fn a_seed_write_waits_for_clones_then_applies() {
        let Some((slot, found)) = corpus_slot(true) else { return };
        let base = slot.img.parsed(&slot.db).base();
        let seed = inner_block(&slot.db, slot.img, &found);
        let key = vect_project::annotation_key(seed, base);
        let slots = Arc::new(Slots::default());
        let jobs = inbox();
        assert!(slots.insert(&jobs, 1, slot));

        let held = slots.get(1).expect("slot");
        let (go, go_rx) = mpsc::channel::<()>();
        let reader = std::thread::spawn(move || {
            go_rx.recv().expect("go");
            // Запись уже ждёт: запрос этого клона она не отменила.
            let ran = vect_db::catch_cancelled(|| functions_of(&held.db, held.img).len());
            drop(held);
            ran.is_some()
        });
        let writer = {
            let (slots, jobs) = (Arc::clone(&slots), Arc::clone(&jobs));
            std::thread::spawn(move || outcome(apply(&slots, &jobs, 0, 1, 1, &[key])))
        };
        wait_for("the barrier starts", || slots.write_generation(1) == 1);
        let getter = {
            let slots = Arc::clone(&slots);
            std::thread::spawn(move || seeds_in_db(&slots, 1))
        };
        go.send(()).expect("reader");
        assert!(reader.join().expect("reader"), "a clone in flight was cancelled by the write");
        assert_eq!(writer.join().expect("writer"), SeedsOutcome::Applied);
        assert_eq!(
            getter.join().expect("getter"),
            [seed],
            "a get during the barrier must wait for the write, then see the new input"
        );

        let jobs_after = queued(&jobs);
        assert!(
            matches!(jobs_after.as_slice(), [Job::RefreshFunctions { image_id: 1 }]),
            "the write queues exactly one refresh"
        );
        let Msg::FunctionsDelta { added, removed, .. } = refresh(&slots, &jobs, 0, 1) else {
            panic!("refresh reply");
        };
        assert!(added.iter().any(|(a, _)| *a == seed), "the seed is a new function");
        assert!(removed.is_empty());
        let slot = slots.get(1).expect("slot");
        assert!(functions_of(&slot.db, slot.img).contains(&seed), "no reopen needed");
        drop(slot);

        // Повтор того же множества — ни записи, ни пересчёта.
        assert_eq!(outcome(apply(&slots, &jobs, 0, 1, 2, &[key])), SeedsOutcome::Unchanged);
        assert_eq!(slots.write_generation(1), 1);
        assert!(queued(&jobs).is_empty());
    }

    /// Долгое задание держит клон дольше `WRITE_DRAIN`: запись не ждёт
    /// вечно — идёт после слива, salsa отменяет запрос задания; ждущие
    /// `get` и сама запись не встают.
    #[test]
    fn a_long_clone_is_cancelled_after_the_drain_not_waited_for() {
        let Some((slot, found)) = corpus_slot(true) else { return };
        let base = slot.img.parsed(&slot.db).base();
        let key = vect_project::annotation_key(inner_block(&slot.db, slot.img, &found), base);
        let slots = Arc::new(Slots::default());
        let jobs = inbox();
        assert!(slots.insert(&jobs, 1, slot));

        let held = slots.get(1).expect("slot");
        let (started, started_rx) = mpsc::channel::<()>();
        let reader = std::thread::spawn(move || {
            let _ = started.send(());
            let t = Instant::now();
            // Долгое чтение: запросы, пока их не отменят (или предел).
            let out = vect_db::catch_cancelled(|| {
                while t.elapsed() < HANG {
                    let _ = functions_of(&held.db, held.img).len();
                    std::thread::sleep(Duration::from_millis(1));
                }
            });
            drop(held);
            out.is_none()
        });
        started_rx.recv().expect("reader started");
        let t = Instant::now();
        let got = apply(&slots, &jobs, 0, 1, 1, &[key]);
        let took = t.elapsed();
        assert_eq!(outcome(got), SeedsOutcome::Applied);
        assert!(reader.join().expect("reader"), "the long reader was never cancelled");
        assert!(took >= WRITE_DRAIN, "the write did not drain first: {took:?}");
        assert!(slots.get(1).is_some(), "the slot came back after the write");
    }

    /// Discovery не перезапускается ради seed'а: пока она идёт, множество
    /// ждёт, база не тронута; конец discovery ставит запись.
    #[test]
    fn a_seed_write_during_discovery_is_deferred() {
        let Some((slot, found)) = corpus_slot(false) else { return };
        let base = slot.img.parsed(&slot.db).base();
        let seed = inner_block(&slot.db, slot.img, &found);
        let key = vect_project::annotation_key(seed, base);
        let slots = Arc::new(Slots::default());
        let jobs = inbox();
        assert!(slots.insert(&jobs, 1, slot));

        assert_eq!(outcome(apply(&slots, &jobs, 0, 1, 1, &[key])), SeedsOutcome::Deferred);
        assert_eq!(slots.write_generation(1), 0, "no write while discovery runs");
        assert!(seeds_in_db(&slots, 1).is_empty());
        // Discovery кончилась (так её кончает `load_functions`), ответ ушёл —
        // `kick` ставит отложенное множество.
        let slot = slots.get(1).expect("slot");
        finish_discovery(&slot, &found);
        drop(slot);
        kick(&slots, &jobs, 0, 1);
        let mut kicked = queued(&jobs);
        assert_eq!(kicked.len(), 1, "kick queues the deferred set");
        let Some(Job::ApplySeeds { image_id: 1, rev, seeds }) = kicked.pop() else {
            panic!("kick queues an ApplySeeds");
        };
        assert_eq!((rev, &*seeds), (1, &[key][..]));
        assert_eq!(outcome(apply(&slots, &jobs, 0, 1, rev, &seeds)), SeedsOutcome::Applied);
        assert_eq!(seeds_in_db(&slots, 1), [seed]);
        // Младшее множество, пришедшее позже, старшее не откатывает.
        assert_eq!(outcome(apply(&slots, &jobs, 0, 1, 0, &[])), SeedsOutcome::Superseded);
        assert_eq!(seeds_in_db(&slots, 1), [seed]);
    }

    /// MEM-2 (дизайн §3.2 п. 7): серия seed'ов, пришедшая до начала
    /// пересчёта, пишется сразу (вход базы — миллисекунды), а пересчёт —
    /// один на серию, после тишины `REFRESH_QUIET`; множество, пришедшее во
    /// время пересчёта, ждёт его конца.
    #[test]
    fn a_series_of_seed_sets_costs_one_refresh() {
        let Some((slot, found)) = corpus_slot(true) else { return };
        let base = slot.img.parsed(&slot.db).base();
        let a = vect_project::annotation_key(inner_block(&slot.db, slot.img, &found), base);
        let keys: Vec<u64> = found.iter().take(3).map(|&f| f - base).collect();
        let slots = Arc::new(Slots::default());
        let jobs = inbox();
        assert!(slots.insert(&jobs, 1, slot));

        assert_eq!(outcome(apply(&slots, &jobs, 0, 1, 1, &[a])), SeedsOutcome::Applied);
        assert_eq!(outcome(apply(&slots, &jobs, 0, 1, 2, &[a, keys[0]])), SeedsOutcome::Applied);
        assert_eq!(
            outcome(apply(&slots, &jobs, 0, 1, 3, &[a, keys[0], keys[1]])),
            SeedsOutcome::Applied
        );
        assert_eq!(slots.write_generation(1), 3, "every set of the series is written at once");
        assert!(
            matches!(queued(&jobs).as_slice(), [Job::RefreshFunctions { .. }]),
            "one refresh for the whole series"
        );
        // Пересчёт ждёт тишины; множество во время пересчёта — после него.
        let t = Instant::now();
        let refresher = {
            let (slots, jobs) = (Arc::clone(&slots), Arc::clone(&jobs));
            std::thread::spawn(move || refresh(&slots, &jobs, 0, 1))
        };
        let state = Arc::clone(&slots.get(1).expect("slot").seeds);
        wait_for("the refresh starts", || lock(&state).refreshing || refresher.is_finished());
        let late = apply(&slots, &jobs, 0, 1, 4, &[a, keys[0], keys[1], keys[2]]);
        let Msg::FunctionsDelta { added, .. } = refresher.join().expect("refresh") else {
            panic!("refresh reply");
        };
        assert!(t.elapsed() >= REFRESH_QUIET / 2, "the refresh did not wait for quiet");
        assert!(added.iter().any(|(f, _)| *f == base + a), "the series is in the list");
        if outcome(late) == SeedsOutcome::Deferred {
            let mut after = queued(&jobs);
            assert_eq!(after.len(), 1, "the refresh queues the set that waited");
            let Some(Job::ApplySeeds { rev, seeds, .. }) = after.pop() else {
                panic!("an ApplySeeds");
            };
            assert_eq!(rev, 4);
            assert_eq!(outcome(apply(&slots, &jobs, 0, 1, rev, &seeds)), SeedsOutcome::Applied);
        }
        let mut want: Vec<u64> = [a, keys[0], keys[1], keys[2]].iter().map(|&k| base + k).collect();
        want.sort_unstable();
        assert_eq!(seeds_in_db(&slots, 1), want);
    }

    /// Нагрузка: восемь «заданий» берут клоны и читают, пока писатель
    /// двадцать раз меняет множество (запись → пересчёт → следующая). Никто
    /// не встаёт (предел — только против зависания), каждая отмена чтения
    /// совпала с записью своего образа (точность повтора), повтор после неё
    /// удаётся — либо попадает на следующую запись серии, и тогда тоже
    /// совпадает с ней; итог — последнее множество.
    #[test]
    fn readers_and_a_series_of_writes_neither_deadlock_nor_starve() {
        let Some((slot, found)) = corpus_slot(true) else { return };
        let base = slot.img.parsed(&slot.db).base();
        let seed = inner_block(&slot.db, slot.img, &found);
        let key = vect_project::annotation_key(seed, base);
        let slots = Arc::new(Slots::default());
        let jobs = inbox();
        assert!(slots.insert(&jobs, 1, slot));
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        // Прочтений, доведённых до конца, — у всех читателей вместе.
        let done = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let readers: Vec<_> = (0..8)
            .map(|_| {
                let (slots, stop) = (Arc::clone(&slots), Arc::clone(&stop));
                let done = Arc::clone(&done);
                std::thread::spawn(move || {
                    let (mut reads, mut cancelled) = (0usize, 0usize);
                    let deadline = Instant::now() + HANG;
                    while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                        assert!(Instant::now() < deadline, "a reader never saw the end");
                        let before = slots.write_generation(1);
                        let snap = slots.get(1).expect("slot");
                        let ran =
                            vect_db::catch_cancelled(|| functions_of(&snap.db, snap.img).len());
                        drop(snap);
                        match ran {
                            Some(_) => {
                                reads += 1;
                                done.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            }
                            None => {
                                cancelled += 1;
                                assert_ne!(
                                    slots.write_generation(1),
                                    before,
                                    "a read was cancelled without a write"
                                );
                            }
                        }
                    }
                    (reads, cancelled)
                })
            })
            .collect();
        let mut rev = 0;
        for i in 0..20u64 {
            rev += 1;
            let set: Vec<u64> = if i % 2 == 0 { vec![key] } else { Vec::new() };
            assert_eq!(outcome(apply(&slots, &jobs, 0, 1, rev, &set)), SeedsOutcome::Applied);
            for job in queued(&jobs) {
                assert!(matches!(job, Job::RefreshFunctions { .. }));
                let _ = refresh(&slots, &jobs, 0, 1);
            }
        }
        // Серия записей может кончиться раньше, чем первый читатель дочитал
        // (под нагрузкой — всей машины, `cargo test` всего крейта): «прогресс»
        // — это чтение, доведённое до конца после серии, а не гонка с ней.
        let deadline = Instant::now() + HANG;
        while done.load(std::sync::atomic::Ordering::Relaxed) == 0 {
            assert!(Instant::now() < deadline, "readers made no progress");
            std::thread::sleep(Duration::from_millis(1));
        }
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let mut total = (0, 0);
        for r in readers {
            let (reads, cancelled) = r.join().expect("reader");
            total = (total.0 + reads, total.1 + cancelled);
        }
        assert!(total.0 > 0, "readers made no progress");
        assert_eq!(slots.write_generation(1), 20);
        assert!(seeds_in_db(&slots, 1).is_empty(), "the last set (empty) wins");
        eprintln!("reads {}, cancelled by writes {}", total.0, total.1);
    }

    /// Закрытая вкладка: запись не находит слота и не встаёт.
    #[test]
    fn a_seed_write_to_a_closed_image_is_not_loaded() {
        let slots = Slots::default();
        let jobs = inbox();
        assert_eq!(outcome(apply(&slots, &jobs, 0, 7, 1, &[0x1000])), SeedsOutcome::NotLoaded);
        assert!(slots.write(7, 0, |_| ()).is_none());
    }
}
