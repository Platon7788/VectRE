//! Открытые образы пула — слоты [`vect_db::slot::Slots`] (MEM-2: код слота,
//! барьеров записи и вытеснения и обслуживания L2 общий с отдельным
//! сервером `vectre-mcp`; модель — модульный комментарий `vect_db::slot`).
//!
//! Здесь — только то, что знает пул: слот [`Opened`] как
//! [`vect_db::slot::SlotDb`] (эпоха вкладки, фон уступает вытеснению только
//! после discovery), отказ вставки по закрытой эпохе очереди, имя образа
//! для корня сторожа памяти, паника вытеснения — в журнал.
//!
//! **Почему по исполнению, а не по виду задания (RV-C 5).** Вытеснение —
//! исключительное обращение к базе: слот уходит в отлучку, а каждое 256-е
//! открывает у salsa новую ревизию. Счётчик базы
//! ([`vect_db::Database::l2_pending`]) видит ровно исполнения L2, какое бы
//! задание их ни вызвало; задания без L2 вытеснений не назначают.
//!
//! **Барьер записи (MG-1, спек MG §5.5).** Вход базы в сеансе меняют
//! seed'ы «Сделать функцией» и решения об областях кода — заданием пула
//! (`Job::ApplySeeds`), никогда UI-потоком; лёгкое чтение, отменённое
//! записью, пул повторяет один раз (`worker::dispatch::run_one`, по
//! [`vect_db::slot::Slots::write_generation`]).
//!
//! **Барьер вытеснения (MEM-2).** Задания агентов MCP фону не уступают и
//! держат клоны непрерывно; `get` слота с L2 сверх `4 × рабочий набор` (или
//! под давлением памяти) ждёт слива клонов не дольше 250 мс, вытесняет и
//! выдаёт клон.

use std::ops::Deref;
use std::sync::atomic::Ordering;

pub(super) use vect_db::slot::L2Upkeep;
#[cfg(test)]
pub(super) use vect_db::slot::WRITE_DRAIN;
#[cfg(test)]
use vect_db::slot::{YIELD_BOUND, is_due};

use super::{JobInbox, Opened};

impl vect_db::slot::SlotDb for Opened {
    fn database(&self) -> &vect_db::Database {
        &self.db
    }

    fn database_mut(&mut self) -> &mut vect_db::Database {
        &mut self.db
    }

    fn epoch(&self) -> u64 {
        self.epoch
    }

    fn l2(&self) -> &L2Upkeep {
        &self.l2
    }

    /// Пока discovery идёт, вытеснять нечего ждать: её задание держит клон
    /// до конца.
    fn yields_to_upkeep(&self) -> bool {
        self.functions_final.load(Ordering::Relaxed)
    }
}

/// Открытые образы пула: слот на `image_id`.
pub(super) struct Slots(std::sync::Arc<vect_db::slot::Slots<Opened>>);

impl Default for Slots {
    fn default() -> Self {
        // Замок карты — именованный (`worker.slots` в виде «Замки»
        // профайлера, как `worker.jobs` у очереди).
        Self(std::sync::Arc::new(
            vect_db::slot::Slots::new("worker.slots", vect_db::INTERACTIVE_WORKING_SET)
                .with_panic_report(|why| {
                    tracing::error!("L2 eviction panicked, eviction is off for this image: {why}");
                }),
        ))
    }
}

impl Deref for Slots {
    type Target = vect_db::slot::Slots<Opened>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Slots {
    /// Положить слот. Отказ (`false`), если его эпоха уже закрыта
    /// (`CloseImage` пришёл, пока шло открытие) или пул держит слот более
    /// поздней эпохи — проверка и вставка под одним замком карты.
    pub(super) fn insert(&self, jobs: &JobInbox, image_id: u64, slot: Opened) -> bool {
        self.0.insert(image_id, slot, |epoch| jobs.is_cancelled(epoch))
    }

    /// MEM-2: слоты — у сторожа памяти процесса (переход в `Shrink` —
    /// вытеснение до сужённого рабочего набора сразу).
    pub(super) fn shed_on_pressure(&self) {
        self.0.shed_on_pressure(0);
    }

    /// Имя файла образа открытого слота (MEM-1b: корень задания для
    /// сторожа памяти) — без клона базы.
    pub(super) fn name_of(&self, image_id: u64) -> Option<String> {
        self.0.peek(image_id, |s| vect_perf::image_name(std::path::Path::new(&s.path)))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::num::NonZeroUsize;
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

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
