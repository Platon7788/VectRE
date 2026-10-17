//! Слоты интерактивного хоста (`vect_db::slot`, MEM-2): барьер вытеснения
//! под непрерывной нагрузкой клонов — новых клонов не выдаёт, ждёт слива не
//! дольше `EVICT_DRAIN`, вытесняет; долгое задание не отменяет. Образ —
//! `corpus/build/lua-x64-O2.exe` (нет — тест пропускается).

use std::num::NonZeroUsize;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use vect_db::queries::{Function, functions};
use vect_db::slot::{EVICT_DRAIN, L2Upkeep, SlotDb, Slots};
use vect_db::{Database, ImageInput, decompile_with_names, high, open_path};

#[derive(Clone)]
struct Slot {
    db: Database,
    img: ImageInput,
    l2: Arc<L2Upkeep>,
}

impl SlotDb for Slot {
    fn database(&self) -> &Database {
        &self.db
    }
    fn database_mut(&mut self) -> &mut Database {
        &mut self.db
    }
    fn l2(&self) -> &L2Upkeep {
        &self.l2
    }
}

/// Давление памяти — на процесс: тесты файла идут по очереди.
static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn serial() -> std::sync::MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Слоты с рабочим набором в одну функцию: барьер — после
/// `EVICT_FACTOR × 1` исполнений L2.
fn slots() -> Option<Arc<Slots<Slot>>> {
    slots_with(NonZeroUsize::MIN)
}

fn slots_with(working_set: NonZeroUsize) -> Option<Arc<Slots<Slot>>> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build/lua-x64-O2.exe");
    if !path.is_file() {
        vect_image::test_input::missing(format_args!("{} not present", path.display()));
        return None;
    }
    let (mut db, img) = open_path(&path).expect("the corpus sample opens");
    db.set_decomp_working_set(working_set);
    let slots = Arc::new(Slots::new("test.slots", working_set));
    assert!(slots.insert(0, Slot { db, img, l2: Arc::default() }, |_| false));
    Some(slots)
}

/// Клики по `n` функциям на клоне: L2 исполняется.
fn clicks(s: &Slot, n: usize) {
    let found = functions(&s.db, s.img).clone();
    for &a in found.iter().take(n) {
        let f = Function::new(&s.db, a);
        let _ = high(&s.db, s.img, f);
        let _ = decompile_with_names(&s.db, s.img, f, None);
    }
}

#[test]
fn a_busy_slot_drains_and_evicts_behind_the_barrier() {
    let _serial = serial();
    let Some(slots) = slots() else { return };
    let busy = slots.get(0).expect("slot");
    clicks(&busy, 4);
    assert!(busy.db.l2_pending() > 4, "L2 ran past the barrier threshold");
    // Задание в полёте держит клон ещё 20 мс — много меньше `EVICT_DRAIN`
    // (200 мс): под нагрузкой машины (сборки рядом, подкачка) поток
    // держателя просыпается с опозданием, и запас в 100 мс давал ложный
    // провал — барьер честно отдавал клон без вытеснения.
    let holder = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(20));
        drop(busy);
    });
    let t = Instant::now();
    let snap = slots.get(0).expect("slot");
    let waited = t.elapsed();
    holder.join().expect("holder");
    assert_eq!(snap.db.l2_pending(), 0, "the barrier evicted before handing a clone");
    assert!(waited <= EVICT_DRAIN + Duration::from_millis(200), "waited {waited:?}");
    let stats = slots.barrier_stats();
    assert_eq!((stats.evicted, stats.undrained), (1, 0));
}

#[test]
fn a_long_job_is_not_cancelled_and_the_barrier_cools_down() {
    let _serial = serial();
    let Some(slots) = slots() else { return };
    let busy = slots.get(0).expect("slot");
    clicks(&busy, 4);
    // Клон держится дольше `EVICT_DRAIN`: барьер снимается, клон выдаётся.
    let t = Instant::now();
    let snap = slots.get(0).expect("slot");
    assert!(t.elapsed() >= EVICT_DRAIN, "the barrier did not wait for the drain");
    assert!(snap.db.l2_pending() > 0, "nothing could be evicted under a live clone");
    assert_eq!(slots.barrier_stats().undrained, 1);
    // Остывание: следующий `get` не ждёт снова.
    let t = Instant::now();
    drop(slots.get(0).expect("slot"));
    assert!(t.elapsed() < EVICT_DRAIN, "the barrier was raised again during the cooldown");
    // Долгое задание не отменено: его клон считает дальше.
    clicks(&busy, 1);
    drop((busy, snap));
    slots.upkeep();
    assert_eq!(slots.get(0).expect("slot").db.l2_pending(), 0, "upkeep evicts once idle");
}

/// Модель бюджета (дизайн §3.1): под давлением `Shrink` рабочий набор
/// сужается до `SHRUNK_WORKING_SET`, а барьер поднимается при любом
/// исполнении L2 — не дожидаясь `EVICT_FACTOR × набор`.
#[test]
fn memory_pressure_shrinks_the_working_set_and_evicts_at_once() {
    use vect_perf::governor::{Pressure, override_pressure};
    let _serial = serial();
    let ws = NonZeroUsize::new(64).unwrap();
    let Some(slots) = slots_with(ws) else { return };
    let snap = slots.get(0).expect("slot");
    clicks(&snap, 2);
    drop(snap);
    assert_eq!(slots.target_working_set(), ws);
    let pending = slots.get(0).expect("slot").db.l2_pending();
    assert!(pending > 0 && pending <= 4 * 64, "below the normal barrier ({pending})");

    override_pressure(Some(Pressure::Shrink));
    let shrunk = slots.target_working_set();
    let snap = slots.get(0).expect("slot");
    override_pressure(None);
    assert_eq!(shrunk, vect_db::slot::SHRUNK_WORKING_SET);
    assert_eq!(snap.db.l2_pending(), 0, "under pressure the barrier evicts at any L2");
    assert_eq!(slots.barrier_stats().evicted, 1);
}
