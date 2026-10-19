//! Бэкенд отдельного сервера (`vectre-mcp`): по своей базе на образ, снимки
//! для чтения, барьер записи для патча.
//!
//! MEM-2 (BD-11c, дизайн 2026-10-05 §3.2 п. 5): база образа — слот
//! [`vect_db::slot::Slots`], тот же код, что у пула GUI: рабочий набор L2
//! ([`vect_db::INTERACTIVE_WORKING_SET`]), вытеснение после каждого чтения,
//! когда клонов нет, барьер вытеснения под параллельными чтениями, сужение
//! набора под давлением памяти. До MEM-2 200 декомпиляций держали 2,85 ГБ
//! весь сеанс.
//!
//! Правило, на котором держится конкурентность (спек F §5, §9): **снимок
//! живёт только внутри одного `spawn_blocking` и никогда не ждёт мьютекса
//! `db`**. `patch` берёт `&mut Database`, а под ним — `zalsa_mut` salsa,
//! который блокируется, пока жив хоть один другой клон базы, отменяя его
//! запросы. Читатель ловит отмену ([`vect_db::catch_cancelled`]), отпускает
//! снимок и повторяет чтение на новой ревизии — клиент видит только ответ.
//! Снимок берётся *в блокирующем потоке*: если в этот момент идёт патч,
//! ждёт мьютекса блокирующий поток, а не исполнитель tokio.
//!
//! `.vectre` сервер **не держит открытым**: redb берёт на файл
//! исключительную блокировку, и UI, открывший тот же проект, не мог бы
//! писать, пока сервер жив. Каждая операция открывает проект, делает одну
//! транзакцию и закрывает его ([`Headless::with_project`]), повторяя
//! открытие с короткой паузой, пока файл занят другим владельцем. В памяти —
//! только путь и кэш overlay / seed'ов, сверяемый по размеру и mtime файла.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};

use tokio_util::sync::CancellationToken;
use vect_db::{Database, ImageInput, PatchError};
use vect_image::Image;
use vect_project::{
    FileMeta, Held, ImageRecord, PEER_WAIT, PreparedImage, Project, annotation_va, canonical_path,
    input_annotation_key, is_share_or_device, open_patiently, prepare_image,
};

mod project;
mod stamp_watch;
mod store;
#[cfg(test)]
mod tests;

use super::{
    AppliedPatch, ImageId, ImageSlot, MAX_ATTEMPTS, NoSuchImage, OpenFailure, PatchOutcome,
    ProjectFailure, ProjectInfo, ReadError, Reexecuted, SlotBackend, StopOnDrop, kind_of,
    local_file_key, panic_text, paths_eq,
};
use project::OpenProject;

/// Патч в журнале: байты и значения счётчиков [`Ledger`] в момент патча.
struct PatchRecord {
    addr: u64,
    old: Vec<u8>,
    new: Vec<u8>,
    at: Reexecuted,
}

/// Журнал слота — под **одним** мьютексом. Патчи и счётчики исполнений
/// читаются и пишутся всегда вместе; два замка дали бы порядок захвата,
/// который надо помнить, а перепутанный порядок — взаимную блокировку между
/// читателем, заканчивающим `with_db`, и патчем, держащим `db`.
///
/// Исполнения хранятся **счётчиками**, а не именами: журнал живёт весь сеанс,
/// и список имён после первого патча рос бы с каждым чтением.
#[derive(Default)]
struct Ledger {
    patches: Vec<PatchRecord>,
    /// Сколько `cfg` / `vir_ssa` исполнилось с первого патча.
    totals: Reexecuted,
    /// Сколько раз менялись пользовательские seed'ы — часть версии списка
    /// функций ([`OwnSlot::version`]).
    seed_generation: u64,
}

impl Ledger {
    fn record(&mut self, names: Vec<String>) {
        // Считать не от чего: без патчей счёт никому не нужен.
        if self.patches.is_empty() {
            return;
        }
        for name in names {
            match name.split('(').next().unwrap_or("") {
                "cfg" => self.totals.cfg += 1,
                "vir_ssa" => self.totals.vir_ssa += 1,
                _ => {}
            }
        }
    }
}

/// База образа в слоте [`vect_db::slot::Slots`] (единственный, id
/// [`OWN_ID`]).
#[derive(Clone)]
struct OwnDb {
    db: Database,
    img: ImageInput,
    l2: Arc<vect_db::slot::L2Upkeep>,
}

impl vect_db::slot::SlotDb for OwnDb {
    fn database(&self) -> &Database {
        &self.db
    }

    fn database_mut(&mut self) -> &mut Database {
        &mut self.db
    }

    fn l2(&self) -> &vect_db::slot::L2Upkeep {
        &self.l2
    }
}

/// Id единственного слота в карте образа.
const OWN_ID: u64 = 0;

/// Своя база слота: база, журнал патчей, seed'ы, счёт живых снимков.
pub(super) struct OwnSlot {
    /// `Arc` — чтобы блокирующее замыкание [`Self::with_db`] взяло снимок
    /// само, не заставляя исполнитель tokio ждать барьера во время патча.
    db: Arc<vect_db::slot::Slots<OwnDb>>,
    /// `Arc` — чтобы блокирующее замыкание [`Self::with_db`] записало
    /// исполнившиеся запросы само, до возврата: будущее, уроненное отменой,
    /// уже не вернётся, а имена, снятые `take_executed` с общего буфера,
    /// иначе пропали бы вместе с ним — и `reexecuted_since` недосчитал бы.
    ledger: Arc<Mutex<Ledger>>,
    /// Пользовательские seed'ы (VA), которые сейчас стоят во входе базы.
    seeds: Mutex<Arc<[u64]>>,
    /// MCP-2: решения пользователя об областях кода (VA, не `auto`), которые
    /// сейчас стоят во входе базы — те же, что у GUI и `vectre --project`.
    regions: Mutex<Arc<[(u64, vect_db::RegionPolicy)]>>,
    /// Живые снимки [`Self::with_db`] — см. [`ImageSlot::live_snapshots`].
    live: Arc<AtomicUsize>,
    /// Взведённый засов чтения — только для тестов (фича `test-hooks`,
    /// [`ImageSlot::hold_next_read`]).
    #[cfg(feature = "test-hooks")]
    pub(super) read_hold: Mutex<Option<Arc<crate::test_hooks::ReadHold>>>,
    /// Взведённый засов «до остановки» — только для тестов
    /// ([`ImageSlot::hold_next_read_until_stopped`]).
    #[cfg(feature = "test-hooks")]
    pub(super) stop_hold: Mutex<Option<Arc<crate::test_hooks::StopHold>>>,
}

/// Счёт живого снимка: вычитается на выходе блокирующего замыкания, и при
/// панике тоже.
struct LiveSnapshot(Arc<AtomicUsize>);

impl LiveSnapshot {
    fn new(live: &Arc<AtomicUsize>) -> Self {
        live.fetch_add(1, Ordering::SeqCst);
        Self(Arc::clone(live))
    }
}

impl Drop for LiveSnapshot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// CAS-1: корень кэша анализа процесса ([`super::Workspace::set_analysis_cache`]).
static CACHE_ROOT: std::sync::RwLock<Option<PathBuf>> = std::sync::RwLock::new(None);

pub(super) fn set_cache_root(root: Option<PathBuf>) {
    *CACHE_ROOT.write().unwrap_or_else(std::sync::PoisonError::into_inner) = root;
}

pub(super) fn cache_root() -> Option<PathBuf> {
    CACHE_ROOT.read().unwrap_or_else(std::sync::PoisonError::into_inner).clone()
}

/// Включить кэш анализа у только что открытой базы: тождество образца — как
/// ключ его хранилища (`vect_project::hash_file`), до клонов.
fn enable_cache(db: &mut vect_db::Database, img: vect_db::ImageInput, path: &Path) {
    let Some(root) = cache_root() else { return };
    let identity = match vect_project::hash_file(path) {
        Ok(id) => id,
        Err(e) => {
            tracing::info!(target: "vect_cas", path = %path.display(), %e, "analysis cache off: no sample identity");
            return;
        }
    };
    match vect_db::open_cache(&root, None) {
        Ok(cache) => {
            let state = vect_db::enable_cache(db, img, cache, identity);
            if state != vect_db::CacheState::On {
                tracing::info!(target: "vect_cas", path = %path.display(), ?state, "analysis cache not serving");
            }
        }
        Err(e) => {
            tracing::warn!(target: "vect_cas", root = %root.display(), %e, "analysis cache unavailable")
        }
    }
}

/// Открыть файл в свой слот: чтение, разбор, база.
pub(super) fn open_slot(
    path: &Path,
    key: PathBuf,
    working_set: std::num::NonZeroUsize,
) -> Result<ImageSlot, OpenFailure> {
    let shown = path.to_string_lossy().into_owned();
    // LOG-1: чтение и разбор в блокирующем потоке — CPU этого потока.
    let meter = vect_perf::PhaseMeter::start(vect_perf::CpuSource::Thread);
    let file_size = std::fs::metadata(&key).ok().map(|m| m.len());
    let opened = vect_db::open_path_with_sidecar(path, &vect_image::Cancel::none());
    let (outcome, parsed) = match &opened {
        Ok((db, img)) => (vect_perf::Outcome::Completed, Some(vect_db::open_stats(img.parsed(db)))),
        Err(_) => (vect_perf::Outcome::Failed, None),
    };
    let open_report = vect_perf::PerfReport::measured(
        vect_perf::Phase::Open,
        vect_perf::image_name(path),
        None,
        outcome,
        &meter.finish(),
        vect_perf::Detail::Open(vect_perf::OpenStats { file_size, parsed }),
    );
    vect_perf::publish(open_report.clone());
    let (mut db, img) =
        opened.map_err(|source| OpenFailure::Parse { path: shown.clone(), source })?;
    let image = img.parsed(&db).clone();
    // MEM-2: рабочий набор L2 — сейчас, пока клонов нет.
    db.set_decomp_working_set(working_set);
    enable_cache(&mut db, img, path);
    let slots = Arc::new(vect_db::slot::Slots::new("vectre-mcp.slot", working_set));
    slots.insert(OWN_ID, OwnDb { db, img, l2: Arc::default() }, |_| false);
    slots.shed_on_pressure(0);
    Ok(ImageSlot {
        path: shown,
        key,
        image,
        id: std::sync::OnceLock::new(),
        backend: SlotBackend::Own(OwnSlot {
            db: slots,
            ledger: Arc::new(Mutex::new(Ledger::default())),
            seeds: Mutex::new(Arc::from(Vec::<u64>::new())),
            regions: Mutex::new(Arc::from(Vec::new())),
            live: Arc::new(AtomicUsize::new(0)),
            #[cfg(feature = "test-hooks")]
            read_hold: Mutex::new(None),
            #[cfg(feature = "test-hooks")]
            stop_hold: Mutex::new(None),
        }),
        open_reports: vec![open_report],
    })
}

impl OwnSlot {
    pub(super) fn live_snapshots(&self) -> usize {
        self.live.load(Ordering::SeqCst)
    }

    /// Контракт — [`ImageSlot::with_db`].
    pub(super) async fn with_db<T, F>(
        &self,
        ct: CancellationToken,
        root: String,
        f: F,
    ) -> Result<T, ReadError>
    where
        T: Send + 'static,
        F: Fn(&Database, ImageInput) -> T + Send + Sync + 'static,
    {
        let f = Arc::new(f);
        for _ in 0..MAX_ATTEMPTS {
            if ct.is_cancelled() {
                return Err(ReadError::Cancelled);
            }
            // RV-H 21: отмена запроса останавливает само вычисление (флаг
            // задания и локальная отмена salsa снимка), а не только
            // следующую попытку. Страж — и на уроненное будущее (задачу
            // `TaskManager` роняет по TTL): работа без читателя не живёт.
            let stop = vect_db::QueryStop::named(root.clone());
            let _stop_on_drop = StopOnDrop(stop.clone());
            let f = f.clone();
            let db = self.db.clone();
            let ledger = self.ledger.clone();
            let live = self.live.clone();
            #[cfg(feature = "test-hooks")]
            let hold = self.read_hold.lock().unwrap_or_else(PoisonError::into_inner).take();
            #[cfg(feature = "test-hooks")]
            let stop_hold = self.stop_hold.lock().unwrap_or_else(PoisonError::into_inner).take();
            let running = stop.clone();
            let mut work = tokio::task::spawn_blocking(move || {
                // Карта не снимает свой слот: `None` — только на всякий
                // случай, как отмена (попытка повторится).
                let OwnDb { db: snap, img, .. } = db.get(OWN_ID)?;
                let live = LiveSnapshot::new(&live);
                let slots = db;
                let db = snap;
                #[cfg(feature = "test-hooks")]
                if let Some(hold) = &hold {
                    hold.wait_for_write(&db);
                }
                #[cfg(feature = "test-hooks")]
                if let Some(hold) = &stop_hold {
                    hold.wait_for_stop(&running);
                }
                let out = vect_db::catch_cancelled(|| running.run(&db, || f(&db, img)));
                #[cfg(feature = "test-hooks")]
                if let Some(hold) = &hold {
                    hold.finish(out.is_none());
                }
                // Буфер общий для всех клонов: сюда попадает и то, что
                // исполнили соседние снимки, — счётчик пересчётов от этого
                // только честнее.
                let executed = db.take_executed();
                // Снимок — прочь до замка журнала: патч, держащий `db` и
                // ждущий снимки, не должен видеть нас с журналом в руках.
                drop(db);
                // MEM-2: вытеснить L2, если клонов больше нет.
                slots.upkeep();
                if !executed.is_empty() {
                    ledger.lock().unwrap_or_else(PoisonError::into_inner).record(executed);
                }
                drop(live);
                out
            });
            // Отмена — ответ сразу: блокирующий поток, остановленный
            // `stop`, отпускает снимок сам (счёт — `live_snapshots`).
            let out = tokio::select! {
                biased;
                joined = &mut work => joined.map_err(|e| ReadError::Panicked(panic_text(e)))?,
                () = ct.cancelled() => {
                    stop.stop();
                    return Err(ReadError::Cancelled);
                }
            };
            if let Some(v) = out {
                return Ok(v);
            }
            // MEM-1b: остановил сторож памяти — отказ с причиной, не повтор.
            if let Some(refusal) = stop.refusal() {
                return Err(ReadError::MemoryCeiling(refusal.to_string()));
            }
            // Патч отменил снимок — повторяем на новой ревизии (или
            // отменили нас — тогда отказ на входе следующей попытки).
        }
        Err(ReadError::Starved(MAX_ATTEMPTS))
    }

    fn ledger(&self) -> std::sync::MutexGuard<'_, Ledger> {
        self.ledger.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Контракт — [`ImageSlot::patch`].
    pub(super) fn patch(&self, addr: u64, bytes: &[u8]) -> Result<PatchOutcome, PatchError> {
        let written = self.db.write(OWN_ID, 0, |g| -> Result<_, PatchError> {
            let old = old_bytes(&g.db, addr, bytes.len());
            vect_db::patch(&mut g.db, addr, bytes)?;
            // `take_executed` под тем же барьером: всё, что исполнилось до
            // патча, патчу не принадлежит. Журнал — до возврата слота.
            let before = g.db.take_executed();
            self.log_patch(addr, bytes, old, before);
            Ok(())
        });
        written.expect("the own slot is never removed")?;
        Ok(PatchOutcome { applied: bytes.len() })
    }

    fn log_patch(&self, addr: u64, bytes: &[u8], old: Option<Vec<u8>>, before: Vec<String>) {
        let mut ledger = self.ledger();
        ledger.record(before);
        let at = ledger.totals;
        ledger.patches.push(PatchRecord {
            addr,
            old: old.unwrap_or_default(),
            new: bytes.to_vec(),
            at,
        });
    }

    /// Контракт — [`ImageSlot::set_user_seeds`]; `base` — база образа.
    pub(super) fn set_user_seeds(&self, base: u64, rvas: &[u64]) -> bool {
        let mut vas: Vec<u64> = rvas.iter().map(|&key| annotation_va(key, base)).collect();
        vas.sort_unstable();
        vas.dedup();
        let mut current = self.seeds.lock().unwrap_or_else(PoisonError::into_inner);
        if **current == *vas {
            return false;
        }
        let vas: Arc<[u64]> = Arc::from(vas);
        self.db.write(OWN_ID, 0, |g| {
            let img = g.img;
            vect_db::set_user_seeds(&mut g.db, img, Arc::clone(&vas));
            self.ledger().seed_generation += 1;
        });
        *current = vas;
        true
    }

    /// MCP-2: решения об областях проекта (ключ проекта → `auto` /
    /// `include` / `exclude`) во вход базы; без изменений — ничего.
    pub(super) fn set_region_policy(&self, base: u64, words: &BTreeMap<u64, String>) -> bool {
        let mut policy: Vec<(u64, vect_db::RegionPolicy)> = words
            .iter()
            .filter_map(|(&key, word)| {
                let p = vect_db::RegionPolicy::from_key(word)?;
                (p != vect_db::RegionPolicy::Auto).then_some((annotation_va(key, base), p))
            })
            .collect();
        policy.sort_unstable_by_key(|(va, _)| *va);
        let mut current = self.regions.lock().unwrap_or_else(PoisonError::into_inner);
        if **current == *policy {
            return false;
        }
        let policy: Arc<[(u64, vect_db::RegionPolicy)]> = Arc::from(policy);
        self.db.write(OWN_ID, 0, |g| {
            let img = g.img;
            vect_db::set_region_policy(&mut g.db, img, Arc::clone(&policy));
        });
        *current = policy;
        true
    }

    /// Контракт — [`ImageSlot::patches`].
    pub(super) fn patches(&self) -> Vec<AppliedPatch> {
        let ledger = self.ledger();
        ledger
            .patches
            .iter()
            .map(|p| AppliedPatch {
                addr: p.addr,
                old: p.old.clone(),
                new: p.new.clone(),
                reexecuted_since: Reexecuted {
                    cfg: ledger.totals.cfg.saturating_sub(p.at.cfg),
                    vir_ssa: ledger.totals.vir_ssa.saturating_sub(p.at.vir_ssa),
                },
            })
            .collect()
    }

    pub(super) fn patch_count(&self) -> usize {
        self.ledger().patches.len()
    }

    /// Контракт — [`ImageSlot::version`].
    pub(super) fn version(&self) -> u64 {
        let ledger = self.ledger();
        ledger.patches.len() as u64 + ledger.seed_generation
    }
}

/// Байты, которые сейчас лежат по `addr` (со страницы-владельца; `None`,
/// если адрес не в коде или патч не помещается в страницу — тогда и сам
/// `patch` откажет).
fn old_bytes(db: &Database, addr: u64, len: usize) -> Option<Vec<u8>> {
    use vect_db::Db as _;
    let page = db.pages().page_at(addr)?;
    let off = usize::try_from(addr - page.start(db)).ok()?;
    page.bytes(db).get(off..off.checked_add(len)?).map(<[u8]>::to_vec)
}

/// Тот же файл, что открыт в слоте с каноническим путём `key`? `stored` —
/// путь из `.vectre`, то есть **недоверенные данные**: сетевой путь или
/// устройство не трогаются вовсе (ни `canonicalize`, ни `open` — утечка
/// NTLM по `\\host\share`, вечное чтение `CON`), относительный — тоже.
pub(super) fn record_is(stored: &Path, key: &Path) -> bool {
    if stored == key {
        return true;
    }
    if is_share_or_device(stored) || !stored.is_absolute() {
        return false;
    }
    canonical_path(stored).is_ok_and(|c| c == key)
}

/// Открытые образы и книга их идентификаторов — под одним замком: номер
/// слота и номер в книге — один.
#[derive(Default)]
struct Images {
    slots: BTreeMap<u32, Arc<ImageSlot>>,
    book: super::ids::IdBook,
}

impl Images {
    fn find(&self, key: &Path) -> Option<(ImageId, Arc<ImageSlot>)> {
        let n = self.book.find(key)?;
        Some((self.book.get(n)?.id.clone(), Arc::clone(self.slots.get(&n)?)))
    }
}

/// Открытые образы отдельного сервера и его проект.
pub(super) struct Headless {
    /// Рабочий набор L2 базы образа (MEM-2; `vectre-mcp --working-set`).
    working_set: std::num::NonZeroUsize,
    images: RwLock<Images>,
    /// Только путь и кэш — замок держится на время работы с памятью, никогда
    /// на время ввода-вывода.
    project: Mutex<Option<OpenProject>>,
    /// SCR-2: хранилища образцов без проекта ([`store`]).
    stores: store::Stores,
}

impl Headless {
    pub(super) fn new(working_set: std::num::NonZeroUsize) -> Self {
        Self {
            working_set,
            images: RwLock::default(),
            project: Mutex::default(),
            stores: store::Stores::default(),
        }
    }

    pub(super) fn open_registered(
        &self,
        path: &Path,
    ) -> Result<(ImageId, Arc<ImageSlot>, Option<String>), OpenFailure> {
        let key = local_file_key(path, &canonical_path)?;
        let (id, slot) = match self.find(&key) {
            Some(found) => found,
            None => {
                // Чтение и разбор — вне замка: kernel32 разбирается не мгновенно.
                let slot = Arc::new(open_slot(path, key.clone(), self.working_set)?);
                let mut images = self.images.write().unwrap_or_else(PoisonError::into_inner);
                if let Some(found) = images.find(&key) {
                    // Кто-то открыл тот же файл, пока мы читали: его база
                    // старше, наша — лишняя.
                    found
                } else {
                    let n = images.book.issue(&key, || slot.path.clone());
                    let id = images.book.get(n).map(|e| e.id.clone()).expect("just issued");
                    let _ = slot.id.set(id.clone());
                    images.slots.insert(n, Arc::clone(&slot));
                    (id, slot)
                }
            }
        };
        let warning =
            self.register(&slot).err().map(|e| format!("not added to the open project: {e}"));
        Ok((id, slot, warning))
    }

    fn find(&self, key: &Path) -> Option<(ImageId, Arc<ImageSlot>)> {
        self.images.read().unwrap_or_else(PoisonError::into_inner).find(key)
    }

    /// Закрыть образ по любому имени (`ids`); `false` — такого нет.
    pub(super) fn close(&self, id: &ImageId) -> bool {
        let mut images = self.images.write().unwrap_or_else(PoisonError::into_inner);
        let Some(n) = images.book.lookup(&id.0) else { return false };
        images.book.remove(n);
        images.slots.remove(&n).is_some()
    }

    /// Слот по любому имени образа — или почему его нет (неоднозначное имя
    /// файла — со списком идентификаторов).
    pub(super) fn resolve(&self, id: &ImageId) -> Result<Arc<ImageSlot>, NoSuchImage> {
        let images = self.images.read().unwrap_or_else(PoisonError::into_inner);
        let n = images.book.resolve(&id.0).map_err(|m| m.into_error(id))?;
        images.slots.get(&n).cloned().ok_or_else(|| super::ids::unknown(id))
    }

    pub(super) fn list(&self) -> Vec<(ImageId, Arc<ImageSlot>)> {
        let images = self.images.read().unwrap_or_else(PoisonError::into_inner);
        images
            .slots
            .iter()
            .filter_map(|(n, s)| Some((images.book.get(*n)?.id.clone(), Arc::clone(s))))
            .collect()
    }
}
