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
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};

use tokio_util::sync::CancellationToken;
use vect_db::{Database, ImageInput, PatchError};
use vect_image::Image;
use vect_project::{
    FileMeta, Held, ImageRecord, PEER_WAIT, Project, annotation_va, canonical_path,
    input_annotation_key, is_share_or_device, open_patiently, prepare_image,
};

use super::{
    AppliedPatch, ImageId, ImageSlot, MAX_ATTEMPTS, OpenFailure, PatchOutcome, ProjectFailure,
    ProjectInfo, ReadError, Reexecuted, SlotBackend, StopOnDrop, kind_of, local_file_key,
    panic_text, paths_eq,
};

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
    let pdb = vect_db::sidecar_pdb(path);
    let opened = vect_db::open_path_with_pdb(path, pdb.as_deref());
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
    let slots = Arc::new(vect_db::slot::Slots::new("vectre-mcp.slot", working_set));
    slots.insert(OWN_ID, OwnDb { db, img, l2: Arc::default() }, |_| false);
    slots.shed_on_pressure(0);
    Ok(ImageSlot {
        path: shown,
        key,
        image,
        backend: SlotBackend::Own(OwnSlot {
            db: slots,
            ledger: Arc::new(Mutex::new(Ledger::default())),
            seeds: Mutex::new(Arc::from(Vec::<u64>::new())),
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

/// Открыть `.vectre` на запись, пока его держит другой владелец (UI):
/// частые попытки и заявка ожидания (RV-D 4) — писатель UI уступает файл
/// после текущего задания, а не держит его пачками, в щели между которыми
/// повторы почти не попадали. Звать из блокирующего потока.
fn open_project(path: &Path) -> Result<Held, vect_project::Error> {
    open_patiently(path, false, PEER_WAIT)
}

/// То же на чтение: общий замок, файл не меняется — старая схема не
/// мигрирует ради просмотра (RV-D 13).
fn open_project_read(path: &Path) -> Result<Held, vect_project::Error> {
    open_patiently(path, true, PEER_WAIT)
}

/// Размер, mtime и идентичность `.vectre` ([`FileMeta`]): изменились — кто-то
/// (UI, другой процесс) записал в проект или заменил файл переименованием
/// (HASH-1), кэш overlay устарел.
type FileStamp = FileMeta;

fn stamp_of(path: &Path) -> Option<FileStamp> {
    FileMeta::of(path).ok()
}

/// Что сервер помнит об открытом `.vectre`: путь и кэш прочитанного.
struct OpenProject {
    path: PathBuf,
    cache: Option<ProjectCache>,
}

/// Снимок таблиц проекта, сверяемый по [`FileStamp`].
#[derive(Clone)]
struct ProjectCache {
    stamp: Option<FileStamp>,
    images: Arc<[ImageRecord]>,
    names: Arc<BTreeMap<u64, Arc<BTreeMap<u64, String>>>>,
    seeds: Arc<BTreeMap<u64, Vec<u64>>>,
    /// Ключ слота → id образа в проекте: сопоставление пути может стоить
    /// `canonicalize`, и на каждый `functions` его не повторяем.
    ids: Arc<Mutex<BTreeMap<PathBuf, Option<u64>>>>,
}

impl ProjectCache {
    fn read(project: &Project, stamp: Option<FileStamp>) -> Result<Self, vect_project::Error> {
        let images: Arc<[ImageRecord]> = project.images()?.into();
        let mut names: BTreeMap<u64, BTreeMap<u64, String>> = BTreeMap::new();
        for ((id, rva), name) in project.names()? {
            names.entry(id).or_default().insert(rva, name);
        }
        let names = names.into_iter().map(|(id, m)| (id, Arc::new(m))).collect();
        Ok(Self {
            stamp,
            images,
            names: Arc::new(names),
            seeds: Arc::new(project.user_functions()?),
            ids: Arc::default(),
        })
    }

    fn id_of(&self, slot: &ImageSlot) -> Option<u64> {
        if let Some(&id) = self.ids.lock().unwrap_or_else(PoisonError::into_inner).get(&slot.key) {
            return id;
        }
        // Вне замка: `record_is` может звать `canonicalize`.
        let id = self.images.iter().find(|r| record_is(&r.path, &slot.key)).map(|r| r.id);
        self.ids.lock().unwrap_or_else(PoisonError::into_inner).insert(slot.key.clone(), id);
        id
    }
}

/// Открытые образы отдельного сервера и его проект.
pub(super) struct Headless {
    /// Рабочий набор L2 базы образа (MEM-2; `vectre-mcp --working-set`).
    working_set: std::num::NonZeroUsize,
    images: RwLock<BTreeMap<u32, Arc<ImageSlot>>>,
    next_id: AtomicU32,
    /// Только путь и кэш — замок держится на время работы с памятью, никогда
    /// на время ввода-вывода.
    project: Mutex<Option<OpenProject>>,
}

impl Headless {
    pub(super) fn new(working_set: std::num::NonZeroUsize) -> Self {
        Self {
            working_set,
            images: RwLock::default(),
            next_id: AtomicU32::new(0),
            project: Mutex::default(),
        }
    }

    fn project_state(&self) -> std::sync::MutexGuard<'_, Option<OpenProject>> {
        self.project.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn project_path(&self) -> Option<PathBuf> {
        self.project_state().as_ref().map(|p| p.path.clone())
    }

    pub(super) fn with_project<T>(
        &self,
        f: impl FnOnce(&Project) -> Result<T, ProjectFailure>,
    ) -> Result<T, ProjectFailure> {
        let path = self.project_path().ok_or(ProjectFailure::NoProject)?;
        let out = {
            let project = open_project(&path)?;
            f(&project)
        };
        self.invalidate(&path);
        out
    }

    /// Одно чтение открытого проекта (общий замок, без миграции).
    fn read_project<T>(
        &self,
        f: impl FnOnce(&Project) -> Result<T, ProjectFailure>,
    ) -> Result<T, ProjectFailure> {
        let path = self.project_path().ok_or(ProjectFailure::NoProject)?;
        let project = open_project_read(&path)?;
        f(&project)
    }

    fn invalidate(&self, path: &Path) {
        if let Some(p) = self.project_state().as_mut()
            && p.path == path
        {
            p.cache = None;
        }
    }

    /// Свежий кэш проекта: файл не менялся — из памяти, иначе одно открытие
    /// и чтение таблиц. `Ok(None)` — проекта нет. Не прочитался (файл занят
    /// дольше паузы повторов) — старый кэш, если он есть. Блокирующий.
    fn project_cache(&self) -> Result<Option<ProjectCache>, ProjectFailure> {
        let (path, cached) = match self.project_state().as_ref() {
            None => return Ok(None),
            Some(p) => (p.path.clone(), p.cache.clone()),
        };
        let stamp = stamp_of(&path);
        if let Some(c) = &cached
            && stamp.is_some()
            && c.stamp == stamp
        {
            return Ok(cached);
        }
        let fresh = open_project_read(&path).and_then(|p| ProjectCache::read(&p, stamp));
        match fresh {
            Ok(cache) => {
                if let Some(p) = self.project_state().as_mut()
                    && p.path == path
                {
                    p.cache = Some(cache.clone());
                }
                Ok(Some(cache))
            }
            Err(e) => match cached {
                Some(stale) => {
                    tracing::warn!(project = %path.display(), %e, "using cached project tables");
                    Ok(Some(stale))
                }
                None => Err(e.into()),
            },
        }
    }

    pub(super) fn overlay_for(
        &self,
        slot: &ImageSlot,
    ) -> Result<Option<Arc<BTreeMap<u64, String>>>, ProjectFailure> {
        let Some(cache) = self.project_cache()? else {
            return Ok(None);
        };
        let id = cache.id_of(slot);
        let seeds = id.and_then(|id| cache.seeds.get(&id)).map(Vec::as_slice).unwrap_or(&[]);
        slot.set_user_seeds(seeds);
        Ok(Some(id.and_then(|id| cache.names.get(&id).cloned()).unwrap_or_default()))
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
                if let Some(found) = images
                    .iter()
                    .find(|(_, s)| s.key == key)
                    .map(|(n, s)| (ImageId::from_number(*n), s.clone()))
                {
                    // Кто-то открыл тот же файл, пока мы читали: его база
                    // старше, наша — лишняя.
                    found
                } else {
                    let n = self.next_id.fetch_add(1, Ordering::Relaxed) + 1;
                    images.insert(n, slot.clone());
                    (ImageId::from_number(n), slot)
                }
            }
        };
        let warning =
            self.register(&slot).err().map(|e| format!("not added to the open project: {e}"));
        Ok((id, slot, warning))
    }

    /// Записать образ слота в открытый проект (если его там нет) и
    /// поставить его seed'ы. `Ok(None)` — проекта нет.
    fn register(&self, slot: &ImageSlot) -> Result<Option<u64>, ProjectFailure> {
        if self.project_path().is_none() {
            return Ok(None);
        }
        let find = |p: &Project| -> Result<Option<u64>, ProjectFailure> {
            Ok(p.images()?.into_iter().find(|r| record_is(&r.path, &slot.key)).map(|r| r.id))
        };
        let id = match self.read_project(find)? {
            Some(id) => id,
            None => {
                // Хеш образа — без открытого проекта (RV-D 15): многогигабайтный
                // дамп хешируется секунды, UI за это время не должен ждать файл.
                let sidecar = slot.key.with_extension("pdb");
                let pdb = sidecar.is_file().then_some(sidecar.as_path());
                let prepared = prepare_image(&slot.key, pdb)?;
                self.with_project(|p| match find(p)? {
                    // Кто-то записал его, пока мы хешировали.
                    Some(id) => Ok(id),
                    None => Ok(p.add_prepared(&prepared)?),
                })?
            }
        };
        self.overlay_for(slot)?;
        Ok(Some(id))
    }

    /// Id образа слота в открытом проекте — из свежего списка, одна
    /// сессия проекта с записью `write`. Та же сессия — никакого окна между
    /// «нашли id» и «записали» (проект не сменится посреди).
    pub(super) fn write_for_slot<T>(
        &self,
        slot: &ImageSlot,
        write: impl FnOnce(&Project, u64, u64) -> Result<T, vect_project::Error>,
        addr: u64,
    ) -> Result<T, ProjectFailure> {
        self.with_project(|p| {
            let id = p
                .images()?
                .into_iter()
                .find(|r| record_is(&r.path, &slot.key))
                .map(|r| r.id)
                .ok_or_else(|| ProjectFailure::NotInProject { path: slot.path.clone() })?;
            // База — из открытого образа, не чтением файла заново.
            let image = slot.image();
            Ok(write(p, id, input_annotation_key(addr, image.base(), kind_of(image)))?)
        })
    }

    pub(super) fn rename_overlay(
        &self,
        image_id: u64,
        addr: u64,
        name: &str,
    ) -> Result<(), ProjectFailure> {
        let rva = self.rva_of_record(image_id, addr)?;
        self.with_project(|p| {
            Self::require_image(p, image_id)?;
            p.rename_function(image_id, rva, name)?;
            Ok(())
        })
    }

    pub(super) fn set_comment_overlay(
        &self,
        image_id: u64,
        addr: u64,
        text: &str,
    ) -> Result<(), ProjectFailure> {
        let rva = self.rva_of_record(image_id, addr)?;
        self.with_project(|p| {
            Self::require_image(p, image_id)?;
            p.set_comment(image_id, rva, text)?;
            Ok(())
        })
    }

    /// RVA адреса `addr` образа `image_id` проекта. RV-D 18: запись
    /// читается в одной короткой сессии, база (возможно, разбором файла
    /// образа — секунды на большом дампе) — **без** открытого проекта;
    /// запись идёт второй короткой сессией. Id образа не переиспользуется,
    /// так что запись между сессиями не может стать другой.
    fn rva_of_record(&self, image_id: u64, addr: u64) -> Result<u64, ProjectFailure> {
        self.rva_of_record_with(image_id, addr, |rec| self.base_of_record(rec))
    }

    fn rva_of_record_with(
        &self,
        image_id: u64,
        addr: u64,
        base_of: impl FnOnce(&ImageRecord) -> Result<u64, ProjectFailure>,
    ) -> Result<u64, ProjectFailure> {
        let rec = self.read_project(|p| Self::require_image(p, image_id))?;
        Ok(input_annotation_key(addr, base_of(&rec)?, rec.kind))
    }

    fn require_image(p: &Project, image_id: u64) -> Result<ImageRecord, ProjectFailure> {
        p.image(image_id)?.ok_or_else(|| {
            ProjectFailure::Vectre(vect_project::Error::MissingPath(format!("image id {image_id}")))
        })
    }

    fn base_of_record(&self, rec: &ImageRecord) -> Result<u64, ProjectFailure> {
        if let Some(slot) =
            self.list().into_iter().map(|(_, s)| s).find(|s| record_is(&rec.path, &s.key))
        {
            return Ok(slot.image().base());
        }
        if is_share_or_device(&rec.path) {
            return Err(ProjectFailure::NotAFile { path: rec.path.display().to_string() });
        }
        let image = Image::open_path(&rec.path)
            .map_err(|e| vect_project::Error::NotAnImage(format!("{}: {e}", rec.path.display())))?;
        Ok(image.base())
    }

    pub(super) fn project_close(&self) -> bool {
        let closed = self.project_state().take().is_some();
        if closed {
            for (_, slot) in self.list() {
                slot.set_user_seeds(&[]);
            }
        }
        closed
    }

    pub(super) fn project_open(&self, path: &Path) -> Result<ProjectInfo, ProjectFailure> {
        guard_project_path(path)?;
        let shown = path.to_string_lossy().into_owned();
        let same = self.project_state().as_ref().is_some_and(|p| paths_eq(&p.path, path));
        if !same {
            // Проверить, что это проект, — и отпустить.
            let stamp = stamp_of(path);
            let cache = ProjectCache::read(&*open_project_read(path)?, stamp)?;
            *self.project_state() =
                Some(OpenProject { path: path.to_path_buf(), cache: Some(cache) });
        }
        self.sync_open_images()?;
        let images = self.project_cache()?.map_or(0, |c| c.images.len());
        Ok(ProjectInfo { path: shown, images })
    }

    pub(super) fn project_save(&self, path: &Path) -> Result<ProjectInfo, ProjectFailure> {
        guard_project_path(path)?;
        let shown = path.to_string_lossy().into_owned();
        let same = self.project_state().as_ref().is_some_and(|p| paths_eq(&p.path, path));
        if !same {
            if path.exists() {
                // Проверить, что это проект, — без записи и миграции.
                drop(open_project_read(path)?);
            } else {
                drop(Project::create(path)?);
            }
            *self.project_state() = Some(OpenProject { path: path.to_path_buf(), cache: None });
        }
        let mut failed = Vec::new();
        for (_, slot) in self.list() {
            if let Err(e) = self.register(&slot) {
                failed.push(format!("{}: {e}", slot.path));
            }
        }
        if !failed.is_empty() {
            return Err(ProjectFailure::Vectre(vect_project::Error::NotAVectre(format!(
                "saving {shown}: {}",
                failed.join("; ")
            ))));
        }
        let images = self.project_cache()?.map_or(0, |c| c.images.len());
        Ok(ProjectInfo { path: shown, images })
    }

    /// Seed'ы проекта — во все открытые образы (после смены проекта).
    fn sync_open_images(&self) -> Result<(), ProjectFailure> {
        for (_, slot) in self.list() {
            self.overlay_for(&slot)?;
        }
        Ok(())
    }

    fn find(&self, key: &Path) -> Option<(ImageId, Arc<ImageSlot>)> {
        self.images
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .find(|(_, s)| s.key == key)
            .map(|(n, s)| (ImageId::from_number(*n), s.clone()))
    }

    pub(super) fn close(&self, id: &ImageId) -> bool {
        let Some(n) = id.number() else { return false };
        self.images.write().unwrap_or_else(PoisonError::into_inner).remove(&n).is_some()
    }

    pub(super) fn get(&self, id: &ImageId) -> Option<Arc<ImageSlot>> {
        let n = id.number()?;
        self.images.read().unwrap_or_else(PoisonError::into_inner).get(&n).cloned()
    }

    pub(super) fn list(&self) -> Vec<(ImageId, Arc<ImageSlot>)> {
        self.images
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .map(|(n, s)| (ImageId::from_number(*n), s.clone()))
            .collect()
    }
}

fn guard_project_path(path: &Path) -> Result<(), ProjectFailure> {
    if is_share_or_device(path) {
        return Err(ProjectFailure::NotAFile { path: path.to_string_lossy().into_owned() });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use vect_project::Project;

    use super::{Headless, record_is};

    /// RV-D 18: база образа (разбор файла — секунды на большом дампе)
    /// ищется, пока проект **не** открыт: писатель UI в это время свободно
    /// открывает файл.
    #[test]
    fn the_image_base_is_looked_up_with_the_project_released() {
        let dir = std::env::temp_dir();
        let tag = format!("{}-{:?}", std::process::id(), std::thread::current().id());
        let vectre = dir.join(format!("vect-mcp-base-{tag}.vectre"));
        let img = dir.join(format!("vect-mcp-base-{tag}.dmp"));
        let _ = std::fs::remove_file(&vectre);
        std::fs::write(&img, b"MDMP\0\0").expect("sample");
        let id = {
            let project = Project::create(&vectre).expect("create");
            project.add_image(&img, None).expect("add")
        };
        let ws = Headless::new(vect_db::INTERACTIVE_WORKING_SET);
        ws.project_open(&vectre).expect("project_open");
        let rva = ws
            .rva_of_record_with(id, 0x1010, |_| {
                let ui = Project::open(&vectre);
                assert!(ui.is_ok(), "the project is held while the base is read");
                Ok(0x1000)
            })
            .expect("rva");
        assert_eq!(rva, 0x10);
        let _ = std::fs::remove_file(&vectre);
        let _ = std::fs::remove_file(&img);
    }

    #[test]
    fn a_share_or_device_path_from_a_vectre_is_never_touched() {
        let key = Path::new(r"C:\x\a.exe");
        for bad in [r"\\attacker\share\a.exe", r"\\.\pipe\x", "CON", r"relative\a.exe"] {
            assert!(!record_is(Path::new(bad), key), "{bad}");
        }
        assert!(record_is(key, key));
    }
}
