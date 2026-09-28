//! Открытые образы сервера: по одной базе на образ, снимки для чтения,
//! мьютекс для патча.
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
//! Протокол 2026-07-28 сессий не имеет, и SDK обслуживает его без
//! состояния, — поэтому открытые образы живут в сервере ([`Workspace`]) и
//! общие для всех клиентов.
//!
//! `.vectre` сервер **не держит открытым**: redb берёт на файл
//! исключительную блокировку, и UI, открывший тот же проект, не мог бы
//! писать, пока сервер жив. Каждая операция открывает проект, делает одну
//! транзакцию и закрывает его ([`Workspace::with_project`]), повторяя
//! открытие с короткой паузой, пока файл занят другим владельцем. В памяти —
//! только путь и кэш overlay / seed'ов, сверяемый по размеру и mtime файла.

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};

use tokio_util::sync::CancellationToken;
use vect_db::{Database, ImageInput, OpenError, PatchError};
use vect_image::Image;
use vect_project::{
    FileMeta, Held, ImageKind, ImageRecord, PEER_WAIT, Project, annotation_va, canonical_path,
    input_annotation_key, is_share_or_device, open_patiently, prepare_image,
};

/// Вид образа для [`input_annotation_key`]: у дампа адрес ниже базы — VA.
fn kind_of(image: &Image) -> ImageKind {
    if image.is_dump() { ImageKind::Minidump } else { ImageKind::Pe }
}

/// Идентификатор открытого образа — `img1`, `img2`, … на время жизни
/// сервера. Повторный `open` того же файла возвращает тот же идентификатор.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ImageId(pub String);

impl ImageId {
    fn from_number(n: u32) -> Self {
        ImageId(format!("img{n}"))
    }

    fn number(&self) -> Option<u32> {
        self.0.strip_prefix("img")?.parse().ok()
    }
}

impl fmt::Display for ImageId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Ошибка `open`. Тексты — те же, что печатает `vectre` через `anyhow`
/// (`reading {path}: …` / `parsing {path}: …`): у сервера и командной строки
/// один голос.
#[derive(Debug, thiserror::Error)]
pub enum OpenFailure {
    #[error("reading {path}: {source}")]
    Read { path: String, source: std::io::Error },
    #[error("parsing {path}: {source}")]
    Parse { path: String, source: OpenError },
    /// Сетевой путь (`\\host\share\…`), устройство (`CON`, `\\.\pipe\…`)
    /// или каталог: см. [`Workspace::open`].
    #[error(
        "{path}: сетевые пути и устройства не открываются, каталоги тоже — только обычный файл"
    )]
    NotAFile { path: String },
}

/// Ошибка чтения на снимке — то, что не ошибка ядра.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ReadError {
    /// Клиент отменил запрос (`notifications/cancelled`) до того, как снимок
    /// ответил; ответа по спеку MCP не будет.
    #[error("request cancelled")]
    Cancelled,
    /// Замыкание запаниковало в блокирующем потоке. Сервер продолжает жить;
    /// текст паники — для диагностики.
    #[error("the query panicked: {0}")]
    Panicked(String),
    /// Патчи отменяли снимок `N` попыток подряд. Предел нужен, потому что
    /// `rmcp` не роняет будущее обработчика при отмене, а рабочее
    /// пространство общее для всех клиентов: без предела один читатель
    /// под непрерывным потоком чужих патчей крутился бы вечно.
    #[error("запрос отменялся патчами {0} раз подряд")]
    Starved(usize),
}

/// Сколько раз [`ImageSlot::with_db`] повторяет `f` после отмены патчем,
/// прежде чем сдаться с [`ReadError::Starved`].
pub const MAX_ATTEMPTS: usize = 8;

/// Что сделал `patch`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PatchOutcome {
    /// Сколько байт записано (длина патча; патч без изменений тоже считается
    /// применённым — адрес проверен, байты те же).
    pub applied: usize,
}

/// Сколько запросов исполнилось заново — по именам `cfg` и `vir_ssa`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Reexecuted {
    pub cfg: usize,
    pub vir_ssa: usize,
}

/// Запись журнала патчей образа.
///
/// `reexecuted_since` — **с момента патча до момента вопроса**, а не в момент
/// патча: сразу после `patch` ни один запрос не исполняется (salsa ленива),
/// и число растёт по мере того, как читатели спрашивают базу снова. Это то,
/// что исполнил *любой* читатель после патча, включая первые счёты никогда
/// не считавшихся запросов, — «пересчётом» оно становится только после
/// прогрева. Ворота 3 читают его после `ssa` всех функций.
///
/// Счёт приблизительный с двух сторон, и обе — в большую сторону. Читатель,
/// чей запрос закончился *до* патча, отдаёт имена в журнал уже после того,
/// как патч, отпустив базу, записал себя: `take_executed` под замком `db`
/// сужает это окно (всё, что было в буфере на момент патча, патчу не
/// принадлежит), но не закрывает — имена, снятые читателем с буфера до
/// патча и донесённые до журнала после, ложатся на счёт патча. И снимок,
/// который патч отменил посреди запроса, уже сообщил `WillExecute` того
/// запроса, в котором его застали: повтор на новой ревизии исполняет его
/// снова, и журнал считает его дважды.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppliedPatch {
    pub addr: u64,
    pub old: Vec<u8>,
    pub new: Vec<u8>,
    pub reexecuted_since: Reexecuted,
}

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
    /// функций ([`ImageSlot::version`]).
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

/// Открытый образ: база, разобранный образ, журнал патчей.
pub struct ImageSlot {
    /// Путь, как его дал клиент, — ровно то, что `vectre` печатает в
    /// заголовках. Идентичность файла — по [`Self::key`].
    pub path: String,
    /// Канонический путь ([`vect_project::canonical_path`]) — тот же вид,
    /// в котором `.vectre` хранит пути образов.
    key: PathBuf,
    /// Разобранный образ — тот же `Arc`, что в `ImageInput.parsed`; читается
    /// без базы и без замка.
    image: Arc<Image>,
    /// `Arc` — чтобы блокирующее замыкание [`Self::with_db`] взяло снимок
    /// само, не заставляя исполнитель tokio ждать мьютекса во время патча.
    db: Arc<Mutex<(Database, ImageInput)>>,
    /// `Arc` — чтобы блокирующее замыкание [`Self::with_db`] записало
    /// исполнившиеся запросы само, до возврата: будущее, уроненное отменой,
    /// уже не вернётся, а имена, снятые `take_executed` с общего буфера,
    /// иначе пропали бы вместе с ним — и `reexecuted_since` недосчитал бы.
    ledger: Arc<Mutex<Ledger>>,
    /// Пользовательские seed'ы (VA), которые сейчас стоят во входе базы.
    seeds: Mutex<Arc<[u64]>>,
    /// Живые снимки [`Self::with_db`] — см. [`Self::live_snapshots`].
    live: Arc<AtomicUsize>,
    /// Взведённый засов чтения — только для тестов (фича `test-hooks`,
    /// [`Self::hold_next_read`]).
    #[cfg(feature = "test-hooks")]
    read_hold: Mutex<Option<Arc<crate::test_hooks::ReadHold>>>,
    /// Взведённый засов «до остановки» — только для тестов
    /// ([`Self::hold_next_read_until_stopped`]).
    #[cfg(feature = "test-hooks")]
    stop_hold: Mutex<Option<Arc<crate::test_hooks::StopHold>>>,
    /// LOG-1: отчёт об открытии этого слота (чтение и разбор) — в `_meta`
    /// ответа `open`.
    open_report: vect_perf::PerfReport,
}

/// Остановить чтение, чьё будущее уронено ([`ImageSlot::with_db`]).
struct StopOnDrop(vect_db::QueryStop);

impl Drop for StopOnDrop {
    fn drop(&mut self) {
        self.0.stop();
    }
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

impl fmt::Debug for ImageSlot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ImageSlot")
            .field("path", &self.path)
            .field("bits", &self.bits())
            .field("patches", &self.patch_count())
            .finish_non_exhaustive()
    }
}

impl ImageSlot {
    fn open(path: &Path, key: PathBuf) -> Result<Self, OpenFailure> {
        let shown = path.to_string_lossy().into_owned();
        // LOG-1: чтение и разбор в блокирующем потоке — CPU этого потока.
        let meter = vect_perf::PhaseMeter::start(vect_perf::CpuSource::Thread);
        let file_size = std::fs::metadata(&key).ok().map(|m| m.len());
        let pdb = vect_db::sidecar_pdb(path);
        let opened = vect_db::open_path_with_pdb(path, pdb.as_deref());
        let (outcome, parsed) = match &opened {
            Ok((db, img)) => {
                (vect_perf::Outcome::Completed, Some(vect_db::open_stats(img.parsed(db))))
            }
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
        let (db, img) =
            opened.map_err(|source| OpenFailure::Parse { path: shown.clone(), source })?;
        let image = img.parsed(&db).clone();
        Ok(ImageSlot {
            path: shown,
            key,
            image,
            db: Arc::new(Mutex::new((db, img))),
            ledger: Arc::new(Mutex::new(Ledger::default())),
            seeds: Mutex::new(Arc::from(Vec::<u64>::new())),
            live: Arc::new(AtomicUsize::new(0)),
            #[cfg(feature = "test-hooks")]
            read_hold: Mutex::new(None),
            #[cfg(feature = "test-hooks")]
            stop_hold: Mutex::new(None),
            open_report,
        })
    }

    /// Отчёт об открытии слота (LOG-1).
    pub fn open_report(&self) -> &vect_perf::PerfReport {
        &self.open_report
    }

    /// Сколько снимков [`Self::with_db`] живо прямо сейчас: от клона базы до
    /// записи журнала после него. Ноль — ни один запрос не держит базу, и
    /// [`Self::patch`] ляжет без ожидания, а [`Self::patches`] уже учёл всё
    /// исполненное. Явный сигнал «обход отпустил снимок» для тестов отмены
    /// вместо ожидания по часам.
    pub fn live_snapshots(&self) -> usize {
        self.live.load(Ordering::SeqCst)
    }

    /// Взвести засов чтения ([`crate::test_hooks::ReadHold`]): следующая
    /// попытка [`Self::with_db`] встанет со снимком в руках, пока патч не
    /// поднимет флаг записи. Только фича `test-hooks`.
    #[cfg(feature = "test-hooks")]
    pub fn hold_next_read(&self) -> Arc<crate::test_hooks::ReadHold> {
        let hold = crate::test_hooks::ReadHold::new();
        *self.read_hold.lock().unwrap_or_else(PoisonError::into_inner) = Some(hold.clone());
        hold
    }

    /// Взвести засов остановки ([`crate::test_hooks::StopHold`]): следующая
    /// попытка [`Self::with_db`], взяв снимок, встанет до замыкания, пока
    /// её не остановят (отмена запроса), — и только тогда исполнит его.
    /// Только фича `test-hooks`.
    #[cfg(feature = "test-hooks")]
    pub fn hold_next_read_until_stopped(&self) -> Arc<crate::test_hooks::StopHold> {
        let hold = crate::test_hooks::StopHold::new();
        *self.stop_hold.lock().unwrap_or_else(PoisonError::into_inner) = Some(hold.clone());
        hold
    }

    /// Разобранный образ: разрядность, база, точка входа, секции — без
    /// базы и без замка.
    pub fn image(&self) -> &Image {
        &self.image
    }

    pub fn bits(&self) -> u32 {
        self.image.bits()
    }

    /// Выполнить `f` на снимке в `spawn_blocking`. Если патч отменил снимок
    /// посреди запроса, `f` повторяется на новом снимке — не больше
    /// [`MAX_ATTEMPTS`] раз, дальше [`ReadError::Starved`]; `ct` — токен
    /// запроса MCP: проверяется перед каждой попыткой, а погашенный посреди
    /// попытки останавливает само вычисление ([`vect_db::QueryStop`]: флаг
    /// задания потока и локальная отмена salsa снимка — запрос
    /// раскручивается на ближайшем входе в запрос или пробе) и отвечает
    /// [`ReadError::Cancelled`] сразу, не дожидаясь блокирующего потока.
    /// Уроненное будущее `with_db` останавливает вычисление так же.
    ///
    /// После `f` снимок отдаёт `take_executed()` в журнал слота — в том же
    /// блокирующем потоке, уже отпустив снимок, — так [`Self::patches`]
    /// знает, что пересчиталось после каждого патча, даже если будущее
    /// `with_db` уронено, не дождавшись ответа.
    pub async fn with_db<T>(
        &self,
        ct: CancellationToken,
        f: impl Fn(&Database, ImageInput) -> T + Send + Sync + 'static,
    ) -> Result<T, ReadError>
    where
        T: Send + 'static,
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
            let stop = vect_db::QueryStop::new();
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
                let (db, img, live) = {
                    let g = db.lock().unwrap_or_else(PoisonError::into_inner);
                    (g.0.clone(), g.1, LiveSnapshot::new(&live))
                };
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
            // Патч отменил снимок — повторяем на новой ревизии (или
            // отменили нас — тогда отказ на входе следующей попытки).
        }
        Err(ReadError::Starved(MAX_ATTEMPTS))
    }

    fn ledger(&self) -> std::sync::MutexGuard<'_, Ledger> {
        self.ledger.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Записать `bytes` по адресу `addr` под мьютексом базы. Блокируется,
    /// пока живые снимки не отпустят базу (salsa отменяет их запросы), —
    /// звать из `spawn_blocking`, не с исполнителя tokio.
    pub fn patch(&self, addr: u64, bytes: &[u8]) -> Result<PatchOutcome, PatchError> {
        let mut g = self.db.lock().unwrap_or_else(PoisonError::into_inner);
        let old = old_bytes(&g.0, addr, bytes.len());
        vect_db::patch(&mut g.0, addr, bytes)?;
        // `take_executed` под тем же замком: всё, что исполнилось до патча,
        // патчу не принадлежит.
        let before = g.0.take_executed();
        let mut ledger = self.ledger();
        ledger.record(before);
        let at = ledger.totals;
        ledger.patches.push(PatchRecord {
            addr,
            old: old.unwrap_or_default(),
            new: bytes.to_vec(),
            at,
        });
        Ok(PatchOutcome { applied: bytes.len() })
    }

    /// Поставить пользовательские seed'ы проекта (RVA) во вход базы — те же,
    /// что UI кладёт через `set_user_seeds` при открытии образа. Без
    /// изменений — ничего не делает; иначе ждёт, пока снимки отпустят базу,
    /// как [`Self::patch`], — звать из `spawn_blocking`. `true` — seed'ы
    /// поменялись (и версия списка функций выросла).
    pub fn set_user_seeds(&self, rvas: &[u64]) -> bool {
        let base = self.image.base();
        let mut vas: Vec<u64> = rvas.iter().map(|&key| annotation_va(key, base)).collect();
        vas.sort_unstable();
        vas.dedup();
        let mut current = self.seeds.lock().unwrap_or_else(PoisonError::into_inner);
        if **current == *vas {
            return false;
        }
        let vas: Arc<[u64]> = Arc::from(vas);
        let mut g = self.db.lock().unwrap_or_else(PoisonError::into_inner);
        let img = g.1;
        vect_db::set_user_seeds(&mut g.0, img, Arc::clone(&vas));
        self.ledger().seed_generation += 1;
        drop(g);
        *current = vas;
        true
    }

    /// Журнал патчей в порядке применения, с числом пересчётов после каждого
    /// (см. [`AppliedPatch`]).
    pub fn patches(&self) -> Vec<AppliedPatch> {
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

    pub fn patch_count(&self) -> usize {
        self.ledger().patches.len()
    }

    /// Версия списка для курсора страницы — число патчей плюс число смен
    /// seed'ов, **звать из замыкания [`Self::with_db`]**, пока снимок жив.
    /// Там она точна: [`Self::patch`] и [`Self::set_user_seeds`] пишут
    /// журнал под замком `db`, поэтому всё, что легло до клона снимка, уже в
    /// журнале; а новая запись, пока снимок жив, не ложится — `zalsa_mut`
    /// ждёт, когда отпустят все клоны. Прочитанная до снимка (на
    /// исполнителе) версия могла отстать от данных — страница новых данных
    /// со старым штампом, который следующий запрос отверг бы как `stale`.
    /// Ждёт только замок журнала, короткий; замка `db` здесь нет — порядок
    /// `db` → `ledger` не нарушен.
    pub fn version(&self) -> u64 {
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

fn panic_text(e: tokio::task::JoinError) -> String {
    if !e.is_panic() {
        return e.to_string();
    }
    let payload = e.into_panic();
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_owned()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "non-string panic payload".to_owned()
    }
}

/// Тот же файл, что открыт в слоте с каноническим путём `key`? `stored` —
/// путь из `.vectre`, то есть **недоверенные данные**: сетевой путь или
/// устройство не трогаются вовсе (ни `canonicalize`, ни `open` — утечка
/// NTLM по `\\host\share`, вечное чтение `CON`), относительный — тоже.
fn record_is(stored: &Path, key: &Path) -> bool {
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

/// Сводка открытого или сохранённого проекта.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectInfo {
    pub path: String,
    pub images: usize,
}

/// Ошибка `project_open` / `project_save` и записей в проект.
#[derive(Debug, thiserror::Error)]
pub enum ProjectFailure {
    #[error(
        "{path}: сетевые пути и устройства не открываются, каталоги тоже — только обычный файл"
    )]
    NotAFile { path: String },
    #[error("no project open (run `project_open` or `project_save` first)")]
    NoProject,
    #[error("`{path}` is not in the open project (run `project_save` first)")]
    NotInProject { path: String },
    #[error("{0}")]
    Vectre(#[from] vect_project::Error),
}

/// Открытые образы сервера.
#[derive(Default)]
pub struct Workspace {
    images: RwLock<BTreeMap<u32, Arc<ImageSlot>>>,
    next_id: AtomicU32,
    /// Только путь и кэш — замок держится на время работы с памятью, никогда
    /// на время ввода-вывода.
    project: Mutex<Option<OpenProject>>,
}

impl Workspace {
    pub fn new() -> Self {
        Self::default()
    }

    fn project_state(&self) -> std::sync::MutexGuard<'_, Option<OpenProject>> {
        self.project.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Путь открытого `.vectre`, если он есть.
    pub fn project_path(&self) -> Option<PathBuf> {
        self.project_state().as_ref().map(|p| p.path.clone())
    }

    /// Одна операция записи над открытым проектом: открыть `.vectre` (с
    /// повтором, пока его держит другой владелец), `f`, закрыть. Кэш после
    /// неё сбрасывается — `f` могла писать. Звать из блокирующего потока.
    /// Долгое (разбор, хеш образа) — **не** в `f`: пока она идёт, файл
    /// заперт для UI.
    pub fn with_project<T>(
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

    /// Overlay имён образа из открытого проекта и — попутно — его
    /// пользовательские seed'ы во входе базы (как у UI). `None` — проекта
    /// нет; образа нет в проекте — пустая карта. Блокирующий: зовётся из
    /// `spawn_blocking` **до** `with_db` (смена seed'ов ждёт, пока снимки
    /// отпустят базу).
    pub fn overlay_for(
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

    /// Открыть образ: прочитать файл, разобрать, завести базу. Тот же файл
    /// (по каноническому пути) — тот же идентификатор и та же база, с её
    /// патчами; `path` слота остаётся тем, каким его дали в первый раз.
    ///
    /// Открывается только обычный файл на локальном диске. Сетевой путь
    /// (`\\host\share\…`) отвергается **до** `canonicalize`: тот сам
    /// открывает файл, и для чужого хоста это SMB-сессия с NTLM-ответом
    /// пользователя сервера — утечка хеша по одному аргументу `open`.
    /// Устройство (`CON`, `\\.\pipe\…`) отвергается до `read`: чтение
    /// с него держало бы блокирующий поток вечно. Каталог — просто не файл.
    ///
    /// Открытый проект получает образ в список (ошибка — в лог; вызывающий,
    /// которому она нужна, зовёт [`Self::open_registered`]).
    pub fn open(&self, path: &Path) -> Result<(ImageId, Arc<ImageSlot>), OpenFailure> {
        let (id, slot, warning) = self.open_registered(path)?;
        if let Some(w) = warning {
            tracing::warn!(image = %slot.path, "{w}");
        }
        Ok((id, slot))
    }

    /// [`Self::open`] плюс текст ошибки записи образа в открытый проект —
    /// образ открыт, но в `.vectre` не попал (файл занят, диск, …).
    pub fn open_registered(
        &self,
        path: &Path,
    ) -> Result<(ImageId, Arc<ImageSlot>, Option<String>), OpenFailure> {
        let key = local_file_key(path, &canonical_path)?;
        let (id, slot) = match self.find(&key) {
            Some(found) => found,
            None => {
                // Чтение и разбор — вне замка: kernel32 разбирается не мгновенно.
                let slot = Arc::new(ImageSlot::open(path, key.clone())?);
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
    fn write_for_slot(
        &self,
        slot: &ImageSlot,
        write: impl FnOnce(&Project, u64, u64) -> Result<(), vect_project::Error>,
        addr: u64,
    ) -> Result<u64, ProjectFailure> {
        self.with_project(|p| {
            let id = p
                .images()?
                .into_iter()
                .find(|r| record_is(&r.path, &slot.key))
                .map(|r| r.id)
                .ok_or_else(|| ProjectFailure::NotInProject { path: slot.path.clone() })?;
            // База — из открытого образа, не чтением файла заново.
            let image = slot.image();
            write(p, id, input_annotation_key(addr, image.base(), kind_of(image)))?;
            Ok(id)
        })
    }

    /// Overlay-имя функции образа слота; пустое `name` снимает overlay.
    /// `addr` — как у CLI (часто PDB VA); ключ в redb — RVA. Возвращает id
    /// образа в проекте.
    pub fn rename_in_project(
        &self,
        slot: &ImageSlot,
        addr: u64,
        name: &str,
    ) -> Result<u64, ProjectFailure> {
        self.write_for_slot(slot, |p, id, rva| p.rename_function(id, rva, name), addr)
    }

    /// Комментарий по адресу образа слота; пустой `text` — удалить
    /// (`Project::set_comment` пишет маркер удаления в журнал, `undo` вернёт).
    pub fn comment_in_project(
        &self,
        slot: &ImageSlot,
        addr: u64,
        text: &str,
    ) -> Result<u64, ProjectFailure> {
        self.write_for_slot(slot, |p, id, rva| p.set_comment(id, rva, text), addr)
    }

    /// Overlay-имя по id образа проекта. База — из открытого образа того же
    /// файла; если он не открыт — разбором файла из `.vectre` (путь —
    /// недоверенные данные: сетевой путь или устройство отвергаются).
    pub fn rename_overlay(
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

    /// Overlay-комментарий по id образа проекта — контракт [`Self::rename_overlay`].
    pub fn set_comment_overlay(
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

    /// Закрыть открытый `.vectre`: сервер его и так не держит — забывается
    /// путь и кэш, seed'ы проекта уходят из баз открытых образов. `false` —
    /// проект и так не был открыт.
    pub fn project_close(&self) -> bool {
        let closed = self.project_state().take().is_some();
        if closed {
            for (_, slot) in self.list() {
                slot.set_user_seeds(&[]);
            }
        }
        closed
    }

    /// Открыть существующий `.vectre`. Потерянный path образа — диагностика, не wipe.
    pub fn project_open(&self, path: &Path) -> Result<ProjectInfo, ProjectFailure> {
        self.guard_project_path(path)?;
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

    /// Создать или открыть `.vectre` и дописать открытые образы рабочего
    /// пространства. Образ, который записать не удалось, — ошибка со
    /// списком таких образов (не молчание).
    pub fn project_save(&self, path: &Path) -> Result<ProjectInfo, ProjectFailure> {
        self.guard_project_path(path)?;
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

    fn guard_project_path(&self, path: &Path) -> Result<(), ProjectFailure> {
        let shown = path.to_string_lossy().into_owned();
        if is_share_or_device(path) {
            return Err(ProjectFailure::NotAFile { path: shown });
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

    /// Закрыть образ; `false`, если такого нет. Идущие на нём чтения
    /// доживают на своих снимках — база освобождается с последним из них.
    pub fn close(&self, id: &ImageId) -> bool {
        let Some(n) = id.number() else { return false };
        self.images.write().unwrap_or_else(PoisonError::into_inner).remove(&n).is_some()
    }

    pub fn get(&self, id: &ImageId) -> Option<Arc<ImageSlot>> {
        let n = id.number()?;
        self.images.read().unwrap_or_else(PoisonError::into_inner).get(&n).cloned()
    }

    /// Открытые образы по возрастанию идентификатора.
    pub fn list(&self) -> Vec<(ImageId, Arc<ImageSlot>)> {
        self.images
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .map(|(n, s)| (ImageId::from_number(*n), s.clone()))
            .collect()
    }
}

/// Ключ слота для [`Workspace::open_registered`]: канонический путь
/// обычного локального файла. Сетевой путь и устройство отвергаются по
/// тексту **до** `canon` (тот открыл бы файл — SMB с NTLM-ответом, вечное
/// чтение `CON`); сетевой диск (`Z:` → `\\?\UNC\…`) и ссылка на устройство
/// видны только в канонической форме — вторая проверка после. `canon` —
/// параметр, чтобы тест видел, что до него не дошло.
fn local_file_key(
    path: &Path,
    canon: &dyn Fn(&Path) -> std::io::Result<PathBuf>,
) -> Result<PathBuf, OpenFailure> {
    let shown = path.to_string_lossy().into_owned();
    let not_a_file = || OpenFailure::NotAFile { path: shown.clone() };
    if is_share_or_device(path) {
        return Err(not_a_file());
    }
    let key = canon(path).unwrap_or_else(|_| path.to_path_buf());
    if is_share_or_device(&key) {
        return Err(not_a_file());
    }
    let meta = std::fs::metadata(&key)
        .map_err(|source| OpenFailure::Read { path: shown.clone(), source })?;
    if !meta.is_file() {
        return Err(not_a_file());
    }
    Ok(key)
}

/// Путь `.vectre`, данный клиентом, — тот же файл? Пути клиента уже прошли
/// [`is_share_or_device`], `canonicalize` на них безопасен.
fn paths_eq(a: &Path, b: &Path) -> bool {
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(x), Ok(y)) => x == y,
        _ => a == b,
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use vect_project::Project;

    use super::{OpenFailure, Workspace, local_file_key, record_is};

    /// Сетевой путь и устройство отвергаются по тексту, `canonicalize` не
    /// зовётся вовсе (RV-F1: раньше это проверяла граница «< 2 с» в
    /// `workspace_test`, а SMB-рукопожатие к `\\localhost` бывает и
    /// быстрее); сетевой диск виден по канонической форме.
    #[test]
    fn shares_and_devices_are_refused_before_canonicalize() {
        let never = |p: &Path| -> std::io::Result<std::path::PathBuf> {
            panic!("canonicalize reached for {}", p.display())
        };
        for bad in [
            r"\\localhost\c$\Windows\System32\notepad.exe",
            r"\\.\pipe\vectre-nope",
            r"\\?\UNC\localhost\c$\x.exe",
            "//localhost/c$/x.exe",
            "CON",
        ] {
            let r = local_file_key(Path::new(bad), &never);
            assert!(matches!(r, Err(OpenFailure::NotAFile { .. })), "{bad}: {r:?}");
        }
        let mapped = |_: &Path| Ok(std::path::PathBuf::from(r"\\?\UNC\host\share\x.exe"));
        let r = local_file_key(Path::new(r"Z:\x.exe"), &mapped);
        assert!(matches!(r, Err(OpenFailure::NotAFile { .. })), "mapped drive: {r:?}");
    }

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
        let ws = Workspace::new();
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
