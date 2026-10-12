//! MEM-1b: сторож памяти процесса (дизайн 2026-10-05, §2.7f, C5) — последняя
//! линия после бюджетов MEM-1a: поток опрашивает частные байты процесса
//! (`PrivateUsage`, `crate::sys::private_bytes`) раз в [`POLL`], лестница
//! давления относительно потолка ([`Pressure`]) зовёт зарегистрированных
//! [`Shedder`]-ов, а на «срыве» ([`Pressure::Trip`]) останавливает идущую
//! работу с наибольшим ростом памяти — её [`Ticket`] получает отказ
//! [`Refusal`] (`memory_ceiling`): процесс жив, ответ задания говорит почему.
//! Корень сорвавшейся работы помнится: повтор того же корня отказывает
//! сразу, пока пользователь не повторит явно ([`enter`] с `retry`) или не
//! сменит потолок ([`Governor::set_ceiling`]).
//!
//! Общий для GUI, `vectre-mcp` и `vectre`: хост ставит его один раз
//! ([`install`]) с потолком ([`Ceiling`]) и, если ОС даёт, защитой машины —
//! Job Object с тем же пределом ([`limit_process_memory`], C6: при отказе
//! сторожа выделение сверх потолка не проходит, машина не уходит в
//! исчерпание commit). Хлебные крошки (`crumbs`): что считалось, когда
//! процесс кончился не сам, — при следующем старте ([`Governor::previous_runs`]).
//!
//! Сторож ловит только рост, проходящий через точки отмены (вход запроса,
//! пробы ядер); ядро, выделяющее гигабайты внутри одного вызова без пробы,
//! он не остановит — это закрывает бюджет ядра (`kernel_memory` в
//! `hostile_gate`, ≤ 512 МБ на вызов) и Job Object.

mod crumbs;
mod metrics;
mod os;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, Weak};
use std::time::{Duration, Instant};

pub use crumbs::PreviousRun;
pub use os::{limit_process_memory, physical_ram, process_created};

/// Гибибайт.
pub const GIB: u64 = 1 << 30;

/// Период опроса частных байт. Рост 3 ГБ/с (INV-1) × (10 мс + отмена
/// ≤ 200 мс + раскрутка) ≈ 0,7 ГБ — меньше зазора между срывом и потолком
/// ([`Ceiling::trip_at`]).
pub const POLL: Duration = Duration::from_millis(10);

/// Сколько сторож ждёт, пока остановленная работа отпустит память, прежде
/// чем остановить следующую.
const GRACE: Duration = Duration::from_millis(250);

/// Потолок частных байт процесса.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ceiling {
    pub hard: u64,
}

impl Ceiling {
    /// Наименьший допустимый потолок настройки.
    pub const MIN: u64 = 2 * GIB;

    /// Потолок по умолчанию для машины с `ram` байт: `min(0,6 × RAM, RAM −
    /// 4 ГиБ)`, не ниже [`Self::MIN`] (дизайн §2.7f, как в ST).
    #[must_use]
    pub fn default_for(ram: u64) -> Self {
        Self { hard: (ram / 10 * 6).min(ram.saturating_sub(4 * GIB)).max(Self::MIN) }
    }

    /// Допустимые значения настройки: `[2 ГиБ, 0,9 × RAM]`.
    #[must_use]
    pub fn range(ram: u64) -> (u64, u64) {
        (Self::MIN, (ram / 10 * 9).max(Self::MIN))
    }

    /// `hard`, сжатый в [`Self::range`].
    #[must_use]
    pub fn clamped(hard: u64, ram: u64) -> Self {
        let (lo, hi) = Self::range(ram);
        Self { hard: hard.clamp(lo, hi) }
    }

    /// Порог срыва: `hard − max(1 ГиБ, 10 %)` — зазор на рост за время
    /// опроса и отмены.
    #[must_use]
    pub fn trip_at(self) -> u64 {
        self.hard.saturating_sub(GIB.max(self.hard / 10))
    }

    /// Давление при `used` частных байт: `< 0,70` — норма, `< 0,80` —
    /// ужаться, до порога срыва — сбрасывать, дальше — срыв.
    #[must_use]
    pub fn pressure(self, used: u64) -> Pressure {
        if used >= self.trip_at() {
            Pressure::Trip
        } else if used >= self.hard / 10 * 8 {
            Pressure::Shed
        } else if used >= self.hard / 10 * 7 {
            Pressure::Shrink
        } else {
            Pressure::Normal
        }
    }
}

/// Лестница давления (дизайн §3.1; действия ступеней Shrink/Shed — MEM-2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Pressure {
    Normal = 0,
    Shrink = 1,
    Shed = 2,
    Trip = 3,
}

impl Pressure {
    fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Normal,
            1 => Self::Shrink,
            2 => Self::Shed,
            _ => Self::Trip,
        }
    }
}

/// Хост, сбрасывающий память по ступеням лестницы (рабочий набор L2,
/// снимки, фоновая работа — MEM-2). Зовётся с потока сторожа при смене
/// ступени, в порядке приоритета регистрации (меньше — раньше).
pub trait Shedder: Send + Sync {
    fn level(&self, p: Pressure);
}

/// Почему работа не идёт: `memory_ceiling`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    /// Частные байты процесса в момент решения.
    pub used: u64,
    pub ceiling: u64,
    /// Что считалось (корень работы хоста).
    pub root: String,
    /// `true` — тот же корень уже срывался, работа не начата.
    pub repeat: bool,
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let gib = |b: u64| b as f64 / GIB as f64;
        if self.repeat {
            write!(
                f,
                "memory_ceiling: {} stopped at the memory ceiling before and is not \
                 repeated automatically (ceiling {:.1} GiB; retry or raise the ceiling)",
                self.root,
                gib(self.ceiling)
            )
        } else {
            write!(
                f,
                "memory_ceiling: {} stopped — the process used {:.1} GiB of the {:.1} GiB \
                 memory ceiling",
                self.root,
                gib(self.used),
                gib(self.ceiling)
            )
        }
    }
}

/// Остановить работу (поднять её флаг отмены). Зовётся с потока сторожа.
pub type Stop = Box<dyn Fn() + Send + Sync>;

struct Running {
    root: String,
    at_entry: u64,
    stop: Stop,
    tripped: Arc<Mutex<Option<Refusal>>>,
}

struct Inner {
    hard: AtomicU64,
    level: AtomicU8,
    running: Mutex<BTreeMap<u64, Running>>,
    next: AtomicU64,
    tripped_roots: Mutex<HashSet<String>>,
    last_trip: Mutex<Option<Instant>>,
    shedders: Mutex<Vec<(u8, Arc<dyn Shedder>)>>,
    crumbs: Option<crumbs::Crumbs>,
    previous: Vec<PreviousRun>,
    /// Частные байты процесса (тесты подменяют источник).
    used: fn() -> Option<u64>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Частные байты процесса сейчас (`PrivateUsage`) — то, что меряет сторож.
#[must_use]
pub fn private_now() -> Option<u64> {
    crate::sys::private_bytes().map(|(cur, _)| cur)
}

/// Сторож памяти процесса. Клон — та же сущность.
#[derive(Clone)]
pub struct Governor(Arc<Inner>);

impl Governor {
    /// Сторож с потоком опроса раз в `poll`; крошки — в `crumbs_dir`
    /// (`None` — без крошек). Поток живёт, пока жив хоть один клон.
    #[must_use]
    pub fn new(ceiling: Ceiling, poll: Duration, crumbs_dir: Option<PathBuf>) -> Self {
        Self::with_source(ceiling, poll, crumbs_dir, private_now)
    }

    fn with_source(
        ceiling: Ceiling,
        poll: Duration,
        crumbs_dir: Option<PathBuf>,
        used: fn() -> Option<u64>,
    ) -> Self {
        let (crumbs, previous) = match crumbs_dir {
            Some(dir) => {
                let previous = crumbs::harvest(&dir);
                (Some(crumbs::Crumbs::new(dir)), previous)
            }
            None => (None, Vec::new()),
        };
        let inner = Arc::new(Inner {
            hard: AtomicU64::new(ceiling.hard),
            level: AtomicU8::new(Pressure::Normal as u8),
            running: Mutex::new(BTreeMap::new()),
            next: AtomicU64::new(1),
            tripped_roots: Mutex::new(HashSet::new()),
            last_trip: Mutex::new(None),
            shedders: Mutex::new(Vec::new()),
            crumbs,
            previous,
            used,
        });
        let weak = Arc::downgrade(&inner);
        let spawned = std::thread::Builder::new()
            .name("vect-governor".into())
            .spawn(move || watch(&weak, poll));
        if let Err(err) = spawned {
            tracing::warn!(%err, "memory governor thread not started — no memory ceiling");
        }
        Self(inner)
    }

    #[must_use]
    pub fn ceiling(&self) -> Ceiling {
        Ceiling { hard: self.0.hard.load(Ordering::Relaxed) }
    }

    /// Новый потолок (настройка): забывает сорвавшиеся корни и, если
    /// процесс в Job Object сторожа, двигает и его предел.
    pub fn set_ceiling(&self, ceiling: Ceiling) {
        self.0.hard.store(ceiling.hard, Ordering::Relaxed);
        lock(&self.0.tripped_roots).clear();
        os::update_job_limit(ceiling.hard);
    }

    /// Ступень давления по последнему опросу.
    #[must_use]
    pub fn pressure(&self) -> Pressure {
        Pressure::from_u8(self.0.level.load(Ordering::Relaxed))
    }

    /// Хост сбрасывает память по ступеням; `prio` — меньше раньше.
    pub fn register(&self, prio: u8, shedder: Arc<dyn Shedder>) {
        let mut s = lock(&self.0.shedders);
        s.push((prio, shedder));
        s.sort_by_key(|(p, _)| *p);
    }

    /// Прошлые запуски, кончившиеся посреди работы (крошки мёртвых
    /// процессов, найденные при старте).
    #[must_use]
    pub fn previous_runs(&self) -> &[PreviousRun] {
        &self.0.previous
    }

    /// Начать работу `root`; `stop` останавливает её (поднимает флаг
    /// отмены, который видят пробы запросов). Корень, уже срывавшийся, —
    /// отказ сразу, если не `retry` (явный повтор пользователя).
    ///
    /// # Errors
    /// [`Refusal`] с `repeat` — корень срывался раньше.
    pub fn enter(&self, root: &str, retry: bool, stop: Stop) -> Result<Ticket, Refusal> {
        {
            let mut roots = lock(&self.0.tripped_roots);
            if retry {
                roots.remove(root);
            } else if roots.contains(root) {
                return Err(Refusal {
                    used: (self.0.used)().unwrap_or(0),
                    ceiling: self.ceiling().hard,
                    root: root.to_owned(),
                    repeat: true,
                });
            }
        }
        let id = self.0.next.fetch_add(1, Ordering::Relaxed);
        let tripped = Arc::new(Mutex::new(None));
        let running = Running {
            root: root.to_owned(),
            at_entry: (self.0.used)().unwrap_or(0),
            stop,
            tripped: Arc::clone(&tripped),
        };
        lock(&self.0.running).insert(id, running);
        if let Some(c) = &self.0.crumbs {
            c.touch();
        }
        Ok(Ticket { gov: Some(Arc::downgrade(&self.0)), id, tripped })
    }

    /// Процесс кончается штатно: крошка не нужна (иначе следующий старт
    /// назвал бы работу, прерванную выходом, сорвавшейся).
    pub fn exit_clean(&self) {
        if let Some(c) = &self.0.crumbs {
            c.remove();
        }
    }
}

/// Идущая работа под сторожем; снимается при уничтожении.
pub struct Ticket {
    gov: Option<Weak<Inner>>,
    id: u64,
    tripped: Arc<Mutex<Option<Refusal>>>,
}

impl Ticket {
    /// Билет без сторожа (сторож не поставлен): срыва не бывает.
    #[must_use]
    pub fn inert() -> Self {
        Self { gov: None, id: 0, tripped: Arc::default() }
    }

    /// Работу остановил сторож — почему.
    #[must_use]
    pub fn tripped(&self) -> Option<Refusal> {
        lock(&self.tripped).clone()
    }
}

impl Drop for Ticket {
    fn drop(&mut self) {
        if let Some(inner) = self.gov.as_ref().and_then(Weak::upgrade) {
            lock(&inner.running).remove(&self.id);
            if let Some(c) = &inner.crumbs {
                c.touch();
            }
        }
    }
}

/// Поток сторожа: опрос, ступени, срыв, крошки, графики профайлера
/// ([`metrics`]).
fn watch(weak: &Weak<Inner>, poll: Duration) {
    let mut gauges = metrics::Gauges::new();
    loop {
        std::thread::sleep(poll);
        let Some(inner) = weak.upgrade() else { return };
        let Some(used) = (inner.used)() else { continue };
        let ceiling = Ceiling { hard: inner.hard.load(Ordering::Relaxed) };
        let p = ceiling.pressure(used);
        gauges.sample(used, ceiling.hard, p);
        let before = Pressure::from_u8(inner.level.swap(p as u8, Ordering::Relaxed));
        if p != before {
            tracing::info!(target: "vect_perf::governor", ?p, used, ceiling = ceiling.hard, "memory pressure");
            let shedders: Vec<Arc<dyn Shedder>> =
                lock(&inner.shedders).iter().map(|(_, s)| Arc::clone(s)).collect();
            for s in shedders {
                s.level(p);
            }
        }
        if p == Pressure::Trip {
            trip(&inner, used, ceiling);
        }
        if let Some(c) = &inner.crumbs {
            let running = lock(&inner.running);
            c.flush(running.values().map(|r| r.root.as_str()), used, ceiling.hard);
        }
    }
}

/// Срыв: остановить работу с наибольшим ростом с её начала (давняя работа
/// при равном — первой), если прошлая остановка уже отпущена или прошла
/// [`GRACE`].
fn trip(inner: &Inner, used: u64, ceiling: Ceiling) {
    let mut last = lock(&inner.last_trip);
    if last.is_some_and(|t| t.elapsed() < GRACE) {
        return;
    }
    let running = lock(&inner.running);
    let victim = running
        .iter()
        .filter(|(_, r)| lock(&r.tripped).is_none())
        .max_by_key(|(id, r)| (used.saturating_sub(r.at_entry), std::cmp::Reverse(**id)));
    let Some((_, r)) = victim else { return };
    let refusal = Refusal { used, ceiling: ceiling.hard, root: r.root.clone(), repeat: false };
    tracing::warn!(target: "vect_perf::governor", "{refusal}");
    *lock(&r.tripped) = Some(refusal);
    lock(&inner.tripped_roots).insert(r.root.clone());
    (r.stop)();
    *last = Some(Instant::now());
}

static GLOBAL: OnceLock<Governor> = OnceLock::new();

/// Поставить сторож процесса (один раз; повтор возвращает уже стоящий):
/// поток опроса, крошки в `crumbs_dir`, Job Object с пределом `ceiling` —
/// провал Job Object (нет прав, политика) — предупреждение, сторож работает
/// без него. Возвращает сторож и итог Job Object.
pub fn install(
    ceiling: Ceiling,
    crumbs_dir: Option<PathBuf>,
) -> (&'static Governor, Result<(), String>) {
    install_with(ceiling, crumbs_dir, true)
}

/// [`install`]; `job_object == false` — без Job Object (ворота и тесты:
/// процесс теста делят другие случаи, предел ОС уронил бы их всех).
pub fn install_with(
    ceiling: Ceiling,
    crumbs_dir: Option<PathBuf>,
    job_object: bool,
) -> (&'static Governor, Result<(), String>) {
    let mut job = Ok(());
    let gov = GLOBAL.get_or_init(|| {
        if job_object {
            job = limit_process_memory(ceiling.hard);
        } else {
            job = Err("not requested".to_owned());
        }
        if let Err(err) = &job {
            tracing::warn!(%err, "Job Object memory limit not set — the governor works without it");
        }
        Governor::new(ceiling, POLL, crumbs_dir)
    });
    (gov, job)
}

/// Сторож процесса, если поставлен.
#[must_use]
pub fn global() -> Option<&'static Governor> {
    GLOBAL.get()
}

/// Подмена ступени для тестов (`u8::MAX` — нет подмены).
static PRESSURE_OVERRIDE: AtomicU8 = AtomicU8::new(u8::MAX);

/// Ступень давления процесса сейчас (MEM-2: по ней хосты сужают рабочий
/// набор L2, вытесняют снимки и отказывают переписям): подмена теста, иначе
/// сторож процесса, без сторожа — [`Pressure::Normal`].
#[must_use]
pub fn current_pressure() -> Pressure {
    match PRESSURE_OVERRIDE.load(Ordering::Relaxed) {
        u8::MAX => global().map_or(Pressure::Normal, Governor::pressure),
        v => Pressure::from_u8(v),
    }
}

/// Тесты и замеры: ступень давления вместо сторожа (`None` — снять).
#[doc(hidden)]
pub fn override_pressure(p: Option<Pressure>) {
    PRESSURE_OVERRIDE.store(p.map_or(u8::MAX, |p| p as u8), Ordering::Relaxed);
}

/// [`Governor::enter`] у сторожа процесса; без сторожа — [`Ticket::inert`].
///
/// # Errors
/// Как у [`Governor::enter`].
pub fn enter(root: &str, retry: bool, stop: Stop) -> Result<Ticket, Refusal> {
    match global() {
        Some(g) => g.enter(root, retry, stop),
        None => Ok(Ticket::inert()),
    }
}

/// Каталог крошек по умолчанию: `<каталог приложения>\crumbs`
/// ([`crate::app_dir::app_dir`]: `VECTRE_APP_DIR`, папка exe или
/// `%LOCALAPPDATA%\VectRE`, APPDIR).
#[must_use]
pub fn default_crumbs_dir() -> Option<PathBuf> {
    crate::app_dir::app_dir().map(|d| d.join("crumbs"))
}

/// Сторож процесса хоста командной строки (`vectre`, `vectre-mcp`): потолок
/// из флага `--memory-ceiling` (ГиБ; `None` — по умолчанию для машины),
/// крошки — в [`default_crumbs_dir`]. Строки для журнала хоста: потолок,
/// Job Object, прошлые запуски, кончившиеся посреди работы.
pub fn install_for_host(ceiling_gib: Option<u64>) -> (&'static Governor, Vec<String>) {
    // APPDIR: прежний `%LOCALAPPDATA%\VectRE` переезжает до сбора крошек —
    // крошки старого места тоже доходят до отчёта.
    let moved = crate::app_dir::migrate_legacy().map(crate::app_dir::Migration::lines);
    let ceiling = ceiling_for(ceiling_gib.map(|g| g.saturating_mul(GIB)));
    let (gov, job) = install(ceiling, default_crumbs_dir());
    let gib = gov.ceiling().hard as f64 / GIB as f64;
    let mut lines = vec![match job {
        Ok(()) => format!("memory ceiling {gib:.1} GiB (governor + Job Object)"),
        Err(err) => format!("memory ceiling {gib:.1} GiB (governor only — Job Object: {err})"),
    }];
    lines.extend(moved.into_iter().flatten());
    lines.extend(gov.previous_runs().iter().map(ToString::to_string));
    (gov, lines)
}

/// Потолок хоста: явный (`setting`, байты) в допустимых пределах, иначе по
/// умолчанию для этой машины; RAM неизвестна — 16 ГиБ как оценка.
#[must_use]
pub fn ceiling_for(setting: Option<u64>) -> Ceiling {
    let ram = physical_ram().unwrap_or(16 * GIB);
    setting.map_or_else(|| Ceiling::default_for(ram), |hard| Ceiling::clamped(hard, ram))
}
