//! Файловые пробы хаба на небольшом пуле потоков: есть ли файл, размер,
//! вид по магии, sha256 свободного семпла, `*.vectre` в каталоге проектов.
//! UI-поток диска не касается: тысячи `metadata` и хэш гигабайтного дампа
//! идут здесь, результаты забираются пачкой в начале кадра.
//!
//! **Дешёвое вперёд, хэш не держит остальных** (RV-H 32). Раньше один
//! поток шёл по очереди, и хэш дампа в 1 ГиБ задерживал каждую проверку
//! «есть ли файл» за ним. Теперь [`WORKERS`] потоков берут из двух очередей:
//! дешёвые пробы (`metadata` + 4 байта магии, скан каталога) — всегда
//! первыми; хэш — только когда дешёвых нет, и не больше `WORKERS - 1`
//! разом, так что один поток всегда свободен для дешёвых. Проба с хэшем
//! отвечает дважды: сразу (без хэша), потом с хэшем.
//!
//! Путь образца выбрал автор проекта: не обычный локальный
//! ([`vect_perf::recorded_path`]) не трогается вовсе. Проекты пользователя в
//! сети — тоже: «неизвестно», а не ожидание сервера ради значка в списке.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Condvar, Mutex, PoisonError};

use sha2::{Digest, Sha256};
use vect_perf::recorded_path::{PathRefusal, is_own_file, is_plain_text, recorded_path};
use vect_project::ImageKind;

use super::model::path_key;

/// Больше этого хэш свободного семпла в фоне не считается.
const HASH_LIMIT: u64 = 1 << 30;
/// Потоков проб. Хэшируют не больше `WORKERS - 1` разом.
pub const WORKERS: usize = 3;

/// Что узнали о файле.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileStat {
    /// `None` — не проверялось (сетевой путь).
    pub exists: Option<bool>,
    pub size: Option<u64>,
    pub kind: Option<ImageKind>,
    pub sha256: Option<[u8; 32]>,
}

impl FileStat {
    /// Хэш этого файла имеет смысл считать в фоне.
    fn hashable(&self) -> bool {
        self.exists == Some(true)
            && self.kind.is_some()
            && self.size.is_some_and(|n| n <= HASH_LIMIT)
    }
}

/// Проба пути на потоке пула.
type ProbeFn<T> = Arc<dyn Fn(&Path) -> T + Send + Sync>;

/// Сами пробы (в тестах — подконтрольные подделки).
#[derive(Clone)]
pub struct Probes {
    pub stat: ProbeFn<FileStat>,
    pub hash: ProbeFn<Option<[u8; 32]>>,
    pub scan: ProbeFn<Vec<PathBuf>>,
}

impl Default for Probes {
    fn default() -> Self {
        Self { stat: Arc::new(stat_file), hash: Arc::new(hash_file), scan: Arc::new(scan_dir) }
    }
}

enum Cheap {
    Stat { path: PathBuf, hash: bool },
    Scan(PathBuf),
}

/// Задание пула с поколением [`Prober::reset`]: ответы прошлого поколения
/// отбрасываются.
struct Queue {
    cheap: VecDeque<(u64, Cheap)>,
    hash: VecDeque<(u64, PathBuf, FileStat)>,
    /// Сколько потоков сейчас хэширует.
    hashing: usize,
    closed: bool,
}

struct Shared {
    q: Mutex<Queue>,
    cv: Condvar,
}

impl Shared {
    fn lock(&self) -> std::sync::MutexGuard<'_, Queue> {
        self.q.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

enum Resp {
    Stat(u64, PathBuf, FileStat),
    Scan(u64, PathBuf, Vec<PathBuf>),
}

struct Pool {
    shared: Arc<Shared>,
    rx: Receiver<Resp>,
}

impl Drop for Pool {
    fn drop(&mut self) {
        self.shared.lock().closed = true;
        self.shared.cv.notify_all();
    }
}

/// Фоновый пробник. Пул поднимается при первом запросе.
#[derive(Default)]
pub struct Prober {
    probes: Probes,
    pool: Option<Pool>,
    /// Путь → просили ли хэш.
    requested: HashMap<String, bool>,
    stats: HashMap<String, FileStat>,
    scans: HashMap<String, Vec<PathBuf>>,
    scan_requested: HashSet<String>,
    /// Поколение [`Self::reset`].
    generation: u64,
    version: u64,
}

impl std::fmt::Debug for Prober {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Prober")
            .field("stats", &self.stats.len())
            .field("version", &self.version)
            .finish_non_exhaustive()
    }
}

impl Prober {
    /// Пробник с подменёнными пробами (тесты).
    #[cfg(test)]
    #[must_use]
    pub fn with_probes(probes: Probes) -> Self {
        Self { probes, ..Self::default() }
    }

    /// Растёт, когда пришли новые результаты.
    #[must_use]
    pub fn version(&self) -> u64 {
        self.version
    }

    #[must_use]
    pub fn stat(&self, path: &Path) -> Option<&FileStat> {
        self.stats.get(&path_key(path))
    }

    /// `*.vectre` каталога, если скан уже пришёл.
    #[must_use]
    pub fn scanned(&self, dir: &Path) -> Option<&[PathBuf]> {
        self.scans.get(&path_key(dir)).map(Vec::as_slice)
    }

    /// Всё забыть (кнопка «Обновить»): ждущие задания снимаются, ответы
    /// начатых до сброса не принимаются (диск мог измениться).
    pub fn reset(&mut self) {
        self.requested.clear();
        self.stats.clear();
        self.scans.clear();
        self.scan_requested.clear();
        self.generation += 1;
        if let Some(pool) = &self.pool {
            let mut q = pool.shared.lock();
            q.cheap.clear();
            q.hash.clear();
        }
        self.version += 1;
    }

    /// Попросить пробу `path` (один раз на путь). `hash` — считать sha256;
    /// путь, пробованный без хэша, с `hash` пробуется ещё раз.
    pub fn want(&mut self, ctx: &egui::Context, path: &Path, hash: bool) {
        let key = path_key(path);
        match self.requested.get(&key) {
            Some(&hashed) if hashed || !hash => return,
            _ => {}
        }
        self.requested.insert(key, hash);
        self.send(ctx, Cheap::Stat { path: path.to_path_buf(), hash });
    }

    /// То же для пути, записанного в проекте или списке образцов.
    pub fn want_recorded(&mut self, ctx: &egui::Context, path: &Path, hash: bool) {
        if is_plain_text(path) {
            self.want(ctx, path, hash);
        }
    }

    pub fn want_scan(&mut self, ctx: &egui::Context, dir: &Path) {
        if self.scan_requested.insert(path_key(dir)) {
            self.send(ctx, Cheap::Scan(dir.to_path_buf()));
        }
    }

    fn send(&mut self, ctx: &egui::Context, req: Cheap) {
        if self.pool.is_none() {
            self.pool = spawn_pool(ctx, &self.probes);
        }
        if let Some(pool) = &self.pool {
            pool.shared.lock().cheap.push_back((self.generation, req));
            pool.shared.cv.notify_one();
        }
    }

    /// Забрать готовые результаты. Возвращает пришедшие пробы (для
    /// дописывания хэшей в реестр).
    pub fn poll(&mut self) -> Vec<(PathBuf, FileStat)> {
        let mut got = Vec::new();
        let Some(pool) = &self.pool else {
            return got;
        };
        while let Ok(resp) = pool.rx.try_recv() {
            match resp {
                Resp::Stat(generation, path, mut stat) if generation == self.generation => {
                    let key = path_key(&path);
                    // Повторная дешёвая проба не стирает уже посчитанный хэш
                    // того же файла.
                    if stat.sha256.is_none()
                        && let Some(old) = self.stats.get(&key)
                        && old.size == stat.size
                    {
                        stat.sha256 = old.sha256;
                    }
                    self.stats.insert(key, stat);
                    got.push((path, stat));
                }
                Resp::Scan(generation, dir, found) if generation == self.generation => {
                    self.scans.insert(path_key(&dir), found);
                }
                Resp::Stat(..) | Resp::Scan(..) => continue,
            }
            self.version += 1;
        }
        got
    }

    /// Просили ли пробу `path`.
    #[cfg(test)]
    pub fn asked_for_test(&self, path: &Path) -> bool {
        self.requested.contains_key(&path_key(path))
    }

    #[cfg(test)]
    pub fn insert_for_test(&mut self, path: &Path, stat: FileStat) {
        self.requested.insert(path_key(path), true);
        self.stats.insert(path_key(path), stat);
        self.version += 1;
    }
}

fn spawn_pool(ctx: &egui::Context, probes: &Probes) -> Option<Pool> {
    let shared = Arc::new(Shared {
        q: Mutex::new(Queue {
            cheap: VecDeque::new(),
            hash: VecDeque::new(),
            hashing: 0,
            closed: false,
        }),
        cv: Condvar::new(),
    });
    let (tx, rx) = mpsc::channel::<Resp>();
    let mut started = 0;
    for i in 0..WORKERS {
        let (shared, tx, ctx, probes) =
            (Arc::clone(&shared), tx.clone(), ctx.clone(), probes.clone());
        let spawned = std::thread::Builder::new()
            .name(format!("vect-ui-hub-probe-{i}"))
            .spawn(move || run(&shared, &tx, &ctx, &probes));
        match spawned {
            Ok(_) => started += 1,
            Err(err) => tracing::warn!(%err, "hub probe thread not started"),
        }
    }
    (started > 0).then_some(Pool { shared, rx })
}

enum Job {
    Cheap(u64, Cheap),
    Hash(u64, PathBuf, FileStat),
}

fn run(shared: &Shared, tx: &Sender<Resp>, ctx: &egui::Context, probes: &Probes) {
    loop {
        let job = {
            let mut q = shared.lock();
            loop {
                if q.closed {
                    return;
                }
                if let Some((generation, req)) = q.cheap.pop_front() {
                    break Job::Cheap(generation, req);
                }
                if q.hashing < WORKERS - 1
                    && let Some((generation, path, stat)) = q.hash.pop_front()
                {
                    q.hashing += 1;
                    break Job::Hash(generation, path, stat);
                }
                q = shared.cv.wait(q).unwrap_or_else(PoisonError::into_inner);
            }
        };
        let resp = match job {
            Job::Cheap(generation, Cheap::Stat { path, hash }) => {
                let stat = (probes.stat)(&path);
                if hash && stat.hashable() {
                    shared.lock().hash.push_back((generation, path.clone(), stat));
                    shared.cv.notify_one();
                }
                Resp::Stat(generation, path, stat)
            }
            Job::Cheap(generation, Cheap::Scan(dir)) => {
                let found = (probes.scan)(&dir);
                Resp::Scan(generation, dir, found)
            }
            Job::Hash(generation, path, stat) => {
                let sha256 = (probes.hash)(&path);
                shared.lock().hashing -= 1;
                // Освободилось место хэширующему — разбудить ждущий поток.
                shared.cv.notify_one();
                Resp::Stat(generation, path, FileStat { sha256, ..stat })
            }
        };
        if tx.send(resp).is_err() {
            return;
        }
        // Будим UI не на каждый файл, а когда дешёвая очередь опустела.
        if shared.lock().cheap.is_empty() {
            ctx.request_repaint();
        }
    }
}

/// Путь ведёт в сеть или к устройству — сам или через ссылку на нём. Буква
/// сетевого диска, который подключил пользователь, — нет.
fn on_the_network(path: &Path) -> bool {
    recorded_path(path).is_err_and(|refused| {
        let by_link = refused.leads_to != path;
        by_link
            || matches!(refused.why, PathRefusal::Share | PathRefusal::Device | PathRefusal::Link)
    })
}

/// Дешёвая проба одного файла: есть ли, размер, вид по магии (без хэша).
#[must_use]
pub fn stat_file(path: &Path) -> FileStat {
    let unknown = FileStat { exists: None, size: None, kind: None, sha256: None };
    if on_the_network(path) {
        return unknown;
    }
    let Ok(meta) = std::fs::metadata(path) else {
        return FileStat { exists: Some(false), ..unknown };
    };
    // RGN-1: папка дампа — образец-каталог (размера у неё нет).
    if meta.is_dir() && vect_image::snapshot_folder(path).is_some() {
        return FileStat { exists: Some(true), kind: Some(ImageKind::Snapshot), ..unknown };
    }
    if !meta.is_file() {
        return FileStat { exists: Some(false), ..unknown };
    }
    let size = meta.len();
    let Ok(mut file) = std::fs::File::open(path) else {
        return FileStat { exists: Some(true), size: Some(size), ..unknown };
    };
    let mut head = [0u8; 4];
    let n = read_full(&mut file, &mut head);
    let kind = if head[..n].starts_with(b"MDMP") {
        Some(ImageKind::Minidump)
    } else if head[..n].starts_with(b"MZ") {
        Some(ImageKind::Pe)
    } else {
        None
    };
    FileStat { exists: Some(true), size: Some(size), kind, sha256: None }
}

/// sha256 файла (дорого: читается весь). `None` — не прочитан.
#[must_use]
pub fn hash_file(path: &Path) -> Option<[u8; 32]> {
    if on_the_network(path) {
        return None;
    }
    if path.is_dir() {
        return vect_image::snapshot_identity(path).ok();
    }
    let mut file = std::fs::File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        match file.read(&mut buf) {
            Ok(0) => break Some(hasher.finalize().into()),
            Ok(k) => hasher.update(&buf[..k]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => break None,
        }
    }
}

fn read_full(file: &mut std::fs::File, buf: &mut [u8]) -> usize {
    let mut n = 0;
    while n < buf.len() {
        match file.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
    n
}

/// `*.vectre` непосредственно в `dir` (без обхода вглубь), по имени.
#[must_use]
pub fn scan_dir(dir: &Path) -> Vec<PathBuf> {
    if on_the_network(dir) {
        return Vec::new();
    }
    let Ok(rd) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out: Vec<PathBuf> = rd
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| {
            p.extension().and_then(|e| e.to_str()).is_some_and(|e| e.eq_ignore_ascii_case("vectre"))
                && is_own_file(p)
        })
        .collect();
    out.sort_by_key(|p| p.file_name().map(|n| n.to_string_lossy().to_lowercase()));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let d = std::env::temp_dir().join(format!("vectre-probe-{tag}-{nanos}"));
        std::fs::create_dir_all(&d).expect("temp dir");
        d
    }

    #[test]
    fn stat_reports_missing_kind_size_and_hash() {
        let dir = temp_dir("stat");
        let missing = stat_file(&dir.join("nope.exe"));
        assert_eq!(missing.exists, Some(false));
        let pe = dir.join("a.exe");
        std::fs::write(&pe, b"MZ\x90\x00rest").expect("write");
        let s = stat_file(&pe);
        assert_eq!(s.exists, Some(true));
        assert_eq!(s.size, Some(8));
        assert_eq!(s.kind, Some(ImageKind::Pe));
        assert_eq!(s.sha256, None, "the cheap probe does not hash");
        assert!(s.hashable());
        let want: [u8; 32] = Sha256::digest(b"MZ\x90\x00rest").into();
        assert_eq!(hash_file(&pe), Some(want));
        let txt = dir.join("t.txt");
        std::fs::write(&txt, b"hi").expect("write");
        assert_eq!(stat_file(&txt).kind, None);
        assert!(!stat_file(&txt).hashable(), "not an image — not hashed");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn scan_finds_vectre_files_only() {
        let dir = temp_dir("scan");
        std::fs::write(dir.join("b.vectre"), b"").expect("write");
        std::fs::write(dir.join("A.VECTRE"), b"").expect("write");
        std::fs::write(dir.join("c.exe"), b"").expect("write");
        std::fs::create_dir_all(dir.join("d.vectre")).expect("dir");
        let found: Vec<String> = scan_dir(&dir)
            .iter()
            .map(|p| p.file_name().unwrap_or_default().to_string_lossy().into_owned())
            .collect();
        assert_eq!(found, ["A.VECTRE", "b.vectre"]);
        assert!(scan_dir(&dir.join("absent")).is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn network_paths_are_not_touched() {
        let s = stat_file(Path::new(r"\\host\share\a.exe"));
        assert_eq!(s.exists, None);
        assert_eq!(hash_file(Path::new(r"\\host\share\a.exe")), None);
    }

    /// Обычный путь со ссылкой, чью цель правило не пропускает (Windows её
    /// открывает, и она на этом диске): проба по ней не идёт.
    #[cfg(windows)]
    #[test]
    fn a_link_out_of_this_machine_is_not_followed() {
        let dir = temp_dir("link");
        let real = dir.join("real.exe");
        std::fs::write(&real, b"MZ").expect("write");
        let (link, project) = (dir.join("sample.exe"), dir.join("p.vectre"));
        for link in [&link, &project] {
            if !crate::odd_link::odd_link(&real, link) {
                return;
            }
        }
        assert_eq!((stat_file(&link).exists, hash_file(&link)), (None, None));
        assert!(scan_dir(&dir).is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Хэш, который держат, пока тест не отпустит.
    struct Gate {
        open: Mutex<bool>,
        cv: Condvar,
        started: Mutex<usize>,
    }

    impl Gate {
        fn release(&self) {
            *self.open.lock().expect("gate") = true;
            self.cv.notify_all();
        }
        fn wait(&self) {
            *self.started.lock().expect("started") += 1;
            let mut open = self.open.lock().expect("gate");
            while !*open {
                open = self.cv.wait(open).expect("gate");
            }
        }
    }

    fn fake(gate: &Arc<Gate>) -> Probes {
        let g = Arc::clone(gate);
        Probes {
            stat: Arc::new(|_| FileStat {
                exists: Some(true),
                size: Some(1 << 29),
                kind: Some(ImageKind::Minidump),
                sha256: None,
            }),
            hash: Arc::new(move |_| {
                g.wait();
                Some([7; 32])
            }),
            scan: Arc::new(|_| vec![PathBuf::from("/p/x.vectre")]),
        }
    }

    /// Ждать, пока `done` не станет истинным, опрашивая пробник.
    fn poll_until(p: &mut Prober, what: &str, done: impl Fn(&Prober) -> bool) {
        let deadline = Instant::now() + Duration::from_secs(60);
        while !done(p) {
            assert!(Instant::now() < deadline, "timed out waiting for {what}");
            let _ = p.poll();
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    /// RV-H 32: хэши больших файлов (держатся, пока тест не отпустит) не
    /// задерживают дешёвые пробы и скан каталога; хэшируют не все потоки.
    #[test]
    fn a_slow_hash_does_not_block_cheap_probes() {
        let gate =
            Arc::new(Gate { open: Mutex::new(false), cv: Condvar::new(), started: Mutex::new(0) });
        let ctx = egui::Context::default();
        let mut p = Prober::with_probes(fake(&gate));
        // Больше хэшей, чем потоков: занять бы весь пул, если бы не предел.
        for i in 0..WORKERS + 2 {
            p.want(&ctx, Path::new(&format!("/big/{i}.dmp")), true);
        }
        poll_until(&mut p, "the hashes to start", |_| {
            *gate.started.lock().expect("started") == WORKERS - 1
        });
        for i in 0..20 {
            p.want(&ctx, Path::new(&format!("/small/{i}.dll")), false);
        }
        p.want_scan(&ctx, Path::new("/p"));
        poll_until(&mut p, "cheap probes behind the hashes", |p| {
            (0..20).all(|i| p.stat(Path::new(&format!("/small/{i}.dll"))).is_some())
                && p.scanned(Path::new("/p")).is_some()
        });
        assert_eq!(
            *gate.started.lock().expect("started"),
            WORKERS - 1,
            "one worker always stays free for cheap probes"
        );
        let big = p.stat(Path::new("/big/0.dmp")).copied().expect("answered before its hash");
        assert_eq!((big.exists, big.sha256), (Some(true), None));

        gate.release();
        poll_until(&mut p, "the hashes", |p| {
            (0..WORKERS + 2).all(|i| {
                p.stat(Path::new(&format!("/big/{i}.dmp"))).is_some_and(|s| s.sha256.is_some())
            })
        });
    }

    /// Ответ, начатый до «Обновить», не попадает в новый кэш.
    #[test]
    fn a_reset_drops_answers_of_the_previous_generation() {
        let gate =
            Arc::new(Gate { open: Mutex::new(false), cv: Condvar::new(), started: Mutex::new(0) });
        let ctx = egui::Context::default();
        let mut p = Prober::with_probes(fake(&gate));
        p.want(&ctx, Path::new("/big/old.dmp"), true);
        poll_until(&mut p, "the hash to start", |_| *gate.started.lock().expect("s") == 1);
        p.reset();
        gate.release();
        p.want(&ctx, Path::new("/small/new.dll"), false);
        poll_until(&mut p, "the new probe", |p| p.stat(Path::new("/small/new.dll")).is_some());
        // Дать старому хэшу дойти — и убедиться, что он отброшен.
        std::thread::sleep(Duration::from_millis(50));
        let _ = p.poll();
        assert!(p.stat(Path::new("/big/old.dmp")).is_none());
    }

    /// Путь, пробованный без хэша (семпл проекта), ставший свободным,
    /// пробуется ещё раз — с хэшем.
    #[test]
    fn a_later_hash_request_is_not_swallowed() {
        let gate =
            Arc::new(Gate { open: Mutex::new(true), cv: Condvar::new(), started: Mutex::new(0) });
        let ctx = egui::Context::default();
        let mut p = Prober::with_probes(fake(&gate));
        let path = Path::new("/big/a.dmp");
        p.want(&ctx, path, false);
        poll_until(&mut p, "the cheap probe", |p| p.stat(path).is_some());
        assert_eq!(p.stat(path).and_then(|s| s.sha256), None);
        p.want(&ctx, path, true);
        poll_until(&mut p, "the hash", |p| p.stat(path).is_some_and(|s| s.sha256.is_some()));
    }
}
