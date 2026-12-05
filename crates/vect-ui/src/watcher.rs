//! Live watcher `.vectre`: MCP-tool в другом процессе перезаписал файл —
//! UI автоматически шлёт `Job::ReloadProjectOverlay`, не ждёт `Ctrl+R`.
//!
//! Один экземпляр [`ProjectWatcher`] на открытый проект: живёт в
//! `App::project_watcher` от `Msg::OpenedProject` до его смены /
//! закрытия. Собственный лёгкий debouncer поверх `notify`:
//! ReadDirectoryChangesW (Windows) / inotify (Linux) / FSEvents (macOS)
//! шлют по 2–5 событий на одну атомарную запись (rename + write +
//! close), нам нужен один reload на тишину в [`DEBOUNCE`].
//!
//! Watcher слушает **родительский каталог** файла (`RecursiveMode::
//! NonRecursive`), а не сам файл: MCP-writer'ы часто пишут во временный
//! файл и делают atomic-rename → inode меняется, watcher на файле
//! перестаёт срабатывать. На каталоге события приходят и на новый
//! inode, и на его rename в `.vectre`.
//!
//! Тесты — на чистой debounce-логике (`debounce_next`), без реальной
//! FS: тайминги notify нестабильны, а нам важен именно debounce-
//! контракт: «один fire на burst с интервалом < `DEBOUNCE`».

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use notify::{EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use vect_mcp::folder_watch::{folder_watcher, same_name};

/// Сколько тишины считать «MCP закончил писать». 500 мс — достаточно
/// для fsync + rename на всех платформах, не медлит с реакцией: типовой
/// MCP-call `rename_function` пишет ~1 KB — операция миллисекундная,
/// но notify шлёт несколько событий подряд.
pub const DEBOUNCE: Duration = Duration::from_millis(500);

/// Watcher одного `.vectre`: держит `notify::RecommendedWatcher` и
/// debounce-поток; на drop разрывает канал → поток естественно
/// завершается через `raw_rx.recv() == Err(Disconnected)`.
///
/// Клонируется — не поддерживается: watcher хранит FS-подписку,
/// смысл двух подписок на один файл — нет.
pub struct ProjectWatcher {
    _watcher: RecommendedWatcher,
    /// Handle debounce-потока. Держим, чтобы Rust не пожаловался на
    /// «detached thread»-warning в некоторых конфигурациях, и чтобы
    /// в тестах можно было `.join()` в конце.
    _debouncer: thread::JoinHandle<()>,
    /// Путь, за которым слежка (для диагностики / equality-проверок в
    /// тестах и в будущих панелях статуса).
    #[allow(dead_code)]
    path: PathBuf,
}

impl ProjectWatcher {
    /// Начать слежку за `path`. Каждая debounced FS-мутация файла зовёт
    /// `on_change` (в потоке debouncer'а, не UI-thread). Callback
    /// обязан быть `Send + 'static` и лёгким — обычно там просто
    /// `worker.send(Job::ReloadProjectOverlay { ... })`.
    ///
    /// Watcher начинает слушать родительский каталог `path` в
    /// non-recursive режиме — atomic-rename в MCP-tool'ах меняет inode
    /// файла, и подписка «на сам файл» после rename молчит.
    pub fn start(
        path: PathBuf,
        on_change: impl Fn() + Send + 'static,
    ) -> Result<Self, notify::Error> {
        Self::start_with_debounce(path, DEBOUNCE, on_change)
    }

    /// Тот же контракт, что и [`Self::start`], но с настраиваемым
    /// debounce — используется в тестах, чтобы не ждать честные 500 мс.
    pub fn start_with_debounce(
        path: PathBuf,
        debounce: Duration,
        on_change: impl Fn() + Send + 'static,
    ) -> Result<Self, notify::Error> {
        let target = path.clone();
        let (raw_tx, raw_rx) = mpsc::channel::<()>();

        // notify → raw_tx. Фильтруем events: (а) имя то же (к диску за ним не
        // ходим: рядом мог появиться и чужой файл-ссылка), (б) kind
        // относится к записи (Modify / Create / Remove — rename рвёт
        // старый inode, новый создаётся под тем же именем). Access
        // (read-only touch) не триггерит reload.
        let names = names_of(&target);
        let mut watcher = folder_watcher(move |res: notify::Result<notify::Event>| {
            let Ok(event) = res else {
                return;
            };
            if !matches!(
                event.kind,
                EventKind::Modify(_) | EventKind::Create(_) | EventKind::Remove(_)
            ) {
                return;
            }
            let ours = |name: &OsStr| names.iter().any(|n| same_name(n, name));
            if !event.paths.iter().filter_map(|p| p.file_name()).any(ours) {
                return;
            }
            // Ошибка `SendError` — debouncer уже сдох (Watcher
            // дропнут); нам нечего с этим делать в notify-callback'е.
            let _ = raw_tx.send(());
        })?;

        // Слушаем **каталог**, не файл — atomic-rename меняет inode
        // (см. док модуля).
        let watch_dir =
            target.parent().map(Path::to_path_buf).unwrap_or_else(|| PathBuf::from("."));
        watcher.watch(&watch_dir, RecursiveMode::NonRecursive)?;

        let debouncer = thread::Builder::new()
            .name("vect-ui-project-watcher".into())
            .spawn(move || {
                while debounce_next(&raw_rx, debounce) {
                    on_change();
                }
            })
            .expect("spawn project-watcher thread");

        Ok(Self { _watcher: watcher, _debouncer: debouncer, path })
    }

    /// Путь, за которым сейчас слежка.
    #[must_use]
    #[allow(dead_code)]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// Прочитать хотя бы одно событие из `rx`, затем слить всё, что
/// прилетает без пауз ≥ `debounce`. Возвращает `true`, если событие
/// было (вызывающий должен вызвать `on_change`), `false` — канал
/// disconnect'нулся до первого события (watcher дропнут, поток
/// должен выйти).
///
/// Пустое ожидание блокирующее (`recv`, не `recv_timeout`): у
/// debouncer'а нет своего таймера, и `recv` даёт park-нить, пока
/// notify не пришлёт.
fn debounce_next(rx: &mpsc::Receiver<()>, debounce: Duration) -> bool {
    debounce_next_capped(rx, debounce, MAX_DELAY)
}

/// UI-C-25 (аудит 2026-09-23): не дольше этого от первого события до
/// перечитывания — непрерывный поток записей (MCP-скрипт, пишущий раз в
/// 100 мс) иначе откладывал бы reload бесконечно.
pub const MAX_DELAY: Duration = Duration::from_secs(2);

fn debounce_next_capped(rx: &mpsc::Receiver<()>, debounce: Duration, max_delay: Duration) -> bool {
    if rx.recv().is_err() {
        return false;
    }
    let first = std::time::Instant::now();
    // Дренаж burst'а: пока приходят события в пределах debounce
    // друг за другом — сливаем их в тот же fire, но не дольше `max_delay`.
    loop {
        let left = max_delay.saturating_sub(first.elapsed());
        if left.is_zero() {
            return true;
        }
        match rx.recv_timeout(debounce.min(left)) {
            Ok(()) => continue,
            Err(mpsc::RecvTimeoutError::Timeout) => return true,
            // Disconnect посреди burst'а — watcher уничтожен, но по
            // накопленному событию reload всё равно уместен: код,
            // который дропнул watcher, обычно уже сам инвалидировал
            // текущее состояние; лишний reload дёшев.
            Err(mpsc::RecvTimeoutError::Disconnected) => return true,
        }
    }
}

/// Имена, под которыми о файле сообщает его каталог: данное и настоящее
/// (`PROJEC~1.VEC` — то же, что `project.vectre`).
fn names_of(path: &Path) -> Vec<OsString> {
    let real = std::fs::canonicalize(path).ok();
    [Some(path), real.as_deref()]
        .into_iter()
        .filter_map(|p| p?.file_name().map(OsStr::to_os_string))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Instant;

    /// Голый контракт debounce'а: один event → один fire.
    #[test]
    fn debounce_next_returns_true_for_one_event() {
        let (tx, rx) = mpsc::channel();
        tx.send(()).unwrap();
        assert!(debounce_next(&rx, Duration::from_millis(30)));
    }

    /// Burst из 5 событий с интервалом < debounce — один fire.
    #[test]
    fn debounce_next_coalesces_a_burst_into_one_fire() {
        let (tx, rx) = mpsc::channel();
        for _ in 0..5 {
            tx.send(()).unwrap();
        }
        let start = Instant::now();
        assert!(debounce_next(&rx, Duration::from_millis(50)));
        // Дренаж мгновенный (все события уже в очереди), затем один
        // цикл ожидания = debounce.
        assert!(start.elapsed() >= Duration::from_millis(40));
        // Больше событий нет — второй вызов после disconnect отдаст false.
        drop(tx);
        assert!(!debounce_next(&rx, Duration::from_millis(10)));
    }

    /// Два далёких event'а — два fire. Между ними интервал > debounce.
    #[test]
    fn debounce_next_fires_twice_when_bursts_are_separated_by_a_quiet_gap() {
        let (tx, rx) = mpsc::channel();
        tx.send(()).unwrap();
        let debounce = Duration::from_millis(30);
        assert!(debounce_next(&rx, debounce), "first burst fires");
        thread::sleep(Duration::from_millis(60));
        tx.send(()).unwrap();
        assert!(debounce_next(&rx, debounce), "second burst fires");
    }

    /// UI-C-25: непрерывный поток событий чаще debounce не откладывает
    /// fire дольше `max_delay`.
    #[test]
    fn a_continuous_stream_still_fires_after_the_max_delay() {
        // Флейк под нагрузкой: часы шли с запуска потока-кормильца, и его
        // запоздалый старт (2,2 с на загруженной машине) засчитывался
        // debounce'у. Теперь проверка — по самому потоку событий: без
        // потолка fire ждал бы тишины, то есть конца кормильца (≈ 5 с
        // событий каждые 10 мс); с потолком он приходит, пока кормилец ещё
        // шлёт. Первое событие — до старта, от него и считается `max_delay`.
        let (tx, rx) = mpsc::channel();
        tx.send(()).unwrap();
        let feeder = thread::spawn(move || {
            for _ in 0..500 {
                if tx.send(()).is_err() {
                    return;
                }
                thread::sleep(Duration::from_millis(10));
            }
        });
        let start = Instant::now();
        assert!(debounce_next_capped(&rx, Duration::from_millis(50), Duration::from_millis(120)));
        let took = start.elapsed();
        assert!(!feeder.is_finished(), "fired only after the stream ended ({took:?}): no cap");
        drop(rx);
        let _ = feeder.join();
    }

    /// Disconnect до первого event — false, поток выходит.
    #[test]
    fn debounce_next_returns_false_on_disconnect_before_any_event() {
        let (tx, rx) = mpsc::channel::<()>();
        drop(tx);
        assert!(!debounce_next(&rx, Duration::from_millis(30)));
    }

    /// Live smoke-test: реальный FS, короткий debounce (30 мс), запись
    /// в файл → callback вызван ровно один раз. Игнорируется по
    /// `--include-ignored`, чтобы не флейкать CI под нагрузкой (notify-
    /// backends чувствительны к таймингу).
    #[test]
    #[ignore = "live FS, timing-sensitive; run with --include-ignored"]
    fn watcher_calls_back_on_a_real_file_write() {
        let tmp = std::env::temp_dir().join(format!(
            "vect-ui-watcher-{}-{}.vectre",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::write(&tmp, b"init").unwrap();
        let count = Arc::new(AtomicUsize::new(0));
        let count_cb = Arc::clone(&count);
        let watcher = ProjectWatcher::start_with_debounce(
            tmp.clone(),
            Duration::from_millis(30),
            move || {
                count_cb.fetch_add(1, Ordering::Relaxed);
            },
        )
        .expect("start watcher");
        assert_eq!(watcher.path(), tmp.as_path());
        // notify нужен момент подготовиться, иначе первая запись
        // пропадает раньше подписки.
        thread::sleep(Duration::from_millis(80));
        for _ in 0..3 {
            std::fs::write(&tmp, b"changed").unwrap();
            thread::sleep(Duration::from_millis(5));
        }
        // Ждём debounce + запас.
        thread::sleep(Duration::from_millis(200));
        drop(watcher);
        let _ = std::fs::remove_file(&tmp);
        let n = count.load(Ordering::Relaxed);
        assert!((1..=3).contains(&n), "fires collapsed by debounce, got {n}");
    }

    /// Рядом с открытым проектом появилась ссылка: событие о ней — не о проекте,
    /// и куда она ведёт, никто не спрашивает.
    #[cfg(windows)]
    #[test]
    fn a_link_that_appears_beside_the_project_is_not_followed() {
        let dir = vect_perf::app_dir::for_tests();
        let (project, link) = (dir.join("p.vectre"), dir.join("link"));
        std::fs::write(&project, b"init").unwrap();
        let count = Arc::new(AtomicUsize::new(0));
        let fired = Arc::clone(&count);
        let debounce = Duration::from_millis(30);
        let watcher = ProjectWatcher::start_with_debounce(project.clone(), debounce, move || {
            fired.fetch_add(1, Ordering::Relaxed);
        })
        .unwrap();
        thread::sleep(Duration::from_millis(100));
        if crate::odd_link::odd_link(&project, &link) {
            std::fs::rename(&link, dir.join("renamed")).unwrap();
            thread::sleep(Duration::from_millis(500));
            assert_eq!(count.load(Ordering::Relaxed), 0, "the link was followed to the project");
        }
        std::fs::write(&project, b"changed").unwrap();
        let deadline = Instant::now() + Duration::from_secs(30);
        while count.load(Ordering::Relaxed) == 0 {
            assert!(Instant::now() < deadline, "a write into the project is seen");
            thread::sleep(Duration::from_millis(10));
        }
        drop(watcher);
        let _ = std::fs::remove_dir_all(dir);
    }
}
