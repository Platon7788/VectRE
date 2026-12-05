//! Общий `.vectre` между процессами: заявка ожидания и терпеливое открытие.

use vect_perf::recorded_path::{open_own, read_own_text};

use super::*;

/// Сколько заявка ожидания ([`WaitNotice`]) считается живой без
/// обновления: ждущий обновляет её на каждом повторе (каждые
/// [`WAIT_POLL`]), упавший ждущий перестаёт мешать через это время.
pub const WAIT_FRESH: Duration = Duration::from_millis(1500);
/// Сколько короткоживущий участник (MCP, CLI) ждёт занятый `.vectre`:
/// писатель UI уступает файл по заявке в пределах одного задания, так
/// что это запас на медленный диск, не на чужие пачки.
pub const PEER_WAIT: Duration = Duration::from_secs(3);
/// Пауза между попытками открыть занятый файл в [`open_patiently`].
pub const WAIT_POLL: Duration = Duration::from_millis(10);

/// Файл заявки «жду `.vectre`» рядом с проектом: `<файл>.wait`.
#[must_use]
pub fn wait_marker_path(project: &Path) -> PathBuf {
    let mut name = project.file_name().map(std::ffi::OsStr::to_os_string).unwrap_or_default();
    name.push(".wait");
    project.with_file_name(name)
}

/// Кросс-процессная заявка (4): «я жду этот `.vectre`». Долгоживущий
/// писатель (UI) видит её ([`someone_waits`]) и уступает файл — не
/// забирает его снова сразу после своей пачки, пока заявка свежа. Без
/// неё короткие окна между пачками писателя почти никогда не совпадали с
/// паузами повторов ждущего (MCP получал `Locked` под автоанализом).
///
/// Снимается при drop (если файл заявки всё ещё наш).
#[derive(Debug)]
pub struct WaitNotice {
    path: PathBuf,
    token: String,
}

impl WaitNotice {
    /// Подать (или перехватить) заявку на `project`.
    #[must_use]
    pub fn announce(project: &Path) -> Self {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
        let notice = Self {
            path: wait_marker_path(project),
            token: format!("{}:{nanos}", std::process::id()),
        };
        notice.refresh();
        notice
    }

    /// Освежить заявку (mtime файла) — ждущий всё ещё здесь.
    pub fn refresh(&self) {
        // Не записалась (каталог только на чтение) — просто нет честности,
        // не ошибка ожидания.
        let _ = self.write();
    }
}

impl WaitNotice {
    /// Имя заявки рядом с проектом мог занять тот, кто прислал его папку.
    fn write(&self) -> std::io::Result<()> {
        use std::io::Write as _;
        let mut options = OpenOptions::new();
        options.write(true).create(true).truncate(false);
        let mut file = open_own(&self.path, &options)?;
        file.write_all(self.token.as_bytes())?;
        file.set_len(self.token.len() as u64)
    }
}

impl Drop for WaitNotice {
    fn drop(&mut self) {
        if read_own_text(&self.path).is_ok_and(|t| t == self.token) {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// Кто-то ждёт `project` (свежая заявка [`WaitNotice`]). Один `stat`.
#[must_use]
pub fn someone_waits(project: &Path) -> bool {
    std::fs::symlink_metadata(wait_marker_path(project))
        .ok()
        .filter(std::fs::Metadata::is_file)
        .and_then(|m| m.modified().ok())
        .is_some_and(|t| t.elapsed().map_or(true, |age| age < WAIT_FRESH))
}

/// Проект, открытый [`open_patiently`], и заявка ожидания, если она
/// понадобилась: заявка живёт, пока открыт проект, — писатель, уступивший
/// файл, не хватает его снова, пока мы не закончили.
pub struct Held {
    // Порядок полей = порядок drop: сначала файл, потом заявка.
    project: Project,
    _notice: Option<WaitNotice>,
}

impl std::ops::Deref for Held {
    type Target = Project;

    fn deref(&self) -> &Project {
        &self.project
    }
}

/// Открыть `.vectre` (на запись или `read_only`), пока его держит другой
/// владелец: частые попытки ([`WAIT_POLL`]) и заявка [`WaitNotice`] с
/// первого `Locked` — не дольше `budget`. Блокирующий.
///
/// # Errors
/// Любая ошибка открытия, кроме `Locked`; `Locked` — если бюджет вышел.
pub fn open_patiently(path: &Path, read_only: bool, budget: Duration) -> Result<Held, Error> {
    let open = || if read_only { Project::open_read(path) } else { Project::open(path) };
    let deadline = std::time::Instant::now() + budget;
    let mut notice: Option<WaitNotice> = None;
    loop {
        match open() {
            Ok(project) => return Ok(Held { project, _notice: notice }),
            Err(e) if e.is_locked() && std::time::Instant::now() < deadline => {
                match &notice {
                    Some(n) => n.refresh(),
                    None => notice = Some(WaitNotice::announce(path)),
                }
                std::thread::sleep(WAIT_POLL);
            }
            Err(e) => return Err(e),
        }
    }
}
