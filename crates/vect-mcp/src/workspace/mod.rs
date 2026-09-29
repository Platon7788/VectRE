//! Рабочее пространство сервера: открытые образы и проект — общее для двух
//! хостов (спек MG §4).
//!
//! Инструменты видят только [`Workspace`] и [`ImageSlot`] и не знают, какой
//! хост под ними: различие — в бэкенде, одном `match` на метод.
//!
//! - **Отдельный сервер** (`vectre-mcp`, [`headless`]): по своей базе на
//!   образ, снимок в `spawn_blocking`, патч под мьютексом базы, `.vectre`
//!   открывается на одну транзакцию.
//!
//! Протокол 2026-07-28 сессий не имеет, и SDK обслуживает его без
//! состояния, — поэтому открытые образы живут в сервере ([`Workspace`]) и
//! общие для всех клиентов.

mod headless;

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use tokio_util::sync::CancellationToken;
use vect_db::{Database, ImageInput, OpenError, PatchError};
use vect_image::Image;
use vect_project::{ImageKind, Project, is_share_or_device};

/// Вид образа для [`vect_project::input_annotation_key`]: у дампа адрес ниже
/// базы — VA.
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

/// Открытый образ: путь, разобранный образ и бэкенд — своя база
/// (отдельный сервер).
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
    backend: SlotBackend,
    /// LOG-1: отчёт об открытии этого слота (чтение и разбор) — в `_meta`
    /// ответа `open`.
    open_reports: Vec<vect_perf::PerfReport>,
}

/// Чья база под слотом.
enum SlotBackend {
    /// Своя база отдельного сервера.
    Own(headless::OwnSlot),
}

/// Остановить чтение, чьё будущее уронено ([`ImageSlot::with_db`]).
struct StopOnDrop(vect_db::QueryStop);

impl Drop for StopOnDrop {
    fn drop(&mut self) {
        self.0.stop();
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
    fn own(&self) -> &headless::OwnSlot {
        match &self.backend {
            SlotBackend::Own(own) => own,
        }
    }

    /// Отчёт об открытии слота (LOG-1).
    pub fn open_reports(&self) -> &[vect_perf::PerfReport] {
        &self.open_reports
    }

    /// Сколько снимков [`Self::with_db`] живо прямо сейчас: от клона базы до
    /// записи журнала после него. Ноль — ни один запрос не держит базу, и
    /// [`Self::patch`] ляжет без ожидания, а [`Self::patches`] уже учёл всё
    /// исполненное. Явный сигнал «обход отпустил снимок» для тестов отмены
    /// вместо ожидания по часам.
    pub fn live_snapshots(&self) -> usize {
        self.own().live_snapshots()
    }

    /// Взвести засов чтения ([`crate::test_hooks::ReadHold`]): следующая
    /// попытка [`Self::with_db`] встанет со снимком в руках, пока патч не
    /// поднимет флаг записи. Только фича `test-hooks`.
    #[cfg(feature = "test-hooks")]
    pub fn hold_next_read(&self) -> Arc<crate::test_hooks::ReadHold> {
        let hold = crate::test_hooks::ReadHold::new();
        *self.own().read_hold.lock().unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some(hold.clone());
        hold
    }

    /// Взвести засов остановки ([`crate::test_hooks::StopHold`]): следующая
    /// попытка [`Self::with_db`], взяв снимок, встанет до замыкания, пока
    /// её не остановят (отмена запроса), — и только тогда исполнит его.
    /// Только фича `test-hooks`.
    #[cfg(feature = "test-hooks")]
    pub fn hold_next_read_until_stopped(&self) -> Arc<crate::test_hooks::StopHold> {
        let hold = crate::test_hooks::StopHold::new();
        *self.own().stop_hold.lock().unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some(hold.clone());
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
        match &self.backend {
            SlotBackend::Own(own) => own.with_db(ct, f).await,
        }
    }

    /// Записать `bytes` по адресу `addr` под мьютексом базы. Блокируется,
    /// пока живые снимки не отпустят базу (salsa отменяет их запросы), —
    /// звать из `spawn_blocking`, не с исполнителя tokio.
    pub fn patch(&self, addr: u64, bytes: &[u8]) -> Result<PatchOutcome, PatchError> {
        self.own().patch(addr, bytes)
    }

    /// Поставить пользовательские seed'ы проекта (RVA) во вход базы — те же,
    /// что UI кладёт через `set_user_seeds` при открытии образа. Без
    /// изменений — ничего не делает; иначе ждёт, пока снимки отпустят базу,
    /// как [`Self::patch`], — звать из `spawn_blocking`. `true` — seed'ы
    /// поменялись (и версия списка функций выросла).
    pub fn set_user_seeds(&self, rvas: &[u64]) -> bool {
        self.own().set_user_seeds(self.image.base(), rvas)
    }

    /// Журнал патчей в порядке применения, с числом пересчётов после каждого
    /// (см. [`AppliedPatch`]).
    pub fn patches(&self) -> Vec<AppliedPatch> {
        self.own().patches()
    }

    pub fn patch_count(&self) -> usize {
        self.own().patch_count()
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
        self.own().version()
    }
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

/// Рабочее пространство сервера — один из бэкендов.
pub struct Workspace {
    backend: Backend,
}

enum Backend {
    Headless(headless::Headless),
}

impl Default for Workspace {
    fn default() -> Self {
        Self::new()
    }
}

impl Workspace {
    /// Рабочее пространство отдельного сервера (`vectre-mcp`).
    pub fn new() -> Self {
        Self { backend: Backend::Headless(headless::Headless::default()) }
    }

    fn headless(&self) -> &headless::Headless {
        match &self.backend {
            Backend::Headless(h) => h,
        }
    }

    /// Путь открытого `.vectre`, если он есть.
    pub fn project_path(&self) -> Option<PathBuf> {
        self.headless().project_path()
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
        self.headless().with_project(f)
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
        self.headless().overlay_for(slot)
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
        self.headless().open_registered(path)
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
        self.headless().write_for_slot(
            slot,
            |p, id, rva| p.rename_function(id, rva, name).map(|()| id),
            addr,
        )
    }

    /// Комментарий по адресу образа слота; пустой `text` — удалить
    /// (`Project::set_comment` пишет маркер удаления в журнал, `undo` вернёт).
    pub fn comment_in_project(
        &self,
        slot: &ImageSlot,
        addr: u64,
        text: &str,
    ) -> Result<u64, ProjectFailure> {
        self.headless().write_for_slot(
            slot,
            |p, id, rva| p.set_comment(id, rva, text).map(|()| id),
            addr,
        )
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
        self.headless().rename_overlay(image_id, addr, name)
    }

    /// Overlay-комментарий по id образа проекта — контракт [`Self::rename_overlay`].
    pub fn set_comment_overlay(
        &self,
        image_id: u64,
        addr: u64,
        text: &str,
    ) -> Result<(), ProjectFailure> {
        self.headless().set_comment_overlay(image_id, addr, text)
    }

    /// Закрыть открытый `.vectre`: сервер его и так не держит — забывается
    /// путь и кэш, seed'ы проекта уходят из баз открытых образов. `false` —
    /// проект и так не был открыт.
    pub fn project_close(&self) -> bool {
        self.headless().project_close()
    }

    /// Открыть существующий `.vectre`. Потерянный path образа — диагностика, не wipe.
    pub fn project_open(&self, path: &Path) -> Result<ProjectInfo, ProjectFailure> {
        self.headless().project_open(path)
    }

    /// Создать или открыть `.vectre` и дописать открытые образы рабочего
    /// пространства. Образ, который записать не удалось, — ошибка со
    /// списком таких образов (не молчание).
    pub fn project_save(&self, path: &Path) -> Result<ProjectInfo, ProjectFailure> {
        self.headless().project_save(path)
    }

    /// Закрыть образ; `false`, если такого нет. Идущие на нём чтения
    /// доживают на своих снимках — база освобождается с последним из них.
    pub fn close(&self, id: &ImageId) -> bool {
        self.headless().close(id)
    }

    pub fn get(&self, id: &ImageId) -> Option<Arc<ImageSlot>> {
        self.headless().get(id)
    }

    /// Открытые образы по возрастанию идентификатора.
    pub fn list(&self) -> Vec<(ImageId, Arc<ImageSlot>)> {
        self.headless().list()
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

    use super::{OpenFailure, local_file_key};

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
}
