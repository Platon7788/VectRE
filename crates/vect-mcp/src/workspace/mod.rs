//! Рабочее пространство сервера: открытые образы и проект — общее для двух
//! хостов (спек MG §4).
//!
//! Инструменты видят только [`Workspace`] и [`ImageSlot`] и не знают, какой
//! хост под ними: различие — в бэкенде, одном `match` на метод.
//!
//! - **Отдельный сервер** (`vectre-mcp`, `headless`): по своей базе на
//!   образ, снимок в `spawn_blocking`, патч под мьютексом базы, `.vectre`
//!   открывается на одну транзакцию.
//! - **GUI-хост** ([`gui`]): образы — вкладки запущенного GUI, чтение —
//!   задание в его пуле на его базе, записи — команды его `App`, проект —
//!   его. Граница с vect-ui — трейт [`GuiLink`].
//!
//! Операции, которые в GUI-хосте ждут `App` (открыть, записать, проект), у
//! инструментов асинхронные ([`Workspace::open_image`], [`Workspace::rename`],
//! …): отдельный сервер исполняет их в `spawn_blocking`, GUI-хост — командой.
//! Синхронные `open` / `rename_in_project` / `project_*` — API отдельного
//! сервера (тесты, блокирующие потоки); в GUI-хосте они отказывают.
//!
//! Протокол 2026-07-28 сессий не имеет, и SDK обслуживает его без
//! состояния, — поэтому открытые образы живут в сервере ([`Workspace`]) и
//! общие для всех клиентов.

pub mod gui;
mod headless;

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use tokio_util::sync::CancellationToken;
use vect_db::{Database, ImageInput, OpenError, PatchError};
use vect_image::Image;
use vect_project::{ImageKind, Project, is_share_or_device};

pub use gui::{
    AgentCmd, AgentJob, AgentPriority, AgentReply, BoxFuture, ContextWatch, CurrentView,
    GuiContext, GuiFunction, GuiGone, GuiLink, GuiProject, HighlightMode, MAX_HIGHLIGHT,
    MESSAGE_INTERVAL, MessageLevel, SlotGone, TabGone, TabInfo, TabRef, TabState, context_moved,
};

/// Отказ синхронного API отдельного сервера в GUI-хосте.
const BLOCKING_IN_GUI: &str =
    "a blocking workspace call in the GUI host: the GUI answers through the async API";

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
    /// GUI не открыл файл: текст его ответа.
    #[error("{0}")]
    Gui(String),
    /// Не вина клиента: GUI закрывается, поток упал.
    #[error("{0}")]
    Internal(String),
}

/// Идентификатора нет — или его вкладку закрыли в GUI.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NoSuchImage {
    #[error("no such image: {0}")]
    Unknown(String),
    #[error("no such image: {0} (closed in the GUI)")]
    Closed(String),
    /// MG-4: вкладку унесла смена проекта в GUI (запись агента в образ
    /// прежнего проекта).
    #[error("no such image: {0} (the project changed in the GUI)")]
    ProjectChanged(String),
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
    /// GUI-хост: вкладку образа закрыли, пока шёл запрос. Ошибка аргумента
    /// (`invalid_params`), как чужой идентификатор.
    #[error("no such image: {0} (closed in the GUI)")]
    Closed(String),
    /// GUI-хост: GUI закрывается, очередь пула закрыта.
    #[error("VectRE GUI is closing")]
    GuiGone,
}

/// Сколько раз [`ImageSlot::with_db`] повторяет `f` после отмены патчем,
/// прежде чем сдаться с [`ReadError::Starved`].
pub const MAX_ATTEMPTS: usize = 8;

/// Ошибка `patch`.
#[derive(Debug, thiserror::Error)]
pub enum PatchFailure {
    /// Отказ ядра — его текст.
    #[error(transparent)]
    Db(#[from] PatchError),
    /// GUI-хост патчей не делает (спек MG §5.6): инструмента в его
    /// `tools/list` нет, это — страховка API.
    #[error("patches are not applied in the GUI host: use vectre-mcp")]
    InGui,
}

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
    /// GUI-хост: проект принадлежит GUI, или GUI отверг запись —
    /// `invalid_params` с текстом.
    #[error("{0}")]
    Gui(String),
    /// GUI-хост: отказ, видимый как ответ с `is_error` (записи агента на
    /// паузе).
    #[error("{0}")]
    Refused(String),
    /// Не вина клиента: GUI закрывается, поток упал — `internal_error`.
    #[error("{0}")]
    Internal(String),
}

/// Открытый образ: путь, разобранный образ и бэкенд — своя база
/// (отдельный сервер) или вкладка GUI.
pub struct ImageSlot {
    /// Путь, как его дал клиент, — ровно то, что `vectre` печатает в
    /// заголовках. Идентичность файла — по `key`.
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
    /// Вкладка GUI: база — слот его пула.
    Gui(gui::GuiSlot),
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
    fn own(&self) -> Option<&headless::OwnSlot> {
        match &self.backend {
            SlotBackend::Own(own) => Some(own),
            SlotBackend::Gui(_) => None,
        }
    }

    /// Засовы `test-hooks` — только у своей базы.
    #[cfg(feature = "test-hooks")]
    fn own_for_hooks(&self) -> &headless::OwnSlot {
        self.own().expect("test hooks hold reads of a headless slot only")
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
    /// У вкладки GUI снимки держит его пул — здесь ноль.
    pub fn live_snapshots(&self) -> usize {
        self.own().map_or(0, headless::OwnSlot::live_snapshots)
    }

    /// Взвести засов чтения ([`crate::test_hooks::ReadHold`]): следующая
    /// попытка [`Self::with_db`] встанет со снимком в руках, пока патч не
    /// поднимет флаг записи. Только фича `test-hooks`.
    #[cfg(feature = "test-hooks")]
    pub fn hold_next_read(&self) -> Arc<crate::test_hooks::ReadHold> {
        let hold = crate::test_hooks::ReadHold::new();
        *self.own_for_hooks().read_hold.lock().unwrap_or_else(std::sync::PoisonError::into_inner) =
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
        *self.own_for_hooks().stop_hold.lock().unwrap_or_else(std::sync::PoisonError::into_inner) =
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
    ///
    /// GUI-хост: `f` — задание агента в пуле GUI (класс
    /// [`AgentPriority::Interactive`]) на его базе, тот же предел повторов,
    /// та же остановка; вкладку закрыли — [`ReadError::Closed`].
    pub async fn with_db<T>(
        &self,
        ct: CancellationToken,
        f: impl Fn(&Database, ImageInput) -> T + Send + Sync + 'static,
    ) -> Result<T, ReadError>
    where
        T: Send + 'static,
    {
        self.read(AgentPriority::Interactive, ct, f).await
    }

    /// [`Self::with_db`] для переписи всего образа (`census`, `ssa_census`,
    /// их задачи): в GUI-хосте — класс [`AgentPriority::Bulk`], не больше
    /// одной одновременно и вне доли интерактивных вызовов агента.
    pub async fn with_db_bulk<T>(
        &self,
        ct: CancellationToken,
        f: impl Fn(&Database, ImageInput) -> T + Send + Sync + 'static,
    ) -> Result<T, ReadError>
    where
        T: Send + 'static,
    {
        self.read(AgentPriority::Bulk, ct, f).await
    }

    async fn read<T>(
        &self,
        prio: AgentPriority,
        ct: CancellationToken,
        f: impl Fn(&Database, ImageInput) -> T + Send + Sync + 'static,
    ) -> Result<T, ReadError>
    where
        T: Send + 'static,
    {
        match &self.backend {
            SlotBackend::Own(own) => own.with_db(ct, f).await,
            SlotBackend::Gui(gui) => gui.with_db(prio, ct, f).await,
        }
    }

    /// Записать `bytes` по адресу `addr` под мьютексом базы. Блокируется,
    /// пока живые снимки не отпустят базу (salsa отменяет их запросы), —
    /// звать из `spawn_blocking`, не с исполнителя tokio. GUI-хост патчей
    /// не делает ([`PatchFailure::InGui`]).
    pub fn patch(&self, addr: u64, bytes: &[u8]) -> Result<PatchOutcome, PatchFailure> {
        Ok(self.own().ok_or(PatchFailure::InGui)?.patch(addr, bytes)?)
    }

    /// Поставить пользовательские seed'ы проекта (RVA) во вход базы — те же,
    /// что UI кладёт через `set_user_seeds` при открытии образа. Без
    /// изменений — ничего не делает; иначе ждёт, пока снимки отпустят базу,
    /// как [`Self::patch`], — звать из `spawn_blocking`. `true` — seed'ы
    /// поменялись (и версия списка функций выросла). У вкладки GUI seed'ы
    /// ставит сам GUI (барьер записи слота) — здесь `false`.
    pub fn set_user_seeds(&self, rvas: &[u64]) -> bool {
        self.own().is_some_and(|own| own.set_user_seeds(self.image.base(), rvas))
    }

    /// Журнал патчей в порядке применения, с числом пересчётов после каждого
    /// (см. [`AppliedPatch`]).
    pub fn patches(&self) -> Vec<AppliedPatch> {
        self.own().map(headless::OwnSlot::patches).unwrap_or_default()
    }

    pub fn patch_count(&self) -> usize {
        self.own().map_or(0, headless::OwnSlot::patch_count)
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
    ///
    /// GUI-хост: версия слота пула ([`GuiLink::slot_version`]) — поколение
    /// записей seed'ов и эпоха вкладки, так же точная изнутри задания.
    pub fn version(&self) -> u64 {
        match &self.backend {
            SlotBackend::Own(own) => own.version(),
            SlotBackend::Gui(gui) => gui.version(),
        }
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
    Gui(gui::Gui),
}

impl Default for Workspace {
    fn default() -> Self {
        Self::new()
    }
}

/// `spawn_blocking` упал (паника в блокирующем потоке) — не вина клиента.
fn join_text(e: &tokio::task::JoinError) -> String {
    e.to_string()
}

impl Workspace {
    /// Рабочее пространство отдельного сервера (`vectre-mcp`).
    pub fn new() -> Self {
        Self { backend: Backend::Headless(headless::Headless::default()) }
    }

    /// Рабочее пространство GUI-хоста: вкладки, база и проект — у GUI за
    /// `link`.
    pub fn gui(link: Arc<dyn GuiLink>) -> Self {
        Self { backend: Backend::Gui(gui::Gui::new(link)) }
    }

    /// GUI-хост ли это (маршрутизатор снимает `patch` / `patches`).
    pub fn is_gui(&self) -> bool {
        matches!(self.backend, Backend::Gui(_))
    }

    /// Бэкенд GUI-хоста — для инструментов `gui_*` (MG-5); у отдельного
    /// сервера их нет в `tools/list`.
    pub(crate) fn gui_backend(&self) -> Option<&gui::Gui> {
        match &self.backend {
            Backend::Gui(g) => Some(g),
            Backend::Headless(_) => None,
        }
    }

    /// Бэкенд отдельного сервера; в GUI-хосте — отказ синхронного API.
    fn headless(&self) -> Option<&headless::Headless> {
        match &self.backend {
            Backend::Headless(h) => Some(h),
            Backend::Gui(_) => None,
        }
    }

    fn headless_or<E>(&self, e: impl FnOnce(String) -> E) -> Result<&headless::Headless, E> {
        self.headless().ok_or_else(|| e(BLOCKING_IN_GUI.to_owned()))
    }

    /// Путь открытого `.vectre`, если он есть (в GUI-хосте — проект GUI).
    pub fn project_path(&self) -> Option<PathBuf> {
        match &self.backend {
            Backend::Headless(h) => h.project_path(),
            Backend::Gui(g) => g.project_path(),
        }
    }

    /// Одна операция записи над открытым проектом: открыть `.vectre` (с
    /// повтором, пока его держит другой владелец), `f`, закрыть. Кэш после
    /// неё сбрасывается — `f` могла писать. Звать из блокирующего потока.
    /// Долгое (разбор, хеш образа) — **не** в `f`: пока она идёт, файл
    /// заперт для UI. В GUI-хосте файл пишет только писатель GUI — отказ.
    pub fn with_project<T>(
        &self,
        f: impl FnOnce(&Project) -> Result<T, ProjectFailure>,
    ) -> Result<T, ProjectFailure> {
        self.headless_or(ProjectFailure::Gui)?.with_project(f)
    }

    /// Overlay имён образа из открытого проекта и — попутно — его
    /// пользовательские seed'ы во входе базы (как у UI). `None` — проекта
    /// нет; образа нет в проекте — пустая карта. Блокирующий: зовётся из
    /// `spawn_blocking` **до** `with_db` (смена seed'ов ждёт, пока снимки
    /// отпустят базу). GUI-хост: overlay вкладки, как на экране (не
    /// блокирует; seed'ы ставит GUI).
    pub fn overlay_for(
        &self,
        slot: &ImageSlot,
    ) -> Result<Option<Arc<BTreeMap<u64, String>>>, ProjectFailure> {
        match &self.backend {
            Backend::Headless(h) => h.overlay_for(slot),
            Backend::Gui(g) => Ok(g.overlay(slot)),
        }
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
    /// которому она нужна, зовёт [`Self::open_registered`]). Синхронный API
    /// отдельного сервера; инструменты зовут [`Self::open_image`].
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
        self.headless_or(OpenFailure::Internal)?.open_registered(path)
    }

    /// Overlay-имя функции образа слота; пустое `name` снимает overlay.
    /// `addr` — как у CLI (часто PDB VA); ключ в redb — RVA. Возвращает id
    /// образа в проекте. Синхронный API отдельного сервера; инструменты
    /// зовут [`Self::rename`].
    pub fn rename_in_project(
        &self,
        slot: &ImageSlot,
        addr: u64,
        name: &str,
    ) -> Result<u64, ProjectFailure> {
        self.headless_or(ProjectFailure::Gui)?.write_for_slot(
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
        self.headless_or(ProjectFailure::Gui)?.write_for_slot(
            slot,
            |p, id, rva| p.set_comment(id, rva, text).map(|()| id),
            addr,
        )
    }

    /// «Сделать функцией»: seed `addr` образа слота в проект и во вход базы
    /// слота. `true` — seed новый.
    pub fn make_function_in_project(
        &self,
        slot: &ImageSlot,
        addr: u64,
    ) -> Result<bool, ProjectFailure> {
        let h = self.headless_or(ProjectFailure::Gui)?;
        let added = h.write_for_slot(slot, |p, id, rva| p.add_user_function(id, rva), addr)?;
        // Seed'ы проекта — во вход базы: следующий `functions` видит функцию.
        h.overlay_for(slot)?;
        Ok(added)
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
        self.headless_or(ProjectFailure::Gui)?.rename_overlay(image_id, addr, name)
    }

    /// Overlay-комментарий по id образа проекта — контракт [`Self::rename_overlay`].
    pub fn set_comment_overlay(
        &self,
        image_id: u64,
        addr: u64,
        text: &str,
    ) -> Result<(), ProjectFailure> {
        self.headless_or(ProjectFailure::Gui)?.set_comment_overlay(image_id, addr, text)
    }

    /// Закрыть открытый `.vectre`: сервер его и так не держит — забывается
    /// путь и кэш, seed'ы проекта уходят из баз открытых образов. `false` —
    /// проект и так не был открыт (и в GUI-хосте: проект принадлежит GUI).
    pub fn project_close(&self) -> bool {
        self.headless().is_some_and(headless::Headless::project_close)
    }

    /// Открыть существующий `.vectre`. Потерянный path образа — диагностика,
    /// не wipe. GUI-хост: только проект, открытый в GUI.
    pub fn project_open(&self, path: &Path) -> Result<ProjectInfo, ProjectFailure> {
        match &self.backend {
            Backend::Headless(h) => h.project_open(path),
            Backend::Gui(g) => g.project_open(path),
        }
    }

    /// Создать или открыть `.vectre` и дописать открытые образы рабочего
    /// пространства. Образ, который записать не удалось, — ошибка со
    /// списком таких образов (не молчание). GUI-хост: только проект GUI,
    /// scratch-вкладки в него не добавляются.
    pub fn project_save(&self, path: &Path) -> Result<ProjectInfo, ProjectFailure> {
        match &self.backend {
            Backend::Headless(h) => h.project_save(path),
            Backend::Gui(g) => g.project_save(path),
        }
    }

    /// Закрыть образ; `false`, если такого нет. Идущие на нём чтения
    /// доживают на своих снимках — база освобождается с последним из них.
    /// GUI-хост: агент забывает `imgN`, вкладка пользователя остаётся.
    pub fn close(&self, id: &ImageId) -> bool {
        match &self.backend {
            Backend::Headless(h) => h.close(id),
            Backend::Gui(g) => g.close(id),
        }
    }

    /// Слот образа — или почему его нет (в GUI-хосте: вкладку закрыли).
    pub fn resolve(&self, id: &ImageId) -> Result<Arc<ImageSlot>, NoSuchImage> {
        match &self.backend {
            Backend::Headless(h) => h.get(id).ok_or_else(|| NoSuchImage::Unknown(id.to_string())),
            Backend::Gui(g) => g.resolve(id),
        }
    }

    pub fn get(&self, id: &ImageId) -> Option<Arc<ImageSlot>> {
        self.resolve(id).ok()
    }

    /// Открытые образы по возрастанию идентификатора (GUI-хост: вкладки
    /// GUI со слотом в пуле).
    pub fn list(&self) -> Vec<(ImageId, Arc<ImageSlot>)> {
        match &self.backend {
            Backend::Headless(h) => h.list(),
            Backend::Gui(g) => g.list(),
        }
    }

    // --- Асинхронный API инструментов: один на оба хоста. ---

    /// `open` инструмента: отдельный сервер — [`Self::open_registered`] в
    /// блокирующем потоке; GUI-хост — вкладка файла или новая вкладка.
    pub async fn open_image(
        self: &Arc<Self>,
        path: String,
    ) -> Result<(ImageId, Arc<ImageSlot>, Option<String>), OpenFailure> {
        match &self.backend {
            Backend::Headless(_) => {
                let ws = Arc::clone(self);
                tokio::task::spawn_blocking(move || ws.open_registered(Path::new(&path)))
                    .await
                    .map_err(|e| OpenFailure::Internal(join_text(&e)))?
            }
            Backend::Gui(g) => g.open(path).await,
        }
    }

    /// Overlay образа для свёртки имён ([`Self::overlay_for`]); у отдельного
    /// сервера — в блокирующем потоке (redb и `stat` файла).
    pub async fn overlay(
        self: &Arc<Self>,
        slot: &Arc<ImageSlot>,
    ) -> Result<Option<Arc<BTreeMap<u64, String>>>, ProjectFailure> {
        match &self.backend {
            Backend::Headless(_) => {
                let ws = Arc::clone(self);
                let slot = Arc::clone(slot);
                tokio::task::spawn_blocking(move || ws.overlay_for(&slot))
                    .await
                    .map_err(|e| ProjectFailure::Internal(join_text(&e)))?
            }
            Backend::Gui(g) => Ok(g.overlay(slot)),
        }
    }

    /// Запись в проект: отдельный сервер — `write` в блокирующем потоке,
    /// GUI-хост — команда `App` из `cmd`.
    async fn write<T: Send + 'static>(
        self: &Arc<Self>,
        slot: &Arc<ImageSlot>,
        write: impl FnOnce(&Self, &ImageSlot) -> Result<T, ProjectFailure> + Send + 'static,
        cmd: impl FnOnce(TabRef) -> AgentCmd,
        from_gui: impl FnOnce(bool) -> T,
    ) -> Result<T, ProjectFailure> {
        match &self.backend {
            Backend::Headless(_) => {
                let ws = Arc::clone(self);
                let slot = Arc::clone(slot);
                tokio::task::spawn_blocking(move || write(&ws, &slot))
                    .await
                    .map_err(|e| ProjectFailure::Internal(join_text(&e)))?
            }
            Backend::Gui(g) => g.write(slot, cmd).await.map(from_gui),
        }
    }

    /// `rename` инструмента ([`Self::rename_in_project`] / команда GUI).
    pub async fn rename(
        self: &Arc<Self>,
        slot: &Arc<ImageSlot>,
        addr: u64,
        name: String,
    ) -> Result<(), ProjectFailure> {
        let shown = name.clone();
        self.write(
            slot,
            move |ws, slot| ws.rename_in_project(slot, addr, &name).map(drop),
            |tab| AgentCmd::Rename { tab, addr, name: shown },
            drop,
        )
        .await
    }

    /// `set_comment` инструмента ([`Self::comment_in_project`] / команда GUI).
    pub async fn comment(
        self: &Arc<Self>,
        slot: &Arc<ImageSlot>,
        addr: u64,
        text: String,
    ) -> Result<(), ProjectFailure> {
        let shown = text.clone();
        self.write(
            slot,
            move |ws, slot| ws.comment_in_project(slot, addr, &text).map(drop),
            |tab| AgentCmd::Comment { tab, addr, text: shown },
            drop,
        )
        .await
    }

    /// `make_function` инструмента ([`Self::make_function_in_project`] /
    /// команда GUI); `true` — seed новый.
    pub async fn make_function(
        self: &Arc<Self>,
        slot: &Arc<ImageSlot>,
        addr: u64,
    ) -> Result<bool, ProjectFailure> {
        self.write(
            slot,
            move |ws, slot| ws.make_function_in_project(slot, addr),
            |tab| AgentCmd::MakeFunction { tab, addr },
            std::convert::identity,
        )
        .await
    }

    /// `project_open` / `project_save` / `project_close` инструментов — в
    /// блокирующем потоке (у GUI-хоста без ввода-вывода, но `paths_eq`
    /// зовёт `canonicalize`).
    async fn project_op<T: Send + 'static>(
        self: &Arc<Self>,
        op: impl FnOnce(&Self) -> Result<T, ProjectFailure> + Send + 'static,
    ) -> Result<T, ProjectFailure> {
        let ws = Arc::clone(self);
        tokio::task::spawn_blocking(move || op(&ws))
            .await
            .map_err(|e| ProjectFailure::Internal(join_text(&e)))?
    }

    pub async fn open_project(
        self: &Arc<Self>,
        path: String,
    ) -> Result<ProjectInfo, ProjectFailure> {
        self.project_op(move |ws| ws.project_open(Path::new(&path))).await
    }

    pub async fn save_project(
        self: &Arc<Self>,
        path: String,
    ) -> Result<ProjectInfo, ProjectFailure> {
        self.project_op(move |ws| ws.project_save(Path::new(&path))).await
    }

    /// `project_close` инструмента: `true` — проект был открыт; GUI-хост —
    /// отказ, проект принадлежит GUI.
    pub async fn close_project(self: &Arc<Self>) -> Result<bool, ProjectFailure> {
        if self.is_gui() {
            return Err(ProjectFailure::Gui(
                "the project belongs to the GUI: close it in the GUI".to_owned(),
            ));
        }
        self.project_op(|ws| Ok(ws.project_close())).await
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
