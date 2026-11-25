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

mod api;
mod api_mcp2;
mod edits;
pub mod gui;
mod headless;
mod ids;
mod reads;
mod requests;
mod slot;

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use tokio_util::sync::CancellationToken;
use vect_db::{Database, ImageInput, OpenError, PatchError};
use vect_image::Image;
use vect_project::{ImageKind, Project, is_share_or_device};

pub use api_mcp2::GuiActionFailure;
pub use edits::Expect;
pub use gui::{
    AgentCmd, AgentJob, AgentPriority, AgentReply, BoxFuture, ContextWatch, CurrentView, Delivered,
    GuiContext, GuiFunction, GuiGone, GuiLink, GuiProject, GuiSample, HighlightMode, MAX_HIGHLIGHT,
    MESSAGE_INTERVAL, MessageLevel, SlotGone, TabGone, TabInfo, TabRef, TabState, context_moved,
};
pub use reads::{ReadError, with_tool};
pub use requests::{CLOSE_TTL, CloseRequest, CloseState, Knowledge, KnownItem, TabAnalysis};

/// Отказ синхронного API отдельного сервера в GUI-хосте.
const BLOCKING_IN_GUI: &str =
    "a blocking workspace call in the GUI host: the GUI answers through the async API";

/// Вид образа для [`vect_project::input_annotation_key`]: у дампа адрес ниже
/// базы — VA.
fn kind_of(image: &Image) -> ImageKind {
    ImageKind::of(image)
}

/// Идентификатор открытого образа (MCP-1): имя файла (`Engine.dll`), у
/// второго одноимённого — с суффиксом хеша пути (`Engine.dll~3f2a`);
/// повторный `open` того же файла возвращает тот же идентификатор. Агент
/// может звать образ и старым `imgN`, путём или `path:<префикс>` — правила в
/// `ids`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ImageId(pub String);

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
        "{path}: сетевые пути и устройства не открываются, каталоги тоже — только обычный файл или папка дампа с dump_manifest.json"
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
    /// MP-3: путь или имя файла подходят нескольким образам (один файл во
    /// вкладках двух проектов GUI) — какой, решает агент по идентификатору.
    #[error(
        "ambiguous image: {asked} names {ids}; pass one of these ids (`images` shows each one's project)"
    )]
    Ambiguous { asked: String, ids: String },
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
    /// REDB5: этим открытием файл старой схемы переписан в текущую —
    /// фраза со схемой до и путём копии прежнего файла (у GUI-хоста —
    /// всегда `None`: файл открывает и о миграции говорит GUI).
    pub migrated: Option<String>,
}

/// Фраза [`ProjectInfo::migrated`].
pub(crate) fn migrated_note(m: &vect_project::Migration) -> String {
    format!(
        "migrated from schema {} to {}; the previous file is kept as {}",
        m.from,
        vect_project::SCHEMA_VERSION,
        m.backup.display()
    )
}

/// Ошибка `project_open` / `project_save` и записей в проект.
#[derive(Debug, thiserror::Error)]
pub enum ProjectFailure {
    #[error(
        "{path}: сетевые пути и устройства не открываются, каталоги тоже — только обычный файл или папка дампа с dump_manifest.json"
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
    /// Читаемый идентификатор образа (MCP-1): у отдельного сервера ставится,
    /// когда слот ложится в книгу идентификаторов, у вкладки GUI — сразу.
    id: OnceLock<ImageId>,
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
    /// MCP-1: кольцо изменений (у GUI-хоста — кольцо GUI).
    changes: Arc<crate::changes::ChangeRing>,
    /// MCP-1: агентам можно перезаписывать имена человека (отдельный
    /// сервер; у GUI — его настройка).
    over_human: std::sync::atomic::AtomicBool,
}

enum Backend {
    Headless(Box<headless::Headless>),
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
        Self::with_working_set(vect_db::INTERACTIVE_WORKING_SET)
    }

    /// Отдельный сервер с рабочим набором L2 в `functions` функций на
    /// образ (MEM-2; по умолчанию [`vect_db::INTERACTIVE_WORKING_SET`]).
    /// Больше — меньше пересчётов при возврате к функциям, больше памяти.
    pub fn with_working_set(functions: std::num::NonZeroUsize) -> Self {
        Self {
            backend: Backend::Headless(Box::new(headless::Headless::new(functions))),
            changes: Arc::default(),
            over_human: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Рабочее пространство GUI-хоста: вкладки, база и проект — у GUI за
    /// `link`.
    pub fn gui(link: Arc<dyn GuiLink>) -> Self {
        let changes = link.changes();
        Self {
            backend: Backend::Gui(gui::Gui::new(link)),
            changes,
            over_human: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Кольцо изменений (MCP-1).
    pub fn changes(&self) -> &Arc<crate::changes::ChangeRing> {
        &self.changes
    }

    /// Идентификатор и путь образа по каноническому пути — для событий
    /// кольца: образ в книге — его идентификатор, иначе имя файла.
    /// MP-3: `project` — проект вкладки образа (у GUI-хоста образ — пара
    /// проекта и пути; у отдельного сервера не сверяется).
    pub fn id_for_path(&self, key: &Path, project: Option<&Path>) -> (String, String) {
        let gui = self.is_gui();
        let found = self
            .list()
            .into_iter()
            .find(|(_, s)| s.key == key && (!gui || s.gui_project() == project));
        match found {
            Some((id, slot)) => (id.0, slot.path.clone()),
            None => (
                key.file_name().map_or_else(String::new, |n| n.to_string_lossy().into_owned()),
                key.display().to_string(),
            ),
        }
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
            Backend::Headless(h) => Some(h.as_ref()),
            Backend::Gui(_) => None,
        }
    }

    fn headless_or<E>(&self, e: impl FnOnce(String) -> E) -> Result<&headless::Headless, E> {
        self.headless().ok_or_else(|| e(BLOCKING_IN_GUI.to_owned()))
    }

    /// Путь открытого `.vectre`, если он есть (в GUI-хосте — активный проект
    /// GUI; все открытые — [`Self::project_paths`]).
    pub fn project_path(&self) -> Option<PathBuf> {
        match &self.backend {
            Backend::Headless(h) => h.project_path(),
            Backend::Gui(g) => g.project_path(),
        }
    }

    /// MP-3: проект образа — куда идут его записи и чей overlay он читает: у
    /// GUI-хоста проект вкладки (`None` — вкладка без проекта), у отдельного
    /// сервера — его открытый проект.
    pub fn image_project(&self, slot: &ImageSlot) -> Option<PathBuf> {
        match &self.backend {
            Backend::Headless(h) => h.project_path(),
            Backend::Gui(_) => slot.gui_project().map(Path::to_path_buf),
        }
    }

    /// SCR-2: каталог хранилищ образцов отдельного сервера
    /// (`vect_perf::locations::samples_dir`, его ставит `vectre-mcp`): без
    /// проекта знания образа читаются из его хранилища и пишутся туда.
    /// `None` (по умолчанию) — записи без проекта отказываются. У GUI-хоста
    /// ничего не делает: хранилища там ведёт GUI.
    pub fn set_sample_store(&self, dir: Option<PathBuf>) {
        if let Some(h) = self.headless() {
            h.set_samples_dir(dir);
        }
    }

    /// CAS-1: корень кэша производного анализа отдельного сервера
    /// (`vect_perf::locations::cache_dir`, его ставит `vectre-mcp`; тот же,
    /// что у GUI) — образы, открытые после, берут ответы из кэша и пишут
    /// туда. `None` (по умолчанию) — без кэша. Один на процесс.
    pub fn set_analysis_cache(&self, root: Option<PathBuf>) {
        headless::set_cache_root(root);
    }

    /// CAS-1: корень кэша анализа отдельного сервера и «мало места» (на
    /// томе меньше 2 ГБ — запись не идёт); `None` — кэша нет или GUI-хост.
    pub fn analysis_cache(&self) -> Option<(PathBuf, bool)> {
        self.headless()?;
        let root = headless::cache_root()?;
        let low = vect_perf::disk_space(root.ancestors().find(|p| p.exists()).unwrap_or(&root))
            .is_some_and(|d| d.free < vect_cas::space::MIN_FREE);
        Some((root, low))
    }

    /// SCR-2: каталог хранилищ образцов этого хоста — у отдельного сервера
    /// заданный [`Self::set_sample_store`], у GUI-хоста — опубликованный GUI.
    pub fn sample_store_dir(&self) -> Option<PathBuf> {
        match &self.backend {
            Backend::Headless(h) => h.samples_dir(),
            Backend::Gui(g) => g.context().samples_dir.clone(),
        }
    }

    /// SCR-2: запись в образ слота возможна — у GUI-хоста у вкладки есть
    /// файл знаний (проект или хранилище образца), у отдельного сервера
    /// открыт проект или известен каталог хранилищ образцов. Иначе — отказ
    /// теми же словами, что и у самой записи.
    pub fn can_write(&self, slot: &ImageSlot) -> Result<(), ProjectFailure> {
        match &self.backend {
            Backend::Headless(h) => h.can_write(slot),
            Backend::Gui(g) => g.can_write(slot),
        }
    }

    /// MP-3: все открытые проекты — у GUI-хоста каждый открытый в GUI (первым
    /// открытый раньше), у отдельного сервера — его один.
    pub fn project_paths(&self) -> Vec<PathBuf> {
        match &self.backend {
            Backend::Headless(h) => h.project_path().into_iter().collect(),
            Backend::Gui(g) => g.project_paths(),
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
    /// с него держало бы блокирующий поток вечно. Каталог — не файл, кроме
    /// папки дампа регионов (RGN-1; она и её манифест — один образ).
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
            Backend::Headless(h) => h.resolve(id),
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
    // RGN-1: папка дампа регионов (каталог или её манифест) — образ-каталог,
    // ключ слота — каталог: папка и манифест дают один образ.
    let folder = vect_image::snapshot_folder(path);
    let target = folder.as_deref().unwrap_or(path);
    let key = canon(target).unwrap_or_else(|_| target.to_path_buf());
    if is_share_or_device(&key) {
        return Err(not_a_file());
    }
    let meta = std::fs::metadata(&key)
        .map_err(|source| OpenFailure::Read { path: shown.clone(), source })?;
    if !(meta.is_file() || folder.is_some() && meta.is_dir()) {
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
mod tests;
