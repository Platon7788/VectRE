//! Бэкенд GUI-хоста (спек MG §4.2–4.3, §5.1): образы — вкладки запущенного
//! GUI, база — его база salsa, записи — команды его `App`.
//!
//! vect-mcp не зависит от vect-ui (наоборот будет в MG-3), поэтому граница —
//! object-safe трейт [`GuiLink`] здесь, реализация — там. Всё, что идёт
//! через границу, — короткое (контекст, overlay), асинхронное (команда) или
//! упаковано в одно задание пула ([`AgentJob`]): generic `with_db` остаётся
//! методом [`ImageSlot`] и заворачивает замыкание в `Box` ровно здесь.
//!
//! Чтение агента — задание в пуле GUI ([`GuiLink::run_on_slot`]): поток пула
//! берёт клон слота и зовёт [`AgentJob::run`]; итог (готово, отменено
//! salsa, паника, слота нет) приходит в `oneshot`. Сторона tokio повторяет
//! отменённое записью seed'ов не больше [`MAX_ATTEMPTS`] раз — тот же
//! контракт, что у отдельного сервера; отмена запроса и уроненное будущее
//! останавливают задание ([`vect_db::QueryStop`], `StopOnDrop`) — и
//! начатое, и ещё стоящее в очереди.
//!
//! Идентификаторы образов — те же `imgN`, что у отдельного сервера:
//! `IdTable` сопоставляет их **каноническому пути файла**, а не id
//! вкладки: id вкладки проекта мал и совпадает у разных проектов, а
//! закрытая и открытая заново вкладка того же файла получает новую эпоху.
//! MP-3: ключ — (проект вкладки, канонический путь): один файл во вкладках
//! двух проектов — два образа, идентификатор второго называет свой проект
//! (`calls.exe@beta`, см. `ids`), запись идёт в проект вкладки, а образ
//! закрытого проекта отвечает «the project changed in the GUI».

mod backend;
mod projects;

use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::panic::AssertUnwindSafe;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;
use vect_db::{Database, ImageInput, QueryStop};
use vect_image::Image;
use vect_project::canonical_path;

use super::ids::{IdBook, IdEntry};
use super::{
    ImageId, ImageSlot, MAX_ATTEMPTS, NoSuchImage, OpenFailure, ProjectFailure, ProjectInfo,
    ReadError, SlotBackend, StopOnDrop, local_file_key, paths_eq,
};
use projects::place;

/// Будущее через границу трейта: object-safe, `Send`, без заимствований.
pub type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send + 'static>>;

/// Вкладка GUI: id образа в GUI и эпоха его слота. Закрытая и открытая
/// заново вкладка — новая эпоха: задание и команда, адресованные прежней,
/// получают отказ «слота нет».
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TabRef {
    pub gui_id: u64,
    pub epoch: u64,
}

/// Класс задания агента в очереди пула GUI (спек §5.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AgentPriority {
    /// Вызов, которого агент ждёт: очередь Agent между High и Mid, доля
    /// `max(1, N/2)` потоков.
    Interactive,
    /// MCP-1 (остаток 7c): короткое чтение (одна функция, страница списка —
    /// `workspace::reads::is_quick_tool`) — своя очередь раньше
    /// `Interactive` и одно место сверх доли: лёгкий вызов не ждёт за
    /// декомпиляциями соседей (замер `agent_load`: очередь пула 1,3–3,9 с
    /// при работе 0 мс).
    Quick,
    /// Перепись (`census`, `ssa_census`, их задачи): очередь Low, одна
    /// одновременно, в долю интерактивных не входит.
    Bulk,
}

/// Вкладки с таким `gui_id` и эпохой больше нет (закрыта в GUI).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the tab is closed in the GUI")]
pub struct SlotGone;

/// GUI не может ответить на команду: закрывается (команды и задания больше
/// не исполняются) или UI-поток не принял команду за отведённое время
/// (спек MG §13: паника UI, зависший кадр).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum GuiGone {
    #[error("VectRE GUI is closing")]
    Closing,
    #[error("the GUI is not responding")]
    NotResponding,
}

/// Чем кончилось задание агента на потоке пула.
#[derive(Debug)]
pub(crate) enum JobEnd {
    /// Замыкание вернулось; `queued` — ожидание в очереди пула.
    Ran { queued: Duration },
    /// Отменено: salsa (запись seed'ов в слот), остановка запроса или
    /// закрытие эпохи. Сторона tokio решает, повторять ли.
    Cancelled { queued: Duration },
    /// Слота вкладки уже нет.
    SlotGone,
    /// Замыкание запаниковало — текст паники.
    Panicked(String),
}

/// Замыкание чтения задания агента на клоне слота.
type Work = Box<dyn FnOnce(&Database, ImageInput) + Send>;

/// Задание агента для пула GUI: замыкание чтения, его остановка и канал
/// итога. Пул обязан сделать с ним одно из трёх: [`Self::run`] на клоне
/// слота, [`Self::slot_gone`], если слота нет, — или уронить (очередь
/// закрыта: GUI закрывается, вызов получает [`GuiGone`]).
pub struct AgentJob {
    stop: QueryStop,
    enqueued: Instant,
    work: Work,
    done: oneshot::Sender<JobEnd>,
}

impl fmt::Debug for AgentJob {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AgentJob")
            .field("stopped", &self.stop.is_stopped())
            .field("waited", &self.enqueued.elapsed())
            .finish_non_exhaustive()
    }
}

impl AgentJob {
    pub(crate) fn new(stop: QueryStop, work: Work) -> (Self, oneshot::Receiver<JobEnd>) {
        let (done, rx) = oneshot::channel();
        (Self { stop, enqueued: Instant::now(), work, done }, rx)
    }

    /// Остановка задания: пул гасит её, закрывая эпоху вкладки; запрос
    /// агента — при отмене или уроненном будущем.
    pub fn stop_handle(&self) -> &QueryStop {
        &self.stop
    }

    /// Остановлено ли уже (запрос отменён, пока задание ждало в очереди).
    pub fn is_stopped(&self) -> bool {
        self.stop.is_stopped()
    }

    /// Сколько задание ждёт с постановки.
    pub fn waited(&self) -> Duration {
        self.enqueued.elapsed()
    }

    /// Исполнить на клоне слота `db` (поток пула): под остановкой задания,
    /// с отловом отмены salsa и паники. Остановленное до старта не
    /// исполняется вовсе.
    pub fn run(self, db: &Database, img: ImageInput) {
        let AgentJob { stop, enqueued, work, done } = self;
        let queued = enqueued.elapsed();
        if stop.is_stopped() {
            let _ = done.send(JobEnd::Cancelled { queued });
            return;
        }
        let out = std::panic::catch_unwind(AssertUnwindSafe(|| {
            vect_db::catch_cancelled(|| stop.run(db, || work(db, img)))
        }));
        let end = match out {
            Ok(Some(())) => JobEnd::Ran { queued },
            Ok(None) => JobEnd::Cancelled { queued },
            Err(payload) => JobEnd::Panicked(payload_text(payload.as_ref())),
        };
        let _ = done.send(end);
    }

    /// Слота вкладки нет (закрыта, эпоха сменилась): вызов агента получит
    /// «no such image: imgN (closed in the GUI)».
    pub fn slot_gone(self) {
        let _ = self.done.send(JobEnd::SlotGone);
    }
}

fn payload_text(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_owned()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "non-string panic payload".to_owned()
    }
}

/// Режим `gui_highlight` (спек §8.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HighlightMode {
    Replace,
    Add,
    Clear,
}

/// Уровень `gui_message` (спек §8.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageLevel {
    Info,
    Warn,
}

/// Функция в ответах вида GUI: начало и имя, как в строке Функций GUI
/// (свёртка `overlay ?? экспорт ?? PDB ?? rdex ?? sub_*`, MG-1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuiFunction {
    pub addr: u64,
    pub name: String,
    /// LST-1: имя, как его показывает GUI в своём режиме имён.
    pub display: String,
}

/// Команда `App` GUI (спек §6): всё, что меняет состояние GUI, исполняется
/// на его UI-потоке. Записи отвечают после подтверждения писателя проекта
/// («ответ = записано», как у отдельного сервера).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentCmd {
    /// Открыть файл вкладкой (как drop). `path` — канонический путь уже
    /// проверенного локального файла; `shown` — путь, как его дал агент
    /// (для текстов ошибок, как у `vectre`). `tab` — вкладка этого файла,
    /// ещё без слота (вкладка проекта ждёт решения об анализе): GUI
    /// разбирает её, а не открывает второй (MG-4). MP-3: `project` —
    /// открытый проект GUI, чьей вкладкой должен стать образ (агент назвал
    /// его): файл — образец этого проекта, иначе отказ; `None` — как drop.
    Open { path: PathBuf, shown: String, tab: Option<TabRef>, project: Option<PathBuf> },
    /// Overlay-имя функции; пустое `name` снимает overlay. MCP-1: `origin` —
    /// кто пишет (`agent:<имя>`); `expect` — имя, которое агент видел
    /// (другое сейчас — отказ `conflict`).
    Rename { tab: TabRef, addr: u64, name: String, origin: String, expect: Option<String> },
    /// Комментарий по адресу; пустой `text` удаляет.
    Comment { tab: TabRef, addr: u64, text: String, origin: String, expect: Option<String> },
    /// «Сделать функцией» — seed в проект и в живой слот.
    MakeFunction { tab: TabRef, addr: u64, origin: String },
    /// MCP-1: отменить все правки происхождения `origin` в проекте GUI
    /// (пропуская позже изменённые другим). Ответ — [`AgentReply::Undone`].
    /// MP-3: `project` — какой из открытых проектов (сторона MCP выбрала
    /// его однозначно; закрыт к исполнению — `Gone(ProjectChanged)`).
    UndoOrigin { origin: String, project: PathBuf },
    /// Показать адрес (MG-5, `gui_goto`; MCP-1 — модель внимания, дизайн
    /// 2026-10-05 §4.4): адрес уже проверен по образу. Вид пользователя
    /// двигается, только если он «следует» за агентом `origin`; иначе это
    /// **предложение** — метка агента у строки, бейдж вкладки, тост
    /// «Перейти». `activate` — агент просит показать сейчас (у следующего
    /// пользователя — сделать вкладку текущей). Ответ — [`AgentReply::Went`].
    Goto { tab: TabRef, addr: u64, activate: bool, origin: String },
    /// Подсветка агента в листинге вкладки (MG-5, `gui_highlight`): своя у
    /// каждой вкладки, клик пользователя её не снимает. Ответ —
    /// [`AgentReply::Highlighted`]; больше [`MAX_HIGHLIGHT`] адресов на
    /// вкладке — [`AgentReply::Refused`].
    Highlight { tab: TabRef, addrs: Vec<u64>, mode: HighlightMode, origin: String },
    /// Позвать пользователя к вкладке (MG-5, `gui_focus`; MCP-1): бейдж и
    /// мигание в панели задач; вкладку переключает, только если
    /// пользователь следует за агентом. Ответ — `Done { changed, .. }`
    /// (`changed` — вкладка сменилась).
    Focus { tab: TabRef, origin: String },
    /// Тост «Агент <имя>: …» (MG-5, `gui_message`): текст уже проверен
    /// (простой текст, без управляющих символов, кроме перевода строки). Не
    /// чаще раза в [`MESSAGE_INTERVAL`] — иначе [`AgentReply::Refused`].
    Message { text: String, level: MessageLevel, origin: String },
    /// MCP-2 (`close_request`): агент просит закрыть вкладку. GUI ничего не
    /// закрывает сам: строка «агент X просит закрыть …» с кнопками
    /// «Закрыть» / «Нет» в панели агентов, решение — в
    /// [`GuiContext::close_requests`]. Ответ — [`AgentReply::Ticket`].
    CloseRequest { tab: TabRef, origin: String },
    /// MCP-2 (`analysis_control`): пауза или продолжение автоанализа
    /// вкладки — через шлюз записей агента (на паузе записей — отказ).
    /// Ответ — `Done { changed, .. }`.
    Analysis { tab: TabRef, pause: bool, origin: String },
    /// Ask the operator to review one immutable emulation proposal. Sending
    /// this command never starts a guest; only the local GUI approval can.
    Emulate { tab: TabRef, proposal: Arc<crate::EmulationProposal> },
}

/// Чем стал `gui_goto` (MCP-1, модель внимания).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Delivered {
    /// Вид пользователя перешёл (он следует за агентом).
    Moved,
    /// Предложение: метка, бейдж, тост — вид пользователя на месте.
    Suggested,
}

/// Ответ `App` на [`AgentCmd`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentReply {
    /// Исполнено; `changed` — что-то поменялось (новый seed, новое имя).
    /// `change` — у записи агента прежнее и новое значение (`rename`,
    /// `set_comment`), для журнала вызовов (MG-6, спек §12); у команд вида —
    /// `None`.
    Done { changed: bool, change: Option<crate::journal::WriteChange> },
    /// Файл открыт вкладкой `gui_id` (слот готов); `warning` — образ
    /// открыт, но в проект не записан.
    Opened { gui_id: u64, warning: Option<String> },
    /// Отказ, видимый агенту как ответ с `is_error` (записи агента на
    /// паузе, предел частоты).
    Refused(String),
    /// Ошибка аргумента или записи — `invalid_params` с текстом.
    Failed(String),
    /// Запись не принята: вкладки записи в проекте GUI нет (MG-4, спек
    /// §6.2, §15) — `invalid_params` текстом отдельного сервера или «no
    /// such image».
    Gone(TabGone),
    /// `Goto` исполнен: функция, которую GUI выбрал для адреса (адрес в
    /// исполняемой секции — ближайшее начало функции не выше него), или
    /// `None` (адрес вне кода, функций ещё нет); что стало с видом и следует
    /// ли пользователь за агентом.
    Went { function: Option<GuiFunction>, delivered: Delivered, following: bool },
    /// `UndoOrigin` исполнен: откачено правок и пропущенные (кем позже
    /// изменены).
    Undone { reverted: usize, skipped: Vec<String> },
    /// `Highlight` исполнен: столько адресов подсвечено на вкладке теперь.
    Highlighted { count: usize },
    /// `CloseRequest` принят: билет просьбы.
    Ticket { ticket: u64 },
}

/// Больше адресов подсветки агента на одной вкладке не бывает (спек MG §8.3).
pub const MAX_HIGHLIGHT: usize = 4096;

/// `gui_message` — не чаще одного за этот промежуток (спек MG §8.5).
pub const MESSAGE_INTERVAL: Duration = Duration::from_secs(1);

/// Почему запись агента не к чему применить (MG-4): GUI проверяет вкладку
/// заново на UI-потоке — контекст, по которому судил инструмент, мог
/// устареть.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TabGone {
    /// Вкладку закрыли в GUI.
    Closed,
    /// Вкладку унесла смена проекта в GUI.
    ProjectChanged,
    /// В GUI нет проекта.
    NoProject,
    /// Вкладка — scratch, не образ проекта.
    NotInProject,
}

/// Проект, открытый в GUI.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GuiProject {
    pub path: PathBuf,
    /// Образов в проекте (ответ `project_open` / `project_save`).
    pub images: usize,
    /// MCP-2: образцы проекта, как их знает хаб GUI (`project_samples`);
    /// пусто, пока список не прочитан.
    pub samples: Vec<GuiSample>,
}

/// Образец проекта GUI (MCP-2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuiSample {
    pub path: PathBuf,
    /// `pe` или `minidump`.
    pub kind: String,
    /// sha256 содержимого файла, как записан в `.vectre`.
    pub sha256: Option<[u8; 32]>,
}

/// Состояние вкладки.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TabState {
    Opening,
    Discovering { found: usize },
    Ready,
}

/// Вкладка GUI в опубликованном контексте.
#[derive(Clone)]
pub struct TabInfo {
    pub tab: TabRef,
    /// Канонический путь файла ([`vect_project::canonical_path`]).
    pub path: PathBuf,
    pub state: TabState,
    pub functions: Option<usize>,
    pub analyzed: usize,
    pub names_version: u64,
    /// MP-3: проект вкладки (путь `.vectre`, как его держит GUI); `None` —
    /// вкладка без проекта (scratch).
    pub project: Option<PathBuf>,
    /// SCR-2: хранилище образца вкладки без проекта (путь `.vectre`, создан
    /// он уже или нет) — туда идут её имена, комментарии и seed'ы, и агента
    /// тоже; `None` — у вкладки проект или каталог хранилищ GUI неизвестен.
    pub store: Option<PathBuf>,
    /// Адресов в подсветке агента на вкладке (`gui_highlight`).
    pub highlights: usize,
    /// Разобранный образ слота; `None`, пока вкладка открывается — агент
    /// видит только вкладки со слотом в пуле.
    pub image: Option<Arc<Image>>,
    /// LOG-1: отчёт об открытии слота, если он есть.
    pub open_report: Option<vect_perf::PerfReport>,
    /// MCP-2: ход анализа вкладки (`analysis_status`).
    pub analysis: super::TabAnalysis,
}

impl fmt::Debug for TabInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TabInfo")
            .field("tab", &self.tab)
            .field("path", &self.path)
            .field("state", &self.state)
            .field("project", &self.project)
            .field("store", &self.store)
            .field("slot", &self.image.is_some())
            .finish_non_exhaustive()
    }
}

impl TabInfo {
    /// Образ вкладки в проекте GUI (не scratch).
    pub fn in_project(&self) -> bool {
        self.project.is_some()
    }

    /// SCR-2: у вкладки есть файл знаний — проект или хранилище образца:
    /// запись агента в неё принимается.
    pub fn writable(&self) -> bool {
        self.project.is_some() || self.store.is_some()
    }
}

/// Где пользователь.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CurrentView {
    pub gui_id: u64,
    /// Функция, выбранная на текущей вкладке (строка Функций).
    pub function: Option<GuiFunction>,
    /// Адрес курсора листинга (или перехода, который листинг исполнит в
    /// следующем кадре).
    pub cursor: Option<u64>,
    /// Выделение пользователя: адреса листинга, подсвеченные его кликом
    /// (строка листинга, строка C, блок графа), не больше [`MAX_HIGHLIGHT`].
    pub highlighted: Vec<u64>,
}

/// Опубликованный контекст GUI (спек §7): неблокирующее чтение того, что
/// видит пользователь.
#[derive(Debug, Clone, Default)]
pub struct GuiContext {
    /// Растёт на каждую публикацию ([`Self::stamp`]).
    pub version: u64,
    /// Растёт, только когда сменился [`Self::current`] — пользователь
    /// перешёл (вкладка, функция, курсор, выделение). Ожидание
    /// `gui_context` по умолчанию — по нему: ход автоанализа и счёт функций
    /// агента не будят.
    pub view_version: u64,
    /// MP-3: все открытые проекты GUI, в порядке открытия.
    pub projects: Vec<GuiProject>,
    /// Активный проект (проект текущей вкладки, иначе выбранный последним) —
    /// один из `projects`.
    pub active_project: Option<PathBuf>,
    pub tabs: Vec<TabInfo>,
    pub current: Option<CurrentView>,
    /// MCP-1: агенты (`agent:<имя>`), за которыми пользователь следует —
    /// их `gui_goto` двигает его вид.
    pub following: Vec<String>,
    /// MCP-2: просьбы агентов закрыть образ — ждущие и решённые (решённые
    /// держатся [`super::CLOSE_TTL`], чтобы `close_status` их увидел).
    pub close_requests: Vec<super::CloseRequest>,
    /// SCR-2: каталог хранилищ образцов GUI (`samples_recent` читает
    /// сохранённый анализ образцов без проекта оттуда); `None` — у GUI его
    /// нет.
    pub samples_dir: Option<PathBuf>,
}

impl GuiContext {
    /// Активный проект GUI (`server_info.project`, `projects.current`).
    pub fn project(&self) -> Option<&GuiProject> {
        let active = self.active_project.as_ref()?;
        self.projects.iter().find(|p| &p.path == active)
    }

    /// Открытый проект с путём `path`, как его держит GUI.
    pub fn project_at(&self, path: &Path) -> Option<&GuiProject> {
        self.projects.iter().find(|p| p.path == path)
    }

    /// Версии этой публикации после `prev` — одно правило для любой связи
    /// (GUI, поддельный GUI тестов).
    pub fn stamp(&mut self, prev: &GuiContext) {
        self.version = prev.version + 1;
        self.view_version = prev.view_version + u64::from(self.current != prev.current);
    }
}

/// Чего ждёт `gui_context` с `since` (MG-5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContextWatch {
    /// Пользователь перешёл: [`GuiContext::view_version`].
    View,
    /// Любая публикация: [`GuiContext::version`].
    Any,
}

impl ContextWatch {
    /// Счётчик, с которым сравнивается `since`.
    pub fn counter(self, ctx: &GuiContext) -> u64 {
        match self {
            Self::View => ctx.view_version,
            Self::Any => ctx.version,
        }
    }

    /// Контекст ушёл от `since`: счётчик другой. Меньше — тоже: GUI
    /// перезапущен, счёт начался заново, и ждать «больше» было бы вечно.
    pub fn moved(self, ctx: &GuiContext, since: u64) -> bool {
        self.counter(ctx) != since
    }
}

/// Ждать контекста, ушедшего от `since` по `on`, не дольше `timeout`;
/// итог — последний опубликованный (по таймауту — тот же, что был). Не
/// держит ни потока, ни снимка базы: ожидание `watch` на исполнителе tokio;
/// уронить будущее (отмена запроса) — перестать ждать сразу. Общая часть
/// [`GuiLink::wait_context`] всех связей.
pub async fn context_moved(
    mut rx: tokio::sync::watch::Receiver<Arc<GuiContext>>,
    since: u64,
    on: ContextWatch,
    timeout: Duration,
) -> Arc<GuiContext> {
    let _ = tokio::time::timeout(timeout, rx.wait_for(|c| on.moved(c, since))).await;
    Arc::clone(&rx.borrow())
}

/// Граница с GUI: object-safe, всё — короткое или асинхронное.
pub trait GuiLink: Send + Sync + 'static {
    /// Поставить задание агента в пул GUI на слот вкладки `tab`. `Err` —
    /// вкладки уже нет (задание уронено); позже пул отвечает в задании
    /// ([`AgentJob::run`] / [`AgentJob::slot_gone`]).
    fn run_on_slot(&self, tab: TabRef, prio: AgentPriority, job: AgentJob) -> Result<(), SlotGone>;
    /// Команда `App` (UI-поток); ответ — когда исполнена.
    fn command(&self, cmd: AgentCmd) -> BoxFuture<Result<AgentReply, GuiGone>>;
    /// Опубликованный контекст (без ожидания UI-потока).
    fn context(&self) -> Arc<GuiContext>;
    /// Overlay имён вкладки (ключ — annotation key), как на экране; `None`
    /// — вкладки нет или она не в проекте.
    fn overlay(&self, gui_id: u64) -> Option<Arc<BTreeMap<u64, String>>>;
    /// Ждать контекста, чей счётчик `on` ушёл от `since`, не дольше
    /// `timeout` (MG-5, `gui_context`; общая часть — [`context_moved`]).
    /// Итог — последний опубликованный контекст; связь закрылась, пока
    /// ждали (хост останавливается), — [`GuiGone::Closing`] сразу, не по
    /// таймауту.
    fn wait_context(
        &self,
        since: u64,
        on: ContextWatch,
        timeout: Duration,
    ) -> BoxFuture<Result<Arc<GuiContext>, GuiGone>>;
    /// Версия списка функций слота для курсоров страниц — **звать из
    /// замыкания задания**, пока клон слота жив (как
    /// [`ImageSlot::version`]): поколение записей seed'ов слота и эпоха.
    fn slot_version(&self, tab: TabRef) -> u64;
    /// MCP-1: кольцо изменений GUI (записи человека и агентов, вкладки,
    /// анализ) — живёт дольше запуска хоста.
    fn changes(&self) -> Arc<crate::changes::ChangeRing>;
    /// MCP-2: имена и комментарии вкладки проекта с происхождением, как их
    /// видит GUI (`comments`, `names`); `None` — вкладки нет или она не в
    /// проекте.
    fn knowledge(&self, gui_id: u64) -> Option<Arc<super::Knowledge>>;
}

/// Слот GUI-хоста: вкладка и связь.
pub(super) struct GuiSlot {
    link: Arc<dyn GuiLink>,
    tab: TabRef,
    id: ImageId,
    /// MP-3: проект вкладки, когда агент её получил.
    project: Option<PathBuf>,
}

/// Бэкенд GUI-хоста.
pub(crate) struct Gui {
    link: Arc<dyn GuiLink>,
    ids: Mutex<IdBook>,
}
