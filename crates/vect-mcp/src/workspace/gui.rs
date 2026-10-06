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

use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::panic::AssertUnwindSafe;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;
use vect_db::{Database, ImageInput, QueryStop};
use vect_image::Image;
use vect_project::canonical_path;

use super::{
    ImageId, ImageSlot, MAX_ATTEMPTS, NoSuchImage, OpenFailure, ProjectFailure, ProjectInfo,
    ReadError, SlotBackend, StopOnDrop, local_file_key, paths_eq,
};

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
    /// разбирает её, а не открывает второй (MG-4).
    Open { path: PathBuf, shown: String, tab: Option<TabRef> },
    /// Overlay-имя функции; пустое `name` снимает overlay.
    Rename { tab: TabRef, addr: u64, name: String },
    /// Комментарий по адресу; пустой `text` удаляет.
    Comment { tab: TabRef, addr: u64, text: String },
    /// «Сделать функцией» — seed в проект и в живой слот.
    MakeFunction { tab: TabRef, addr: u64 },
    /// Перейти в листинге (MG-5, `gui_goto`): адрес уже проверен по
    /// образу; `activate` — сделать вкладку текущей, иначе листинг фоновой
    /// вкладки встанет на адрес, когда пользователь её откроет. Ответ —
    /// [`AgentReply::Went`].
    Goto { tab: TabRef, addr: u64, activate: bool },
    /// Подсветка агента в листинге вкладки (MG-5, `gui_highlight`): своя у
    /// каждой вкладки, клик пользователя её не снимает. Ответ —
    /// [`AgentReply::Highlighted`]; больше [`MAX_HIGHLIGHT`] адресов на
    /// вкладке — [`AgentReply::Refused`].
    Highlight { tab: TabRef, addrs: Vec<u64>, mode: HighlightMode },
    /// Активировать вкладку и попросить внимания пользователя (MG-5,
    /// `gui_focus`): окно не в фокусе мигает в панели задач, фокус не
    /// крадётся. Ответ — `Done { changed, .. }` (`changed` — вкладка сменилась).
    Focus { tab: TabRef },
    /// Тост «Агент: …» (MG-5, `gui_message`): текст уже проверен (простой
    /// текст, без управляющих символов, кроме перевода строки). Не чаще
    /// раза в [`MESSAGE_INTERVAL`] — иначе [`AgentReply::Refused`].
    Message { text: String, level: MessageLevel },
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
    /// `None` (адрес вне кода, функций ещё нет).
    Went { function: Option<GuiFunction> },
    /// `Highlight` исполнен: столько адресов подсвечено на вкладке теперь.
    Highlighted { count: usize },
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
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuiProject {
    pub path: PathBuf,
    /// Образов в проекте (ответ `project_open` / `project_save`).
    pub images: usize,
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
    /// Образ вкладки в проекте GUI (не scratch).
    pub in_project: bool,
    /// Адресов в подсветке агента на вкладке (`gui_highlight`).
    pub highlights: usize,
    /// Разобранный образ слота; `None`, пока вкладка открывается — агент
    /// видит только вкладки со слотом в пуле.
    pub image: Option<Arc<Image>>,
    /// LOG-1: отчёт об открытии слота, если он есть.
    pub open_report: Option<vect_perf::PerfReport>,
}

impl fmt::Debug for TabInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TabInfo")
            .field("tab", &self.tab)
            .field("path", &self.path)
            .field("state", &self.state)
            .field("in_project", &self.in_project)
            .field("slot", &self.image.is_some())
            .finish_non_exhaustive()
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
    pub project: Option<GuiProject>,
    pub tabs: Vec<TabInfo>,
    pub current: Option<CurrentView>,
}

impl GuiContext {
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
}

/// Слот GUI-хоста: вкладка и связь.
pub(super) struct GuiSlot {
    link: Arc<dyn GuiLink>,
    tab: TabRef,
    id: ImageId,
}

impl GuiSlot {
    pub(super) fn version(&self) -> u64 {
        self.link.slot_version(self.tab)
    }

    /// Контракт — [`ImageSlot::with_db`]: задание в пул GUI, повтор после
    /// отмены записью не больше [`MAX_ATTEMPTS`] раз.
    pub(super) async fn with_db<T, F>(
        &self,
        prio: AgentPriority,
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
            let stop = QueryStop::named(root.clone());
            // Уроненное будущее останавливает задание — и начатое (флаг и
            // отмена salsa клона), и ждущее в очереди (`run` его не
            // исполнит).
            let _stop_on_drop = StopOnDrop(stop.clone());
            let (value_tx, mut value_rx) = oneshot::channel::<T>();
            let each = f.clone();
            let (job, done) = AgentJob::new(
                stop.clone(),
                Box::new(move |db, img| {
                    let _ = value_tx.send(each(db, img));
                }),
            );
            if self.link.run_on_slot(self.tab, prio, job).is_err() {
                return Err(ReadError::Closed(self.id.to_string()));
            }
            let end = tokio::select! {
                biased;
                end = done => end,
                () = ct.cancelled() => {
                    stop.stop();
                    return Err(ReadError::Cancelled);
                }
            };
            match end {
                // Задание уронено, не исполнившись: очередь закрыта.
                Err(_) => return Err(ReadError::GuiGone),
                Ok(JobEnd::Ran { queued }) => {
                    crate::journal::add_queued(queued);
                    return value_rx.try_recv().map_err(|_| {
                        ReadError::Panicked("the agent job ran without an answer".to_owned())
                    });
                }
                // Отмена записью seed'ов — повтор на новой ревизии; отмена
                // запроса — отказ на входе следующей попытки.
                Ok(JobEnd::Cancelled { queued }) => {
                    crate::journal::add_queued(queued);
                    // MEM-1b: остановил сторож памяти GUI — отказ, не повтор.
                    if let Some(refusal) = stop.refusal() {
                        return Err(ReadError::MemoryCeiling(refusal.to_string()));
                    }
                }
                Ok(JobEnd::SlotGone) => return Err(ReadError::Closed(self.id.to_string())),
                Ok(JobEnd::Panicked(text)) => return Err(ReadError::Panicked(text)),
            }
        }
        Err(ReadError::Starved(MAX_ATTEMPTS))
    }
}

/// `imgN` ↔ канонический путь (спек §4.3).
#[derive(Default)]
struct IdTable {
    next: u32,
    by_n: BTreeMap<u32, IdEntry>,
}

struct IdEntry {
    key: PathBuf,
    /// Путь, как его дал агент в первом `open` (или путь вкладки, если
    /// агент увидел её в `images`), — то, что печатают заголовки.
    shown: String,
}

impl IdTable {
    fn find(&self, key: &Path) -> Option<u32> {
        self.by_n.iter().find(|(_, e)| e.key == key).map(|(n, _)| *n)
    }

    /// Номер файла `key`: прежний или новый.
    fn issue(&mut self, key: &Path, shown: impl FnOnce() -> String) -> u32 {
        if let Some(n) = self.find(key) {
            return n;
        }
        self.next += 1;
        self.by_n.insert(self.next, IdEntry { key: key.to_path_buf(), shown: shown() });
        self.next
    }
}

/// Текст ответа, когда GUI не может ответить.
fn gone(e: GuiGone) -> String {
    e.to_string()
}

/// Бэкенд GUI-хоста.
pub(crate) struct Gui {
    link: Arc<dyn GuiLink>,
    ids: Mutex<IdTable>,
}

impl Gui {
    pub(super) fn new(link: Arc<dyn GuiLink>) -> Self {
        Self { link, ids: Mutex::default() }
    }

    fn ids(&self) -> std::sync::MutexGuard<'_, IdTable> {
        self.ids.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn slot(&self, n: u32, shown: String, tab: &TabInfo, image: Arc<Image>) -> Arc<ImageSlot> {
        Arc::new(ImageSlot {
            path: shown,
            key: tab.path.clone(),
            image,
            backend: SlotBackend::Gui(GuiSlot {
                link: Arc::clone(&self.link),
                tab: tab.tab,
                id: ImageId::from_number(n),
            }),
            open_reports: tab.open_report.clone().into_iter().collect(),
        })
    }

    pub(super) fn project_path(&self) -> Option<PathBuf> {
        self.link.context().project.as_ref().map(|p| p.path.clone())
    }

    /// Вкладки со слотом в пуле; каждой — `imgN` при первом показе.
    pub(super) fn list(&self) -> Vec<(ImageId, Arc<ImageSlot>)> {
        let ctx = self.link.context();
        let mut out: BTreeMap<u32, Arc<ImageSlot>> = BTreeMap::new();
        let mut ids = self.ids();
        for tab in &ctx.tabs {
            let Some(image) = &tab.image else { continue };
            let n = ids.issue(&tab.path, || tab.path.to_string_lossy().into_owned());
            if out.contains_key(&n) {
                continue;
            }
            let shown = ids.by_n[&n].shown.clone();
            out.insert(n, self.slot(n, shown, tab, Arc::clone(image)));
        }
        out.into_iter().map(|(n, s)| (ImageId::from_number(n), s)).collect()
    }

    pub(super) fn resolve(&self, id: &ImageId) -> Result<Arc<ImageSlot>, NoSuchImage> {
        let unknown = || NoSuchImage::Unknown(id.to_string());
        let n = id.number().ok_or_else(unknown)?;
        let (key, shown) = {
            let ids = self.ids();
            let e = ids.by_n.get(&n).ok_or_else(unknown)?;
            (e.key.clone(), e.shown.clone())
        };
        let ctx = self.link.context();
        ctx.tabs
            .iter()
            .find_map(|t| t.image.as_ref().filter(|_| t.path == key).map(|i| (t, Arc::clone(i))))
            .map(|(tab, image)| self.slot(n, shown, tab, image))
            .ok_or_else(|| NoSuchImage::Closed(id.to_string()))
    }

    /// Агент забывает `imgN`; вкладка пользователя остаётся.
    pub(super) fn close(&self, id: &ImageId) -> bool {
        let Some(n) = id.number() else { return false };
        self.ids().by_n.remove(&n).is_some()
    }

    /// Вкладка файла `key` со слотом — её `imgN` (выданный, если его ещё
    /// нет) и слот.
    fn tab_slot(&self, key: &Path, shown: &str) -> Option<(ImageId, Arc<ImageSlot>)> {
        let ctx = self.link.context();
        let (tab, image) = ctx
            .tabs
            .iter()
            .find_map(|t| t.image.as_ref().filter(|_| t.path == key).map(|i| (t, Arc::clone(i))))?;
        let (n, shown) = {
            let mut ids = self.ids();
            let n = ids.issue(key, || shown.to_owned());
            (n, ids.by_n[&n].shown.clone())
        };
        Some((ImageId::from_number(n), self.slot(n, shown, tab, image)))
    }

    /// `open`: файл, уже открытый вкладкой, — её слот; иначе GUI открывает
    /// его новой вкладкой (как drop), с проектом — в проект.
    pub(super) async fn open(
        &self,
        path: String,
    ) -> Result<(ImageId, Arc<ImageSlot>, Option<String>), OpenFailure> {
        let key = {
            let path = path.clone();
            tokio::task::spawn_blocking(move || local_file_key(Path::new(&path), &canonical_path))
                .await
                .map_err(|e| OpenFailure::Internal(e.to_string()))??
        };
        if let Some((id, slot)) = self.tab_slot(&key, &path) {
            return Ok((id, slot, None));
        }
        // Вкладка этого файла без слота (вкладка проекта ждёт решения об
        // анализе): её путь — как в проекте или как его бросили, сравнение —
        // по каноническому пути, с файловой системой, поэтому здесь, а не на
        // UI-потоке GUI.
        let slotless: Vec<(TabRef, PathBuf)> = self
            .link
            .context()
            .tabs
            .iter()
            .filter(|t| t.image.is_none())
            .map(|t| (t.tab, t.path.clone()))
            .collect();
        let tab = if slotless.is_empty() {
            None
        } else {
            let want = key.clone();
            tokio::task::spawn_blocking(move || {
                slotless.into_iter().find_map(|(tab, p)| {
                    (p == want || canonical_path(&p).is_ok_and(|c| c == want)).then_some(tab)
                })
            })
            .await
            .map_err(|e| OpenFailure::Internal(e.to_string()))?
        };
        let cmd = AgentCmd::Open { path: key.clone(), shown: path.clone(), tab };
        let reply = self.link.command(cmd).await.map_err(|e| OpenFailure::Internal(gone(e)))?;
        match reply {
            AgentReply::Opened { warning, .. } => {
                let (id, slot) = self.tab_slot(&key, &path).ok_or_else(|| {
                    OpenFailure::Gui(format!("{path}: the GUI has no slot for it after opening"))
                })?;
                Ok((id, slot, warning))
            }
            AgentReply::Refused(text) | AgentReply::Failed(text) => {
                // GUI отказал своим путём (проба формата, разбор в пуле) —
                // агенту текст отдельного сервера: разбор тем же путём, что у
                // него (`headless::open_slot`). Только на отказе; разобрался —
                // значит, дело не в файле, и остаётся текст GUI.
                let shown = path.clone();
                let parsed = tokio::task::spawn_blocking(move || {
                    let path = Path::new(&shown);
                    let pdb = vect_db::sidecar_pdb(path);
                    vect_db::open_path_with_pdb(path, pdb.as_deref()).err()
                })
                .await;
                match parsed {
                    Ok(Some(source)) => Err(OpenFailure::Parse { path, source }),
                    _ => Err(OpenFailure::Gui(text)),
                }
            }
            AgentReply::Done { .. }
            | AgentReply::Gone(_)
            | AgentReply::Went { .. }
            | AgentReply::Highlighted { .. } => {
                Err(OpenFailure::Internal(format!("{path}: unexpected reply of the GUI to `open`")))
            }
        }
    }

    /// Overlay вкладки — как на экране. `None` — в GUI нет проекта; вкладка
    /// не в проекте — пустая карта (как у отдельного сервера).
    pub(super) fn overlay(&self, slot: &ImageSlot) -> Option<Arc<BTreeMap<u64, String>>> {
        self.link.context().project.as_ref()?;
        let SlotBackend::Gui(gui) = &slot.backend else { return Some(Arc::default()) };
        Some(self.link.overlay(gui.tab.gui_id).unwrap_or_default())
    }

    /// Запись агента — команда `App`; отказы проекта — теми же текстами,
    /// что у отдельного сервера.
    pub(super) async fn write(
        &self,
        slot: &ImageSlot,
        make: impl FnOnce(TabRef) -> AgentCmd,
    ) -> Result<bool, ProjectFailure> {
        let ctx = self.link.context();
        if ctx.project.is_none() {
            return Err(ProjectFailure::NoProject);
        }
        let SlotBackend::Gui(gui) = &slot.backend else {
            return Err(ProjectFailure::Internal("a headless slot in the GUI host".to_owned()));
        };
        let in_project = ctx.tabs.iter().any(|t| t.tab == gui.tab && t.in_project);
        if !in_project {
            return Err(ProjectFailure::NotInProject { path: slot.path.clone() });
        }
        let reply = self
            .link
            .command(make(gui.tab))
            .await
            .map_err(|e| ProjectFailure::Internal(gone(e)))?;
        match reply {
            AgentReply::Done { changed, change } => {
                if let Some(change) = change {
                    crate::journal::note_change(change);
                }
                Ok(changed)
            }
            AgentReply::Refused(text) => Err(ProjectFailure::Refused(text)),
            AgentReply::Failed(text) => Err(ProjectFailure::Gui(text)),
            AgentReply::Gone(why) => Err(match why {
                TabGone::Closed => {
                    ProjectFailure::Gui(NoSuchImage::Closed(gui.id.to_string()).to_string())
                }
                TabGone::ProjectChanged => {
                    ProjectFailure::Gui(NoSuchImage::ProjectChanged(gui.id.to_string()).to_string())
                }
                TabGone::NoProject => ProjectFailure::NoProject,
                TabGone::NotInProject => ProjectFailure::NotInProject { path: slot.path.clone() },
            }),
            AgentReply::Opened { .. }
            | AgentReply::Went { .. }
            | AgentReply::Highlighted { .. } => {
                Err(ProjectFailure::Internal("unexpected reply of the GUI to a write".to_owned()))
            }
        }
    }

    // --- Инструменты `gui_*` (MG-5): вид GUI, не проект. ---

    pub(crate) fn context(&self) -> Arc<GuiContext> {
        self.link.context()
    }

    pub(crate) fn wait_context(
        &self,
        since: u64,
        on: ContextWatch,
        timeout: Duration,
    ) -> BoxFuture<Result<Arc<GuiContext>, GuiGone>> {
        self.link.wait_context(since, on, timeout)
    }

    /// `imgN` и путь (как в `images`) каждой вкладки контекста со слотом —
    /// выданные при первом показе, как у `images`. Вкладка без слота
    /// (открывается, ждёт решения об анализе) номера не получает.
    pub(crate) fn shown_tabs(&self, ctx: &GuiContext) -> BTreeMap<u64, (ImageId, String)> {
        let mut ids = self.ids();
        ctx.tabs
            .iter()
            .filter(|t| t.image.is_some())
            .map(|t| {
                let n = ids.issue(&t.path, || t.path.to_string_lossy().into_owned());
                (t.tab.gui_id, (ImageId::from_number(n), ids.by_n[&n].shown.clone()))
            })
            .collect()
    }

    /// Команда вида GUI (`gui_*`) — без проверок проекта: вид не проект,
    /// шлюз записей её не касается (спек MG §12, итог MG-4).
    pub(crate) fn view_command(&self, cmd: AgentCmd) -> BoxFuture<Result<AgentReply, GuiGone>> {
        self.link.command(cmd)
    }
}

impl ImageSlot {
    /// Вкладка GUI слота (`None` — слот отдельного сервера).
    pub(crate) fn gui_tab(&self) -> Option<TabRef> {
        match &self.backend {
            SlotBackend::Gui(g) => Some(g.tab),
            SlotBackend::Own(_) => None,
        }
    }
}

impl Gui {
    /// `project_open`: только проект, открытый в GUI (спек §6.2).
    pub(super) fn project_open(&self, path: &Path) -> Result<ProjectInfo, ProjectFailure> {
        self.same_project(path, "open")
    }

    /// `project_save`: образы уже в проекте GUI — scratch-вкладки в него не
    /// добавляются (это решение пользователя).
    pub(super) fn project_save(&self, path: &Path) -> Result<ProjectInfo, ProjectFailure> {
        self.same_project(path, "create or open")
    }

    fn same_project(&self, path: &Path, verb: &str) -> Result<ProjectInfo, ProjectFailure> {
        let shown = path.to_string_lossy().into_owned();
        if vect_project::is_share_or_device(path) {
            return Err(ProjectFailure::NotAFile { path: shown });
        }
        match &self.link.context().project {
            Some(p) if paths_eq(&p.path, path) => Ok(ProjectInfo { path: shown, images: p.images }),
            Some(p) => Err(ProjectFailure::Gui(format!(
                "the GUI has {} open: switch projects in the GUI",
                p.path.display()
            ))),
            None => Err(ProjectFailure::Gui(format!(
                "the GUI has no project open: {verb} {shown} in the GUI"
            ))),
        }
    }
}
