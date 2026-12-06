//! Поддельный GUI для тестов GUI-бэкенда в vect-mcp (спек MG §16.1): база в
//! памяти на вкладку, «пул» — поток с 8 МиБ стека на задание, контекст —
//! ячейка `watch`, команды `App` — сразу, с журналом.
//!
//! Вкладки открывает «пользователь» ([`FakeGuiLink::open_tab`]) или агент
//! (`open` → [`AgentCmd::Open`]). Записи агента (`rename`, `make_function`)
//! меняют overlay и seed'ы вкладки, как их поменял бы GUI; ответ на запись
//! можно подменить ([`FakeGuiLink::reply_to_writes`]). Засов
//! ([`FakeGuiLink::hold_next_job`]) держит следующее задание в «очереди» со
//! взятым клоном слота — тест отменяет запрос, закрывает вкладку или пишет
//! seed посреди чтения без гонки по часам.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

use tokio::sync::watch;
use vect_db::{Database, ImageInput};
use vect_image::Image;
use vect_project::{ImageKind, canonical_path, input_annotation_key};

use crate::workspace::{
    AgentCmd, AgentJob, AgentPriority, AgentReply, BoxFuture, CloseRequest, CloseState,
    ContextWatch, CurrentView, Delivered, GuiContext, GuiGone, GuiLink, GuiProject, HighlightMode,
    Knowledge, KnownItem, SlotGone, TabAnalysis, TabGone, TabInfo, TabRef, TabState, context_moved,
};

/// Стек потока «пула» — как у пула GUI (`worker.rs`) и `vectre-mcp`.
const POOL_STACK: usize = 8 << 20;

/// Предохранитель засова: дольше задание не ждёт условия.
const HOLD_LIMIT: Duration = Duration::from_secs(60);

/// Чего ждёт задание, удержанное засовом.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HoldUntil {
    /// Пока запрос не остановит задание (отмена, уроненное будущее).
    Stopped,
    /// Пока запись seed'ов не поднимет флаг ревизии клона.
    WritePending,
    /// Пока тест не отпустит ([`JobHold::release`]).
    Released,
}

/// Засов следующего задания (см. модуль).
#[derive(Debug)]
pub struct JobHold {
    until: HoldUntil,
    state: Mutex<HoldState>,
    changed: Condvar,
}

#[derive(Debug, Default)]
struct HoldState {
    reached: bool,
    released: bool,
    /// Задание было остановлено, когда засов его отпустил.
    stopped: Option<bool>,
}

impl JobHold {
    fn lock(&self) -> std::sync::MutexGuard<'_, HoldState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Ждать, пока задание встанет в засов (клон слота взят); `false` — не
    /// встало за `limit`. Блокирует поток.
    pub fn wait_reached(&self, limit: Duration) -> bool {
        let (state, _) = self
            .changed
            .wait_timeout_while(self.lock(), limit, |s| !s.reached)
            .unwrap_or_else(PoisonError::into_inner);
        state.reached
    }

    /// Ждать, пока засов отпустит задание; итог — было ли оно остановлено.
    /// `None` — не отпустил за `limit`. Блокирует поток.
    pub fn wait_done(&self, limit: Duration) -> Option<bool> {
        let (state, _) = self
            .changed
            .wait_timeout_while(self.lock(), limit, |s| s.stopped.is_none())
            .unwrap_or_else(PoisonError::into_inner);
        state.stopped
    }

    /// Отпустить задание ([`HoldUntil::Released`]).
    pub fn release(&self) {
        self.lock().released = true;
        self.changed.notify_all();
    }

    fn wait(&self, job: &AgentJob, db: &Database) {
        self.lock().reached = true;
        self.changed.notify_all();
        let started = Instant::now();
        loop {
            let done = match self.until {
                HoldUntil::Stopped => job.is_stopped(),
                HoldUntil::WritePending => vect_db::write_pending(db),
                HoldUntil::Released => self.lock().released,
            };
            if done || started.elapsed() > HOLD_LIMIT {
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        self.lock().stopped = Some(job.is_stopped());
        self.changed.notify_all();
    }
}

struct FakeTab {
    tab: TabRef,
    path: PathBuf,
    db: Arc<Mutex<(Database, ImageInput)>>,
    image: Arc<Image>,
    /// MP-3: проект вкладки; `None` — вкладка без проекта.
    project: Option<PathBuf>,
    overlay: Arc<BTreeMap<u64, String>>,
    seeds: BTreeSet<u64>,
    seed_generation: u64,
    /// Подсветка агента (`gui_highlight`).
    highlights: BTreeSet<u64>,
    /// MCP-2: комментарии вкладки (ключ проекта) и кто поставил имя (`'n'`)
    /// или комментарий (`'c'`).
    comments: BTreeMap<u64, String>,
    owners: BTreeMap<(char, u64), String>,
    /// MCP-2: автоанализ на паузе (`analysis_control`).
    paused: bool,
}

#[derive(Default)]
struct Inner {
    tabs: BTreeMap<u64, FakeTab>,
    /// MP-3: открытые проекты и активный.
    projects: Vec<GuiProject>,
    active: Option<PathBuf>,
    next_id: u64,
    next_epoch: u64,
    /// Текущая вкладка «пользователя» и курсор её листинга.
    current: Option<(u64, Option<u64>)>,
    /// MCP-2: просьбы агентов закрыть вкладку.
    close_requests: Vec<CloseRequest>,
}

struct Shared {
    inner: Mutex<Inner>,
    ctx: watch::Sender<Arc<GuiContext>>,
    commands: Mutex<Vec<AgentCmd>>,
    write_reply: Mutex<Option<AgentReply>>,
    hold: Mutex<Option<Arc<JobHold>>>,
    jobs: Mutex<Vec<AgentPriority>>,
    ran: AtomicUsize,
    /// GUI «закрывается»: команды — `GuiGone`, задания роняются.
    gone: AtomicBool,
    /// MCP-1: агенты, за которыми «пользователь» следует.
    following: Mutex<Vec<String>>,
    /// MCP-1: предложения `gui_goto`: (агент, вкладка) → адрес.
    suggestions: Mutex<Vec<(String, u64, u64)>>,
    /// MCP-1: кольцо изменений поддельного GUI.
    changes: Arc<crate::changes::ChangeRing>,
}

/// Поддельный GUI (см. модуль).
pub struct FakeGuiLink {
    shared: Arc<Shared>,
}

impl Default for FakeGuiLink {
    fn default() -> Self {
        Self {
            shared: Arc::new(Shared {
                inner: Mutex::default(),
                ctx: watch::Sender::new(Arc::default()),
                commands: Mutex::default(),
                write_reply: Mutex::default(),
                hold: Mutex::default(),
                jobs: Mutex::default(),
                ran: AtomicUsize::new(0),
                gone: AtomicBool::new(false),
                following: Mutex::default(),
                suggestions: Mutex::default(),
                changes: Arc::default(),
            }),
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Shared {
    fn publish(&self, inner: &mut Inner) {
        let tabs = inner
            .tabs
            .values()
            .map(|t| TabInfo {
                tab: t.tab,
                path: t.path.clone(),
                state: TabState::Ready,
                functions: None,
                analyzed: 0,
                names_version: 0,
                project: t.project.clone(),
                store: None,
                highlights: t.highlights.len(),
                image: Some(Arc::clone(&t.image)),
                open_report: None,
                analysis: TabAnalysis { paused: t.paused, ..TabAnalysis::default() },
            })
            .collect();
        let current =
            inner.current.filter(|(id, _)| inner.tabs.contains_key(id)).map(|(gui_id, cursor)| {
                CurrentView { gui_id, function: None, cursor, highlighted: Vec::new() }
            });
        let following = lock(&self.following).clone();
        let mut ctx = GuiContext {
            projects: inner.projects.clone(),
            active_project: inner.active.clone(),
            tabs,
            current,
            following,
            close_requests: inner.close_requests.clone(),
            ..GuiContext::default()
        };
        ctx.stamp(&self.ctx.borrow());
        self.ctx.send_replace(Arc::new(ctx));
    }

    /// Вкладка файла: `project` — `None` (как drop: любая вкладка файла,
    /// новая — в активном проекте) или `Some(Some(p))` / `Some(None)` —
    /// вкладка именно этого проекта / без проекта (MP-3).
    fn open_tab(
        &self,
        path: &Path,
        shown: &str,
        project: Option<Option<&Path>>,
    ) -> Result<u64, String> {
        let key = canonical_path(path).map_err(|e| format!("reading {shown}: {e}"))?;
        if let Some(t) = lock(&self.inner)
            .tabs
            .values()
            .find(|t| t.path == key && project.is_none_or(|p| t.project.as_deref() == p))
        {
            return Ok(t.tab.gui_id);
        }
        if let Some(Some(p)) = project
            && !lock(&self.inner).projects.iter().any(|g| g.path == p)
        {
            return Err(format!("{}: the project is not open", p.display()));
        }
        let pdb = vect_db::sidecar_pdb(path);
        let (db, img) = vect_db::open_path_with_pdb(path, pdb.as_deref())
            .map_err(|e| format!("parsing {shown}: {e}"))?;
        let image = img.parsed(&db).clone();
        let mut inner = lock(&self.inner);
        inner.next_id += 1;
        inner.next_epoch += 1;
        let tab = TabRef { gui_id: inner.next_id, epoch: inner.next_epoch };
        let tab_project = match project {
            Some(p) => p.map(Path::to_path_buf),
            None => inner.active.clone(),
        };
        inner.tabs.insert(
            tab.gui_id,
            FakeTab {
                tab,
                path: key,
                db: Arc::new(Mutex::new((db, img))),
                image,
                project: tab_project,
                overlay: Arc::default(),
                seeds: BTreeSet::new(),
                seed_generation: 0,
                highlights: BTreeSet::new(),
                comments: BTreeMap::new(),
                owners: BTreeMap::new(),
                paused: false,
            },
        );
        if inner.current.is_none() {
            inner.current = Some((tab.gui_id, None));
        }
        self.publish(&mut inner);
        Ok(tab.gui_id)
    }

    fn has(&self, tab: TabRef) -> bool {
        lock(&self.inner).tabs.get(&tab.gui_id).is_some_and(|t| t.tab == tab)
    }

    /// Команда вида (`gui_*`), как её исполнил бы `App` (без листинга:
    /// курсор — адрес перехода, функции нет).
    fn view(&self, cmd: &AgentCmd) -> AgentReply {
        let mut inner = lock(&self.inner);
        let tab = match cmd {
            AgentCmd::Goto { tab, .. }
            | AgentCmd::Highlight { tab, .. }
            | AgentCmd::Focus { tab, .. }
            | AgentCmd::Emulate { tab, .. } => Some(*tab),
            _ => None,
        };
        if let Some(tab) = tab
            && !inner.tabs.get(&tab.gui_id).is_some_and(|t| t.tab == tab)
        {
            return AgentReply::Gone(TabGone::Closed);
        }
        let reply = match cmd {
            AgentCmd::Goto { tab, addr, activate, origin } => {
                // MCP-1: вид двигается, только если «пользователь» следует
                // за агентом; иначе — предложение (одно на агента и вкладку).
                let following = lock(&self.following).contains(origin);
                let delivered = if following {
                    if *activate || inner.current.is_some_and(|(id, _)| id == tab.gui_id) {
                        inner.current = Some((tab.gui_id, Some(*addr)));
                    }
                    Delivered::Moved
                } else {
                    let mut s = lock(&self.suggestions);
                    s.retain(|(o, t, _)| !(o == origin && *t == tab.gui_id));
                    s.push((origin.clone(), tab.gui_id, *addr));
                    Delivered::Suggested
                };
                AgentReply::Went { function: None, delivered, following }
            }
            AgentCmd::Highlight { tab, addrs, mode, .. } => {
                let Some(t) = inner.tabs.get_mut(&tab.gui_id) else {
                    return AgentReply::Gone(TabGone::Closed);
                };
                match mode {
                    HighlightMode::Replace => t.highlights = addrs.iter().copied().collect(),
                    HighlightMode::Add => t.highlights.extend(addrs.iter().copied()),
                    HighlightMode::Clear if addrs.is_empty() => t.highlights.clear(),
                    HighlightMode::Clear => t.highlights.retain(|a| !addrs.contains(a)),
                }
                AgentReply::Highlighted { count: t.highlights.len() }
            }
            AgentCmd::Focus { tab, origin } => {
                let following = lock(&self.following).contains(origin);
                let changed = following && inner.current.is_none_or(|(id, _)| id != tab.gui_id);
                if changed {
                    inner.current = Some((tab.gui_id, None));
                }
                AgentReply::Done { changed, change: None }
            }
            AgentCmd::Message { .. } => AgentReply::Done { changed: true, change: None },
            AgentCmd::CloseRequest { tab, origin } => {
                let Some(t) = inner.tabs.get(&tab.gui_id).filter(|t| t.tab == *tab) else {
                    return AgentReply::Gone(TabGone::Closed);
                };
                let ticket = inner.close_requests.last().map_or(1, |r| r.ticket + 1);
                let request = CloseRequest {
                    ticket,
                    origin: origin.clone(),
                    gui_id: tab.gui_id,
                    path: t.path.clone(),
                    state: CloseState::Pending,
                    asked: std::time::SystemTime::now(),
                };
                inner.close_requests.push(request);
                AgentReply::Ticket { ticket }
            }
            AgentCmd::Analysis { tab, pause, .. } => {
                let Some(t) = inner.tabs.get_mut(&tab.gui_id).filter(|t| t.tab == *tab) else {
                    return AgentReply::Gone(TabGone::Closed);
                };
                let changed = t.paused != *pause;
                t.paused = *pause;
                AgentReply::Done { changed, change: None }
            }
            // Deliberately never starts the guest. The fixture may decide
            // the captured proposal explicitly through its local Rust handle.
            AgentCmd::Emulate { proposal, .. } => {
                AgentReply::Done { changed: proposal.is_pending(), change: None }
            }
            _ => return AgentReply::Done { changed: false, change: None },
        };
        self.publish(&mut inner);
        reply
    }

    /// Запись агента, как её исполнил бы `App`.
    fn write(&self, cmd: &AgentCmd) -> AgentReply {
        if let Some(reply) = lock(&self.write_reply).clone() {
            return reply;
        }
        let mut inner = lock(&self.inner);
        let (tab, addr) = match cmd {
            AgentCmd::Rename { tab, addr, .. }
            | AgentCmd::Comment { tab, addr, .. }
            | AgentCmd::MakeFunction { tab, addr, .. } => (*tab, *addr),
            _ => return AgentReply::Done { changed: false, change: None },
        };
        let Some(t) = inner.tabs.get_mut(&tab.gui_id).filter(|t| t.tab == tab) else {
            return AgentReply::Gone(TabGone::Closed);
        };
        let kind = ImageKind::of(&t.image);
        let key = input_annotation_key(addr, t.image.base(), kind);
        // Прежнее и новое значение — для журнала, как у `App` (MG-6).
        let mut change = None;
        let changed = match cmd {
            AgentCmd::Comment { text, origin, .. } => {
                let before = t.comments.get(&key).cloned().unwrap_or_default();
                change = Some(crate::journal::WriteChange::new(&before, text));
                t.owners.insert(('c', key), origin.clone());
                if text.is_empty() {
                    t.comments.remove(&key).is_some()
                } else {
                    t.comments.insert(key, text.clone()).as_ref() != Some(text)
                }
            }
            AgentCmd::Rename { name, origin, .. } => {
                t.owners.insert(('n', key), origin.clone());
                let mut overlay = (*t.overlay).clone();
                let before = overlay.get(&key).cloned().unwrap_or_default();
                change = Some(crate::journal::WriteChange::new(&before, name));
                let changed = if name.is_empty() {
                    overlay.remove(&key).is_some()
                } else {
                    overlay.insert(key, name.clone()).as_ref() != Some(name)
                };
                t.overlay = Arc::new(overlay);
                changed
            }
            AgentCmd::MakeFunction { .. } => {
                let va = vect_project::annotation_va(key, t.image.base());
                let changed = t.seeds.insert(va);
                if changed {
                    let seeds: Arc<[u64]> = t.seeds.iter().copied().collect();
                    let db = Arc::clone(&t.db);
                    t.seed_generation += 1;
                    // Запись ждёт, пока клоны отпустят базу (salsa отменяет
                    // их запросы), — как барьер записи слота GUI.
                    drop(inner);
                    let mut g = lock(&db);
                    let img = g.1;
                    vect_db::set_user_seeds(&mut g.0, img, seeds);
                    inner = lock(&self.inner);
                }
                changed
            }
            _ => true,
        };
        self.publish(&mut inner);
        AgentReply::Done { changed, change }
    }
}

impl FakeGuiLink {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// «Пользователь» открыл файл вкладкой; тот же файл — та же вкладка.
    pub fn open_tab(&self, path: &Path) -> Result<u64, String> {
        self.shared.open_tab(path, &path.to_string_lossy(), None)
    }

    /// MP-3: вкладка файла в проекте `project` (`None` — без проекта); тот
    /// же файл в другом проекте — другая вкладка.
    pub fn open_tab_in(&self, path: &Path, project: Option<&Path>) -> Result<u64, String> {
        self.shared.open_tab(path, &path.to_string_lossy(), Some(project))
    }

    /// MP-3: открыть ещё один проект рядом (вкладки других не трогаются);
    /// активным становится он.
    pub fn add_project(&self, project: GuiProject) {
        let mut inner = lock(&self.shared.inner);
        inner.active = Some(project.path.clone());
        inner.projects.retain(|p| p.path != project.path);
        inner.projects.push(project);
        self.shared.publish(&mut inner);
    }

    /// MP-3: закрыть один проект — его вкладки уходят, другие остаются.
    pub fn close_project(&self, path: &Path) {
        let mut inner = lock(&self.shared.inner);
        inner.projects.retain(|p| p.path != path);
        inner.tabs.retain(|_, t| t.project.as_deref() != Some(path));
        if inner.active.as_deref() == Some(path) {
            inner.active = inner.projects.last().map(|p| p.path.clone());
        }
        self.shared.publish(&mut inner);
    }

    /// MP-3: активный проект (проект текущей вкладки «пользователя»).
    pub fn activate_project(&self, path: &Path) {
        let mut inner = lock(&self.shared.inner);
        inner.active = Some(path.to_path_buf());
        self.shared.publish(&mut inner);
    }

    /// «Пользователь» закрыл вкладку.
    pub fn close_tab(&self, gui_id: u64) {
        let mut inner = lock(&self.shared.inner);
        inner.tabs.remove(&gui_id);
        self.shared.publish(&mut inner);
    }

    /// Проект GUI; открытые вкладки — в нём (`Some`) или scratch (`None`).
    pub fn set_project(&self, project: Option<GuiProject>) {
        let mut inner = lock(&self.shared.inner);
        let path = project.as_ref().map(|p| p.path.clone());
        for t in inner.tabs.values_mut() {
            t.project.clone_from(&path);
        }
        inner.active = path;
        inner.projects = project.into_iter().collect();
        self.shared.publish(&mut inner);
    }

    /// Вкладка — scratch рядом с проектом (`false`) или в проекте.
    pub fn set_in_project(&self, gui_id: u64, in_project: bool) {
        let mut inner = lock(&self.shared.inner);
        let project = if in_project { inner.active.clone() } else { None };
        if let Some(t) = inner.tabs.get_mut(&gui_id) {
            t.project = project;
        }
        self.shared.publish(&mut inner);
    }

    /// Команды `App`, пришедшие от агента, по порядку.
    pub fn commands(&self) -> Vec<AgentCmd> {
        lock(&self.shared.commands).clone()
    }

    /// Ответ на все записи агента вместо исполнения (`None` — исполнять).
    pub fn reply_to_writes(&self, reply: Option<AgentReply>) {
        *lock(&self.shared.write_reply) = reply;
    }

    /// Задержать следующее задание со взятым клоном слота до `until`.
    pub fn hold_next_job(&self, until: HoldUntil) -> Arc<JobHold> {
        let hold =
            Arc::new(JobHold { until, state: Mutex::default(), changed: Condvar::default() });
        *lock(&self.shared.hold) = Some(Arc::clone(&hold));
        hold
    }

    /// Классы заданий, принятых пулом, по порядку.
    pub fn jobs(&self) -> Vec<AgentPriority> {
        lock(&self.shared.jobs).clone()
    }

    /// GUI «закрывается»: команды отвечают `GuiGone`, пул роняет задания
    /// (очередь закрыта).
    pub fn set_gone(&self, gone: bool) {
        self.shared.gone.store(gone, Ordering::SeqCst);
    }

    /// Сколько ожиданий `gui_context` подписано на контекст сейчас: ожидание
    /// кончилось (ответ, отмена, уроненное будущее) — подписки нет.
    pub fn context_waiters(&self) -> usize {
        self.shared.ctx.receiver_count()
    }

    /// «Пользователь» перешёл: текущая вкладка `gui_id`, курсор `cursor`.
    pub fn move_user(&self, gui_id: u64, cursor: Option<u64>) {
        let mut inner = lock(&self.shared.inner);
        inner.current = Some((gui_id, cursor));
        self.shared.publish(&mut inner);
    }

    /// Публикация без перехода пользователя (ход анализа, имена).
    pub fn republish(&self) {
        let mut inner = lock(&self.shared.inner);
        self.shared.publish(&mut inner);
    }

    /// Сколько заданий пул исполнил (`AgentJob::run`, не `slot_gone`).
    pub fn ran(&self) -> usize {
        self.shared.ran.load(Ordering::SeqCst)
    }

    /// MCP-1: «пользователь» следует за агентом `origin` (`agent:<имя>`) или
    /// перестаёт.
    pub fn follow(&self, origin: &str, yes: bool) {
        {
            let mut f = lock(&self.shared.following);
            f.retain(|o| o != origin);
            if yes {
                f.push(origin.to_owned());
            }
        }
        let mut inner = lock(&self.shared.inner);
        self.shared.publish(&mut inner);
    }

    /// MCP-1: предложения `gui_goto`: (агент, вкладка, адрес).
    pub fn suggestions(&self) -> Vec<(String, u64, u64)> {
        lock(&self.shared.suggestions).clone()
    }

    /// MCP-1: кольцо изменений поддельного GUI (тест пишет в него, как
    /// писал бы `App`).
    pub fn ring(&self) -> Arc<crate::changes::ChangeRing> {
        Arc::clone(&self.shared.changes)
    }

    /// MCP-2: «человек» решил просьбу закрыть вкладку: `approve` — закрыл
    /// (вкладки больше нет), иначе отказал.
    pub fn decide_close(&self, ticket: u64, approve: bool) {
        let mut inner = lock(&self.shared.inner);
        let Some(r) = inner.close_requests.iter_mut().find(|r| r.ticket == ticket) else { return };
        r.state = if approve { CloseState::Approved } else { CloseState::Declined };
        let gui_id = r.gui_id;
        if approve {
            inner.tabs.remove(&gui_id);
        }
        self.shared.publish(&mut inner);
    }

    /// MCP-2: просьба `ticket` истекла без решения.
    pub fn expire_close(&self, ticket: u64) {
        let mut inner = lock(&self.shared.inner);
        if let Some(r) = inner.close_requests.iter_mut().find(|r| r.ticket == ticket) {
            r.state = CloseState::Expired;
        }
        self.shared.publish(&mut inner);
    }

    /// MCP-1: где «пользователь» (вкладка и курсор).
    pub fn current(&self) -> Option<(u64, Option<u64>)> {
        lock(&self.shared.inner).current
    }
}

impl GuiLink for FakeGuiLink {
    fn run_on_slot(&self, tab: TabRef, prio: AgentPriority, job: AgentJob) -> Result<(), SlotGone> {
        let db = {
            let inner = lock(&self.shared.inner);
            let t = inner.tabs.get(&tab.gui_id).filter(|t| t.tab == tab).ok_or(SlotGone)?;
            Arc::clone(&t.db)
        };
        lock(&self.shared.jobs).push(prio);
        if self.shared.gone.load(Ordering::SeqCst) {
            // Очередь закрыта: задание уронено, не исполнившись.
            drop(job);
            return Ok(());
        }
        let hold = lock(&self.shared.hold).take();
        let shared = Arc::clone(&self.shared);
        std::thread::Builder::new()
            .name("fake-gui-pool".to_owned())
            .stack_size(POOL_STACK)
            .spawn(move || {
                let (db, img) = {
                    let g = lock(&db);
                    (g.0.clone(), g.1)
                };
                if let Some(hold) = hold {
                    hold.wait(&job, &db);
                }
                if !shared.has(tab) {
                    drop(db);
                    job.slot_gone();
                    return;
                }
                shared.ran.fetch_add(1, Ordering::SeqCst);
                job.run(&db, img);
            })
            .expect("a fake pool thread");
        Ok(())
    }

    fn command(&self, cmd: AgentCmd) -> BoxFuture<Result<AgentReply, GuiGone>> {
        lock(&self.shared.commands).push(cmd.clone());
        let shared = Arc::clone(&self.shared);
        Box::pin(async move {
            if shared.gone.load(Ordering::SeqCst) {
                return Err(GuiGone::Closing);
            }
            // Запись seed'а ждёт клоны — не на исполнителе.
            let reply = tokio::task::spawn_blocking(move || match &cmd {
                AgentCmd::Open { path, shown, project, .. } => {
                    let want = project.as_ref().map(|p| Some(p.as_path()));
                    match shared.open_tab(path, shown, want) {
                        Ok(gui_id) => AgentReply::Opened { gui_id, warning: None },
                        Err(text) => AgentReply::Failed(text),
                    }
                }
                AgentCmd::Goto { .. }
                | AgentCmd::Highlight { .. }
                | AgentCmd::Focus { .. }
                | AgentCmd::Message { .. }
                | AgentCmd::CloseRequest { .. }
                | AgentCmd::Emulate { .. }
                | AgentCmd::Analysis { .. } => shared.view(&cmd),
                AgentCmd::UndoOrigin { project, .. } => {
                    if lock(&shared.inner).projects.iter().any(|p| &p.path == project) {
                        AgentReply::Undone { reverted: 0, skipped: Vec::new() }
                    } else {
                        AgentReply::Gone(TabGone::ProjectChanged)
                    }
                }
                _ => shared.write(&cmd),
            })
            .await
            .map_err(|_| GuiGone::Closing)?;
            Ok(reply)
        })
    }

    fn context(&self) -> Arc<GuiContext> {
        Arc::clone(&self.shared.ctx.borrow())
    }

    fn overlay(&self, gui_id: u64) -> Option<Arc<BTreeMap<u64, String>>> {
        let inner = lock(&self.shared.inner);
        inner.tabs.get(&gui_id).filter(|t| t.project.is_some()).map(|t| Arc::clone(&t.overlay))
    }

    fn wait_context(
        &self,
        since: u64,
        on: ContextWatch,
        timeout: Duration,
    ) -> BoxFuture<Result<Arc<GuiContext>, GuiGone>> {
        let rx = self.shared.ctx.subscribe();
        Box::pin(async move { Ok(context_moved(rx, since, on, timeout).await) })
    }

    fn changes(&self) -> Arc<crate::changes::ChangeRing> {
        Arc::clone(&self.shared.changes)
    }

    fn knowledge(&self, gui_id: u64) -> Option<Arc<Knowledge>> {
        let inner = lock(&self.shared.inner);
        let t = inner.tabs.get(&gui_id).filter(|t| t.project.is_some())?;
        let va = |key: u64| {
            if t.image.is_dump() { key } else { vect_project::annotation_va(key, t.image.base()) }
        };
        let item = |kind: char, key: u64, text: &String| KnownItem {
            addr: va(key),
            text: text.clone(),
            origin: t
                .owners
                .get(&(kind, key))
                .cloned()
                .unwrap_or_else(|| vect_project::origin::HUMAN.to_owned()),
            at_ms: None,
        };
        Some(Arc::new(Knowledge {
            names: t.overlay.iter().map(|(k, v)| item('n', *k, v)).collect(),
            comments: t.comments.iter().map(|(k, v)| item('c', *k, v)).collect(),
        }))
    }

    fn slot_version(&self, tab: TabRef) -> u64 {
        lock(&self.shared.inner).tabs.get(&tab.gui_id).map_or(0, |t| t.seed_generation)
    }
}
