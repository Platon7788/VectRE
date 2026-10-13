//! [`GuiLink`] поверх пула и `App` (спек MG §3): три канала между MCP и GUI.
//!
//! 1. **Чтение агента** — задание в пуле ([`WorkerPort::run_agent`]), мимо
//!    UI-потока: кадр его не ждёт, и оно не ждёт кадра.
//! 2. **Команда `App`** ([`Envelope`]) — всё, что меняет состояние GUI;
//!    исполняется на UI-потоке в `App::agent_tick`. UI-поток обязан
//!    **принять** команду за [`ACCEPT_WAIT`] (иначе «the GUI is not
//!    responding», спек §13); ответ может прийти позже (открытие файла ждёт
//!    слота).
//! 3. **Контекст** ([`ContextCell`]) — опубликованное App, чтение без
//!    ожидания.
//!
//! Связь живёт, пока запущен хост: остановка ([`UiLink::close`]) роняет
//! задания агента в очереди, останавливает идущие и отказывает новым
//! командам — вызовы получают «VectRE GUI is closing», а не висят.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;
use vect_mcp::workspace::BoxFuture;
use vect_mcp::{
    AgentCmd, AgentJob, AgentPriority, AgentReply, ContextWatch, GuiContext, GuiGone, GuiLink,
    SlotGone, TabRef,
};

use super::Waker;
use super::context::ContextCell;
use crate::worker::WorkerPort;

/// Сколько команда ждёт, пока UI-поток её примет (спек MG §13). Свёрнутое
/// окно тикает не реже `HIDDEN_TICK` (250 мс) — предел с запасом в разы.
pub(crate) const ACCEPT_WAIT: Duration = Duration::from_secs(5);

/// Команда агента на пути к UI-потоку. Уронить конверт — ответить «VectRE
/// GUI is closing».
pub(crate) struct Envelope {
    pub(crate) cmd: AgentCmd,
    accepted: Option<oneshot::Sender<()>>,
    reply: oneshot::Sender<AgentReply>,
}

impl Envelope {
    /// UI-поток взял команду: предел [`ACCEPT_WAIT`] снят, ответ — когда
    /// будет готов.
    pub(crate) fn accept(&mut self) {
        if let Some(tx) = self.accepted.take() {
            let _ = tx.send(());
        }
    }

    /// Ответить агенту (агент мог уже уйти — тогда ничего).
    pub(crate) fn reply(mut self, reply: AgentReply) {
        self.accept();
        let _ = self.reply.send(reply);
    }
}

/// Харнесс: команда агента мимо HTTP — с устаревшей вкладкой, в нужный
/// момент (MG-4: перепроверка вкладки записи на UI-потоке).
#[cfg(any(test, feature = "test-harness"))]
impl Envelope {
    pub(crate) fn for_test(cmd: AgentCmd) -> (Self, oneshot::Receiver<AgentReply>) {
        let (reply, rx) = oneshot::channel();
        (Self { cmd, accepted: None, reply }, rx)
    }
}

/// Общее у связи и `App`: канал команд, будильник UI, контекст. Живёт с
/// первого включения хоста до конца `App`; связи ([`UiLink`]) меняются с
/// каждым запуском хоста.
pub(crate) struct Bridge {
    tx: Mutex<mpsc::Sender<Envelope>>,
    wake: Waker,
    pub(crate) ctx: ContextCell,
    /// MCP-1: кольцо изменений GUI — то же, что пишет `App`.
    changes: Arc<vect_mcp::changes::ChangeRing>,
}

impl Bridge {
    /// Мост и приёмник команд для `App`; `changes` — кольцо изменений App.
    pub(crate) fn new(
        wake: Waker,
        changes: Arc<vect_mcp::changes::ChangeRing>,
    ) -> (Arc<Self>, mpsc::Receiver<Envelope>) {
        let (tx, rx) = mpsc::channel();
        (Arc::new(Self { tx: Mutex::new(tx), wake, ctx: ContextCell::default(), changes }), rx)
    }
}

/// Связь одного запуска хоста (см. модуль).
pub(crate) struct UiLink {
    port: WorkerPort,
    bridge: Arc<Bridge>,
    closing: AtomicBool,
    /// Гаснет с [`Self::close`]: длинные опросы `gui_context` кончаются
    /// сразу.
    closed: CancellationToken,
}

impl UiLink {
    pub(crate) fn new(port: WorkerPort, bridge: Arc<Bridge>) -> Arc<Self> {
        Arc::new(Self {
            port,
            bridge,
            closing: AtomicBool::new(false),
            closed: CancellationToken::new(),
        })
    }

    /// Хост останавливается: новые команды и задания — «VectRE GUI is
    /// closing», задания в очереди пула уронены, идущие остановлены.
    pub(crate) fn close(&self) {
        self.closing.store(true, Ordering::SeqCst);
        self.closed.cancel();
        self.port.drop_agent_work();
    }

    pub(crate) fn is_closing(&self) -> bool {
        self.closing.load(Ordering::SeqCst) || self.port.is_closed()
    }
}

impl GuiLink for UiLink {
    fn run_on_slot(&self, tab: TabRef, prio: AgentPriority, job: AgentJob) -> Result<(), SlotGone> {
        if self.is_closing() {
            // Уронено, не исполнившись: вызов получит «VectRE GUI is closing».
            drop(job);
            return Ok(());
        }
        self.port.run_agent(tab, prio, job)
    }

    fn command(&self, cmd: AgentCmd) -> BoxFuture<Result<AgentReply, GuiGone>> {
        if self.is_closing() {
            return Box::pin(async { Err(GuiGone::Closing) });
        }
        let (accepted_tx, accepted_rx) = oneshot::channel();
        let (reply_tx, reply_rx) = oneshot::channel();
        let envelope = Envelope { cmd, accepted: Some(accepted_tx), reply: reply_tx };
        let sent = self.bridge.tx.lock().unwrap_or_else(PoisonError::into_inner).send(envelope);
        if sent.is_err() {
            return Box::pin(async { Err(GuiGone::Closing) });
        }
        (self.bridge.wake)();
        // Остановка хоста ([`Self::close`]) кончает ожидание сразу — и
        // приёма, и ответа: App на выходе не тикает и конверт не берёт, а
        // принятый держит до конца (ответ после подтверждения писателя).
        // Без этого вызов висел до предела слива соединений (`GRACE`) и
        // получал обрыв (HTTP 500), а не «VectRE GUI is closing» (LST-2).
        // Запись, принятая App, всё равно дописывается писателем: клиент
        // видит ошибку, а не «успех» без записи (спек MG §13).
        let closed = self.closed.clone();
        Box::pin(async move {
            let wait = async {
                match tokio::time::timeout(ACCEPT_WAIT, accepted_rx).await {
                    Err(_elapsed) => return Err(GuiGone::NotResponding),
                    // Конверт уронен, не принят: App закрывается.
                    Ok(Err(_)) => return Err(GuiGone::Closing),
                    Ok(Ok(())) => {}
                }
                reply_rx.await.map_err(|_| GuiGone::Closing)
            };
            // Готовый ответ — главнее остановки: «записано» не теряется.
            tokio::select! {
                biased;
                r = wait => r,
                () = closed.cancelled_owned() => Err(GuiGone::Closing),
            }
        })
    }

    fn context(&self) -> Arc<GuiContext> {
        self.bridge.ctx.current()
    }

    fn overlay(&self, gui_id: u64) -> Option<Arc<BTreeMap<u64, String>>> {
        self.bridge.ctx.overlay(gui_id)
    }

    /// Длинный опрос `gui_context` (MG-5): `watch` ячейки на исполнителе
    /// tokio — ни потока, ни снимка базы; остановка хоста ([`Self::close`])
    /// кончает его сразу «VectRE GUI is closing», не по таймауту.
    fn wait_context(
        &self,
        since: u64,
        on: ContextWatch,
        timeout: Duration,
    ) -> BoxFuture<Result<Arc<GuiContext>, GuiGone>> {
        if self.is_closing() {
            return Box::pin(async { Err(GuiGone::Closing) });
        }
        let wait = vect_mcp::context_moved(self.bridge.ctx.subscribe(), since, on, timeout);
        let closed = self.closed.clone();
        Box::pin(async move {
            tokio::select! {
                biased;
                () = closed.cancelled_owned() => Err(GuiGone::Closing),
                ctx = wait => Ok(ctx),
            }
        })
    }

    fn slot_version(&self, tab: TabRef) -> u64 {
        self.port.slot_version(tab)
    }

    fn changes(&self) -> Arc<vect_mcp::changes::ChangeRing> {
        Arc::clone(&self.bridge.changes)
    }

    fn knowledge(&self, gui_id: u64) -> Option<Arc<vect_mcp::Knowledge>> {
        self.bridge.ctx.knowledge(gui_id)
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::time::Instant;

    use vect_mcp::AgentCmd;

    use super::*;
    use crate::worker::Worker;

    fn link() -> (Worker, Arc<UiLink>, mpsc::Receiver<Envelope>) {
        let worker = Worker::spawn_with_threads(2, || {});
        let (bridge, rx) = Bridge::new(Arc::new(|| {}), Arc::default());
        let link = UiLink::new(worker.port(), bridge);
        (worker, link, rx)
    }

    fn cmd() -> AgentCmd {
        AgentCmd::Open {
            path: PathBuf::from("a.exe"),
            shown: "a.exe".into(),
            tab: None,
            project: None,
        }
    }

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap()
    }

    #[test]
    fn a_command_is_answered_once_the_ui_thread_replies() {
        let (_worker, link, rx) = link();
        let rt = runtime();
        let pending = link.command(cmd());
        let env = rx.recv().expect("the command reached the App");
        assert_eq!(env.cmd, cmd());
        env.reply(AgentReply::Done { changed: true, change: None });
        assert_eq!(rt.block_on(pending), Ok(AgentReply::Done { changed: true, change: None }));
    }

    #[test]
    fn a_dropped_command_or_a_closed_link_says_the_gui_is_closing() {
        let (_worker, link, rx) = link();
        let rt = runtime();
        let pending = link.command(cmd());
        drop(rx.recv().unwrap());
        assert_eq!(rt.block_on(pending), Err(GuiGone::Closing));

        // Принятая, но уроненная до ответа (App закрылся) — то же.
        let pending = link.command(cmd());
        let mut env = rx.recv().unwrap();
        env.accept();
        drop(env);
        assert_eq!(rt.block_on(pending), Err(GuiGone::Closing));

        link.close();
        assert_eq!(rt.block_on(link.command(cmd())), Err(GuiGone::Closing));
        assert!(rx.try_recv().is_err(), "a closed link sends nothing to the App");
    }

    /// MG-5: длинный опрос `gui_context` кончается с остановкой хоста сразу
    /// («VectRE GUI is closing»), а не по своему таймауту; публикация
    /// перехода будит его.
    #[test]
    fn a_long_poll_ends_on_a_move_or_at_once_when_the_link_closes() {
        let (_worker, link, _rx) = link();
        let rt = runtime();
        let moved = link.wait_context(0, ContextWatch::View, Duration::from_secs(30));
        link.bridge.ctx.publish(GuiContext {
            current: Some(vect_mcp::CurrentView {
                gui_id: 1,
                function: None,
                cursor: None,
                highlighted: Vec::new(),
            }),
            ..GuiContext::default()
        });
        assert_eq!(rt.block_on(moved).map(|c| c.view_version), Ok(1));

        let waiting = link.wait_context(1, ContextWatch::View, Duration::from_secs(30));
        let closer = Arc::clone(&link);
        let t0 = Instant::now();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            closer.close();
        });
        assert_eq!(rt.block_on(waiting).err(), Some(GuiGone::Closing));
        assert!(t0.elapsed() < Duration::from_secs(5), "{:?}", t0.elapsed());
        let after = link.wait_context(1, ContextWatch::View, Duration::from_secs(30));
        assert_eq!(
            rt.block_on(after).err(),
            Some(GuiGone::Closing),
            "a closed link waits for nothing"
        );
    }

    /// LST-2 (флак `closing_the_gui_mid_rename_…`): остановка хоста кончает
    /// ждущую команду сразу «VectRE GUI is closing» — и не принятую UI-потоком
    /// (App на выходе не тикает), и принятую без ответа, — а не по пределу
    /// приёма или слива соединений.
    #[test]
    fn closing_the_link_ends_a_waiting_command_at_once() {
        let (_worker, link, rx) = link();
        let rt = runtime();
        // Ответ, данный до остановки, главнее её: «записано» не теряется.
        let answered = link.command(cmd());
        rx.recv().unwrap().reply(AgentReply::Done { changed: true, change: None });
        let unaccepted = link.command(cmd());
        let accepted = link.command(cmd());
        let _first = rx.recv().expect("the first command reached the App");
        let mut second = rx.recv().expect("the second command reached the App");
        second.accept();
        let closer = Arc::clone(&link);
        let t0 = Instant::now();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            closer.close();
        });
        assert_eq!(rt.block_on(unaccepted), Err(GuiGone::Closing));
        assert_eq!(rt.block_on(accepted), Err(GuiGone::Closing));
        // Предел приёма — 5 с; закрытие — через 50 мс.
        assert!(t0.elapsed() < ACCEPT_WAIT, "{:?}", t0.elapsed());
        assert_eq!(rt.block_on(answered), Ok(AgentReply::Done { changed: true, change: None }));
    }

    /// Спек MG §13: UI-поток не принял команду за [`ACCEPT_WAIT`] — «the
    /// GUI is not responding»; принятая команда ждёт ответа сколько нужно.
    #[test]
    fn a_command_the_ui_thread_never_takes_is_not_responding() {
        let (_worker, link, _rx) = link();
        let rt = runtime();
        let t0 = Instant::now();
        assert_eq!(rt.block_on(link.command(cmd())), Err(GuiGone::NotResponding));
        let waited = t0.elapsed();
        assert!(waited >= ACCEPT_WAIT && waited < ACCEPT_WAIT * 2, "{waited:?}");
    }
}
