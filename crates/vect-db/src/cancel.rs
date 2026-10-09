//! Отмена долгих дверей rdex внутри запросов (rdex R8, план
//! rdex-интеграции, раздел «R8 (отмена)»).
//!
//! Запрос, который зовёт долгого читателя rdex ([`crate::function_map`],
//! [`crate::module_layout`], [`crate::pointer_relocations`]), не спрашивает
//! salsa ни разу за секунды сборки — значит, и отмена salsa до него не
//! доходит, пока rdex не кончит. Здесь — одна проба ([`vect_image::Cancel`])
//! из трёх источников отмены, которую rdex спрашивает сам (каждые единицы
//! миллисекунд, контракт rdex — не дольше 100 мс собственного времени
//! потока):
//!
//! 1. **флаг задания на потоке** — [`crate::queries::with_discovery_cancel`]
//!    (UI: эпоха вкладки, `JobInbox::close` при выходе);
//! 2. **локальная отмена salsa** — `salsa::Database::cancellation_token`
//!    этого клона базы;
//! 3. **ожидающая запись** — другой клон зовёт сеттер (патч, `user_seeds`):
//!    salsa поднимает флаг ревизии и ждёт, пока все остальные клоны
//!    отпустят базу. Флаг ревизии salsa владеющей пробе не виден, поэтому
//!    событие `DidSetCancellationFlag` (оно приходит на пишущем потоке,
//!    после флага и до ожидания) двигает счётчик [`Writes`], а проба
//!    сравнивает его с тем, что видела при создании.
//!
//! Отказ rdex (`Cancelled`) становится отменой salsa — раскруткой с
//! `salsa::Cancelled` в грузе ([`rdex()`]): memo не пишется, следующий вызов
//! считает заново, [`crate::catch_cancelled`] у вызывающего даёт `None` —
//! как у отменённого обхода (`queries::functions`).

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use vect_image::{Cancel, Cancelled};

use crate::Db;

/// Счётчик записей, которые ждали отмены других клонов: +1 на каждое
/// событие salsa `DidSetCancellationFlag`. Общий у всех клонов базы.
#[derive(Default)]
pub(crate) struct Writes(AtomicU64);

impl Writes {
    /// Событие `DidSetCancellationFlag`: salsa уже подняла флаг ревизии
    /// (`Release`), теперь — счётчик. `Release` здесь и `Acquire` в
    /// [`Self::seen`] дают: кто увидел новое значение счётчика, увидит и
    /// флаг ревизии.
    pub(crate) fn bump(&self) {
        self.0.fetch_add(1, Ordering::AcqRel);
    }

    pub(crate) fn seen(&self) -> u64 {
        self.0.load(Ordering::Acquire)
    }
}

/// Проба для двери rdex, вызванной из запроса на базе `db` (см. модульный
/// комментарий). Строится на потоке запроса: флаг задания — этого потока.
///
/// Порядок важен: сначала счётчик записей, потом проверка флага ревизии
/// salsa (`unwind_if_revision_cancelled`). Запись, чей флаг проверка не
/// увидела, подняла счётчик позже — проба её заметит; запись, чей счётчик
/// уже учтён, подняла флаг раньше — проверка раскрутит запрос сразу.
pub(crate) fn probe_for(db: &dyn Db, writes: &Arc<Writes>) -> Cancel {
    let writes = Arc::clone(writes);
    let seen = writes.seen();
    db.unwind_if_revision_cancelled();
    let token = db.cancellation_token();
    let job = vect_analysis::installed_cancel();
    Cancel::with_probe(Arc::new(move || {
        job.as_ref().is_some_and(|flag| flag.load(Ordering::Relaxed))
            || token.is_cancelled()
            || writes.seen() != seen
    }))
}

/// Позвать дверь rdex `f` с пробой базы `db`; её отказ — отмена запроса в
/// понятиях salsa: сначала `unwind_if_revision_cancelled` (ожидающая
/// запись — `Cancelled::PendingWrite`, как у самой salsa), иначе
/// `Cancelled::Local`. Частичного результата нет, memo не пишется.
pub(crate) fn rdex<T>(db: &dyn Db, f: impl FnOnce(&Cancel) -> Result<T, Cancelled>) -> T {
    let cancel = db.rdex_cancel();
    match f(&cancel) {
        Ok(value) => value,
        Err(Cancelled) => unwind(db),
    }
}

/// Проба запроса сработала — раскрутить его как отмену salsa: ожидающая
/// запись — `Cancelled::PendingWrite`, иначе `Cancelled::Local`. Для долгих
/// своих циклов в запросах (`noreturn_functions`, `cfg` — RV-C 7), как
/// [`rdex()`] для дверей rdex: memo не пишется, частичный ответ не
/// запоминается как окончательный.
pub(crate) fn unwind(db: &dyn Db) -> ! {
    db.unwind_if_revision_cancelled();
    unwind_cancelled()
}

/// Опрос пробы на входе запроса по функции — корня конвейера (`cfg`,
/// `vir_low`, RV-C 7): образный цикл по функциям (`data_refs`,
/// `call_graph`, переписи), считающий их впервые, останавливается на
/// следующей функции, а не в конце образа. Спуск малой функции пробу
/// иначе не опрашивает вовсе (раз в тысячи инструкций).
pub(crate) fn poll(db: &dyn Db) -> Cancel {
    let cancel = db.rdex_cancel();
    if cancel.is_cancelled() {
        unwind(db);
    }
    cancel
}

/// Раскрутка с `salsa::Cancelled::Local` в грузе — то, что
/// [`crate::catch_cancelled`] ловит как отмену. Для вызывающего вне
/// запроса, у которого долгое чтение (открытие образа с
/// [`job_cancel`]) вернуло отказ: отмена задания обрабатывается одним
/// путём, как отмена запроса.
pub fn unwind_cancelled() -> ! {
    std::panic::resume_unwind(Box::new(salsa::Cancelled::Local))
}

/// Проба флага задания этого потока
/// ([`crate::queries::with_discovery_cancel`]) — для долгих чтений вне
/// базы, прежде всего открытия образа ([`crate::open_path_with`]). Флага
/// нет — [`Cancel::none`].
#[must_use]
pub fn job_cancel() -> Cancel {
    match vect_analysis::installed_cancel() {
        Some(flag) => Cancel::with_probe(rdex::facts::probe_from_flag(flag)),
        None => Cancel::none(),
    }
}

/// Флаг задания этого потока ([`crate::queries::with_discovery_cancel`],
/// [`QueryStop::run`]) — тем, кто сам спрашивает флаг вне запроса: поиск
/// (`SearchOptions::cancel`), скан байт. Флага нет — `None`.
#[must_use]
pub fn job_flag() -> Option<Arc<std::sync::atomic::AtomicBool>> {
    vect_analysis::installed_cancel()
}

/// Остановка чтения снаружи (RV-H 21): клиент MCP отменил запрос
/// (`notifications/cancelled`, `tasks/cancel`), и вычисление на снимке
/// должно **остановиться**, а не дожить до конца со снимком в руках.
///
/// [`Self::run`] ставит на поток флаг задания (его видят discovery, двери
/// rdex, пробы `cfg` и сводок — `probe_for`) и запоминает локальный
/// токен отмены salsa клона базы (его salsa проверяет на входе каждого
/// запроса). [`Self::stop`] поднимает оба: запрос раскручивается с
/// `salsa::Cancelled`, memo не пишется, [`crate::catch_cancelled`] у
/// вызывающего даёт `None`. Флаг и токены — под одним замком: `stop`,
/// пришедший до `run`, отменяет и запрос, который начнётся позже.
///
/// MEM-1b: [`Self::run`] идёт под сторожем памяти процесса
/// (`vect_perf::governor`) с корнем [`Self::named`]: на срыве сторож зовёт
/// [`Self::stop`], и [`Self::refusal`] говорит почему (`memory_ceiling`);
/// корень, уже срывавшийся, отказывает сразу — `f` не исполняется, запрос
/// раскручивается отменой.
#[derive(Clone, Default)]
pub struct QueryStop(Arc<QueryStopInner>);

#[derive(Default)]
struct QueryStopInner {
    flag: Arc<std::sync::atomic::AtomicBool>,
    tokens: std::sync::Mutex<Vec<salsa::CancellationToken>>,
    /// Корень работы для сторожа памяти; пусто — «query».
    root: String,
    refusal: std::sync::Mutex<Option<vect_perf::governor::Refusal>>,
}

impl QueryStop {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Остановка с корнем работы `root` для сторожа памяти (что считается и
    /// где: `mcp decompile in Engine.dll`).
    #[must_use]
    pub fn named(root: impl Into<String>) -> Self {
        Self(Arc::new(QueryStopInner { root: root.into(), ..QueryStopInner::default() }))
    }

    /// Сторож памяти остановил (или не начал) работу — почему.
    #[must_use]
    pub fn refusal(&self) -> Option<vect_perf::governor::Refusal> {
        self.0.refusal.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone()
    }

    /// Остановить: флаг задания и локальная отмена salsa каждого снимка,
    /// исполняющегося под [`Self::run`] (и будущих). Повтор — ничего.
    pub fn stop(&self) {
        self.0.flag.store(true, Ordering::SeqCst);
        let tokens = self.0.tokens.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        for t in tokens.iter() {
            t.cancel();
        }
    }

    #[must_use]
    pub fn is_stopped(&self) -> bool {
        self.0.flag.load(Ordering::SeqCst)
    }

    /// Флаг остановки — тот, что [`Self::run`] ставит на поток (его видят
    /// discovery, двери rdex, пробы `cfg` и сводок).
    #[must_use]
    pub fn flag(&self) -> &Arc<std::sync::atomic::AtomicBool> {
        &self.0.flag
    }

    /// Та же остановка (один `Arc`), не просто равная.
    #[must_use]
    pub fn same(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    /// Учесть снимок `db`: [`Self::stop`] отменит и его запросы — salsa
    /// проверяет локальный токен на входе каждого запроса, так что
    /// остановку видит и чтение, которое флаг задания не опрашивает
    /// (снимок вида, чанк листинга, факты образа). Остановка уже поднята —
    /// снимок отменён сразу.
    ///
    /// salsa сбрасывает локальный токен, когда запрос верхнего уровня
    /// кончается: остановка, пришедшая посреди короткого запроса, иначе
    /// терялась бы. Поэтому на входе каждого запроса снимка, пока поток
    /// стоит под остановкой ([`Self::enter`]), поднятая остановка взводит
    /// токены заново (событие `WillCheckCancellation`);
    /// решает раскрутку сама salsa — с учётом участков, где отмена у неё
    /// выключена.
    pub fn attach(&self, db: &crate::Database) {
        use salsa::Database as _;
        let token = db.cancellation_token();
        let mut tokens = self.0.tokens.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        // Под замком: `stop` либо уже поднял флаг (и мы видим его), либо
        // ещё возьмёт замок и увидит наш токен.
        if self.0.flag.load(Ordering::SeqCst) {
            token.cancel();
        }
        tokens.push(token);
    }

    /// Учесть снимок `db` остановкой, под которой стоит этот поток
    /// ([`Self::enter`]); потока без остановки — ничего.
    pub fn attach_current(db: &crate::Database) {
        CURRENT.with(|current| {
            if let Some(stop) = current.borrow().as_ref() {
                stop.attach(db);
            }
        });
    }

    /// Поставить поток под эту остановку до конца жизни ответа (вложенный
    /// вызов возвращает прежнюю): [`Self::attach_current`] учитывает ею
    /// снимки, и поднятая остановка видна на входе каждого их запроса.
    pub fn enter(&self) -> impl Drop + use<> {
        struct Restore(Option<QueryStop>);
        impl Drop for Restore {
            fn drop(&mut self) {
                let prev = self.0.take();
                CURRENT.with(|current| *current.borrow_mut() = prev);
            }
        }
        Restore(CURRENT.with(|current| current.replace(Some(self.clone()))))
    }

    /// Взвести токены снова — остановка поднята (см. [`Self::attach`]).
    fn recancel(&self) {
        let tokens = self.0.tokens.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        for t in tokens.iter() {
            t.cancel();
        }
    }

    /// Исполнить `f` на снимке `db` под этой остановкой. Остановленная
    /// работа раскручивается отменой salsa — звать внутри
    /// [`crate::catch_cancelled`].
    pub fn run<T>(&self, db: &crate::Database, f: impl FnOnce() -> T) -> T {
        self.attach(db);
        let _current = self.enter();
        let root = if self.0.root.is_empty() { "query" } else { self.0.root.as_str() };
        let me = self.clone();
        let ticket = match vect_perf::governor::enter(root, false, Box::new(move || me.stop())) {
            Ok(ticket) => ticket,
            Err(refusal) => {
                *self.0.refusal.lock().unwrap_or_else(std::sync::PoisonError::into_inner) =
                    Some(refusal);
                unwind_cancelled();
            }
        };
        let out = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            crate::queries::with_discovery_cancel(Arc::clone(&self.0.flag), f)
        }));
        if let Some(refusal) = ticket.tripped() {
            *self.0.refusal.lock().unwrap_or_else(std::sync::PoisonError::into_inner) =
                Some(refusal);
        }
        out.unwrap_or_else(|payload| std::panic::resume_unwind(payload))
    }
}

thread_local! {
    /// Остановка, под которой стоит поток ([`QueryStop::enter`]).
    static CURRENT: std::cell::RefCell<Option<QueryStop>> =
        const { std::cell::RefCell::new(None) };
}

/// Событие salsa `WillCheckCancellation` (вход в запрос): остановка потока
/// поднята — взвести токены её снимков, чтобы проверка, идущая следом,
/// раскрутила запрос (см. [`QueryStop::attach`]). Горячий путь: без
/// остановки — одно чтение thread-local.
pub(crate) fn recheck_current() {
    CURRENT.with(|current| {
        if let Ok(current) = current.try_borrow()
            && let Some(stop) = current.as_ref()
            && stop.is_stopped()
        {
            stop.recancel();
        }
    });
}
