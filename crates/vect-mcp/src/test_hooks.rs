//! Крючки для тестов сервера (фича `test-hooks`; в сборке сервера их нет —
//! ни поля, ни ветки).
//!
//! [`WalkGate`] — засов в обходе переписи: обход, дойдя до функции номер
//! `after`, сообщает об этом и стоит, пока тест его не отпустит. Так тест
//! знает, что обход **идёт** (снимок взят, пройдено ровно `after` функций),
//! и может сделать с задачей что угодно — уронить по TTL, отменить,
//! погасить сервер, — не угадывая скорость обхода по часам: закончиться
//! раньше, чем тест решит, обход не может. После отпускания обход проверяет
//! остановку до следующей функции, так что остановленный обход проходит
//! ровно `after` функций ([`WalkGate::furthest`]).

use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

/// Засов обхода переписи (см. модуль). Держит один раз — первый обход,
/// дошедший до `after` (повтор `with_db` после патча считает с нуля и
/// проходит свободно, если засов уже отпущен).
#[derive(Debug)]
pub struct WalkGate {
    after: usize,
    state: Mutex<GateState>,
    changed: Condvar,
}

#[derive(Debug, Default)]
struct GateState {
    reached: bool,
    released: bool,
    furthest: usize,
}

impl WalkGate {
    /// Засов после `after` готовых функций (`after ≥ 1`).
    pub fn after(after: usize) -> Arc<Self> {
        assert!(after >= 1, "a gate before the first function holds nothing");
        Arc::new(Self { after, state: Mutex::new(GateState::default()), changed: Condvar::new() })
    }

    /// Сколько функций обход проходит до засова.
    pub fn at(&self) -> usize {
        self.after
    }

    /// Больше всего готовых функций, о которых сообщил хоть один обход.
    pub fn furthest(&self) -> usize {
        self.lock().furthest
    }

    /// Ждать, пока обход дойдёт до засова; `false` — не дошёл за `limit`
    /// (предохранитель от зависания, не мера скорости). Блокирует поток.
    pub fn wait_reached(&self, limit: Duration) -> bool {
        let (state, _) = self
            .changed
            .wait_timeout_while(self.lock(), limit, |s| !s.reached)
            .unwrap_or_else(|p| p.into_inner());
        state.reached
    }

    /// Отпустить обход (и любой будущий, дошедший до засова).
    pub fn release(&self) {
        self.lock().released = true;
        self.changed.notify_all();
    }

    /// Обход сделал `done` функций: запомнить; на `after` — отметиться и
    /// стоять до [`release`](Self::release).
    pub(crate) fn pass(&self, done: usize) {
        let mut state = self.lock();
        state.furthest = state.furthest.max(done);
        if done != self.after || state.reached {
            return;
        }
        state.reached = true;
        self.changed.notify_all();
        let _released =
            self.changed.wait_while(state, |s| !s.released).unwrap_or_else(|p| p.into_inner());
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, GateState> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }
}

/// Засов чтения слота ([`crate::ImageSlot::hold_next_read`]): первое
/// чтение после взвода, взяв снимок, отмечается и ждёт, пока запись (патч)
/// не поднимет флаг ревизии этого снимка ([`vect_db::write_pending`]), и
/// только тогда исполняет замыкание — так патч ложится **посреди** чтения
/// всегда, а не когда повезёт, и первая попытка чтения обязана кончиться
/// отменой и повтором.
#[derive(Debug, Default)]
pub struct ReadHold {
    state: Mutex<HoldState>,
    changed: Condvar,
}

#[derive(Debug, Default)]
struct HoldState {
    reached: bool,
    /// Итог удержанной попытки: `Some(true)` — отменена записью.
    cancelled: Option<bool>,
}

impl ReadHold {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Ждать, пока чтение возьмёт снимок и встанет; `false` — не встало за
    /// `limit` (предохранитель). Блокирует поток.
    pub fn wait_reached(&self, limit: Duration) -> bool {
        let (state, _) = self
            .changed
            .wait_timeout_while(self.lock(), limit, |s| !s.reached)
            .unwrap_or_else(|p| p.into_inner());
        state.reached
    }

    /// Итог удержанной попытки: `None` — ещё идёт, `Some(true)` — запись
    /// отменила её (и `with_db` повторил замыкание на новой ревизии).
    pub fn cancelled(&self) -> Option<bool> {
        self.lock().cancelled
    }

    /// Снимок `db` взят: отметиться и ждать поднятого флага записи.
    pub(crate) fn wait_for_write(&self, db: &vect_db::Database) {
        self.lock().reached = true;
        self.changed.notify_all();
        while !vect_db::write_pending(db) {
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// Удержанная попытка кончилась: `cancelled` — отменой.
    pub(crate) fn finish(&self, cancelled: bool) {
        self.lock().cancelled = Some(cancelled);
        self.changed.notify_all();
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HoldState> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }
}

/// Засов остановки чтения ([`crate::ImageSlot::hold_next_read_until_stopped`],
/// RV-H 21): первое чтение после взвода, взяв снимок, отмечается и стоит,
/// пока его не остановят (клиент отменил запрос), и только тогда исполняет
/// замыкание. Так тест отменяет запрос **посреди** работы всегда — и видит,
/// дошла ли отмена до вычисления: остановленное замыкание раскручивается на
/// первом же запросе, ничего не запомнив.
#[derive(Debug, Default)]
pub struct StopHold {
    state: Mutex<StopState>,
    changed: Condvar,
}

#[derive(Debug, Default)]
struct StopState {
    reached: bool,
    /// Чтение увидело остановку (`Some(true)`) или устало ждать её
    /// (`Some(false)`, предохранитель [`STOP_WAIT`]).
    stopped: Option<bool>,
}

/// Сколько засов ждёт остановки, прежде чем пустить замыкание без неё:
/// предохранитель от зависшего теста, не мера скорости.
pub const STOP_WAIT: Duration = Duration::from_secs(20);

impl StopHold {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Ждать, пока чтение возьмёт снимок и встанет; `false` — не встало за
    /// `limit`. Блокирует поток.
    pub fn wait_reached(&self, limit: Duration) -> bool {
        let (state, _) = self
            .changed
            .wait_timeout_while(self.lock(), limit, |s| !s.reached)
            .unwrap_or_else(|p| p.into_inner());
        state.reached
    }

    /// Ждать, пока чтение решит, остановлено ли оно; `None` — не решило за
    /// `limit`. Блокирует поток.
    pub fn wait_stopped(&self, limit: Duration) -> Option<bool> {
        let (state, _) = self
            .changed
            .wait_timeout_while(self.lock(), limit, |s| s.stopped.is_none())
            .unwrap_or_else(|p| p.into_inner());
        state.stopped
    }

    /// Снимок взят: отметиться и ждать остановки (не дольше [`STOP_WAIT`]).
    pub(crate) fn wait_for_stop(&self, stop: &vect_db::QueryStop) {
        self.lock().reached = true;
        self.changed.notify_all();
        let started = std::time::Instant::now();
        while !stop.is_stopped() && started.elapsed() < STOP_WAIT {
            std::thread::sleep(Duration::from_millis(1));
        }
        self.lock().stopped = Some(stop.is_stopped());
        self.changed.notify_all();
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, StopState> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }
}
