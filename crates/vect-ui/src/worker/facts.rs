//! MEM-1b: факты всего образа для полного чанка листинга и первый показ до
//! них (дизайн 2026-10-05, §2.4: «первый экран ≤ 1 с после discovery»).
//!
//! Полному чанку нужны три ответа **всего образа**: `noreturn_functions`
//! (его ждёт `cfg` любой функции — сводки выходов всех функций),
//! `call_graph` (`CODE XREF` заголовков — CFG всех функций) и `data_refs`
//! (`DATA XREF`, то же). На L2Reborn `L2.exe` это минуты (MEM-1a: 228–242 с
//! после discovery до первого экрана). Чанк их не ждёт дольше
//! [`FIRST_SHOW_WAIT`]: пока [`ImageFacts`] слота не готовы, он строит
//! инструкции по `vect_db::queries::local_cfg` функций окна (без
//! межпроцедурного), заголовок функции — имя и строка «факты образа
//! считаются», без сигнатуры, перекрёстков и имён кадра. Факты считает
//! задание пула [`Job::ImageFacts`] (ставит пул сам — после discovery и после
//! записи seed'ов), ответ [`Msg::ImageFacts`] — и UI пересобирает чанки
//! документа. На обычном образе факты — доли секунды, и чанк, дождавшись
//! их, сразу полный: первый показ — только там, где факты долги.

use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use super::opened::slot_for;
use super::slots::Slots;
use super::{Job, JobInbox, Msg, Opened};

/// Сколько чанк ждёт идущего [`Job::ImageFacts`], прежде чем собраться
/// первым показом. Четверть секунды — запас до порога «≤ 1 с»; в тестах —
/// дольше любой сборки фактов корпуса, чтобы ответ не зависел от нагрузки.
#[cfg(not(test))]
pub(super) const FIRST_SHOW_WAIT: Duration = Duration::from_millis(250);
#[cfg(test)]
pub(super) const FIRST_SHOW_WAIT: Duration = Duration::from_secs(120);

#[derive(Debug, Default)]
struct State {
    /// Факты в мемо базы текущей ревизии: чанк строится полностью.
    ready: bool,
    /// [`Job::ImageFacts`] стоит в очереди или идёт — второй не ставится.
    queued: bool,
}

/// Готовность фактов образа слота — общая у всех клонов слота.
#[derive(Debug, Default)]
pub(crate) struct ImageFacts {
    state: Mutex<State>,
    changed: Condvar,
}

impl ImageFacts {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn set(&self, f: impl FnOnce(&mut State)) {
        f(&mut self.lock());
        self.changed.notify_all();
    }

    /// Факты готовы? Если их задание идёт — подождать его не дольше
    /// `wait` (чанк: [`FIRST_SHOW_WAIT`]).
    pub(crate) fn ready_within(&self, wait: Duration) -> bool {
        let deadline = Instant::now() + wait;
        let mut st = self.lock();
        while st.queued && !st.ready {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            st = self.changed.wait_timeout(st, left).unwrap_or_else(PoisonError::into_inner).0;
        }
        st.ready
    }

    /// Запись seed'ов открыла новую ревизию: факты пересчитаются, до тех
    /// пор — первый показ. Зовётся под барьером записи.
    pub(super) fn invalidate(&self) {
        self.set(|st| st.ready = false);
    }

    /// Тесты: факты как после [`compute`] (слот без пула).
    #[cfg(test)]
    pub(crate) fn mark_ready(&self) {
        self.set(|st| st.ready = true);
    }
}

/// Поставить [`Job::ImageFacts`] слота `image_id` эпохи `epoch`, если
/// discovery кончилась, факты не готовы и задания ещё нет. Зовётся до
/// ответа задания (`Msg::Functions`): чанк, посланный по этому ответу, уже
/// видит задание фактов и ждёт его ([`ImageFacts::ready_within`]).
pub(super) fn kick(opened: &Slots, jobs: &JobInbox, epoch: u64, image_id: u64) {
    let Some(slot) = slot_for(opened, image_id, epoch) else { return };
    let facts = std::sync::Arc::clone(&slot.facts);
    let finished = slot.functions_final.load(std::sync::atomic::Ordering::Relaxed);
    drop(slot);
    let due = finished && {
        let mut st = facts.lock();
        let due = !st.ready && !st.queued;
        st.queued |= due;
        due
    };
    if due {
        jobs.push_tagged(epoch, Job::ImageFacts { image_id });
    }
}

/// [`Job::ImageFacts`]: посчитать факты образа (отмена — раскрутка, как у
/// любого запроса) и открыть полный чанк.
pub(super) fn compute(slot: &Opened, image_id: u64) -> Msg {
    /// Снимает «в очереди» при любом исходе (отмена, паника) — ждущие
    /// чанки отпускаются.
    struct Unqueue<'a>(&'a ImageFacts);
    impl Drop for Unqueue<'_> {
        fn drop(&mut self) {
            self.0.set(|st| st.queued = false);
        }
    }
    let _unqueue = Unqueue(&slot.facts);
    if !slot.functions_final.load(std::sync::atomic::Ordering::Relaxed) {
        return Msg::ImageFacts { image_id, ready: false };
    }
    let t = Instant::now();
    let _ = vect_db::queries::noreturn_functions(&slot.db, slot.img);
    let _ = vect_db::call_graph(&slot.db, slot.img);
    let _ = vect_db::data_refs(&slot.db, slot.img);
    // Правдоподобие областей (полоса исключённой области у её начала) —
    // по тем же CFG и прямым вызовам.
    let _ = vect_db::region_plausibility(&slot.db, slot.img);
    slot.facts.set(|st| st.ready = true);
    tracing::debug!(image_id, secs = t.elapsed().as_secs_f64(), "image facts ready");
    Msg::ImageFacts { image_id, ready: true }
}
