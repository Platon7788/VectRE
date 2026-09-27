//! LOG-1: отчёты воркера о фазах образа — открытие (чтение и разбор) и
//! поиск функций. Отчёт публикуется здесь же ([`vect_perf::publish`]: журнал,
//! консоль, `logs/perf.log`) — и об остановленной фазе закрытой вкладки,
//! чей ответ UI отбросит, — и уходит App сообщением [`Msg::Perf`] для итога
//! вкладки. CPU — потока пула, на котором шло задание.

use std::path::Path;

use vect_perf::{
    CpuSource, Detail, DiscoveryStats, OpenStats, Outcome, PerfReport, Phase, PhaseMeter,
};

use super::{JobInbox, Msg, Opened, Out};

/// Куда и от чьего имени пишет отчёты задание `LoadFunctions`.
pub(super) struct Sink<'a> {
    image_id: u64,
    name: String,
    sha: Option<String>,
    msgs: &'a Out,
    jobs: &'a JobInbox,
    wake: &'a dyn Fn(),
}

impl<'a> Sink<'a> {
    pub(super) fn new(
        image_id: u64,
        path: &Path,
        sha: Option<String>,
        msgs: &'a Out,
        jobs: &'a JobInbox,
        wake: &'a dyn Fn(),
    ) -> Self {
        Self { image_id, name: vect_perf::image_name(path), sha, msgs, jobs, wake }
    }

    /// Чем кончилась фаза, прерванная отменой: выход из программы (пул
    /// закрыт), закрытая вкладка (эпоха отменена) или отмена запроса.
    pub(super) fn stopped(&self) -> Outcome {
        if self.jobs.closed.load(std::sync::atomic::Ordering::Relaxed) {
            Outcome::AppExit
        } else if self.jobs.is_cancelled(self.msgs.epoch) {
            Outcome::TabClosed
        } else {
            Outcome::Cancelled
        }
    }

    fn emit(&self, phase: Phase, outcome: Outcome, m: &vect_perf::Measured, detail: Detail) {
        let report =
            PerfReport::measured(phase, self.name.clone(), self.sha.clone(), outcome, m, detail);
        vect_perf::publish(report.clone());
        let _ = self.msgs.send(Msg::Perf { image_id: self.image_id, report: Box::new(report) });
        (self.wake)();
    }

    /// Начать фазу. Не законченная [`Guard::finish`] (раскрутка отменой
    /// salsa или паникой) пишется при сбросе охранника как остановленная.
    pub(super) fn begin(&self, phase: Phase) -> Guard<'_> {
        Guard { sink: self, phase, meter: Some(PhaseMeter::start(CpuSource::Thread)) }
    }

    /// Открыть слот с отчётом об открытии: размер файла, вид образа и что
    /// в нём (или отказ / остановка).
    pub(super) fn open(
        &self,
        path: &Path,
        run: impl FnOnce() -> Result<Opened, String>,
    ) -> Result<Opened, String> {
        let guard = self.begin(Phase::Open);
        let file_size = std::fs::metadata(path).ok().map(|m| m.len());
        let out = run();
        let (outcome, parsed) = match &out {
            Ok(slot) => (Outcome::Completed, Some(vect_db::open_stats(slot.img.parsed(&slot.db)))),
            Err(_) => (Outcome::Failed, None),
        };
        guard.finish(outcome, Detail::Open(OpenStats { file_size, parsed }));
        out
    }
}

/// Идущая фаза задания.
pub(super) struct Guard<'a> {
    sink: &'a Sink<'a>,
    phase: Phase,
    meter: Option<PhaseMeter>,
}

impl Guard<'_> {
    /// Пауза замера (кэш-путь: открытие внутри «поиска» не считается).
    pub(super) fn pause(&mut self) {
        if let Some(m) = &mut self.meter {
            m.pause();
        }
    }

    pub(super) fn resume(&mut self) {
        if let Some(m) = &mut self.meter {
            m.resume();
        }
    }

    /// Бросить фазу без отчёта (кэш-путь: индекса нет или он устарел —
    /// поиск идёт полным обходом со своим отчётом).
    pub(super) fn discard(mut self) {
        self.meter = None;
    }

    /// Закончить фазу с исходом и подробностями. Пауза из стены вычитается
    /// (у открытия и поиска её в отчёте нет).
    pub(super) fn finish(mut self, outcome: Outcome, detail: Detail) {
        if let Some(meter) = self.meter.take() {
            let mut m = meter.finish();
            m.wall = m.wall.saturating_sub(m.paused);
            m.paused = std::time::Duration::ZERO;
            self.sink.emit(self.phase, outcome, &m, detail);
        }
    }
}

impl Drop for Guard<'_> {
    fn drop(&mut self) {
        if let Some(meter) = self.meter.take() {
            let detail = match self.phase {
                Phase::Open => Detail::Open(OpenStats { file_size: None, parsed: None }),
                _ => {
                    Detail::Discovery(DiscoveryStats { functions: 0, cached: false, sources: None })
                }
            };
            self.sink.emit(self.phase, self.sink.stopped(), &meter.finish(), detail);
        }
    }
}
