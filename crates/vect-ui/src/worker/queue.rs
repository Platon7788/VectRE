//! Очередь заданий пула: приоритеты, пределы агента, входящие с отменой эпох.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, PoisonError};

use super::JobInbox;
use super::protocol::{Job, Msg};

// Только для ссылок в доках (`cargo doc --document-private-items`).
#[cfg(doc)]
use super::Opened;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum JobPriority {
    High = 0,
    /// MCP-1 (остаток 7c): короткое чтение агента
    /// ([`vect_mcp::AgentPriority::Quick`]) — раньше остальных его чтений,
    /// в доле агента плюс [`quick_extra`] места сверх неё.
    AgentQuick,
    /// MG-3 (спек MG §5.2): чтение агента MCP, которого агент ждёт, — после
    /// работы пользователя, раньше поиска и каталога; одновременно не
    /// больше [`agent_limit`] (`max(1, N/2)`), чтобы клик
    /// пользователя всегда находил свободный поток.
    Agent,
    Mid,
    /// MG-3: перепись агента (`census`, `ssa_census`) — одна одновременно,
    /// перед автоанализом текущей вкладки: в FIFO Low она стояла бы за
    /// тысячами light-снимков.
    Bulk,
    Low,
    /// Autoanalyze of a tab the user is not looking at: after everything
    /// else, so the foreground tab's map fills first.
    Background,
}

/// MG-3: переписей агента одновременно (спек MG §5.2).
const BULK_LIMIT: usize = 1;

/// MG-3: доля пула под интерактивные чтения агента — `max(1, N/2)` из `N`
/// потоков (спек MG §5.2; не настраивается, §14).
pub(super) fn agent_limit(threads: usize) -> usize {
    (threads / 2).max(1)
}

/// MCP-1 (остаток 7c): мест сверх доли под короткие чтения агента — одно
/// при 4 потоках и больше (тогда клику пользователя остаётся ≥ 1 поток;
/// короткое чтение — миллисекунды).
pub(super) fn quick_extra(threads: usize) -> usize {
    usize::from(threads >= 4)
}

/// Светлые снимки (автоанализ) текущей вкладки идут раньше снимков
/// остальных вкладок (`background`), но по-прежнему после интерактивной
/// работы (High) и поиска / каталога (Mid).
pub fn job_priority(job: &Job) -> JobPriority {
    match job {
        Job::Snapshot { light: true, generation: 0, background, .. } => {
            if *background {
                JobPriority::Background
            } else {
                JobPriority::Low
            }
        }
        Job::PersistFunctionIndex { .. } => JobPriority::Low,
        // MEM-1a: прогрев сигнатур — после всего, порциями (`worker::warm`).
        Job::WarmSignatures { .. } => JobPriority::Background,
        // MEM-1b: факты образа ждёт полный листинг — раньше автоанализа.
        Job::ImageFacts { .. } | Job::Regions { .. } => JobPriority::Mid,
        // Запись барьером — как запись seed'ов.
        Job::SetRegionPolicy { .. } => JobPriority::High,
        // MG-1: не Low — там он стоял бы за всей очередью автоанализа
        // текущей вкладки, а следующий seed образа ждёт его (модуль `seeds`).
        Job::RefreshFunctions { .. } => JobPriority::Mid,
        Job::ApplySeeds { .. } => JobPriority::High,
        Job::ReloadProjectOverlay { .. } => JobPriority::High,
        Job::Search { .. }
        | Job::LoadCatalog { .. }
        | Job::LoadStrings { .. }
        | Job::LoadVtables { .. }
        | Job::StringXrefs { .. }
        | Job::DataNames { .. }
        | Job::Heaps { .. }
        | Job::HeapCensus { .. }
        | Job::HeapObject { .. }
        | Job::Diagnostics { .. }
        | Job::Triage { .. }
        | Job::VerifySampleChecksum { .. }
        | Job::ProbeSample { .. } => JobPriority::Mid,
        Job::ListingChunk { .. }
        | Job::Xrefs { .. }
        | Job::RenameFunction { .. }
        | Job::SetComment { .. }
        | Job::ListingMarks { .. }
        | Job::SampleStore { .. }
        | Job::Knowledge { .. }
        | Job::MakeFunction { .. } => JobPriority::High,
        Job::Agent { prio: vect_mcp::AgentPriority::Quick, .. } => JobPriority::AgentQuick,
        Job::Agent { prio: vect_mcp::AgentPriority::Interactive, .. } => JobPriority::Agent,
        Job::Agent { prio: vect_mcp::AgentPriority::Bulk, .. } => JobPriority::Bulk,
        _ => JobPriority::High,
    }
}

/// Остановка одного задания ([`JobInbox::cancel_flag`]): поднимают
/// закрытие эпохи, остановка пула и сторож памяти (MEM-1b). Флаг видят
/// discovery и пробы rdex; снимки базы, взятые заданием
/// ([`super::opened::slot_for`]), отменяются ею на входе каждого запроса
/// salsa — остановку видит и чтение, которое флаг не опрашивает.
pub(super) struct JobFlag<'a> {
    inbox: Option<&'a JobInbox>,
    epoch: u64,
    stop: vect_db::QueryStop,
}

impl JobFlag<'_> {
    pub(super) fn flag(&self) -> &Arc<AtomicBool> {
        self.stop.flag()
    }

    pub(super) fn stop(&self) -> &vect_db::QueryStop {
        &self.stop
    }
}

impl std::ops::Deref for JobFlag<'_> {
    type Target = AtomicBool;

    fn deref(&self) -> &AtomicBool {
        self.stop.flag()
    }
}

impl Drop for JobFlag<'_> {
    fn drop(&mut self) {
        let Some(inbox) = self.inbox else { return };
        let mut flags = inbox.cancel_flags.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(list) = flags.get_mut(&self.epoch) {
            list.retain(|f| !f.same(&self.stop));
            if list.is_empty() {
                flags.remove(&self.epoch);
            }
        }
    }
}

/// Задание в очереди вместе с эпохой вкладки, от имени которой оно
/// послано (`0` — не образа / без эпохи). См. [`Opened::epoch`].
type Queued = (u64, Job);

pub(super) struct PriQueues {
    high: VecDeque<Queued>,
    /// MCP-1: короткие чтения агента ([`JobPriority::AgentQuick`]).
    quick: VecDeque<Queued>,
    /// MG-3: чтения агента ([`JobPriority::Agent`]).
    agent: VecDeque<Queued>,
    mid: VecDeque<Queued>,
    /// MG-3: переписи агента ([`JobPriority::Bulk`]).
    bulk: VecDeque<Queued>,
    low: VecDeque<Queued>,
    background: VecDeque<Queued>,
    /// MG-3: заданий Agent / Bulk, выданных потокам и ещё не законченных
    /// ([`JobInbox::agent_finished`]). Под тем же замком, что очереди:
    /// выдача и счёт — одно действие.
    agent_running: usize,
    /// MCP-1: коротких чтений агента, выданных и не законченных.
    quick_running: usize,
    bulk_running: usize,
    /// Предел одновременных Agent — [`agent_limit`] от числа потоков пула.
    agent_limit: usize,
    /// MCP-1: мест сверх доли под короткие чтения ([`quick_extra`]).
    quick_extra: usize,
}

impl PriQueues {
    #[cfg(test)]
    pub(super) fn new() -> Self {
        Self::with_agent_limit(1, 0)
    }

    pub(super) fn with_agent_limit(agent_limit: usize, quick_extra: usize) -> Self {
        Self {
            high: VecDeque::new(),
            quick: VecDeque::new(),
            agent: VecDeque::new(),
            mid: VecDeque::new(),
            bulk: VecDeque::new(),
            low: VecDeque::new(),
            background: VecDeque::new(),
            agent_running: 0,
            quick_running: 0,
            bulk_running: 0,
            agent_limit: agent_limit.max(1),
            quick_extra,
        }
    }

    #[cfg(test)]
    pub(super) fn push(&mut self, job: Job) {
        self.push_tagged(0, job);
    }

    pub(super) fn push_tagged(&mut self, epoch: u64, job: Job) {
        let queue = match job_priority(&job) {
            JobPriority::High => &mut self.high,
            JobPriority::AgentQuick => &mut self.quick,
            JobPriority::Agent => &mut self.agent,
            JobPriority::Mid => &mut self.mid,
            JobPriority::Bulk => &mut self.bulk,
            JobPriority::Low => &mut self.low,
            JobPriority::Background => &mut self.background,
        };
        queue.push_back((epoch, job));
    }

    #[cfg(test)]
    pub(super) fn pop(&mut self) -> Option<Job> {
        self.pop_tagged().map(|(_, job)| job)
    }

    /// Заданий в очередях всех приоритетов (ждут поток пула).
    pub(super) fn queued(&self) -> usize {
        [&self.high, &self.quick, &self.agent, &self.mid, &self.bulk, &self.low, &self.background]
            .iter()
            .map(|q| q.len())
            .sum()
    }

    /// PROF-1: глубина очереди пула — график `worker.queue` профайлера
    /// (рядом с зонами заданий видно, копится ли работа). Без записи — одна
    /// загрузка флага, длина не считается.
    fn plot_depth(&self) {
        prof_core::profile_plot!(
            "worker.queue",
            self.queued() as f64,
            prof_core::PlotDef::new(prof_core::PlotFormat::Number)
                .style(prof_core::PlotStyle::Step)
                .integer()
        );
    }

    /// Следующее задание по приоритету. Agent и Bulk — только в пределах
    /// своей доли: на пределе их очередь пропускается (задание ждёт, пока
    /// освободится своё место, а не чужой поток), выданное считается.
    pub(super) fn pop_tagged(&mut self) -> Option<Queued> {
        if let Some(job) = self.high.pop_front() {
            return Some(job);
        }
        // MCP-1 (7c): все чтения агента вместе — не больше доли и места
        // сверх неё; длинные — не больше доли, так место сверх доли всегда
        // остаётся коротким.
        let agents = self.agent_running + self.quick_running;
        let room = agents < self.agent_limit + self.quick_extra;
        if room && let Some(job) = self.quick.pop_front() {
            self.quick_running += 1;
            return Some(job);
        }
        if room
            && self.agent_running < self.agent_limit
            && let Some(job) = self.agent.pop_front()
        {
            self.agent_running += 1;
            return Some(job);
        }
        if let Some(job) = self.mid.pop_front() {
            return Some(job);
        }
        if self.bulk_running < BULK_LIMIT
            && let Some(job) = self.bulk.pop_front()
        {
            self.bulk_running += 1;
            return Some(job);
        }
        self.low.pop_front().or_else(|| self.background.pop_front())
    }

    /// Задание агента класса `prio`, выданное [`Self::pop_tagged`], кончилось.
    pub(super) fn agent_finished(&mut self, prio: vect_mcp::AgentPriority) {
        match prio {
            vect_mcp::AgentPriority::Interactive => {
                self.agent_running = self.agent_running.saturating_sub(1);
            }
            vect_mcp::AgentPriority::Quick => {
                self.quick_running = self.quick_running.saturating_sub(1);
            }
            vect_mcp::AgentPriority::Bulk => {
                self.bulk_running = self.bulk_running.saturating_sub(1);
            }
        }
    }

    fn all_mut(&mut self) -> [&mut VecDeque<Queued>; 7] {
        [
            &mut self.high,
            &mut self.quick,
            &mut self.agent,
            &mut self.mid,
            &mut self.bulk,
            &mut self.low,
            &mut self.background,
        ]
    }

    fn retain(&mut self, mut keep: impl FnMut(u64, &Job) -> bool) {
        for q in self.all_mut() {
            q.retain(|(epoch, job)| keep(*epoch, job));
        }
    }

    /// Вынуть все задания агента, для которых `pick(эпоха)` — `true`
    /// (закрытая вкладка, остановленный хост): их надо не уронить, а
    /// ответить ([`vect_mcp::AgentJob::slot_gone`]).
    fn take_agent_jobs(&mut self, mut pick: impl FnMut(u64) -> bool) -> Vec<vect_mcp::AgentJob> {
        let mut out = Vec::new();
        for q in [&mut self.quick, &mut self.agent, &mut self.bulk] {
            let mut keep = VecDeque::with_capacity(q.len());
            for (epoch, job) in q.drain(..) {
                match job {
                    Job::Agent { job, .. } if pick(epoch) => out.push(job),
                    other => keep.push_back((epoch, other)),
                }
            }
            *q = keep;
        }
        out
    }

    fn clear(&mut self) {
        self.retain(|_, _| false);
    }
}

impl JobInbox {
    #[cfg(test)]
    pub(super) fn new(msgs: Sender<(u64, Msg)>) -> Arc<Self> {
        Self::with_threads(msgs, 2)
    }

    /// Очередь пула из `threads` потоков: доля Agent — [`agent_limit`].
    pub(super) fn with_threads(msgs: Sender<(u64, Msg)>, threads: usize) -> Arc<Self> {
        Arc::new(Self {
            q: prof_core::sync::Mutex::named(
                "worker.jobs",
                PriQueues::with_agent_limit(agent_limit(threads), quick_extra(threads)),
            ),
            cv: prof_core::sync::Condvar::new(),
            closed: AtomicBool::new(false),
            latest_interactive_gen: AtomicU64::new(0),
            cancelled: prof_core::sync::Mutex::named("worker.cancelled", HashSet::new()),
            cancel_flags: prof_core::sync::Mutex::named("worker.cancel_flags", HashMap::new()),
            agent_stops: prof_core::sync::Mutex::named("worker.agent_stops", Vec::new()),
            next_agent: AtomicU64::new(0),
            msgs,
        })
    }

    /// MG-3: задание агента класса `prio` кончилось — место в доле свободно;
    /// ждущие потоки будятся (их Agent / Bulk мог стоять на пределе).
    pub(super) fn agent_finished(&self, prio: vect_mcp::AgentPriority) {
        self.q.lock().unwrap_or_else(PoisonError::into_inner).agent_finished(prio);
        self.cv.notify_all();
    }

    /// MG-3: остановка идущего задания агента эпохи `epoch` — до
    /// [`Self::agent_unregister`]. Номер — для снятия.
    pub(super) fn agent_register(&self, epoch: u64, stop: vect_db::QueryStop) -> u64 {
        let id = self.next_agent.fetch_add(1, Ordering::Relaxed);
        self.agent_stops.lock().unwrap_or_else(PoisonError::into_inner).push((epoch, id, stop));
        id
    }

    pub(super) fn agent_unregister(&self, id: u64) {
        self.agent_stops
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|(_, i, _)| *i != id);
    }

    /// MG-3: остановить идущие задания агента эпох, для которых `pick` —
    /// `true`.
    fn stop_agents(&self, mut pick: impl FnMut(u64) -> bool) {
        for (epoch, _, stop) in
            self.agent_stops.lock().unwrap_or_else(PoisonError::into_inner).iter()
        {
            if pick(*epoch) {
                stop.stop();
            }
        }
    }

    /// MG-3 (спек MG §13): хост MCP останавливается — задания агента в
    /// очереди роняются (их вызовы получают «VectRE GUI is closing»),
    /// идущие останавливаются.
    pub(super) fn drop_agent_work(&self) {
        let dropped =
            self.q.lock().unwrap_or_else(PoisonError::into_inner).take_agent_jobs(|_| true);
        drop(dropped);
        self.stop_agents(|_| true);
    }

    pub(super) fn is_cancelled(&self, epoch: u64) -> bool {
        epoch != 0
            && (self.closed.load(Ordering::Relaxed)
                || self.cancelled.lock().unwrap_or_else(PoisonError::into_inner).contains(&epoch))
    }

    /// UI-C-14: флаг отмены задания эпохи `epoch` — **свой у каждого
    /// задания** (MEM-1b: сторож памяти останавливает одно задание, не
    /// вкладку); закрытие эпохи поднимает флаги всех её заданий, флаг уже
    /// поднят, если эпоха закрыта. `None` — задание без эпохи (его не
    /// отменяют закрытием вкладки — только остановкой пула). Флаг снимается
    /// с учёта, когда [`JobFlag`] уничтожен.
    pub(super) fn cancel_flag(&self, epoch: u64) -> JobFlag<'_> {
        let stop = vect_db::QueryStop::new();
        let cancelled = self.cancelled.lock().unwrap_or_else(PoisonError::into_inner);
        if self.closed.load(Ordering::Relaxed) || (epoch != 0 && cancelled.contains(&epoch)) {
            stop.stop();
            return JobFlag { inbox: None, epoch, stop };
        }
        let mut flags = self.cancel_flags.lock().unwrap_or_else(PoisonError::into_inner);
        flags.entry(epoch).or_default().push(stop.clone());
        JobFlag { inbox: Some(self), epoch, stop }
    }

    /// Пометить эпоху закрытой и поднять флаги её заданий.
    pub(super) fn cancel_epoch(&self, epoch: u64) {
        let mut cancelled = self.cancelled.lock().unwrap_or_else(PoisonError::into_inner);
        cancelled.insert(epoch);
        let flags = self.cancel_flags.lock().unwrap_or_else(PoisonError::into_inner).remove(&epoch);
        for stop in flags.into_iter().flatten() {
            stop.stop();
        }
        drop(cancelled);
        // MG-3: идущие чтения агента этой вкладки — остановить: повтор
        // стороны MCP получит «слота нет» (`WorkerPort::run_agent`).
        self.stop_agents(|e| e == epoch);
    }

    #[cfg(test)]
    pub(super) fn push(&self, job: Job) {
        self.push_tagged(0, job);
    }

    pub(super) fn push_tagged(&self, epoch: u64, job: Job) {
        if self.closed.load(Ordering::Relaxed) {
            return;
        }
        // MG-3: задания агента закрытой вкладки, вынутые из очереди, —
        // ответить «слота нет» вне замка очереди.
        let mut gone = Vec::new();
        {
            let mut q = self.q.lock().unwrap_or_else(PoisonError::into_inner);
            if let Job::Snapshot { light: false, generation, .. } = &job {
                self.latest_interactive_gen.store(*generation, Ordering::Relaxed);
                // Older full Snapshot jobs still waiting in High would only burn
                // CPU; drop them, but tell the UI which slots just lost their job.
                let mut purged = Vec::new();
                q.high.retain(|(e, j)| match j {
                    Job::Snapshot { light: false, generation: g, image_id, rva, .. }
                        if *g < *generation =>
                    {
                        purged.push((*e, *image_id, *rva));
                        false
                    }
                    _ => true,
                });
                for (e, image_id, rva) in purged {
                    let _ = self.msgs.send((e, Msg::Superseded { image_id, rva }));
                }
            }
            // D3-C2 (аудит 2026-09-23): закрытие вкладки — сигнал «стоп»
            // автоанализу этого образа: его light Snapshot в очередях
            // выпалываются. UI-C-14: задание с эпохой закрывает именно эту
            // вкладку — выпалываются **все** её задания (discovery, чанки,
            // каталог, поиск…), а эпоха помечается отменённой для тех, что
            // уже бегут. Без эпохи (тесты воркера, старый контракт) —
            // только light-снимки: финальный `Msg::Functions` без эпохи
            // остаётся триггером `CloseImage` у старых вызывающих.
            if let Job::CloseImage { image_id } = &job {
                let target = *image_id;
                if epoch != 0 {
                    // Только своя эпоха: вкладка с тем же id, открытая
                    // заново, живёт под другой, и её задания остаются.
                    self.cancel_epoch(epoch);
                    gone = q.take_agent_jobs(|e| e == epoch);
                    q.retain(|e, j| e != epoch || matches!(j, Job::CloseImage { .. }));
                } else {
                    q.retain(|_, j| {
                        !matches!(j, Job::Snapshot { light: true, image_id: id, .. } if *id == target)
                    });
                }
            }
            q.push_tagged(epoch, job);
            q.plot_depth();
        }
        self.cv.notify_all();
        for job in gone {
            job.slot_gone();
        }
    }

    pub(super) fn pop_wait(&self) -> Option<Queued> {
        let mut q = self.q.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            if self.closed.load(Ordering::Relaxed) {
                return None;
            }
            if let Some(job) = q.pop_tagged() {
                q.plot_depth();
                return Some(job);
            }
            q = self.cv.wait(q).unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// UI-C-11 / ENG-7: остановить пул — очередь пуста, ждущие потоки
    /// просыпаются и выходят; бегущие задания видят отмену своей эпохи.
    pub(super) fn close(&self) {
        {
            // Под замком `cancelled`, как в `cancel_flag`: флаг, выданный
            // после этого, уже поднят; бегущие discovery раскручиваются.
            let _cancelled = self.cancelled.lock().unwrap_or_else(PoisonError::into_inner);
            self.closed.store(true, Ordering::Relaxed);
            let mut flags = self.cancel_flags.lock().unwrap_or_else(PoisonError::into_inner);
            for stop in flags.drain().flat_map(|(_, f)| f) {
                stop.stop();
            }
        }
        // MG-3: задания агента в очереди роняются вместе с ней — их вызовы
        // получают «VectRE GUI is closing»; идущие останавливаются.
        self.q.lock().unwrap_or_else(PoisonError::into_inner).clear();
        self.stop_agents(|_| true);
        self.cv.notify_all();
    }
}
