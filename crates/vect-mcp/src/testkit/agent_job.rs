//! Задание агента без сервера — для тестов пула GUI (vect-ui, MG-3):
//! очередь и доля агента проверяются на настоящих [`AgentJob`], не на
//! заглушках.

use vect_db::{Database, ImageInput, QueryStop};

use crate::workspace::AgentJob;
use crate::workspace::gui::JobEnd;

/// Чем кончилось задание ([`agent_job`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JobOutcome {
    Ran,
    Cancelled,
    SlotGone,
    Panicked(String),
    /// Пул уронил задание, не исполнив (очередь закрыта).
    Dropped,
}

/// Итог задания [`agent_job`].
pub struct PendingOutcome(tokio::sync::oneshot::Receiver<JobEnd>);

impl PendingOutcome {
    /// Ждать итога, блокируя поток.
    pub fn wait(self) -> JobOutcome {
        match self.0.blocking_recv() {
            Ok(JobEnd::Ran { .. }) => JobOutcome::Ran,
            Ok(JobEnd::Cancelled { .. }) => JobOutcome::Cancelled,
            Ok(JobEnd::SlotGone) => JobOutcome::SlotGone,
            Ok(JobEnd::Panicked(text)) => JobOutcome::Panicked(text),
            Err(_) => JobOutcome::Dropped,
        }
    }
}

/// Задание агента с чтением `work` и его итог.
pub fn agent_job(
    work: impl FnOnce(&Database, ImageInput) + Send + 'static,
) -> (AgentJob, PendingOutcome) {
    let (job, rx) = AgentJob::new(QueryStop::new(), Box::new(work));
    (job, PendingOutcome(rx))
}
