//! Журнал вызовов (спек MG §9.1): одна запись на вызов инструмента, чтение
//! ресурса и завершённую задачу.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

tokio::task_local! {
    /// Ожидание вызова в очереди пула GUI, наносекунды: задания агента
    /// ([`crate::workspace::gui`]) прибавляют сюда своё.
    static QUEUED: Arc<AtomicU64>;
}

/// Прибавить ожидание задания в очереди пула к вызову, в котором оно идёт
/// (вне вызова — никуда).
pub(crate) fn add_queued(d: Duration) {
    let nanos = u64::try_from(d.as_nanos()).unwrap_or(u64::MAX);
    let _ = QUEUED.try_with(|q| q.fetch_add(nanos, Ordering::Relaxed));
}
