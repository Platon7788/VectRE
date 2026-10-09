//! MCP-2 (дизайн 2026-10-05 §5.3): что GUI публикует агентам сверх MG —
//! ход анализа вкладки, просьбы агентов закрыть образ (решает только
//! человек) и знания образа с происхождением (имена и комментарии людей и
//! агентов).

use std::path::PathBuf;
use std::time::{Duration, SystemTime};

/// Просьба агента закрыть образ без решения человека истекает через столько.
pub const CLOSE_TTL: Duration = Duration::from_secs(10 * 60);

/// Ход анализа вкладки GUI.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TabAnalysis {
    /// Автоанализ идёт (очередь не пуста или задания в полёте).
    pub running: bool,
    /// Автоанализ на паузе.
    pub paused: bool,
    /// Функций прогона: сделано / всего (`0 / 0` — прогона не было).
    pub done: usize,
    pub total: usize,
    /// Прогрев сигнатур (MEM-1a): сделано / всего, пока идёт или после.
    pub warm: Option<(usize, usize)>,
    /// Список функций восстановлен из индекса проекта (`true`) или найден
    /// заново (`false`); `None` — ещё неизвестно.
    pub index_restored: Option<bool>,
}

/// Решение по просьбе закрыть образ.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloseState {
    /// Ждёт человека.
    Pending,
    /// Человек закрыл вкладку.
    Approved,
    /// Человек отказал.
    Declined,
    /// Человек не ответил за [`CLOSE_TTL`].
    Expired,
}

impl CloseState {
    /// Слово ответа `close_status`.
    #[must_use]
    pub fn key(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Approved => "approved",
            Self::Declined => "declined",
            Self::Expired => "expired",
        }
    }
}

/// Просьба агента закрыть образ (вкладку GUI).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloseRequest {
    /// Билет: растёт в пределах запуска GUI.
    pub ticket: u64,
    /// Кто просит (`agent:<имя>`).
    pub origin: String,
    pub gui_id: u64,
    /// Канонический путь файла вкладки.
    pub path: PathBuf,
    pub state: CloseState,
    /// Когда попросили.
    pub asked: SystemTime,
}

/// Имя или комментарий образа с происхождением.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownItem {
    /// Адрес (VA).
    pub addr: u64,
    pub text: String,
    /// `human` или `agent:<имя>`.
    pub origin: String,
    /// Когда поставлено (мс UNIX), если известно.
    pub at_ms: Option<u64>,
}

/// Знания образа в проекте: имена (overlay) и комментарии, по адресу.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Knowledge {
    pub names: Vec<KnownItem>,
    pub comments: Vec<KnownItem>,
}
