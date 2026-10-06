//! Аргументы и ответ `changes` (MCP-1): события кольца изменений.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// `changes(since?, timeout_ms?, limit?)`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct ChangesArgs {
    /// Номер, с которого (не включая) — `next_seq` прошлого ответа. Без
    /// него — последние `limit` событий сразу.
    #[serde(default)]
    pub since: Option<u64>,
    /// С `since`: ждать нового события, мс (по умолчанию 0 — не ждать, не
    /// больше 30 000).
    #[serde(default)]
    #[schemars(range(min = 0, max = 30_000))]
    pub timeout_ms: Option<u64>,
    /// Событий в ответе не больше (по умолчанию 100, не больше 1000).
    #[serde(default)]
    pub limit: Option<usize>,
}

/// Событие кольца.
#[derive(Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct ChangeOut {
    pub seq: u64,
    /// `rename`, `comment`, `make_function`, `undo`, `tab_open`,
    /// `tab_close`, `analysis`.
    pub kind: String,
    /// Идентификатор образа (`Engine.dll`); `null` — событие не об образе.
    pub image: Option<String>,
    /// Путь образа.
    pub path: Option<String>,
    pub addr: Option<u64>,
    /// Было.
    pub old: Option<String>,
    /// Стало.
    pub new: Option<String>,
    /// Кто: `human` или имя агента.
    pub by: String,
    /// Когда, мс Unix.
    pub at_ms: u64,
}

/// Ответ `changes` (и поле `changes` у `gui_context`).
#[derive(Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct ChangesOut {
    pub changes: Vec<ChangeOut>,
    /// Номер для следующего вопроса (`since`).
    pub next_seq: u64,
    /// Событий, выпавших из кольца (4096), пока ты не спрашивал.
    pub missed: u64,
    /// `true` — пропущено: перечитай то, что держишь (имена, декомпиляции).
    pub resync: bool,
    /// Текст ответа целиком — тот же, что блок `content` у `changes`.
    pub text: String,
}
