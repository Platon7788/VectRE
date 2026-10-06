//! Чтения на снимке: их ошибки ([`ReadError`]) и имя работы для сторожа
//! памяти процесса (MEM-1b, [`root_of`]): инструмент, который читает, и
//! образ — то, что сторож назовёт в отказе `memory_ceiling` и в крошке.

/// Ошибка чтения на снимке — то, что не ошибка ядра.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ReadError {
    /// Клиент отменил запрос (`notifications/cancelled`) до того, как снимок
    /// ответил; ответа по спеку MCP не будет.
    #[error("request cancelled")]
    Cancelled,
    /// Замыкание запаниковало в блокирующем потоке. Сервер продолжает жить;
    /// текст паники — для диагностики.
    #[error("the query panicked: {0}")]
    Panicked(String),
    /// Патчи отменяли снимок `N` попыток подряд. Предел нужен, потому что
    /// `rmcp` не роняет будущее обработчика при отмене, а рабочее
    /// пространство общее для всех клиентов: без предела один читатель
    /// под непрерывным потоком чужих патчей крутился бы вечно.
    #[error("запрос отменялся патчами {0} раз подряд")]
    Starved(usize),
    /// GUI-хост: вкладку образа закрыли, пока шёл запрос. Ошибка аргумента
    /// (`invalid_params`), как чужой идентификатор.
    #[error("no such image: {0} (closed in the GUI)")]
    Closed(String),
    /// GUI-хост: GUI закрывается, очередь пула закрыта.
    #[error("VectRE GUI is closing")]
    GuiGone,
    /// MEM-1b: сторож памяти процесса остановил чтение (или не начал
    /// повтор сорвавшегося) — текст `memory_ceiling: …` с числами. Сервер
    /// жив; повторов попыток нет.
    #[error("{0}")]
    MemoryCeiling(String),
}

tokio::task_local! {
    /// Инструмент вызова, идущего на этой задаче (`call_tool`).
    static TOOL: String;
}

/// Исполнить будущее вызова инструмента `tool`: чтения внутри назовут его
/// сторожу памяти (`root_of`).
pub async fn with_tool<F: std::future::Future>(tool: String, f: F) -> F::Output {
    TOOL.scope(tool, f).await
}

/// MCP-1 (остаток 7c): инструменты, чьё чтение — одна функция или
/// страница уже посчитанного списка; в GUI-хосте — класс
/// [`super::AgentPriority::Quick`].
pub const QUICK_TOOLS: &[&str] =
    &["disasm", "xrefs", "functions", "function", "bytes", "sections", "entry", "images"];

/// Идёт ли на этой задаче вызов короткого инструмента ([`QUICK_TOOLS`]).
#[must_use]
pub fn is_quick_tool() -> bool {
    TOOL.try_with(|t| QUICK_TOOLS.contains(&t.as_str())).unwrap_or(false)
}

/// Корень чтения образа `image` для сторожа памяти: `mcp <инструмент> in
/// <образ>` (вне вызова инструмента — `mcp read`).
pub(super) fn root_of(image: &str) -> String {
    let tool = TOOL.try_with(Clone::clone).unwrap_or_else(|_| "read".to_owned());
    format!("mcp {tool} in {image}")
}
