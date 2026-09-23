//! Диагностика — то, что стадия не смогла сделать или сочла подозрительным.
//!
//! Производит `serde::Serialize` и `schemars::JsonSchema`: MCP-сервер (F)
//! отдаёт диагностику клиенту как JSON, и схема должна выводиться из типа, а
//! не поддерживаться руками.

use schemars::JsonSchema;
use serde::Serialize;

/// Род диагностики: что именно стадия встретила или не осилила.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, JsonSchema)]
pub enum DiagnosticKind {
    /// Уплощение потока управления (control-flow flattening).
    Flattening,
    /// Непрозрачный предикат — ветвление с заранее известным исходом.
    OpaquePredicate,
    /// Мусорные байты-заполнитель между инструкциями.
    JunkPadding,
    /// Перекрывающиеся инструкции (одни байты — часть двух инструкций).
    OverlappingInstructions,
    /// Поток управления через обработку исключений.
    ExceptionFlow,
    /// Косвенный переход или вызов, цель которого не разрешена.
    IndirectUnresolved,
    /// Косвенный вызов по таблице разрешён в прямые вызовы (деобфускатор):
    /// успех, а не отказ — отдельно от [`DiagnosticKind::IndirectUnresolved`].
    IndirectRecovered,
    /// Диспетчер виртуальной машины (обфускация-виртуализация).
    VmDispatcher,
    /// Самомодифицирующийся код.
    SelfModifying,
    /// Кадр стека не сходится (пролог и эпилог не в балансе).
    FrameUnbalanced,
    /// Бюджет исчерпан — стадия остановилась, не дойдя до конца.
    BudgetExhausted,
    /// У точки входа функции есть предшественники по потоку управления.
    EntryHasPredecessors,
    /// Стадия отказалась разбирать вход.
    Refusal,
    /// Разбор PDB TPI не удался; печать как без PDB.
    PdbTypes,
}

/// Одна диагностическая запись: род, адрес и человекочитаемое пояснение.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct Diagnostic {
    /// Что именно стадия встретила или не осилила.
    pub kind: DiagnosticKind,
    /// Адрес, к которому относится запись.
    pub addr: u64,
    /// Пояснение словами — для человека и для клиента MCP.
    pub message: String,
}
