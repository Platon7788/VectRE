//! Ответы инструментов декомпиляции: сигнатура, кадр, high, структура, C, deobf, типы.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

// ── Сигнатура и кадр (стадия B1) ─────────────────────────────────────────────
//
// Обе структуры — JSON-зеркало того же текста, что печатает `vect-print`:
// клиент-человек читает `content`, клиент-программа — `structuredContent`, и
// расходиться им нельзя. Перечисления отдаются строками, а не числами: имя
// `"hypothesis"` понятно без схемы, а номер варианта — нет.

/// Диагностика стадии: почему ответ неполон.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct DiagnosticOut {
    /// `Refusal`, `FrameUnbalanced`, `BudgetExhausted`, …
    pub kind: String,
    pub addr: u64,
    pub message: String,
}

/// Один параметр сигнатуры.
#[derive(Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct ParamOut {
    pub index: usize,
    /// Имя регистра (`"rcx"`) или слот кадра (`"[rsp+40]"`).
    pub loc: String,
    /// `"int"` или `"float"`.
    pub kind: String,
    pub size: u16,
    /// `"confirmed"`, `"hypothesis"` или `"unknown"`.
    pub confidence: String,
}

/// Возврат функции; `null` — `void`.
#[derive(Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct RetOut {
    pub kind: String,
    pub size: u16,
    pub confidence: String,
}

/// Ответ `signature`.
#[derive(Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct SignatureOut {
    pub addr: u64,
    /// `"win64"`, `"cdecl"`, `"stdcall"`, `"fastcall"`, `"thiscall"`, `"unknown"`. На
    /// 64 битах соглашение одно, и `"win64"` тут — не вывод анализа.
    pub convention: String,
    pub convention_confidence: String,
    /// Уверенность ответа целиком — минимум по его частям.
    pub confidence: String,
    /// Все позиции, включая достроенные гипотезами.
    pub params: Vec<ParamOut>,
    /// Прежнее имя `min_arity` (MCP-02): наименьшая доказанная арность —
    /// старшая подтверждённая позиция + 1, а не число подтверждённых.
    /// Пример с дырами: `params` = [rcx hypothesis, rdx hypothesis, r8
    /// confirmed] → `confirmed` = `min_arity` = 3, `confirmed_params` = 1.
    pub confirmed: usize,
    /// Наименьшая доказанная арность (граница префикса): старшая
    /// подтверждённая позиция + 1; гипотезы ниже неё — дыры.
    pub min_arity: usize,
    /// Сколько позиций `params` подтверждено кодом самой функции (число
    /// `confidence: "confirmed"`).
    pub confirmed_params: usize,
    pub ret: Option<RetOut>,
    pub purge: u32,
    pub preserved: Vec<String>,
    pub noreturn: bool,
    /// `false`, если стадия чего-то не смогла: причина — в `diagnostics`.
    pub done: bool,
    pub diagnostics: Vec<DiagnosticOut>,
}

/// Слот кадра.
#[derive(Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct SlotOut {
    pub offset: i64,
    pub size: u32,
    /// `"local"`, `"saved rbx"`, `"home 0"`, `"return address"`, …
    pub kind: String,
    pub reads: u32,
    pub writes: u32,
    /// Хотя бы один доступ с неизвестным индексом (массив в кадре).
    pub indexed: bool,
}

/// Точка вызова в кадре.
#[derive(Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct CallOut {
    pub at: u64,
    /// SP в точке вызова относительно входа; `null` — неизвестен.
    pub sp: Option<i64>,
    /// Цель прямого вызова; `null` — косвенный.
    pub target: Option<u64>,
    /// Позиционный индекс и размер каждого стекового аргумента.
    pub stack_args: Vec<(usize, u16)>,
    pub cleanup: u32,
    pub purge: u32,
}

/// Выход из функции: адрес и SP там же (`null`, если он неизвестен).
#[derive(Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct ExitOut {
    pub at: u64,
    pub sp: Option<i64>,
}

/// Ответ `frame`.
#[derive(Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct FrameOut {
    pub addr: u64,
    /// SP на каждом выходе равен входному плюс адрес возврата и `purge`.
    pub balanced: bool,
    /// `ret imm` функции; `null` — ни одного `ret` с известным шагом.
    pub purge: Option<u32>,
    pub slots: Vec<SlotOut>,
    pub calls: Vec<CallOut>,
    pub returns: Vec<ExitOut>,
    /// Хвостовые выходы — `jmp` за пределы функции.
    pub tails: Vec<ExitOut>,
    pub done: bool,
    pub diagnostics: Vec<DiagnosticOut>,
}

/// Одна переменная High.
#[derive(Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct HighVarOut {
    pub name: String,
    /// `"param 0"`, `"live rax"`, `"frame -40"`, `"scratch"`.
    pub origin: String,
    /// `"uint:8"`, `"int:4"`, `"ptr:8"`, `"unk:8"`.
    pub hint: String,
}

/// Блок High: границы и операторы тем же текстом, что печатает `vect-print`.
#[derive(Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct HighBlockOut {
    pub start: u64,
    pub end: u64,
    pub stmts: Vec<String>,
}

/// Ответ `high`.
#[derive(Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct HighOut {
    pub addr: u64,
    pub vars: Vec<HighVarOut>,
    pub blocks: Vec<HighBlockOut>,
    /// `false`, если стадия чего-то не смогла: причина — в `diagnostics`.
    pub done: bool,
    pub diagnostics: Vec<DiagnosticOut>,
}

/// Ответ `structure`.
#[derive(Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct StructureOut {
    pub addr: u64,
    /// Слова дерева регионов (`if v0`, `return v1`, `seq 2`, …), не C.
    pub regions: Vec<String>,
    /// `false`, если стадия чего-то не смогла: причина — в `diagnostics`.
    pub done: bool,
    pub diagnostics: Vec<DiagnosticOut>,
    /// Текст ответа целиком — дерево с отступами, как блок `content` и
    /// stdout `vectre structure` (`regions` — только верхние строки
    /// регионов, без вложенности): клиент, который читает только
    /// `structuredContent`, получает его тоже.
    pub text: String,
}

/// Ответ `decompile`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct DecompileOut {
    pub addr: u64,
    /// `false`, если стадия чего-то не смогла: причина — в `diagnostics`.
    pub done: bool,
    pub diagnostics: Vec<DiagnosticOut>,
    /// Сколько спанов покрытия в напечатанном C.
    pub span_count: usize,
    /// Текст ответа целиком (заголовок, C, диагностики) — тот же, что блок `content` и stdout
    /// `vectre decompile`: клиент, который читает только `structuredContent`,
    /// получает его тоже.
    pub text: String,
}

/// Ответ `deobf`.
#[derive(Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct DeobfOut {
    pub addr: u64,
    /// `false`, если стадия чего-то не смогла: причина — в `diagnostics`.
    pub done: bool,
    pub diagnostics: Vec<DiagnosticOut>,
    /// Виды диагностик с `recovered` в сообщении (`Flattening`,
    /// `OpaquePredicate`, `VmDispatcher`).
    pub recovered: Vec<String>,
    /// Текст ответа целиком (диагностики и краткий C) — тот же, что блок `content` и stdout
    /// `vectre deobf`: клиент, который читает только `structuredContent`,
    /// получает его тоже.
    pub text: String,
}

/// Ответ `types`.
#[derive(Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct TypesOut {
    pub addr: u64,
    /// Пользовательские и выведенные (`T_N`) структуры, тем же текстом, что печатает `vect-print`.
    pub structs: Vec<String>,
    /// `false`, если стадия чего-то не смогла: причина — в `diagnostics`.
    pub done: bool,
    pub diagnostics: Vec<DiagnosticOut>,
}
