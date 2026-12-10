//! Единый конверт состояния (MCP-2, дизайн 2026-10-05 §5.2): у каждого
//! ответа — `status` с состоянием и стабильным кодом.
//!
//! Где он лежит:
//! - **успешный ответ** (`structuredContent`) — поле `status` рядом с
//!   прежними полями (они не менялись); его схема — в `outputSchema` каждого
//!   инструмента ([`inject_schema`]);
//! - **ответ-отказ** (`isError: true`) — `_meta["vectre/status"]`
//!   ([`STATUS_META`]): структуры у отказа нет (клиенты сверяют её со
//!   схемой успеха), текст — прежний, слово в слово `vectre`;
//! - **ошибка протокола** (JSON-RPC `error`) — `error.data.status`.
//!
//! Состояния ([`State`]): `ok`, `partial` (данные неполны, причина — код),
//! `pending` (решение ещё не принято: `ticket`), `budget_exhausted`
//! (бюджет стадии кончился; `partial: true` — данные в ответе есть),
//! `not_applicable` (вопрос не к этому образу: `regions` у PE), `refused`,
//! `gone` (образа или вкладки больше нет), `cancelled`, и у ошибок
//! протокола — `invalid` (аргумент) и `failed` (сбой сервера). `isError:
//! true` — только `refused` и `gone`.
//!
//! Коды ([`code`]) — стабильные строки; отказ, у которого своего кода нет,
//! — `analysis_refused` (текст — тот, что печатает `vectre`). Отказы,
//! чей текст начинается с `<код>: …` (`human_owned: …`, `memory_ceiling: …`),
//! получают этот код; прочие известные тексты — по [`classify`].

use rmcp::ErrorData as McpError;
use rmcp::model::{CallToolResult, JsonObject};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// Ключ `_meta` ответа-отказа с его состоянием.
pub const STATUS_META: &str = "vectre/status";

/// Состояние ответа.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Ok,
    Partial,
    Pending,
    BudgetExhausted,
    NotApplicable,
    Refused,
    Gone,
    Cancelled,
    /// Только у ошибки протокола: неверный аргумент.
    Invalid,
    /// Только у ошибки протокола: сбой сервера.
    Failed,
}

impl State {
    /// Имя состояния, как в JSON.
    #[must_use]
    pub fn key(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Partial => "partial",
            Self::Pending => "pending",
            Self::BudgetExhausted => "budget_exhausted",
            Self::NotApplicable => "not_applicable",
            Self::Refused => "refused",
            Self::Gone => "gone",
            Self::Cancelled => "cancelled",
            Self::Invalid => "invalid",
            Self::Failed => "failed",
        }
    }

    /// Все состояния — в схеме и в `docs/mcp.md`.
    pub const ALL: [State; 10] = [
        Self::Ok,
        Self::Partial,
        Self::Pending,
        Self::BudgetExhausted,
        Self::NotApplicable,
        Self::Refused,
        Self::Gone,
        Self::Cancelled,
        Self::Invalid,
        Self::Failed,
    ];
}

/// Стабильные коды состояний.
pub mod code {
    /// Имя или комментарий поставил человек: агент не перезаписывает.
    pub const HUMAN_OWNED: &str = "human_owned";
    /// `expect` агента не совпал с текущим значением.
    pub const CONFLICT: &str = "conflict";
    /// Записи агентов на паузе в GUI.
    pub const WRITES_PAUSED: &str = "writes_paused";
    /// Вопрос только к дампу, а образ — PE.
    pub const NOT_A_DUMP: &str = "not_a_dump";
    /// Вопрос к файлу PE, а за образом его нет (дамп, регион, снимок).
    pub const NOT_A_FILE: &str = "not_a_file";
    /// По пути образа лежит не тот файл, что открыт.
    pub const FILE_CHANGED: &str = "file_changed";
    /// Образ не в открытом проекте, или проекта нет.
    pub const NOT_IN_PROJECT: &str = "not_in_project";
    /// Сторож памяти процесса остановил чтение.
    pub const MEMORY_CEILING: &str = "memory_ceiling";
    /// Давление памяти: тяжёлая работа не начата.
    pub const MEMORY_PRESSURE: &str = "memory_pressure";
    /// Предел вызовов в полёте.
    pub const TOO_MANY_IN_FLIGHT: &str = "too_many_in_flight";
    /// Функция в области кода, исключённой из межпроцедурного анализа.
    pub const EXCLUDED_REGION: &str = "excluded_region";
    /// Человек отказал (`close_request`).
    pub const DECLINED_BY_HUMAN: &str = "declined_by_human";
    /// Просьба истекла без решения человека.
    pub const EXPIRED: &str = "expired";
    /// Ждёт решения человека.
    pub const AWAITING_HUMAN: &str = "awaiting_human";
    /// Предел частоты (`gui_message`).
    pub const RATE_LIMITED: &str = "rate_limited";
    /// Подсветок на вкладке было бы больше предела.
    pub const TOO_MANY_HIGHLIGHTS: &str = "too_many_highlights";
    /// Адрес — не найденная функция образа.
    pub const NOT_A_FUNCTION: &str = "not_a_function";
    /// Адреса нет в образе.
    pub const NOT_IN_IMAGE: &str = "not_in_image";
    /// Адрес не в исполняемом коде.
    pub const NOT_CODE: &str = "not_code";
    /// Бюджет стадии исчерпан.
    pub const BUDGET_EXHAUSTED: &str = "budget_exhausted";
    /// Стадия не дошла до конца (`done: false`) без бюджета и области.
    pub const INCOMPLETE: &str = "incomplete";
    /// The whole answer, with floating-point numbers whose last digits may
    /// differ from the machine's.
    pub const APPROXIMATE: &str = "approximate";
    /// Отказ анализа без своего кода: текст — то, что печатает `vectre`.
    pub const ANALYSIS_REFUSED: &str = "analysis_refused";
    /// Идентификатора образа нет.
    pub const NO_SUCH_IMAGE: &str = "no_such_image";
    /// Вкладку образа закрыли в GUI.
    pub const CLOSED_IN_GUI: &str = "closed_in_gui";
    /// Вкладку унесла смена проекта в GUI.
    pub const PROJECT_CHANGED: &str = "project_changed";
    /// GUI закрывается или не отвечает.
    pub const GUI_GONE: &str = "gui_gone";
    /// Только у GUI-хоста.
    pub const GUI_ONLY: &str = "gui_only";
    /// Неверный аргумент (ошибка протокола).
    pub const INVALID_PARAMS: &str = "invalid_params";
    /// Сбой сервера (ошибка протокола).
    pub const INTERNAL: &str = "internal";
    /// Запрос отменён.
    pub const CANCELLED: &str = "cancelled";

    /// Все коды — для схемы, `docs/mcp.md` и теста документации.
    pub const ALL: &[&str] = &[
        HUMAN_OWNED,
        CONFLICT,
        WRITES_PAUSED,
        NOT_A_DUMP,
        NOT_A_FILE,
        FILE_CHANGED,
        NOT_IN_PROJECT,
        MEMORY_CEILING,
        MEMORY_PRESSURE,
        TOO_MANY_IN_FLIGHT,
        EXCLUDED_REGION,
        DECLINED_BY_HUMAN,
        EXPIRED,
        AWAITING_HUMAN,
        RATE_LIMITED,
        TOO_MANY_HIGHLIGHTS,
        NOT_A_FUNCTION,
        NOT_IN_IMAGE,
        NOT_CODE,
        BUDGET_EXHAUSTED,
        INCOMPLETE,
        APPROXIMATE,
        ANALYSIS_REFUSED,
        NO_SUCH_IMAGE,
        CLOSED_IN_GUI,
        PROJECT_CHANGED,
        GUI_GONE,
        GUI_ONLY,
        INVALID_PARAMS,
        INTERNAL,
        CANCELLED,
    ];
}

/// Конверт состояния.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Status {
    pub state: State,
    /// Стабильный код ([`code`]); у `ok` его нет.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    /// Пояснение словами (у отказа — его текст).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    /// `pending`: билет, по которому спросить решение.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket: Option<String>,
    /// `budget_exhausted`: какая стадия (инструмент) упёрлась в бюджет.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub budget: Option<String>,
    /// `budget_exhausted` / `partial`: данные в ответе есть, но неполны.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub partial: Option<bool>,
}

impl Status {
    /// `ok`.
    #[must_use]
    pub fn ok() -> Self {
        Self::with(State::Ok, None, None)
    }

    /// Состояние с кодом и текстом.
    #[must_use]
    pub fn with(state: State, code: Option<&str>, text: Option<String>) -> Self {
        Self {
            state,
            code: code.map(str::to_owned),
            text,
            ticket: None,
            budget: None,
            partial: None,
        }
    }

    /// `pending` с билетом.
    #[must_use]
    pub fn pending(code: &str, ticket: impl Into<String>, text: impl Into<String>) -> Self {
        Self {
            ticket: Some(ticket.into()),
            ..Self::with(State::Pending, Some(code), Some(text.into()))
        }
    }

    /// `not_applicable` с кодом.
    #[must_use]
    pub fn not_applicable(code: &str, text: impl Into<String>) -> Self {
        Self::with(State::NotApplicable, Some(code), Some(text.into()))
    }

    /// JSON.
    #[must_use]
    pub fn to_value(&self) -> Value {
        serde_json::to_value(self).unwrap_or(Value::Null)
    }
}

/// Код и состояние отказа по его тексту.
#[must_use]
pub fn classify(text: &str) -> (State, &'static str) {
    if let Some((head, _)) = text.split_once(':')
        && let Some(c) = code::ALL.iter().find(|c| **c == head.trim())
    {
        return (State::Refused, c);
    }
    let patterns: &[(&str, State, &'static str)] = &[
        ("(closed in the GUI)", State::Gone, code::CLOSED_IN_GUI),
        ("(the project changed in the GUI)", State::Gone, code::PROJECT_CHANGED),
        ("no such image:", State::Gone, code::NO_SUCH_IMAGE),
        ("VectRE GUI is closing", State::Gone, code::GUI_GONE),
        ("the GUI is not responding", State::Gone, code::GUI_GONE),
        ("agent writes are paused", State::Refused, code::WRITES_PAUSED),
        ("rate limited", State::Refused, code::RATE_LIMITED),
        ("highlighted addresses, at most", State::Refused, code::TOO_MANY_HIGHLIGHTS),
        ("is not a minidump", State::Refused, code::NOT_A_DUMP),
        ("is not a function in", State::Refused, code::NOT_A_FUNCTION),
        ("is not executable code in", State::Refused, code::NOT_CODE),
        ("is not in the open project", State::Refused, code::NOT_IN_PROJECT),
        ("no project open", State::Refused, code::NOT_IN_PROJECT),
        ("exist only in the GUI host", State::Refused, code::GUI_ONLY),
        ("is not in ", State::Refused, code::NOT_IN_IMAGE),
    ];
    patterns
        .iter()
        .find(|(p, ..)| text.contains(p))
        .map_or((State::Refused, code::ANALYSIS_REFUSED), |&(_, s, c)| (s, c))
}

/// Состояние успешного ответа по его структуре: стадия, что не дошла до
/// конца (`done: false`), — `budget_exhausted` / `partial` по родам её
/// диагностик; иначе `ok`.
#[must_use]
pub fn derive(tool: &str, structured: &Value) -> Status {
    if structured.get("done").and_then(Value::as_bool) != Some(false) {
        return Status::ok();
    }
    let kinds: Vec<&str> = structured
        .get("diagnostics")
        .and_then(Value::as_array)
        .map(|ds| ds.iter().filter_map(|d| d.get("kind").and_then(Value::as_str)).collect())
        .unwrap_or_default();
    let message = |kind: &str| {
        structured.get("diagnostics").and_then(Value::as_array).and_then(|ds| {
            ds.iter()
                .find(|d| d.get("kind").and_then(Value::as_str) == Some(kind))
                .and_then(|d| d.get("message").and_then(Value::as_str))
                .map(str::to_owned)
        })
    };
    if kinds.contains(&"ExcludedRegion") {
        let mut s =
            Status::with(State::Partial, Some(code::EXCLUDED_REGION), message("ExcludedRegion"));
        s.partial = Some(true);
        return s;
    }
    if kinds.contains(&"BudgetExhausted") {
        let mut s = Status::with(
            State::BudgetExhausted,
            Some(code::BUDGET_EXHAUSTED),
            message("BudgetExhausted"),
        );
        s.budget = Some(tool.to_owned());
        s.partial = Some(true);
        return s;
    }
    if !kinds.is_empty() && kinds.iter().all(|k| *k == "Precision") {
        return Status::with(State::Ok, Some(code::APPROXIMATE), message("Precision"));
    }
    let mut s = Status::with(State::Partial, Some(code::INCOMPLETE), None);
    s.partial = Some(true);
    s
}

/// Положить конверт в ответ инструмента `tool`: успех — `status` в
/// структуре (если инструмент не положил свой), отказ — в `_meta`.
pub fn stamp(tool: &str, result: &mut CallToolResult) {
    if result.is_error == Some(true) {
        let text = result
            .content
            .iter()
            .filter_map(|c| c.as_text().map(|t| t.text.as_str()))
            .collect::<Vec<_>>()
            .join("\n");
        let (state, code) = classify(&text);
        let status = Status::with(state, Some(code), Some(text));
        result
            .meta
            .get_or_insert_with(Default::default)
            .0
            .insert(STATUS_META.to_owned(), status.to_value());
        return;
    }
    if let Some(Value::Object(map)) = result.structured_content.as_mut()
        && !map.contains_key("status")
    {
        let status = derive(tool, &Value::Object(map.clone()));
        map.insert("status".to_owned(), status.to_value());
    }
}

/// Конверт в `data.status` ошибки протокола.
pub fn stamp_error(e: &mut McpError) {
    let (state, code) = if e.code == rmcp::model::ErrorCode::INVALID_PARAMS {
        match classify(&e.message) {
            (State::Gone, c) => (State::Gone, c),
            (State::Refused, c) if c != code::ANALYSIS_REFUSED => (State::Refused, c),
            _ => (State::Invalid, code::INVALID_PARAMS),
        }
    } else {
        match classify(&e.message) {
            (State::Refused, c) if c != code::ANALYSIS_REFUSED => (State::Refused, c),
            (State::Gone, c) => (State::Gone, c),
            _ if e.message.contains("cancelled") => (State::Cancelled, code::CANCELLED),
            _ => (State::Failed, code::INTERNAL),
        }
    };
    let status = Status::with(state, Some(code), None).to_value();
    match e.data.as_mut() {
        Some(Value::Object(map)) => {
            map.entry("status").or_insert(status);
        }
        Some(_) => {}
        None => e.data = Some(json!({ "status": status })),
    }
}

/// JSON Schema поля `status` (без `$ref`: вставляется в схему ответа
/// каждого инструмента).
#[must_use]
pub fn schema() -> Value {
    let states: Vec<&str> = State::ALL.iter().map(|s| s.key()).collect();
    json!({
        "type": "object",
        "description": "Response state (MCP-2): `state` and a stable `code`; see docs/mcp.md «Конверт состояния».",
        "required": ["state"],
        "properties": {
            "state": { "type": "string", "enum": states },
            "code": { "type": "string", "enum": code::ALL },
            "text": { "type": "string" },
            "ticket": { "type": "string" },
            "budget": { "type": "string" },
            "partial": { "type": "boolean" }
        }
    })
}

/// Ответ инструмента со своим состоянием (не `ok`): как
/// [`crate::tools::both`], и `status` — данный.
///
/// # Errors
/// Структура не сериализуется — `internal_error`.
pub fn both_with<T: Serialize>(
    text: impl Into<String>,
    value: &T,
    status: &Status,
) -> Result<CallToolResult, McpError> {
    let mut result = crate::tools::both(text, value)?;
    if let Some(Value::Object(map)) = result.structured_content.as_mut() {
        map.insert("status".to_owned(), status.to_value());
    }
    Ok(result)
}

/// Вставить `status` в схему ответа: свойство и обязательное поле.
pub fn inject_schema(output: &mut JsonObject) {
    let props = output.entry("properties").or_insert_with(|| json!({}));
    if let Value::Object(p) = props {
        p.insert("status".to_owned(), schema());
    }
    let required = output.entry("required").or_insert_with(|| json!([]));
    if let Value::Array(r) = required
        && !r.iter().any(|v| v == "status")
    {
        r.push(json!("status"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refusal_texts_get_their_codes() {
        let c = |t: &str| classify(t);
        assert_eq!(c("human_owned: the name \"x\" was set"), (State::Refused, code::HUMAN_OWNED));
        assert_eq!(c("conflict: the name is …"), (State::Refused, code::CONFLICT));
        assert_eq!(c("memory_ceiling: 4.1 GiB"), (State::Refused, code::MEMORY_CEILING));
        assert_eq!(c("too_many_in_flight: 9 calls"), (State::Refused, code::TOO_MANY_IN_FLIGHT));
        assert_eq!(
            c("0x401000 is not a function in a.exe"),
            (State::Refused, code::NOT_A_FUNCTION)
        );
        assert_eq!(c("0x1 is not in a.exe"), (State::Refused, code::NOT_IN_IMAGE));
        assert_eq!(c("0x1 is not executable code in a.exe"), (State::Refused, code::NOT_CODE));
        assert_eq!(c("agent writes are paused in the GUI"), (State::Refused, code::WRITES_PAUSED));
        assert_eq!(c("a.exe is not a minidump: heaps …"), (State::Refused, code::NOT_A_DUMP));
        assert_eq!(c("no such image: x (closed in the GUI)"), (State::Gone, code::CLOSED_IN_GUI));
        assert_eq!(c("no such image: x"), (State::Gone, code::NO_SUCH_IMAGE));
        assert_eq!(c("lifter refused at 0x1: ud2"), (State::Refused, code::ANALYSIS_REFUSED));
        // Не код: «0x1: …» — не префикс-код.
        assert_eq!(c("0x10: something"), (State::Refused, code::ANALYSIS_REFUSED));
    }

    #[test]
    fn an_unfinished_stage_says_why() {
        let ok = derive("signature", &json!({ "done": true, "diagnostics": [] }));
        assert_eq!(ok, Status::ok());
        let b = derive(
            "signature",
            &json!({ "done": false, "diagnostics": [{ "kind": "BudgetExhausted", "message": "steps" }] }),
        );
        assert_eq!(
            (b.state, b.code.as_deref(), b.partial),
            (State::BudgetExhausted, Some("budget_exhausted"), Some(true))
        );
        assert_eq!(b.budget.as_deref(), Some("signature"));
        let e = derive(
            "frame",
            &json!({ "done": false, "diagnostics": [{ "kind": "ExcludedRegion", "message": "why" }, { "kind": "BudgetExhausted", "message": "x" }] }),
        );
        assert_eq!((e.state, e.code.as_deref()), (State::Partial, Some("excluded_region")));
        assert_eq!(derive("high", &json!({ "done": false })).code.as_deref(), Some("incomplete"));
    }

    #[test]
    fn every_state_and_code_is_in_the_schema() {
        let s = schema();
        assert_eq!(s["properties"]["state"]["enum"].as_array().unwrap().len(), State::ALL.len());
        let codes = s["properties"]["code"]["enum"].as_array().unwrap();
        assert_eq!(codes.len(), code::ALL.len());
        let mut sorted: Vec<&&str> = code::ALL.iter().collect();
        sorted.sort();
        sorted.dedup();
        assert_eq!(sorted.len(), code::ALL.len(), "a code is listed twice");
        for st in State::ALL {
            assert_eq!(serde_json::to_value(st).unwrap(), json!(st.key()));
        }
    }
}
