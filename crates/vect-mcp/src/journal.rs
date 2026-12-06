//! Журнал вызовов (спек MG §9.1–9.2, LOG-2): одна запись на вызов
//! инструмента, чтение ресурса и завершённую задачу — при любом исходе
//! (ответ, отказ с `is_error`, ошибка протокола, сбой, отмена, уроненное
//! будущее).
//!
//! Запись делает обёртка обработчика ([`crate::VectServer`]: `call_tool`,
//! `read_resource`, задачи [`crate::tasks`]) — одна точка на все
//! инструменты; сами инструменты о журнале не знают. Куда запись идёт —
//! [`CallSink`]: отдельный сервер пишет строку `tracing` ([`TracingSink`],
//! цель [`TARGET`]), GUI-хост — в канал «MCP» своей консоли (MG-6).
//!
//! Аргументы в записи — **сводка** ([`summarize_args`]): байты патча и
//! поиска — длиной, строки — первыми [`STRING_MAX`] символами, массивы —
//! длиной, вся строка — не длиннее [`SUMMARY_MAX`] символов. Журнал не
//! копирует того, что агент прислал (мегабайт hex, текст комментария), и не
//! раздувается от него. Полные аргументы — только по просьбе приёмника
//! ([`ArgsMode::Full`]), JSON не длиннее [`FULL_MAX`] байт.

use std::fmt::Write as _;
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime};

use rmcp::ErrorData as McpError;
use rmcp::model::{CallToolResponse, CallToolResult, ErrorCode};
use serde_json::{Map, Value};

/// Цель `tracing` строк журнала отдельного сервера.
pub const TARGET: &str = "vect_mcp::journal";

/// Сводка аргументов — не длиннее стольких символов.
pub const SUMMARY_MAX: usize = 160;

/// Строка в сводке — первые столько символов.
pub const STRING_MAX: usize = 40;

/// Полные аргументы ([`ArgsMode::Full`]) — не длиннее стольких байт.
pub const FULL_MAX: usize = 2048;

/// Текст отказа или ошибки протокола в записи — не длиннее стольких байт.
pub const ERROR_MAX: usize = 2048;

/// Значение записи агента в записи журнала (прежнее и новое) — не длиннее
/// стольких символов каждое.
pub const CHANGE_MAX: usize = 200;

/// Что журналировано.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallKind {
    Tool,
    Resource,
    /// Перепись, ставшая задачей: запись — по завершении, время — от
    /// создания.
    Task,
}

impl CallKind {
    /// Слово для строки журнала.
    pub fn key(self) -> &'static str {
        match self {
            CallKind::Tool => "tool",
            CallKind::Resource => "resource",
            CallKind::Task => "task",
        }
    }
}

/// Чем кончился вызов.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Ответ.
    Ok,
    /// Ответ с `is_error`: образ не отвечает на верный аргумент.
    Refused,
    /// Ошибка протокола по вине клиента (`invalid_params`, нет ресурса).
    Invalid,
    /// Сбой сервера (`internal_error`).
    Internal,
    /// Клиент отменил запрос или задачу; будущее уронено.
    Cancelled,
}

impl Outcome {
    /// Слово для строки журнала.
    pub fn key(self) -> &'static str {
        match self {
            Outcome::Ok => "ok",
            Outcome::Refused => "refused",
            Outcome::Invalid => "invalid",
            Outcome::Internal => "internal",
            Outcome::Cancelled => "cancelled",
        }
    }
}

/// Запись журнала.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallRecord {
    /// Номер записи у этого обработчика, с 1.
    pub seq: u64,
    /// Когда вызов пришёл.
    pub at: SystemTime,
    pub kind: CallKind,
    /// Инструмент или шаблон ресурса.
    pub name: String,
    /// Сводка аргументов ([`summarize_args`]) или полные ([`ArgsMode::Full`]).
    pub args: String,
    /// Идентификатор образа из аргументов.
    pub image: Option<String>,
    /// Ожидание в очереди пула GUI (0 у отдельного сервера).
    pub queued: Duration,
    /// Стена вызова, от прихода до ответа (задача — до завершения).
    pub wall: Duration,
    pub outcome: Outcome,
    /// `content` и `structuredContent` ответа, сериализованные (у ресурса —
    /// текст).
    pub result_bytes: usize,
    /// Запись агента (проект, база, вид GUI).
    pub write: bool,
    /// Строки человека из `_meta["vectre/perf"]`.
    pub perf: Vec<String>,
    /// Текст отказа (`Refused` — текст ответа с `is_error`) или ошибки
    /// протокола (`Invalid`, `Internal`, `Cancelled`), не длиннее
    /// [`ERROR_MAX`] байт; пусто у `Ok`.
    pub error: String,
    /// Запись агента: прежнее и новое значение, если хост их знает (GUI-хост
    /// — `rename`, `set_comment`; MG-6, спек MG §12).
    pub change: Option<WriteChange>,
    /// MCP-1: кто звал — подпись агента ([`crate::caller::Caller::label`]).
    pub origin: String,
}

/// Прежнее и новое значение записи агента (имя функции, комментарий):
/// пустая строка — значения не было / оно снято. Каждое — не длиннее
/// [`CHANGE_MAX`] символов.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WriteChange {
    pub before: String,
    pub after: String,
}

impl WriteChange {
    /// Пара, урезанная до [`CHANGE_MAX`] символов каждое.
    pub fn new(before: &str, after: &str) -> Self {
        Self {
            before: clip_chars(before.to_owned(), CHANGE_MAX),
            after: clip_chars(after.to_owned(), CHANGE_MAX),
        }
    }
}

/// Какие аргументы кладутся в запись.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ArgsMode {
    /// Сводка ([`summarize_args`]).
    #[default]
    Summary,
    /// JSON до [`FULL_MAX`] байт ([`full_args`]).
    Full,
}

/// Приёмник записей.
pub trait CallSink: Send + Sync + 'static {
    fn record(&self, rec: CallRecord);

    /// Какие аргументы класть в запись (настройка GUI `journal_args`).
    fn args_mode(&self) -> ArgsMode {
        ArgsMode::Summary
    }
}

/// Приёмник отдельного сервера: строка `tracing` на запись в stderr
/// (сбой — `warn`, остальное — `info`).
#[derive(Debug, Default, Clone, Copy)]
pub struct TracingSink;

impl CallSink for TracingSink {
    fn record(&self, r: CallRecord) {
        let image = r.image.as_deref().unwrap_or("-");
        let wall_ms = r.wall.as_secs_f64() * 1e3;
        let queued_ms = r.queued.as_secs_f64() * 1e3;
        let (kind, outcome) = (r.kind.key(), r.outcome.key());
        let error = r.error.as_str();
        if r.outcome == Outcome::Internal {
            tracing::warn!(
                target: TARGET, seq = r.seq, kind, image, outcome, wall_ms, queued_ms,
                bytes = r.result_bytes, write = r.write, who = r.origin.as_str(), error, "{} {}", r.name, r.args
            );
        } else {
            tracing::info!(
                target: TARGET, seq = r.seq, kind, image, outcome, wall_ms, queued_ms,
                bytes = r.result_bytes, write = r.write, who = r.origin.as_str(), error, "{} {}", r.name, r.args
            );
        }
    }
}

/// Инструменты, которые пишут: проект, база, вид GUI.
pub fn is_write(tool: &str) -> bool {
    matches!(
        tool,
        "rename"
            | "set_comment"
            | "make_function"
            | "patch"
            | "gui_goto"
            | "gui_highlight"
            | "gui_focus"
            | "gui_message"
            | "close_request"
            | "emulate_request"
            | "analysis_control"
    )
}

/// Адрес ли это (печатается hex): `addr`, `…_addr`.
fn is_address(key: &str) -> bool {
    key == "addr" || key.ends_with("_addr")
}

/// Байты hex ли это (печатается длиной): `hex` патча, `query` поиска
/// в режиме `hex`.
fn is_hex_bytes(key: &str, args: &Map<String, Value>) -> bool {
    key == "hex" || (key == "query" && args.get("mode").and_then(Value::as_str) == Some("hex"))
}

/// Первые `max` символов `s` в кавычках (управляющие, кавычка и обратная
/// косая — экранированы), с `…`, если строка длиннее.
fn quoted(s: &str, max: usize) -> String {
    let mut out = String::from("\"");
    for (i, c) in s.chars().enumerate() {
        if i == max {
            out.push('…');
            break;
        }
        if c.is_control() || c == '"' || c == '\\' {
            out.extend(c.escape_debug());
        } else {
            out.push(c);
        }
    }
    out.push('"');
    out
}

fn value_summary(key: &str, v: &Value, args: &Map<String, Value>) -> String {
    match v {
        Value::String(s) if is_hex_bytes(key, args) => {
            let digits = s.chars().filter(|c| !c.is_whitespace()).count();
            format!("<{} bytes>", digits.div_ceil(2))
        }
        Value::String(s) => quoted(s, STRING_MAX),
        Value::Number(n) if is_address(key) => match n.as_u64() {
            Some(a) => format!("{a:#x}"),
            None => n.to_string(),
        },
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Null => "null".to_owned(),
        Value::Array(a) => format!("[{}]", a.len()),
        Value::Object(o) => format!("{{{}}}", o.len()),
    }
}

/// Сводка аргументов (спек MG §9.2): `image` первым, дальше поля в порядке
/// `order` (свойства схемы инструмента), потом остальные; `ключ=значение`
/// через пробел. Адреса — hex, числа — как есть, строки — первые
/// [`STRING_MAX`] символов в кавычках с `…`, hex патча и поиска — длина в
/// байтах, массивы — длина. Вся строка — не длиннее [`SUMMARY_MAX`]
/// символов (`…` в конце).
pub fn summarize_args(args: Option<&Map<String, Value>>, order: &[&str]) -> String {
    let Some(args) = args else { return String::new() };
    let mut keys: Vec<&str> = Vec::with_capacity(args.len());
    let candidates = std::iter::once("image")
        .chain(order.iter().copied())
        .chain(args.keys().map(String::as_str));
    for k in candidates {
        if let Some((key, _)) = args.get_key_value(k)
            && !keys.contains(&key.as_str())
        {
            keys.push(key.as_str());
        }
    }
    let mut out = String::new();
    for k in keys {
        if !out.is_empty() {
            out.push(' ');
        }
        let _ = write!(out, "{k}={}", value_summary(k, &args[k], args));
        if out.chars().count() > SUMMARY_MAX {
            break;
        }
    }
    clip_chars(out, SUMMARY_MAX)
}

/// Полные аргументы (спек MG §9.2, настройка «полные»): JSON, не длиннее
/// [`FULL_MAX`] байт (`…` в конце).
pub fn full_args(args: Option<&Map<String, Value>>) -> String {
    let Some(args) = args else { return String::new() };
    clip_bytes(&serde_json::to_string(args).unwrap_or_default(), FULL_MAX)
}

/// Первые `max` байт `s` по границе символа, с `…`, если строка длиннее.
fn clip_bytes(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_owned();
    }
    let mut cut = max - '…'.len_utf8();
    while !s.is_char_boundary(cut) {
        cut -= 1;
    }
    format!("{}…", &s[..cut])
}

fn clip_chars(s: String, max: usize) -> String {
    if s.chars().count() <= max {
        return s;
    }
    let mut out: String = s.chars().take(max - 1).collect();
    out.push('…');
    out
}

/// Строки человека из `_meta["vectre/perf"]` ответа.
fn perf_lines(r: &CallToolResult) -> Vec<String> {
    r.meta
        .as_ref()
        .and_then(|m| m.0.get(crate::tools::PERF_META))
        .and_then(Value::as_array)
        .map(|items| items.iter().filter_map(|i| i["human"].as_str().map(str::to_owned)).collect())
        .unwrap_or_default()
}

/// Текст ответа с `is_error` — его текстовые блоки, не длиннее
/// [`ERROR_MAX`] байт.
fn refusal_text(r: &CallToolResult) -> String {
    let blocks: Vec<&str> =
        r.content.iter().filter_map(|c| c.as_text().map(|t| t.text.as_str())).collect();
    clip_bytes(blocks.join("\n").trim_end(), ERROR_MAX)
}

/// Сериализованный размер ответа: `content` и `structuredContent`.
///
/// MEM-2 (дизайн §3.2 м1): счётом байт, без буфера — раньше каждый ответ
/// сериализовался в `Vec` целиком ради длины (вторая копия ответа рядом с
/// той, что пишет транспорт).
fn result_bytes(r: &CallToolResult) -> usize {
    /// Писатель, который только считает.
    struct Count(usize);
    impl std::io::Write for Count {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0 += b.len();
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut n = Count(0);
    let _ = serde_json::to_writer(&mut n, &r.content);
    if let Some(s) = &r.structured_content {
        let _ = serde_json::to_writer(&mut n, s);
    }
    n.0
}

/// Исход ошибки протокола: отменённый запрос — `Cancelled`, вина клиента —
/// `Invalid`, остальное — `Internal`.
fn error_outcome(e: &McpError, cancelled: bool) -> Outcome {
    if cancelled {
        return Outcome::Cancelled;
    }
    match e.code {
        ErrorCode::INVALID_PARAMS
        | ErrorCode::INVALID_REQUEST
        | ErrorCode::METHOD_NOT_FOUND
        | ErrorCode::RESOURCE_NOT_FOUND => Outcome::Invalid,
        _ => Outcome::Internal,
    }
}

/// Журнал обработчика: приёмник и счёт записей.
pub(crate) struct Journal {
    sink: Arc<dyn CallSink>,
    seq: AtomicU64,
}

impl Journal {
    pub(crate) fn new(sink: Arc<dyn CallSink>) -> Arc<Self> {
        Arc::new(Self { sink, seq: AtomicU64::new(0) })
    }

    /// Начать запись вызова: пока её не закончили, уроненная — `Cancelled`.
    pub(crate) fn begin(
        self: &Arc<Self>,
        kind: CallKind,
        name: &str,
        args: Option<&Map<String, Value>>,
        order: &[&str],
    ) -> Pending {
        let text = match self.sink.args_mode() {
            ArgsMode::Summary => summarize_args(args, order),
            ArgsMode::Full => full_args(args),
        };
        let image = args.and_then(|a| a.get("image")).and_then(Value::as_str).map(str::to_owned);
        Pending {
            journal: Some(Arc::clone(self)),
            at: SystemTime::now(),
            started: Instant::now(),
            kind,
            name: name.to_owned(),
            args: text,
            image,
            queued: Duration::ZERO,
            change: None,
            origin: crate::caller::current().label,
        }
    }
}

/// Начатая запись (см. [`Journal::begin`]). Уроненная, не законченная —
/// запись с исходом `Cancelled` (будущее вызова уронено).
pub(crate) struct Pending {
    journal: Option<Arc<Journal>>,
    at: SystemTime,
    started: Instant,
    kind: CallKind,
    name: String,
    args: String,
    image: Option<String>,
    queued: Duration,
    change: Option<WriteChange>,
    origin: String,
}

/// Отказ или ошибка — для записи: исход, текст.
fn error_parts(e: &McpError, cancelled: bool) -> (Outcome, String) {
    (error_outcome(e, cancelled), clip_bytes(&e.message, ERROR_MAX))
}

/// Ответ инструмента — для записи: исход, текст отказа.
fn result_parts(r: &CallToolResult) -> (Outcome, String) {
    if r.is_error == Some(true) {
        (Outcome::Refused, refusal_text(r))
    } else {
        (Outcome::Ok, String::new())
    }
}

impl Pending {
    pub(crate) fn add_queued(&mut self, d: Duration) {
        self.queued += d;
    }

    /// Кто звал (MCP-1).
    pub(crate) fn set_origin(&mut self, who: &str) {
        who.clone_into(&mut self.origin);
    }

    /// То, что вызов собрал в своей области ([`measure_call`]): ожидание в
    /// очереди пула и прежнее / новое значение записи.
    pub(crate) fn add_measured(&mut self, m: Measured) {
        self.queued += m.queued;
        if m.change.is_some() {
            self.change = m.change;
        }
    }

    /// Вызов стал задачей: запись сделает задача по завершении.
    pub(crate) fn forget(mut self) {
        self.journal = None;
    }

    fn record(&mut self, outcome: Outcome, result_bytes: usize, perf: Vec<String>, error: String) {
        let Some(journal) = self.journal.take() else { return };
        let seq = journal.seq.fetch_add(1, Ordering::Relaxed) + 1;
        let write = self.kind != CallKind::Resource && is_write(&self.name);
        let error = if crate::emulation::is_tool(&self.name) { String::new() } else { error };
        journal.sink.record(CallRecord {
            seq,
            at: self.at,
            kind: self.kind,
            name: std::mem::take(&mut self.name),
            args: std::mem::take(&mut self.args),
            image: self.image.take(),
            queued: self.queued,
            wall: self.started.elapsed(),
            outcome,
            result_bytes,
            write,
            perf,
            error,
            // Значение — только у записи, которая состоялась.
            change: if outcome == Outcome::Ok { self.change.take() } else { None },
            origin: std::mem::take(&mut self.origin),
        });
    }

    /// Итог инструмента или задачи.
    pub(crate) fn finish_call(mut self, out: &Result<CallToolResult, McpError>, cancelled: bool) {
        match out {
            Ok(r) => {
                let (outcome, error) = result_parts(r);
                self.record(outcome, result_bytes(r), perf_lines(r), error);
            }
            Err(e) => {
                let (outcome, error) = error_parts(e, cancelled);
                self.record(outcome, 0, Vec::new(), error);
            }
        }
    }

    /// Итог `tools/call`; задача — без записи сейчас ([`Self::forget`]).
    pub(crate) fn finish_response(
        mut self,
        out: &Result<CallToolResponse, McpError>,
        cancelled: bool,
    ) {
        match out {
            Ok(CallToolResponse::Complete(r)) => {
                let (outcome, error) = result_parts(r);
                self.record(outcome, result_bytes(r), perf_lines(r), error);
            }
            Ok(CallToolResponse::Task(_)) => self.forget(),
            Ok(_) => self.record(Outcome::Ok, 0, Vec::new(), String::new()),
            Err(e) => {
                let (outcome, error) = error_parts(e, cancelled);
                self.record(outcome, 0, Vec::new(), error);
            }
        }
    }

    /// Итог чтения ресурса: размер — текста.
    pub(crate) fn finish_resource(mut self, out: &Result<String, McpError>, cancelled: bool) {
        match out {
            Ok(text) => self.record(Outcome::Ok, text.len(), Vec::new(), String::new()),
            Err(e) => {
                let (outcome, error) = error_parts(e, cancelled);
                self.record(outcome, 0, Vec::new(), error);
            }
        }
    }

    /// Задача отменена (`tasks/cancel`).
    pub(crate) fn cancelled(mut self) {
        self.record(Outcome::Cancelled, 0, Vec::new(), CANCELLED.to_owned());
    }
}

/// Текст записи отменённого вызова без ошибки протокола (будущее уронено,
/// `tasks/cancel`).
const CANCELLED: &str = "cancelled by the client";

impl Drop for Pending {
    fn drop(&mut self) {
        self.record(Outcome::Cancelled, 0, Vec::new(), CANCELLED.to_owned());
    }
}

/// Что вызов собрал в своей области ([`measure_call`]).
#[derive(Debug, Default)]
pub(crate) struct Measured {
    /// Ожидание его заданий в очереди пула GUI.
    pub(crate) queued: Duration,
    /// Прежнее и новое значение записи агента ([`note_change`]).
    pub(crate) change: Option<WriteChange>,
}

/// Область вызова: то, что его задания и команды сообщают журналу.
#[derive(Default)]
struct CallScope {
    /// Ожидание в очереди пула GUI, наносекунды.
    queued: AtomicU64,
    change: std::sync::Mutex<Option<WriteChange>>,
}

tokio::task_local! {
    /// Область идущего вызова: задания агента ([`crate::workspace::gui`])
    /// прибавляют сюда ожидание в очереди, команды записи — прежнее и новое
    /// значение.
    static SCOPE: Arc<CallScope>;
}

/// Прибавить ожидание задания в очереди пула к вызову, в котором оно идёт
/// (вне вызова — никуда).
pub(crate) fn add_queued(d: Duration) {
    let nanos = u64::try_from(d.as_nanos()).unwrap_or(u64::MAX);
    let _ = SCOPE.try_with(|s| s.queued.fetch_add(nanos, Ordering::Relaxed));
}

/// Запись агента в идущем вызове: прежнее и новое значение (вне вызова —
/// никуда).
pub(crate) fn note_change(change: WriteChange) {
    let _ = SCOPE.try_with(|s| {
        *s.change.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(change);
    });
}

/// Исполнить `f`, собирая то, что его задания и команды сообщают журналу.
pub(crate) async fn measure_call<F: Future>(f: F) -> (F::Output, Measured) {
    let scope = Arc::new(CallScope::default());
    let out = SCOPE.scope(Arc::clone(&scope), f).await;
    let change = scope.change.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take();
    (out, Measured { queued: Duration::from_nanos(scope.queued.load(Ordering::Relaxed)), change })
}

/// Исполнить `f`, собирая ожидание его заданий в очереди пула.
pub(crate) async fn measure_queued<F: Future>(f: F) -> (F::Output, Duration) {
    let (out, m) = measure_call(f).await;
    (out, m.queued)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn args(v: Value) -> Map<String, Value> {
        v.as_object().cloned().unwrap()
    }

    #[test]
    fn the_summary_puts_the_image_first_and_hides_payloads() {
        let a = args(json!({
            "addr": 0x1_4000_1000u64,
            "image": "img2",
            "hex": "90 90 90 90",
            "limit": 5,
            "raw": true,
        }));
        assert_eq!(
            summarize_args(Some(&a), &["addr", "hex", "limit", "raw"]),
            "image=\"img2\" addr=0x140001000 hex=<4 bytes> limit=5 raw=true"
        );
        let long = "x".repeat(100);
        let a = args(json!({ "image": "img1", "text": format!("line\n{long}") }));
        assert_eq!(
            summarize_args(Some(&a), &[]),
            format!("image=\"img1\" text=\"line\\n{}…\"", "x".repeat(35))
        );
        let a = args(json!({ "image": "img1", "mode": "hex", "query": "68 65 6c" }));
        assert_eq!(summarize_args(Some(&a), &[]), "image=\"img1\" mode=\"hex\" query=<3 bytes>");
        let a = args(json!({ "image": "img1", "addrs": [1, 2, 3] }));
        assert_eq!(summarize_args(Some(&a), &[]), "image=\"img1\" addrs=[3]");
        assert_eq!(summarize_args(None, &[]), "");
    }

    #[test]
    fn a_megabyte_argument_stays_out_of_the_record() {
        let big = "9".repeat(1 << 20);
        let a = args(json!({ "image": "img1", "hex": big, "name": big, "k1": big, "k2": big,
            "k3": big, "k4": big }));
        let s = summarize_args(Some(&a), &[]);
        assert!(s.chars().count() <= SUMMARY_MAX, "{} chars", s.chars().count());
        assert!(s.ends_with('…'), "{s}");
        assert!(s.contains("hex=<524288 bytes>"), "{s}");
        let full = full_args(Some(&a));
        assert!(full.len() <= FULL_MAX, "{}", full.len());
        assert!(full.ends_with('…'));
    }
}
