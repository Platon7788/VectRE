//! Аргументы и ответы инструментов GUI-хоста (MG-5): вид GUI, не образ.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Чего ждать `gui_context` с `since`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum WatchArg {
    /// Пользователь перешёл: сменилась вкладка, функция, курсор или его
    /// выделение (`since` — `view_version` прошлого ответа).
    View,
    /// Любая перемена контекста: ещё список вкладок, ход анализа, имена
    /// (`since` — `version` прошлого ответа).
    Any,
}

/// `gui_context(since?, timeout_ms?, watch?)`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct GuiContextArgs {
    /// Без него — ответ сразу. С ним — ждать, пока контекст не уйдёт от
    /// этого номера: `view_version` (или `version` при `watch: "any"`) из
    /// прошлого ответа.
    #[serde(default)]
    pub since: Option<u64>,
    /// Сколько ждать с `since`, мс: по умолчанию 10 000, не больше 30 000.
    /// Истекло — тот же контекст с `changed: false`.
    #[serde(default)]
    #[schemars(range(min = 0, max = 30_000))]
    pub timeout_ms: Option<u64>,
    /// `view` (по умолчанию) — ждать перехода пользователя; `any` — любой
    /// перемены.
    #[serde(default)]
    pub watch: Option<WatchArg>,
    /// MCP-1: изменения после этого номера (`next_seq` прошлого ответа или
    /// `changes`) — в поле `changes` ответа; с `since` ответ приходит и на
    /// новое изменение (переименование, комментарий, вкладка…).
    #[serde(default)]
    pub changes_since: Option<u64>,
}

/// Функция в ответах `gui_*`.
#[derive(Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct GuiFunctionOut {
    pub addr: u64,
    pub name: String,
    /// LST-1: полный демангл искажённого `name`; иначе поля нет.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub demangled: Option<String>,
    /// LST-1: имя, как его сейчас показывает GUI (настройка «Имена C++»:
    /// коротко как у IDA, полностью или искажённое).
    pub display: String,
}

/// Где пользователь (`gui_context`).
#[derive(Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct GuiCurrentOut {
    /// Идентификатор образа текущей вкладки для остальных инструментов;
    /// `null`, пока вкладка открывается.
    pub image: Option<String>,
    pub path: String,
    /// Функция, выбранная пользователем; `null` — не выбрана.
    pub function: Option<GuiFunctionOut>,
    /// Адрес курсора листинга; `null` — курсора нет.
    pub cursor: Option<u64>,
    /// Выделение пользователя: адреса листинга, подсвеченные его кликом
    /// (строка листинга, строка C, блок графа).
    pub selection: Vec<u64>,
    /// Адресов в подсветке агента (`gui_highlight`) на этой вкладке.
    pub highlights: usize,
}

/// Вкладка GUI (`gui_context`).
#[derive(Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct GuiTabOut {
    /// Идентификатор образа для остальных инструментов; `null`, пока
    /// вкладка открывается (или ждёт решения пользователя об анализе).
    pub image: Option<String>,
    pub path: String,
    /// `opening`, `discovering` (поиск функций идёт), `ready`.
    pub state: String,
    /// Функций найдено: при `discovering` — пока, при `ready` — всего;
    /// `null` при `opening`.
    pub functions: Option<usize>,
    /// Функций разобрано автоанализом.
    pub analyzed: usize,
    /// Адресов в подсветке агента.
    pub highlights: usize,
    /// Это текущая вкладка пользователя.
    pub current: bool,
    /// MP-3: проект вкладки (путь `.vectre`); `null` — вкладка без проекта.
    pub project: Option<String>,
}

/// Ответ `gui_context`.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct GuiContextOut {
    /// MCP-1: агенты, за которыми пользователь сейчас «следует» (их
    /// `gui_goto` двигает его вид).
    pub following: Vec<String>,
    /// MCP-1: изменения после `changes_since` (без него — `null`).
    pub changes: Option<super::changes::ChangesOut>,
    /// Номер публикации: растёт на любую перемену (`since` для `watch: "any"`).
    pub version: u64,
    /// Номер вида: растёт, только когда пользователь перешёл (`since` по
    /// умолчанию).
    pub view_version: u64,
    /// С `since`: `true` — контекст ушёл от него, `false` — истёк
    /// `timeout_ms`. Без `since` — `true`.
    pub changed: bool,
    /// Путь активного проекта `.vectre` GUI (проект текущей вкладки, иначе
    /// выбранный последним); `null` — проектов нет.
    pub project: Option<String>,
    /// MP-3: все проекты, открытые в GUI.
    pub projects: Vec<String>,
    /// Текущая вкладка; `null` — вкладок нет.
    pub current: Option<GuiCurrentOut>,
    pub tabs: Vec<GuiTabOut>,
    /// Текст ответа целиком — тот же, что блок `content`.
    pub text: String,
}

/// `gui_goto(image, addr, activate?)`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct GuiGotoArgs {
    /// Идентификатор образа (`Engine.dll` из `images` или `gui_context`; путь и `imgN` — тоже).
    pub image: String,
    /// Адрес — число, байт образа.
    pub addr: u64,
    /// Просьба показать сейчас (по умолчанию `true`). Вид двигается, только
    /// если пользователь следует за тобой; иначе — предложение.
    #[serde(default)]
    pub activate: Option<bool>,
}

/// Ответ `gui_goto`.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct GuiGotoOut {
    pub image: String,
    /// Путь образа.
    pub path: String,
    pub addr: u64,
    /// MCP-1: `suggested` — предложение (метка, бейдж, тост), вид
    /// пользователя на месте; `moved` — вид перешёл (он следует за тобой).
    pub delivered: String,
    /// Пользователь следует за тобой.
    pub following: bool,
    /// Вкладка — текущая после вызова (только при `moved`).
    pub activated: bool,
    /// Функция, которую GUI выбрал для адреса; `null` — адрес вне кода или
    /// функций ещё нет.
    pub function: Option<GuiFunctionOut>,
    /// Текст ответа целиком — тот же, что блок `content`.
    pub text: String,
}

/// Режим `gui_highlight`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum HighlightModeArg {
    /// Подсветка вкладки — ровно `addrs` (по умолчанию).
    Replace,
    /// Добавить `addrs` к подсветке вкладки.
    Add,
    /// Снять подсветку: `addrs` — только их, пусто — всю.
    Clear,
}

/// `gui_highlight(image, addrs, mode?)`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct GuiHighlightArgs {
    /// Идентификатор образа (`Engine.dll`; путь и `imgN` — тоже).
    pub image: String,
    /// Адреса — числа, байты образа; не больше 4096 за вызов и на вкладке.
    #[serde(default)]
    pub addrs: Vec<u64>,
    /// `replace` (по умолчанию), `add` или `clear`.
    #[serde(default)]
    pub mode: Option<HighlightModeArg>,
}

/// Ответ `gui_highlight`.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct GuiHighlightOut {
    pub image: String,
    /// Путь образа.
    pub path: String,
    /// Адресов в подсветке агента на вкладке после вызова.
    pub count: usize,
    /// Текст ответа целиком — тот же, что блок `content`.
    pub text: String,
}

/// Ответ `gui_focus`.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct GuiFocusOut {
    pub image: String,
    /// Путь образа.
    pub path: String,
    /// Текущая вкладка сменилась (только если пользователь следует за
    /// тобой; иначе — бейдж вкладки и мигание окна).
    pub switched: bool,
    /// Текст ответа целиком — тот же, что блок `content`.
    pub text: String,
}

/// Уровень `gui_message`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum MessageLevelArg {
    /// Обычное сообщение (по умолчанию).
    Info,
    /// Предупреждение (жёлтый тост).
    Warn,
}

/// `gui_message(text, level?)`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct GuiMessageArgs {
    /// Простой текст, до 1024 байт UTF-8; переводы строк можно, другие
    /// управляющие символы и знаки направления текста — нет. Разметка не
    /// разбирается, ссылки не активны.
    pub text: String,
    /// `info` (по умолчанию) или `warn`.
    #[serde(default)]
    pub level: Option<MessageLevelArg>,
}

/// Ответ `gui_message`.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct GuiMessageOut {
    /// Сообщение показано пользователю.
    pub shown: bool,
    /// Текст ответа целиком — тот же, что блок `content`.
    pub text: String,
}
