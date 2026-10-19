//! MCP-2: аргументы и ответы строк (расширенный `strings`, `string_xrefs`),
//! ссылок на данные (`xrefs` с `kind`) и классов (`classes`, `class`,
//! `vtables`, `virtual_call`, дизайн 2026-10-05 §6–§7). Поля, которых
//! анализ ещё не даёт, отсутствуют, а не пусты: «нет поля» ≠ «нет данных».

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// `strings(image, …)` — фильтры и страница.
#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct StringsArgs {
    /// Идентификатор образа из `open`.
    pub image: String,
    /// Минимальная длина строки в символах (по умолчанию 5; у скана меньше 4
    /// не бывает, по ссылке — от 1).
    #[serde(default)]
    pub min_len: Option<usize>,
    /// Виды: `ascii`, `utf8`, `utf16`, `utf16be`, `utf32`; по умолчанию все.
    #[serde(default)]
    pub kinds: Option<Vec<String>>,
    /// Кодировки: `ascii`, `utf-8`, `utf-16le`, `utf-16be`, `utf-32le`; по
    /// умолчанию все.
    #[serde(default)]
    pub encodings: Option<Vec<String>>,
    /// STR-2: чем найдены — `scan` (скан вне кода: сразу, без поиска функций)
    /// и `reference` (по ссылке кода или слота: короткие, в коде, иероглифы
    /// без каны; нужен поиск функций образа); по умолчанию оба.
    #[serde(default)]
    pub sources: Option<Vec<String>>,
    /// Регулярное выражение по тексту (синтаксис крейта `regex`).
    #[serde(default)]
    pub regex: Option<String>,
    /// Подстрока текста (без учёта регистра).
    #[serde(default)]
    pub contains: Option<String>,
    /// Имя секции (у дампа — модуль региона); без учёта регистра.
    #[serde(default)]
    pub section: Option<String>,
    /// Только строки с ссылками кода (`true`) или без них (`false`);
    /// считает ссылки всех функций образа.
    #[serde(default)]
    pub has_xrefs: Option<bool>,
    /// Посчитать `xrefs` у каждой строки страницы (ссылки всех функций образа).
    #[serde(default)]
    pub with_xrefs: Option<bool>,
    /// Наименьшая уверенность кодировки: `detected` (скан, сегодня — все),
    /// `inferred`; уровни уточнит STR-1/2.
    #[serde(default)]
    pub confidence_min: Option<String>,
    /// Курсор из предыдущего ответа того же инструмента, образа и аргументов.
    #[serde(default)]
    pub cursor: Option<String>,
    /// Сколько строк вернуть за раз: по умолчанию 500, от 1 до 10 000.
    #[serde(default)]
    #[schemars(range(min = 1, max = 10_000))]
    pub limit: Option<usize>,
}

/// Строка образа.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct StringOut {
    pub addr: u64,
    /// Вид: `ascii`, `utf8`, `utf16` (LE), `utf16be`, `utf32`.
    pub kind: String,
    pub text: String,
    /// Секция (у дампа — модуль региона); пусто — вне секций.
    pub section: String,
    /// Кодировка явно: `ascii`, `utf-8`, `utf-16le`, `utf-16be`, `utf-32le`.
    pub encoding: String,
    /// STR-2: `scan` или `reference` (см. `sources`).
    pub found_by: String,
    /// Кодовая страница ANSI (STR-2); у этих кодировок поля нет.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub codepage: Option<u32>,
    /// Уверенность кодировки: `detected` (скан по байтам).
    pub encoding_confidence: String,
    pub len_bytes: usize,
    pub len_chars: usize,
    /// За строкой — терминатор (`\0` / `\0\0`).
    pub terminated: bool,
    /// Ссылок кода на начало строки (`with_xrefs` / `has_xrefs`); иначе поля нет.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xrefs: Option<usize>,
    /// Другие прочтения тех же байт (STR-1/2); сегодня поля нет.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub alt: Vec<String>,
}

/// Ответ `strings`.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct StringsOut {
    pub items: Vec<StringOut>,
    /// Сколько строк всего (после фильтров).
    pub total: usize,
    pub next_cursor: Option<String>,
}

/// Одна ссылка на данные.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct DataXrefOut {
    /// Откуда: инструкция (`offset`, `access`) или слот/поле данных
    /// (`pointer`, `rva`).
    pub from: u64,
    /// Куда.
    pub to: u64,
    /// `offset` (адрес как значение), `access` (обращение к памяти),
    /// `pointer` (слот данных держит адрес), `rva` (поле-RVA).
    pub kind: String,
    /// Ширина доступа в байтах (`0` — неизвестна или `offset`).
    pub size: u8,
    /// Ближайшее начало найденной функции не выше `from` (у `offset` /
    /// `access`); у данных — нет поля.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub function: Option<u64>,
}

/// `string_xrefs(image, addr)`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct StringXrefsArgs {
    pub image: String,
    /// Адрес строки (или любых данных).
    pub addr: u64,
}

/// Ответ `string_xrefs`.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct StringXrefsOut {
    pub addr: u64,
    /// Строка по адресу, если скан её знает.
    pub string: Option<String>,
    pub refs: Vec<DataXrefOut>,
}

/// `xrefs(image, addr, kind?)`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct XrefsArgs {
    pub image: String,
    pub addr: u64,
    /// `code` (по умолчанию: вызывающие и вызываемые функции `addr`),
    /// `data` (ссылки на данные: кто ссылается на `addr`; у функции — и
    /// на что ссылается она) или `all`.
    #[serde(default)]
    pub kind: Option<String>,
}

/// `classes(image, …)`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct ClassesArgs {
    pub image: String,
    /// Модуль дампа (имя файла или база); у PE не нужен.
    #[serde(default)]
    pub module: Option<String>,
    /// Подстрока имени (без учёта регистра).
    #[serde(default)]
    pub filter: Option<String>,
    /// `rtti`, `rttiless` (P2) или `any` (по умолчанию).
    #[serde(default)]
    pub source: Option<String>,
    /// Наименьший ярус: `proven`, `inferred`, `candidate`.
    #[serde(default)]
    pub tier_min: Option<String>,
    #[serde(default)]
    pub cursor: Option<String>,
    #[serde(default)]
    #[schemars(range(min = 1, max = 10_000))]
    pub limit: Option<usize>,
}

/// Класс модуля.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct ClassOut {
    /// Ключ класса — hex `PersistableClassKey::key_bytes()` (rdex): равен у
    /// RTTI-имени и искажённого члена того же класса; `null` — ключа нет
    /// (Itanium, отказ демангла — причина в `key_refusal`).
    pub class_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_refusal: Option<String>,
    /// Имя (демангл rdex).
    pub name: String,
    /// Декорированное имя RTTI (`.?AVFoo@@`), если класс из RTTI.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_name: Option<String>,
    /// `proven` (RTTI, `??_7`), `inferred` (только записи в объект).
    pub tier: String,
    /// `rtti`, `rttiless` или `rtti+rttiless`.
    pub source: String,
    /// `msvc`, `itanium`, `rust` (у RTTI).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub abi: Option<String>,
    /// Адреса vtable (точка адреса — первый слот).
    pub vtables: Vec<u64>,
    /// Прямые базы — ключи (или имена, где ключа нет).
    pub bases: Vec<String>,
    /// Сколько классов прямо наследуют этот.
    pub derived: usize,
}

/// Ответ `classes`.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct ClassesOut {
    /// База модуля.
    pub module: u64,
    pub items: Vec<ClassOut>,
    pub total: usize,
    pub next_cursor: Option<String>,
    /// Какие анализы прошли: `rtti`, `p2` (vtable без RTTI). Поля, которых
    /// нет (размер, ctor/dtor) — анализа ещё нет (CLS), а не «нет данных».
    pub coverage: Vec<String>,
    /// ABI, чьи структуры нашлись.
    pub abi_seen: Vec<String>,
}

/// `class(image, class_key | name, module?)`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct ClassArgs {
    pub image: String,
    /// Ключ класса из `classes`.
    #[serde(default)]
    pub class_key: Option<String>,
    /// Или имя класса (точное, как в `classes`).
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub module: Option<String>,
}

/// Слот vtable.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct SlotOut2 {
    pub vtable: u64,
    pub index: usize,
    /// Адрес слота.
    pub addr: u64,
    /// Слово в слоте — цель.
    pub target: u64,
    /// Имя цели (свёртка имён функций), если цель — найденная функция.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Что за слово: `function_entry`, `mid_function`, `code`, `thunk`, …
    pub slot_kind: String,
    /// Символ слота из PDB, если есть.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
}

/// Ответ `class`.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct ClassDetailOut {
    pub module: u64,
    pub class: ClassOut,
    pub slots: Vec<SlotOut2>,
    /// Цепочка доказательства — предложения rdex.
    pub proof: Vec<String>,
    /// Прямые наследники — ключи (или имена).
    pub derived: Vec<String>,
}

/// Строка `vtables`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct VtableOut {
    pub addr: u64,
    /// `rtti` или `rttiless` (P2).
    pub source: String,
    pub tier: String,
    /// Классы (имена).
    pub classes: Vec<String>,
    /// Символы `??_7…`.
    pub symbols: Vec<String>,
    pub slots: usize,
    /// Почему кончились слоты (rdex, вариант `VTableEnd` в snake_case);
    /// `not_read` — следующее слово на странице, которой нет в памяти
    /// дампа: таблица — префикс (F22).
    pub ended_by: String,
    pub section: String,
}

/// Ответ `vtables`.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct VtablesOut {
    pub module: u64,
    pub items: Vec<VtableOut>,
    pub total: usize,
    pub next_cursor: Option<String>,
    /// Что rdex сказал о восстановлении типов модуля (F22), строки
    /// `<где>: <код>: <фраза>`: записи кроме `Note` (`PE0046` — страница не
    /// в памяти, vtable там кончилась с `ended_by: not_read`; факт образа не
    /// прочитан) и отказ целиком. Пусто — сказать нечего.
    pub diagnostics: Vec<String>,
}

/// `virtual_call(image, addr)`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct VirtualCallArgs {
    pub image: String,
    /// Адрес инструкции `call [reg+N]`.
    pub addr: u64,
    /// Сколько кандидатов (по умолчанию 64, до 1000).
    #[serde(default)]
    #[schemars(range(min = 1, max = 1000))]
    pub limit: Option<usize>,
}

/// Причина открытого ответа.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct OpenReasonOut {
    /// Стабильный код: `unknown_receiver`, `open_world`, `no_rtti`, …
    pub code: String,
    pub text: String,
}

/// Кандидат цели виртуального вызова.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct CandidateOut {
    /// Функция (после thunk'а); `null` — `_purecall` или импорт.
    pub target: Option<u64>,
    pub slot_value: u64,
    pub class_key: Option<String>,
    pub class: String,
    pub vtable: u64,
    pub index: u32,
    /// `function`, `undecoded`, `pure_call`, `adjustor_thunk`, …
    pub slot_kind: String,
    pub tier: String,
    pub abstract_vtable: bool,
    pub proof: Vec<String>,
}

/// Ответ `virtual_call`.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct VirtualCallOut {
    pub addr: u64,
    /// Слот (смещение / размер указателя).
    pub slot: u32,
    /// `closed` — список полон; `open` — нижняя граница, причины в `reasons`.
    pub completeness: String,
    pub reasons: Vec<OpenReasonOut>,
    pub candidates: Vec<CandidateOut>,
    /// Цели без повторов.
    pub targets: Vec<u64>,
}
