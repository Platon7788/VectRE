//! Аргументы и структурный ответ `heaps` (F17, rdex K1). Состояния и виды
//! rdex — словами (`"busy"`, `"signature_scan"`), а не номерами вариантов;
//! поля, которых доказательство rdex не устанавливает (`user_addr`,
//! `user_size`), в ответе отсутствуют, а не равны нулю.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Какой список отдаёт страница `heaps`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum HeapListArg {
    /// Сводка по куче (по умолчанию без `addr`).
    Heaps,
    /// Блоки всех куч по возрастанию адреса (контейнер — перед своими
    /// блоками).
    Blocks,
    /// Без списка (по умолчанию с `addr`).
    None,
}

/// `heaps(image, addr?, list?, cursor?, limit?)`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct HeapsArgs {
    /// Идентификатор образа из `open` (minidump).
    pub image: String,
    /// Адрес: что по нему среди куч (`place`) — блок, зазор, куча, которую
    /// обход не закончил, или вне куч.
    #[serde(default)]
    pub addr: Option<u64>,
    /// Список страницей: `heaps` (по умолчанию без `addr`), `blocks`,
    /// `none` (по умолчанию с `addr`).
    #[serde(default)]
    pub list: Option<HeapListArg>,
    /// Курсор из предыдущего ответа (`next_cursor`) того же инструмента,
    /// образа и списка; курсор другого запроса отвергается.
    #[serde(default)]
    pub cursor: Option<String>,
    /// Сколько элементов списка вернуть за раз: по умолчанию 500, от 1 до
    /// 10 000.
    #[serde(default)]
    #[schemars(range(min = 1, max = 10_000))]
    pub limit: Option<usize>,
}

/// Отказ обхода rdex: код реестра и его фраза.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct HeapRefusalOut {
    /// Мир (32 или 64) — у отказа уровня дампа.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub width: Option<u64>,
    /// `PE0140`…: код rdex, стабильный.
    pub code: String,
    /// Адрес, о котором отказ, если он есть.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at: Option<u64>,
    /// Фраза rdex без кода.
    pub sentence: String,
}

/// Заметка обхода (не отказ: обход пошёл дальше).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct HeapNoteOut {
    pub code: String,
    pub sentence: String,
}

/// Блоки кучи по состоянию.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct HeapBlockCounts {
    pub busy: usize,
    pub free: usize,
    /// Блоки аллокатора для себя, вместе с контейнерами.
    pub internal: usize,
    /// Из `internal` — контейнеры (подсегменты LFH и VS), чьи блоки тоже в
    /// списке.
    pub containers: usize,
}

/// Байты зазоров кучи по виду.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct HeapGapBytes {
    pub segment_header: u64,
    pub uncommitted: u64,
    /// Байт нет в дампе.
    pub not_captured: u64,
    pub free_pages: u64,
    /// Обход не доказал, что там (причина — в отказах кучи).
    pub unwalkable: u64,
    /// Вид, которого VectRE ещё не знает (новый вид rdex).
    pub other: u64,
}

/// Куча коротко: в `place` и как заголовок.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct HeapRefOut {
    pub base: u64,
    /// 32 или 64.
    pub width: u64,
    /// `nt`, `segment`, `unknown` (отказ раньше, чем прочитан вид).
    pub kind: String,
    /// `none`, `lfh`, `other(N)`, `n/a`.
    pub front_end: String,
    /// `heap_list`, `process_heap`, `signature_scan`.
    pub discovery: String,
    /// `false` у `signature_scan`: куча найдена, но ни в одном списке дампа
    /// — не доказано, что живая.
    pub listed: bool,
    /// Таблица раскладки (`nt-10.0.26100`), если принята.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub layout: Option<String>,
}

/// Сводка кучи.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct HeapOut {
    #[serde(flatten)]
    pub heap: HeapRefOut,
    pub segments: usize,
    pub blocks: HeapBlockCounts,
    pub gap_bytes: HeapGapBytes,
    /// Блоков отладочной CRT (уточнение блока, не второй блок).
    pub crt_debug_blocks: usize,
    pub refusals: Vec<HeapRefusalOut>,
}

/// Блок отладочной CRT поверх блока кучи.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct CrtBlockOut {
    /// `free`, `normal`, `crt`, `ignore`, `client`.
    pub block_use: String,
    pub user_addr: u64,
    pub user_size: u64,
    pub subtype: u16,
    pub request: u32,
    pub line: u32,
}

/// Блок кучи.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct HeapBlockOut {
    /// Первый байт блока (его заголовок, если он есть).
    pub addr: u64,
    /// База кучи блока и её мир.
    pub heap: u64,
    pub width: u64,
    pub block_size: u64,
    /// Что получила программа, — только где доказательство это читает.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_addr: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_size: Option<u64>,
    /// `busy` (живое), `free` (содержимое — старое), `internal`.
    pub state: String,
    /// У `internal`: `lfh_subsegment`, `vs_subsegment`, `allocator`,
    /// `marker`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub internal: Option<String>,
    /// Контейнер: его блоки тоже в списке.
    pub container: bool,
    /// `backend`, `lfh`, `virtual_alloc`, `vs`, `page_range`, `large`.
    pub origin: String,
    /// Индекс сегмента кучи (`backend`, `page_range`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub segment: Option<u32>,
    /// Адрес подсегмента (`lfh`, `vs`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subsegment: Option<u64>,
    /// Что доказало блок: `header_checksum`, `lfh_bitmap`, …
    pub proof: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crt: Option<CrtBlockOut>,
}

/// Зазор кучи: не блок, и почему.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct HeapGapOut {
    pub start: u64,
    pub end: u64,
    /// `segment_header`, `uncommitted`, `not_captured`, `free_pages`,
    /// `unwalkable`.
    pub kind: String,
    /// У `unwalkable` — код и фраза причины.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sentence: Option<String>,
}

/// Что по адресу среди куч.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct HeapPlaceOut {
    pub addr: u64,
    /// `block`, `gap`, `refused_heap` (куча, которую обход не закончил),
    /// `outside`.
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub heap: Option<HeapRefOut>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block: Option<HeapBlockOut>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gap: Option<HeapGapOut>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refusal: Option<HeapRefusalOut>,
}

/// Ответ `heaps`.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct HeapsOut {
    /// Сколько куч нашёл обход (оба мира).
    pub heap_count: usize,
    /// Сколько блоков во всех кучах (с контейнерами).
    pub block_count: usize,
    /// Отказы уровня дампа (нет TEB, не найден список куч), с миром.
    pub refusals: Vec<HeapRefusalOut>,
    pub notes: Vec<HeapNoteOut>,
    /// Ответ про `addr`; `null` без `addr`.
    pub place: Option<HeapPlaceOut>,
    /// Какой список в ответе: `heaps`, `blocks` или `none`.
    pub list: String,
    /// Страница сводок куч (`list: heaps`).
    pub heaps: Vec<HeapOut>,
    /// Страница блоков (`list: blocks`).
    pub blocks: Vec<HeapBlockOut>,
    /// Сколько элементов в списке всего (`heap_count` или `block_count`;
    /// 0 без списка).
    pub total: usize,
    pub next_cursor: Option<String>,
}
