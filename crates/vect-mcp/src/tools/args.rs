//! Аргументы и структурные ответы инструментов: `serde` + `schemars`, из
//! них SDK строит `inputSchema` и `outputSchema`.
//!
//! Адреса — числа (`u64`): JSON-число точно хранит всё до 2^53, а адреса
//! образов Windows ниже; текстовый блок печатает их в hex, как `vectre`.
//! Байты — строки hex без пробелов (`"4883ec28"`).
//!
//! Ответ — всегда объект (структура MCP обязана быть объектом), поэтому
//! списки завёрнуты: `{ items: [...] }`, а не голый массив.

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// `open(path)`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct OpenArgs {
    /// Путь к PE-файлу (`.exe`, `.dll`); печатается в заголовках как дан.
    pub path: String,
}

/// `project_open(path)` / `project_save(path)`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct ProjectPathArgs {
    /// Путь к файлу `.vectre`.
    pub path: String,
}

/// Ответ `project_open` / `project_save`.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct ProjectOut {
    pub path: String,
    /// Сколько образов в таблице `images`.
    pub images: usize,
}

/// Аргумент инструментов, которым нужен только образ.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct ImageArgs {
    /// Идентификатор образа из `open` (`img1`, …).
    pub image: String,
}

/// Аргумент инструментов по одной функции или блоку.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct AddrArgs {
    /// Идентификатор образа из `open`.
    pub image: String,
    /// Адрес — число (например, `5368713520` для `0x140003130`).
    pub addr: u64,
}

/// `functions(image, cursor?, limit?)`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct FunctionsArgs {
    /// Идентификатор образа из `open`.
    pub image: String,
    /// Курсор из предыдущего ответа (`next_cursor`) того же инструмента,
    /// образа и аргументов; курсор другого запроса отвергается.
    #[serde(default)]
    pub cursor: Option<String>,
    /// Сколько функций вернуть за раз: по умолчанию 500, от 1 до 10 000.
    #[serde(default)]
    #[schemars(range(min = 1, max = 10_000))]
    pub limit: Option<usize>,
}

/// `bytes(image, addr, len)`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct BytesArgs {
    /// Идентификатор образа из `open`.
    pub image: String,
    /// Адрес первого байта.
    pub addr: u64,
    /// Сколько байт (не больше 4096).
    pub len: usize,
}

/// `find_bytes(image, pattern, cursor?, limit?)`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct FindBytesArgs {
    /// Идентификатор образа из `open`.
    pub image: String,
    /// Шаблон байт: пары hex через пробел, `??` — любой байт
    /// (`"48 8b ?? 05"`); не длиннее 16 байт.
    pub pattern: String,
    /// Курсор из предыдущего ответа (`next_cursor`) того же инструмента,
    /// образа и аргументов; курсор другого запроса отвергается.
    #[serde(default)]
    pub cursor: Option<String>,
    /// Сколько находок вернуть за раз: по умолчанию 500, от 1 до 10 000.
    #[serde(default)]
    #[schemars(range(min = 1, max = 10_000))]
    pub limit: Option<usize>,
}

/// `strings(image, min_len?, cursor?, limit?)`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct StringsArgs {
    /// Идентификатор образа из `open`.
    pub image: String,
    /// Минимальная длина строки (по умолчанию 5; меньше 4 не бывает).
    #[serde(default)]
    pub min_len: Option<usize>,
    /// Курсор из предыдущего ответа (`next_cursor`) того же инструмента,
    /// образа и аргументов; курсор другого запроса отвергается.
    #[serde(default)]
    pub cursor: Option<String>,
    /// Сколько строк вернуть за раз: по умолчанию 500, от 1 до 10 000.
    #[serde(default)]
    #[schemars(range(min = 1, max = 10_000))]
    pub limit: Option<usize>,
}

/// `ssa(image, addr, raw?)`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct SsaArgs {
    /// Идентификатор образа из `open`.
    pub image: String,
    /// Адрес начала функции.
    pub addr: u64,
    /// SSA до проходов — как её построил построитель.
    #[serde(default)]
    pub raw: bool,
}

/// `census(image, top?, intrinsics?)`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct CensusArgs {
    /// Идентификатор образа из `open`.
    pub image: String,
    /// Сколько строк таблиц печатать (по умолчанию 40).
    #[serde(default)]
    pub top: Option<usize>,
    /// Печатать и таблицу интринсиков.
    #[serde(default)]
    pub intrinsics: bool,
}

/// `ssa_census(image, states?)`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct SsaCensusArgs {
    /// Идентификатор образа из `open`.
    pub image: String,
    /// Сколько начальных состояний прогонять на функцию (по умолчанию 4,
    /// не больше 32).
    #[serde(default)]
    pub states: Option<usize>,
}

/// `patch(image, addr, hex)`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct PatchArgs {
    /// Идентификатор образа из `open`.
    pub image: String,
    /// Адрес первого байта — в коде и внутри одной страницы.
    pub addr: u64,
    /// Байты как hex: `"90 90"` или `"9090"`; хотя бы один байт.
    pub hex: String,
}

/// Ответ `project_close` — что произошло на самом деле. `closed` = true
/// если проект был открыт и лок отпущен, false — проекта не было.
#[derive(Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct ProjectCloseOut {
    pub closed: bool,
}

/// `rename(image, addr, name)` — задать overlay-имя функции. Пишет в
/// открытый `.vectre`; без открытого проекта — отказ. Пустое `name` в
/// журнале означает «снять имя» (в UI показ вернётся к `sub_XXXX` /
/// имени экспорта).
#[derive(Debug, Deserialize, JsonSchema)]
pub struct RenameArgs {
    /// Идентификатор образа из `open`.
    pub image: String,
    /// Адрес функции (как у CLI — обычно PDB VA, свёрнутый в RVA внутри).
    pub addr: u64,
    /// Новое имя. Пустая строка — снять overlay.
    pub name: String,
}

/// Ответ `rename`.
#[derive(Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct RenameOut {
    pub addr: u64,
    pub name: String,
}

/// `set_comment(image, addr, text)` — задать комментарий по адресу.
/// Пустое `text` — удалить.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct SetCommentArgs {
    /// Идентификатор образа из `open`.
    pub image: String,
    /// Адрес (VA), к которому привязан комментарий.
    pub addr: u64,
    /// Текст. Пустая строка — удалить комментарий (журнал сохраняет обе версии).
    pub text: String,
}

/// Ответ `set_comment`.
#[derive(Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct SetCommentOut {
    pub addr: u64,
    pub text: String,
}

/// Ответ `make_function`.
#[derive(Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct MakeFunctionOut {
    pub addr: u64,
    /// Seed новый (`false` — адрес уже был помечен).
    pub added: bool,
}

/// Ответ `patch`.
#[derive(Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct PatchOut {
    pub addr: u64,
    /// Сколько байт записано (длина патча).
    pub applied: usize,
}

/// Сколько запросов исполнилось заново после патча — по именам.
#[derive(Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct ReexecutedOut {
    pub cfg: usize,
    pub vir_ssa: usize,
}

/// Запись журнала патчей.
#[derive(Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct PatchItem {
    pub addr: u64,
    /// Байты до патча, hex без пробелов.
    pub old_hex: String,
    /// Байты после, hex без пробелов.
    pub new_hex: String,
    /// Что исполнилось заново с момента патча до этого ответа (любым
    /// читателем, включая первые счёты).
    pub reexecuted_since: ReexecutedOut,
}

/// Ответ `patches`.
#[derive(Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct PatchesOut {
    /// Патчи в порядке применения.
    pub patches: Vec<PatchItem>,
}

/// Секция образа.
#[derive(Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct SectionOut {
    pub name: String,
    pub start: u64,
    pub end: u64,
    pub executable: bool,
}

/// Ответ `open`.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct Opened {
    pub image: String,
    pub path: String,
    pub bits: u32,
    pub base: u64,
    /// Точка входа; `null`, если у образа её нет.
    pub entry: Option<u64>,
    pub sections: Vec<SectionOut>,
    /// Образ открыт, но в открытый `.vectre` не записан — почему (та же
    /// строка `warning: …` в тексте); `null` — предупреждений нет.
    pub warning: Option<String>,
}

/// Ответ `close`: какой образ закрыт.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct Closed {
    pub image: String,
}

/// Строка ответа `images`.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct ImageInfo {
    pub image: String,
    pub path: String,
    pub bits: u32,
    /// Сколько патчей применено к образу.
    pub patches: usize,
}

/// Ответ `images`.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct ImagesOut {
    pub images: Vec<ImageInfo>,
}

/// Ответ `sections`.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct SectionsOut {
    pub sections: Vec<SectionOut>,
}

/// Ответ `entry`.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct EntryOut {
    /// Точка входа; `null`, если у образа её нет.
    pub addr: Option<u64>,
}

/// Экспорт образа.
#[derive(Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct ExportOut {
    /// Главное имя слота — первое в порядке таблицы имён; им же называется
    /// функция. Безымянный слот — `ord_N`.
    pub name: String,
    /// Остальные имена того же слота в порядке таблицы имён (F14): поиск
    /// `search` находит адрес и по ним. Нет — поля нет.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aliases: Vec<String>,
    pub addr: u64,
    pub ordinal: u16,
}

/// Ответ `exports`.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct ExportsOut {
    pub exports: Vec<ExportOut>,
}

/// Импорт образа: ровно одно из `name`/`ordinal`.
#[derive(Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct ImportOut {
    pub dll: String,
    pub name: Option<String>,
    pub ordinal: Option<u16>,
    /// Адрес ячейки IAT.
    pub iat_addr: u64,
    /// Модуль дампа, чья это таблица импорта (R2); у PE поля нет — ответы
    /// PE байт-в-байт прежние.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub importer: Option<String>,
}

/// Ответ `imports`.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct ImportsOut {
    pub imports: Vec<ImportOut>,
}

/// Полуоткрытый диапазон адресов `[start, end)`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct SpanOut {
    pub start: u64,
    pub end: u64,
}

/// Ответ `bytes`.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct BytesOut {
    pub addr: u64,
    /// Сколько байт запрошено (`len`); `hex` — ровно столько байт.
    pub len: usize,
    /// Байты hex без пробелов; байт, которого в образе нет (дырка между
    /// захваченными диапазонами дампа, за концом образа), — `??`.
    pub hex: String,
    /// Диапазоны без байт (`??` в `hex`), по возрастанию; пусто — все
    /// байты есть.
    pub missing: Vec<SpanOut>,
}

/// Ответ `find_bytes`.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct FindBytesOut {
    /// Адреса находок этой страницы (по возрастанию).
    pub hits: Vec<u64>,
    /// Сколько находок всего — точно, если `truncated` ложно; иначе нижняя
    /// граница (подсчёт остановился на `MAX_FIND_HITS` = 100 000). Считает
    /// первая страница, следующие несут то же число из курсора.
    pub total: usize,
    /// Подсчёт `total` остановлен пределом: находок больше. Страницы
    /// идут и за предел — по курсору до конца кода.
    pub truncated: bool,
    /// Курсор следующей страницы; `null` — это последняя.
    pub next_cursor: Option<String>,
}

/// Строка образа.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct StringOut {
    pub addr: u64,
    /// `ascii` или `utf16`.
    pub kind: String,
    pub text: String,
}

/// Ответ `strings`.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct StringsOut {
    pub items: Vec<StringOut>,
    /// Сколько строк всего (не короче `min_len`).
    pub total: usize,
    pub next_cursor: Option<String>,
}

/// Строка ответа `functions`.
#[derive(Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct FunctionItem {
    pub addr: u64,
    /// Размер по `.pdata`, если границы там есть.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    /// Имя функции: overlay открытого проекта ?? экспорт ?? PDB ?? rdex ??
    /// `sub_*` (одна свёртка у всех инструментов).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

/// Ответ `functions`.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct FunctionsOut {
    pub items: Vec<FunctionItem>,
    /// Сколько функций всего.
    pub total: usize,
    /// Курсор следующей страницы; `null` — это последняя.
    pub next_cursor: Option<String>,
}

/// Границы функции по `.pdata`.
#[derive(Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct BoundsOut {
    pub start: u64,
    pub end: u64,
}

/// Ответ `function`.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct FunctionOut {
    pub addr: u64,
    /// Имя функции — та же свёртка, что у `functions`/`xrefs`: overlay
    /// открытого проекта ?? экспорт ?? PDB ?? rdex ?? `sub_*`.
    pub name: Option<String>,
    /// Границы по `.pdata`, если есть.
    pub bounds: Option<BoundsOut>,
    /// Число блоков CFG.
    pub blocks: usize,
    /// Функции, зовущие эту (прямые вызовы).
    pub callers: Vec<u64>,
    /// Функции, которые зовёт эта (прямые вызовы).
    pub callees: Vec<u64>,
}

/// Инструкция листинга.
#[derive(Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct InsnOut {
    pub addr: u64,
    /// Байты hex без пробелов.
    pub bytes: String,
    pub text: String,
}

/// Блок листинга.
#[derive(Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct DisasmBlock {
    pub start: u64,
    pub end: u64,
    pub insns: Vec<InsnOut>,
    /// Адреса начал блоков-преемников: взятая ветвь, затем проваливание.
    pub succs: Vec<u64>,
}

/// Ответ `disasm`.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct DisasmOut {
    pub addr: u64,
    /// Блоки по возрастанию адреса.
    pub blocks: Vec<DisasmBlock>,
}

/// Ответ `callers`/`callees`.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct CallsOut {
    pub addr: u64,
    /// Адреса функций по возрастанию, без повторов.
    pub items: Vec<u64>,
}

/// Одна сторона `xrefs`: адрес и свёрнутое имя.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct XrefOut {
    pub addr: u64,
    pub name: String,
}

/// Ответ `xrefs`: callers (`from`) и callees (`to`). Данных нет.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct XrefsOut {
    pub addr: u64,
    pub from: Vec<XrefOut>,
    pub to: Vec<XrefOut>,
}

/// `search(image, mode, query, addr?)`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct SearchArgs {
    /// Идентификатор образа из `open`.
    pub image: String,
    /// `name`, `string`, `insn`, `hex`, `pattern`, `comment`.
    pub mode: String,
    /// Строка поиска (для hex/pattern — байты; `??` только в `pattern`).
    pub query: String,
    /// Адрес текущей функции — для `insn`.
    #[serde(default)]
    pub addr: Option<u64>,
}

/// Одна находка `search`.
#[derive(Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct SearchHitOut {
    pub addr: u64,
    pub preview: String,
}

/// Ответ `search`.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct SearchOut {
    pub items: Vec<SearchHitOut>,
    /// Сколько находок в `items`; всех находок столько же, если
    /// `truncated` ложно.
    pub total: usize,
    /// Находок больше, чем показано (предел — 500 первых по адресу):
    /// `total` — нижняя граница.
    pub truncated: bool,
}

/// Блок CFG.
#[derive(Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct CfgBlock {
    pub start: u64,
    pub end: u64,
    /// Начала преемников: взятая ветвь, затем проваливание.
    pub succs: Vec<u64>,
    /// Начала предшественников по возрастанию.
    pub preds: Vec<u64>,
}

/// Ответ `cfg`.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct CfgOut {
    pub addr: u64,
    /// Начало входного блока.
    pub entry: u64,
    /// Блоки в порядке графа — как их печатает `vectre cfg`.
    pub blocks: Vec<CfgBlock>,
}

/// Ответ `vir`: входной блок функции.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct VirOut {
    pub addr: u64,
    pub start: u64,
    pub end: u64,
    /// Сколько операций VIR-Low породил блок.
    pub ops: usize,
    /// Сколько инструкций блока лифтер отказался поднять.
    pub refused: usize,
    /// Текст ответа целиком — тот же, что блок `content` и stdout
    /// `vectre vir`: клиент, который читает только `structuredContent`,
    /// получает его тоже.
    pub text: String,
}

/// Блок SSA.
#[derive(Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct SsaBlockOut {
    pub start: u64,
    pub end: u64,
    pub phis: usize,
    pub ops: usize,
    pub succs: Vec<u64>,
    pub preds: Vec<u64>,
}

/// Ответ `ssa`.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct SsaOut {
    pub addr: u64,
    pub end: u64,
    /// До проходов ли.
    pub raw: bool,
    /// Сколько SSA-значений.
    pub values: usize,
    pub blocks: Vec<SsaBlockOut>,
    /// Текст ответа целиком — тот же, что блок `content` и stdout
    /// `vectre ssa`: клиент, который читает только `structuredContent`,
    /// получает его тоже.
    pub text: String,
}

/// Строка таблицы переписи: кодировка инструкции и её счёт.
#[derive(Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct CodeTally {
    /// Кодировка `iced_x86::Code` как `Debug`.
    pub code: String,
    pub seen: usize,
    pub refused: usize,
    pub intrinsic: usize,
}

/// Ответ `census`: `vect_db::Census` как JSON.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct CensusOut {
    pub functions: usize,
    pub blocks: usize,
    pub insns: usize,
    pub lifted: usize,
    pub intrinsic: usize,
    pub refused: usize,
    /// По кодировке — все встреченные: полная таблица `Census::by_code`.
    pub by_code: Vec<CodeTally>,
}

/// Адрес функции и что с ней не так.
#[derive(Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct Finding {
    pub addr: u64,
    pub what: String,
}

/// Метрики флагов переписи SSA.
#[derive(Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct FlagsOut {
    pub low_flag_ops: usize,
    pub ssa_flag_ops: usize,
    pub ssa_flag_reads: usize,
}

/// Ответ `ssa_census`: `vect_db::SsaCensus` как JSON.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct SsaCensusOut {
    pub functions: usize,
    pub complete: usize,
    pub same: usize,
    pub same_error: usize,
    pub diverged: Vec<Finding>,
    pub liveness_violations: Vec<Finding>,
    pub flags: FlagsOut,
    pub states: usize,
    pub error_reasons: BTreeMap<String, usize>,
    pub incomplete_reasons: BTreeMap<String, usize>,
}

// ── Сигнатура и кадр (стадия B1) ─────────────────────────────────────────────
//
// Обе структуры — JSON-зеркало того же текста, что печатает `vect-print`:
// клиент-человек читает `content`, клиент-программа — `structuredContent`, и
// расходиться им нельзя. Перечисления отдаются строками, а не числами: имя
// `"hypothesis"` понятно без схемы, а номер варианта — нет.

/// Диагностика стадии: почему ответ неполон.
#[derive(Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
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
    /// `"win64"`, `"cdecl"`, `"stdcall"`, `"fastcall"`, `"unknown"`. На
    /// 64 битах соглашение одно, и `"win64"` тут — не вывод анализа.
    pub convention: String,
    pub convention_confidence: String,
    /// Уверенность ответа целиком — минимум по его частям.
    pub confidence: String,
    /// Все позиции, включая достроенные гипотезами.
    pub params: Vec<ParamOut>,
    /// Сколько позиций подтверждено кодом самой функции.
    pub confirmed: usize,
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
#[derive(Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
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

/// `perf(limit?)`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct PerfArgs {
    /// Сколько последних отчётов вернуть (по умолчанию 20, не больше 64).
    #[serde(default)]
    pub limit: Option<usize>,
}

/// Отчёт о времени фазы анализа (LOG-1): открытие, поиск функций, перепись.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct PerfItem {
    /// `open`, `discovery`, `census`, `ssa_census`.
    pub phase: String,
    /// Имя файла образа.
    pub image: String,
    /// `completed`, `failed`, `cancelled`.
    pub outcome: String,
    /// Строка человеку (EN).
    pub human: String,
    /// Машинная строка `perf v=1 key=value …` (ключи — `docs/perf-log.md`).
    pub machine: String,
}

/// Ответ `perf`: последние отчёты процесса сервера, старые первыми.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct PerfOut {
    pub reports: Vec<PerfItem>,
}

// --- Инструменты GUI-хоста (MG-5): вид GUI, не образ. ---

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
}

/// Функция в ответах `gui_*`.
#[derive(Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct GuiFunctionOut {
    pub addr: u64,
    pub name: String,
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
}

/// Ответ `gui_context`.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct GuiContextOut {
    /// Номер публикации: растёт на любую перемену (`since` для `watch: "any"`).
    pub version: u64,
    /// Номер вида: растёт, только когда пользователь перешёл (`since` по
    /// умолчанию).
    pub view_version: u64,
    /// С `since`: `true` — контекст ушёл от него, `false` — истёк
    /// `timeout_ms`. Без `since` — `true`.
    pub changed: bool,
    /// Путь проекта `.vectre`, открытого в GUI; `null` — проекта нет.
    pub project: Option<String>,
    /// Текущая вкладка; `null` — вкладок нет.
    pub current: Option<GuiCurrentOut>,
    pub tabs: Vec<GuiTabOut>,
    /// Текст ответа целиком — тот же, что блок `content`.
    pub text: String,
}

/// `gui_goto(image, addr, activate?)`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct GuiGotoArgs {
    /// Идентификатор образа (`img1`, … из `images` или `gui_context`).
    pub image: String,
    /// Адрес — число, байт образа.
    pub addr: u64,
    /// Сделать вкладку текущей (по умолчанию `true`); `false` — листинг
    /// фоновой вкладки встанет на адрес, когда пользователь её откроет.
    #[serde(default)]
    pub activate: Option<bool>,
}

/// Ответ `gui_goto`.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct GuiGotoOut {
    pub image: String,
    pub addr: u64,
    /// Вкладка — текущая после перехода.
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
    /// Идентификатор образа (`img1`, …).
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
    /// Адресов в подсветке агента на вкладке после вызова.
    pub count: usize,
    /// Текст ответа целиком — тот же, что блок `content`.
    pub text: String,
}

/// Ответ `gui_focus`.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct GuiFocusOut {
    pub image: String,
    /// Текущая вкладка сменилась (была другая).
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
