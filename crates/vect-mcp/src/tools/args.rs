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

pub(crate) use disasm::frame_texts;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

mod changes;
mod decomp;
mod disasm;
mod gui;
mod iat;
mod names;
mod samples;
mod text_data;

pub use changes::*;
pub use decomp::*;
pub use gui::*;
pub use iat::*;
pub use samples::*;
pub use text_data::*;

/// `open(path, project?, base?, bits?, code?)`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct OpenArgs {
    /// Путь к PE-файлу (`.exe`, `.dll`); печатается в заголовках как дан.
    pub path: String,
    /// MP-3: открытый проект (путь `.vectre` или имя без расширения), чьим
    /// образом должен стать файл. У GUI-хоста — вкладка файла в этом
    /// проекте (файл — его образец, иначе отказ); нужен, когда файл открыт
    /// вкладками нескольких проектов. У отдельного сервера — его проект.
    #[serde(default)]
    pub project: Option<String>,
    #[serde(flatten)]
    pub region: RegionArgs,
}

/// RGN-3: ответ «база и разрядность» для файла сырого региона (`.bin` без
/// заголовка PE). Файл с именем дампера `region_<BASE16>_<SIZE8>_<PROT>.bin`
/// берёт их из имени; аргументы сильнее имени.
#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct RegionArgs {
    /// База сырого региона — число (например, `113049600` для `0x6bd0000`).
    /// Только вместе с `bits`.
    #[serde(default)]
    pub base: Option<u64>,
    /// Разрядность сырого региона: 32 или 64 (вместе с `base`).
    #[serde(default)]
    pub bits: Option<u32>,
    /// Сырой регион — код (по умолчанию: поиск функций от начала) или
    /// данные (`false`: hex и строки).
    #[serde(default)]
    pub code: Option<bool>,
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
    /// Идентификатор образа из `open` (`Engine.dll`; путь и `imgN` — тоже).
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
    /// MCP-1: имя, которое ты видел (из `functions` / `function` /
    /// `gui_context`); сейчас другое — отказ `conflict` (кто и когда его
    /// поставил), ничего не записано. Без него — последний пишущий.
    #[serde(default)]
    pub expect: Option<String>,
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
    /// MCP-1: комментарий, который ты видел (пусто — его не было); сейчас
    /// другой — отказ `conflict`.
    #[serde(default)]
    pub expect: Option<String>,
}

/// `undo_origin(project?)`.
#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct UndoOriginArgs {
    /// MP-3: в каком открытом проекте (путь `.vectre` или имя без
    /// расширения). У GUI-хоста при нескольких открытых проектах обязателен —
    /// без него отказ со списком; при одном — он.
    #[serde(default)]
    pub project: Option<String>,
    /// SCR-2: образ без проекта — откатить свои правки в его хранилище
    /// образца (там, куда легли `rename` / `set_comment` / `make_function`
    /// без проекта). Образ проекта — то же, что `project` его вкладки.
    #[serde(default)]
    pub image: Option<String>,
}

/// Ответ `undo_origin`.
#[derive(Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct UndoOriginOut {
    /// Агент, чьи правки откачены (ты).
    pub agent: String,
    /// MP-3: проект, в котором откачено (путь `.vectre`).
    pub project: Option<String>,
    /// Откачено правок.
    pub reverted: usize,
    /// Пропущено: элемент позже менял другой (кто).
    pub skipped: Vec<String>,
    /// Текст ответа целиком — тот же, что блок `content`.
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
    /// MP-3: проект образа (путь `.vectre`) — куда идут записи; `null` — без
    /// проекта.
    pub project: Option<String>,
}

/// Секции образа как структура ответа.
pub(crate) fn sections_of(image: &vect_image::Image) -> Vec<SectionOut> {
    image
        .sections()
        .iter()
        .map(|s| SectionOut {
            name: s.name.clone(),
            start: s.start,
            end: s.end,
            executable: s.executable,
        })
        .collect()
}

/// Ответ `close`: какой образ закрыт.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct Closed {
    pub image: String,
    /// Путь закрытого образа (MCP-1: имя и путь — в каждом ответе об образе).
    #[serde(default)]
    pub path: String,
}

/// Строка ответа `images`.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct ImageInfo {
    pub image: String,
    pub path: String,
    pub bits: u32,
    /// Сколько патчей применено к образу.
    pub patches: usize,
    /// MP-3: проект образа (путь `.vectre`) — куда идут записи; `null` — без
    /// проекта. У GUI-хоста — проект вкладки: один файл во вкладках двух
    /// проектов — два образа.
    pub project: Option<String>,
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
    /// LST-1: полный демангл искажённого `name`; иначе поля нет.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub demangled: Option<String>,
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
    /// LST-1: полный демангл искажённого `name`; иначе поля нет.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub demangled: Option<String>,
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
    /// Таблица слотов IAT (`iat: true`); без неё поля нет.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iat: Option<Vec<IatSlotOut>>,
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
    /// LST-1: полный демангл искажённого `name`; иначе поля нет.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub demangled: Option<String>,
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
    /// LST-1: полный демангл искажённого `name`; иначе поля нет.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub demangled: Option<String>,
    /// Границы по `.pdata`, если есть.
    pub bounds: Option<BoundsOut>,
    /// Число блоков CFG.
    pub blocks: usize,
    /// Функции, зовущие эту (прямые вызовы).
    pub callers: Vec<u64>,
    /// Функции, которые зовёт эта (прямые вызовы).
    pub callees: Vec<u64>,
    /// FIX-RN: `addr` — начало найденной функции. CFG строится от любого
    /// адреса кода; `rename` — только найденной (`make_function` добавляет).
    pub found: bool,
    /// FIX-RN: не найдена — найденная функция, внутри которой `addr`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inside: Option<u64>,
}

/// Инструкция листинга.
#[derive(Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct InsnOut {
    pub addr: u64,
    /// Байты hex без пробелов.
    pub bytes: String,
    pub text: String,
    /// LST-2: `text` с именами кадра в операнде стека (`mov edi,[ebp+arg_4]`),
    /// как листинг GUI, — только где кадр доказал смещение; иначе поля нет.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub framed: Option<String>,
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
    /// Явное имя проекта для `addr`; не часть декодированной инструкции.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_name: Option<String>,
    /// Комментарии проекта на адресах декодированных инструкций.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub comments: Vec<KnownOut>,
    /// Сырой листинг доступен, но чтение аннотаций не удалось.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub annotations_unavailable: bool,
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
    /// LST-1: полный демангл искажённого `name`; иначе поля нет.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub demangled: Option<String>,
}

/// Ответ `xrefs`: callers (`from`) и callees (`to`). Данных нет.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct XrefsOut {
    pub addr: u64,
    pub from: Vec<XrefOut>,
    pub to: Vec<XrefOut>,
    /// MCP-2, `kind=data|all`: кто ссылается на `addr` как на данные.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_from: Option<Vec<DataXrefOut>>,
    /// MCP-2, `kind=data|all` у функции: на какие данные ссылается она.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_to: Option<Vec<DataXrefOut>>,
}

/// Search pages in increasing address order, with optional text rules/scope.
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
    /// Text modes: match case exactly.
    #[serde(default)]
    pub case_sensitive: bool,
    /// Text modes: match the entire text.
    #[serde(default)]
    pub whole: bool,
    /// Restrict matches to the CFG extent of this function.
    #[serde(default)]
    pub scope: Option<u64>,
    /// Page size, 1..=10000; default 500.
    #[serde(default)]
    #[schemars(range(min = 1, max = 10000))]
    pub limit: Option<usize>,
    /// Opaque continuation issued by the same query and image version.
    #[serde(default)]
    pub cursor: Option<String>,
}

/// Одна находка `search`.
#[derive(Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct SearchHitOut {
    pub addr: u64,
    pub preview: String,
    /// LST-1: у находки по искажённому имени — его полный демангл.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub demangled: Option<String>,
}

/// Ответ `search`.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct SearchOut {
    pub items: Vec<SearchHitOut>,
    /// Number of matches in this page, not the total over earlier pages.
    pub total: usize,
    /// More matches follow this page; resume with `next_cursor`.
    pub truncated: bool,
    /// More matches are available through this cursor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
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
    /// MEM-1b / MCP-2: функций в областях кода, исключённых из
    /// межпроцедурного анализа (`code_regions`).
    pub excluded_functions: usize,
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
    /// Машинная строка `perf v=5 key=value …` (ключи — `docs/perf-log.md`).
    pub machine: String,
}

/// Ответ `perf`: последние отчёты процесса сервера, старые первыми.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct PerfOut {
    pub reports: Vec<PerfItem>,
}
