//! MCP-2: аргументы и ответы инструментов образцов, знаний и анализа —
//! `projects`, `project_samples`, `samples_recent`, `comments`, `names`,
//! `analysis_status`, `analysis_control`, `code_regions`, `modules`,
//! `regions`, `gui_open`, `close_request`, `close_status`.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Без аргументов.
#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct NoArgs {}

/// Недавний проект GUI.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct ProjectRefOut {
    pub path: String,
    /// Имя файла без `.vectre`.
    pub name: String,
    /// Файл есть на диске.
    pub present: bool,
    /// Порядок в списке GUI: 0 — открывался последним.
    pub rank: usize,
    /// Образов в проекте; `null` — файл не прочитан (занят GUI, другой
    /// процесс, нет файла, другой формат — см. `note`).
    pub images: Option<usize>,
    /// Файл другого формата: `old format — recreate` (старый проект не
    /// открывается — его пересоздают) или `newer format — needs a newer
    /// VectRE`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// Проект, открытый у хоста (MP-3: у GUI-хоста — каждый открытый в GUI).
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct OpenProjectOut {
    pub path: String,
    /// Имя файла без `.vectre` — так его называют идентификаторы образов
    /// (`Engine.dll@<имя>`) и аргумент `project`.
    pub name: String,
    /// Образов в проекте.
    pub images: Option<usize>,
    /// Активный проект GUI (проект текущей вкладки, иначе выбранный
    /// последним) — тот, что в `current`.
    pub active: bool,
}

/// Ответ `projects`.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct ProjectsOut {
    /// Проект, открытый у этого хоста (у GUI-хоста — активный проект GUI).
    pub current: Option<String>,
    /// MP-3: все открытые проекты (у GUI-хоста их бывает несколько).
    pub open: Vec<OpenProjectOut>,
    /// Недавние проекты GUI (новые первыми; `VectRE.app` рядом с GUI).
    pub recent: Vec<ProjectRefOut>,
    /// Где читались настройки GUI; `null` — каталог не найден.
    pub settings_dir: Option<String>,
}

/// `project_samples(project?)`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct ProjectSamplesArgs {
    /// Путь `.vectre`; по умолчанию — открытый проект.
    #[serde(default)]
    pub project: Option<String>,
}

/// Образец проекта.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct SampleOut {
    /// Идентификатор, если образ открыт у этого хоста (`images`).
    pub image_id: Option<String>,
    /// Имя файла.
    pub name: String,
    /// Путь файла образца; пуст, если образец не прочитан (см. `store`).
    pub path: String,
    /// sha256 **содержимого** файла (hex) — не путь; `null` — неизвестен.
    pub sha256: Option<String>,
    /// `pe` или `minidump`; `null` — неизвестен.
    pub kind: Option<String>,
    /// Файл есть на диске; `null` — не проверялось (`not_checked`).
    pub present: Option<bool>,
    /// Почему файл не проверялся: путь записан в чужом файле и ведёт не на
    /// диск этой машины. Открыть такой образец может пользователь.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_checked: Option<String>,
    /// Индекс функций в проекте: `fresh` (совпадает с файлом), `stale`
    /// (файл другой), `none`; `null` — не проверялся.
    pub index_state: Option<String>,
    /// Когда попал в список свободных образцов GUI (UNIX-секунды), если
    /// это образец без проекта.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub added: Option<u64>,
    /// Откуда строка у `samples_recent`: `project` или `projectless`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    /// MP-3: проект образца (путь `.vectre`); `image_id` — образ вкладки
    /// этого проекта (иначе — вкладки без проекта). Нет у образцов без
    /// проекта.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    /// SCR-2: сохранённый анализ образца без проекта (его хранилище
    /// образца); нет у образцов проекта и у образцов без хранилища.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stored: Option<StoredOut>,
    /// Хранилище образца другого формата — не прочитано:
    /// `old format — clear the saved analysis` (сохранённый анализ старой
    /// сборки; его убирает «Очистить сохранённый анализ») или `newer format
    /// — needs a newer VectRE`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// Путь хранилища другого формата (строка с `note`). У строки, чей
    /// образец из хранилища не прочитан, `path` пуст и `present = false`:
    /// открыть нечего, `store` — не образец, а `.vectre` хранилища.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub store: Option<String>,
}

/// SCR-2: что лежит в хранилище образца без проекта.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct StoredOut {
    /// Путь файла хранилища (`<каталог артефактов>\samples\…\<sha256>.vectre`).
    pub store: String,
    pub names: usize,
    pub comments: usize,
    /// «Сделать функцией».
    pub seeds: usize,
    /// Решения об областях кода.
    pub regions: usize,
    /// Кодовая страница, имена классов, маркеры и закладки.
    pub other: usize,
    /// Сохранён индекс функций.
    pub function_index: bool,
}

/// Ответ `project_samples`.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct ProjectSamplesOut {
    pub project: String,
    pub samples: Vec<SampleOut>,
}

/// `samples_recent(scope?, limit?)`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct SamplesRecentArgs {
    /// `project` (образцы открытого проекта), `projectless` (свободные
    /// образцы хаба GUI) или `all` (по умолчанию).
    #[serde(default)]
    pub scope: Option<String>,
    /// Сколько строк (по умолчанию 50, до 10 000).
    #[serde(default)]
    #[schemars(range(min = 1, max = 10_000))]
    pub limit: Option<usize>,
}

/// Ответ `samples_recent`.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct SamplesRecentOut {
    pub scope: String,
    pub samples: Vec<SampleOut>,
    /// Что ещё не знает этот инструмент (каталог хранилищ не задан —
    /// сохранённый анализ образцов без проекта не прочитан).
    pub note: Option<String>,
}

/// `comments` / `names`: образ, фильтр происхождения, страница.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct KnowledgeArgs {
    /// Идентификатор образа.
    pub image: String,
    /// `human`, `agent` (любой агент), `agent:<имя>`, у `names` ещё `auto`
    /// (имена экспорта, PDB и rdex без overlay); по умолчанию — все
    /// пользовательские (человек и агенты).
    #[serde(default)]
    pub origin: Option<String>,
    /// У `names`: форма показа `short` / `full` / `mangled` в поле
    /// `display` (настройку человека не меняет).
    #[serde(default)]
    pub names: Option<String>,
    #[serde(default)]
    pub cursor: Option<String>,
    #[serde(default)]
    #[schemars(range(min = 1, max = 10_000))]
    pub limit: Option<usize>,
}

/// Имя или комментарий с происхождением.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct KnownOut {
    pub addr: u64,
    pub text: String,
    /// `human`, `agent:<имя>` или `auto`.
    pub origin: String,
    /// Когда поставлено (мс UNIX); `null` — неизвестно.
    pub at_ms: Option<u64>,
    /// `names`: форма показа (`names: short|full|mangled`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display: Option<String>,
}

/// Ответ `comments` / `names`.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct KnowledgeOut {
    pub items: Vec<KnownOut>,
    pub total: usize,
    pub next_cursor: Option<String>,
    /// Открытого проекта нет: пользовательских записей быть не может.
    pub no_project: bool,
}

/// Ответ `analysis_status`.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct AnalysisStatusOut {
    pub image: String,
    /// `opening`, `discovering`, `autoanalysis`, `paused`, `ready` (GUI) или
    /// `on_demand` (отдельный сервер: анализ — по вопросу).
    pub phase: String,
    /// Доля сделанного автоанализа `0..=1`; `null` — прогона нет.
    pub progress: Option<f64>,
    /// Найдено функций; `null` — ещё ищутся.
    pub functions: Option<usize>,
    /// Автоанализ: сделано / всего.
    pub analyzed: usize,
    pub total: usize,
    /// `restored` (из индекса проекта), `fresh` (найдено сейчас); `null` —
    /// неизвестно.
    pub index: Option<String>,
    /// Прогрев сигнатур: `[сделано, всего]`; `null` — не шёл.
    pub sig_warm: Option<[usize; 2]>,
    pub paused: bool,
}

/// `analysis_control(image, action)`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct AnalysisControlArgs {
    pub image: String,
    /// `pause` или `resume`.
    pub action: String,
}

/// Ответ `analysis_control`.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct AnalysisControlOut {
    pub image: String,
    pub paused: bool,
    /// Состояние сменилось (`false` — уже было таким).
    pub changed: bool,
}

/// Область кода и решение о ней (MEM-1b).
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct CodeRegionOut {
    pub start: u64,
    pub end: u64,
    pub section: String,
    /// Неправдоподобна ли по признакам.
    pub implausible: bool,
    /// Решение: `auto`, `include`, `exclude` (переопределение пользователя).
    pub policy: String,
    /// Исключена из межпроцедурного анализа сейчас.
    pub excluded: bool,
    /// Функций внутри.
    pub functions: usize,
    /// Доказательство решения словами.
    pub proof: String,
}

/// Ответ `code_regions`.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct CodeRegionsOut {
    pub regions: Vec<CodeRegionOut>,
    /// Функций в исключённых областях.
    pub excluded_functions: usize,
}

/// Модуль дампа.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct ModuleOut {
    pub name: String,
    pub base: u64,
    pub size: u64,
    /// Страница заголовков захвачена дампом.
    pub headers_captured: bool,
    /// Модуль без заголовков читается из файла на диске.
    pub from_disk: bool,
}

/// Модуль, найденный мимо списка дампа (T8).
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct HiddenModuleOut {
    pub base: u64,
    pub size: u64,
    pub name: Option<String>,
    pub evidence: String,
}

/// Ответ `modules`.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct ModulesOut {
    pub modules: Vec<ModuleOut>,
    pub hidden: Vec<HiddenModuleOut>,
    pub unloaded: Vec<ModuleOut>,
}

/// Захваченный регион памяти дампа.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct RegionOut {
    pub start: u64,
    pub end: u64,
    /// Модуль, которому принадлежит; пусто — память процесса.
    pub module: String,
    pub executable: bool,
    /// Права известны и без записи.
    pub read_only: bool,
}

/// Ответ `regions`.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct RegionsOut {
    pub regions: Vec<RegionOut>,
    pub total: usize,
    pub next_cursor: Option<String>,
    /// Регионов с угаданными правами (нет `MemoryInfoListStream`).
    pub guessed_protection: usize,
}

/// `regions(image, cursor?, limit?)`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct PagedImageArgs {
    pub image: String,
    #[serde(default)]
    pub cursor: Option<String>,
    #[serde(default)]
    #[schemars(range(min = 1, max = 10_000))]
    pub limit: Option<usize>,
}

/// `gui_open(path, project?, into_project?)`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct GuiOpenArgs {
    /// Путь файла образа (PE или дамп).
    pub path: String,
    /// MP-3: открытый проект GUI (путь `.vectre` или имя), чьей вкладкой
    /// должен стать файл — его образец; без него файл, открытый вкладками
    /// нескольких проектов, — отказ со списком идентификаторов.
    #[serde(default)]
    pub project: Option<String>,
    /// Добавить в проект GUI: от имени агента GUI этого не делает (решение
    /// человека, хаб проектов) — файл вне проекта открывается вкладкой без
    /// проекта, и ответ это говорит (`warning`).
    #[serde(default)]
    pub into_project: bool,
    #[serde(flatten)]
    pub region: super::RegionArgs,
}

/// Ответ `gui_open`.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct GuiOpenOut {
    pub image: String,
    pub path: String,
    /// Вкладка GUI (`gui_id`).
    pub tab: u64,
    /// Вкладка — образ проекта GUI.
    pub in_project: bool,
    /// MP-3: проект вкладки (путь `.vectre`); `null` — без проекта.
    pub project: Option<String>,
    pub warning: Option<String>,
}

/// `close_request(image)`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct CloseRequestArgs {
    pub image: String,
}

/// `close_status(ticket, wait_ms?)`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct CloseStatusArgs {
    /// Билет из `close_request`.
    pub ticket: u64,
    /// Ждать решения не дольше (мс, до 30 000; по умолчанию 0 — не ждать).
    #[serde(default)]
    pub wait_ms: Option<u64>,
}

/// Ответ `close_request` / `close_status`.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct CloseOut {
    pub ticket: u64,
    /// `pending`, `approved`, `declined`, `expired`.
    pub decision: String,
    pub path: String,
    /// Кто просил.
    pub origin: String,
}
