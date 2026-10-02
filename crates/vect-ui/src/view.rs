//! Состояние вида: библиотека, вкладки-образы, Functions текущего образа.
//!
//! Без окна и GPU: тесты гоняют это напрямую. salsa сюда не входит — только
//! уже свёрнутые строки и RVA.

use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use vect_print::folded_function_name;
use vect_project::ImageKind;

/// Верхний предел light snapshot'ов в памяти (D2-B4, LRU 2026-09-23).
/// Автоанализ 28k-функционального образа порождал ~140 МиБ snapshot'ов;
/// теперь при превышении LRU-эвикция сбрасывает самые старые записи из
/// [`ViewState::snapshots`], а nav-статус функции переносится в
/// [`ViewState::nav_status`] — навигатор не теряет цвет. 2000 × ~5 КиБ ≈
/// 10 МиБ рабочего окна; когда пользователь скроллит по горячим областям,
/// повторное срабатывание автоанализа не понадобится (там уже full snapshot
/// после клика; full не вытесняется).
///
/// Порог выбран консервативно: реалистичное рабочее окно (просмотр
/// нескольких десятков функций подряд) целиком помещается; при этом
/// после автоанализа целого 28k-образа мы не таскаем в RAM снимки,
/// которые никто больше не откроет за сессию.
///
/// С 2026-09-25 light-снимок — только статус, без листинга и hex (модель
/// памяти, `docs/architecture/2026-09-25-memory-model.md`): до этого на
/// обфусцированном образе снимки весили мегабайты каждый, и 2000 из них —
/// гигабайты. LRU остаётся: запись всё ещё ~0,4 КиБ, а функций бывает 10^6.
pub const SNAPSHOTS_LIGHT_CAP: usize = 2000;

/// Компактный статус функции для навигатора. Живёт в
/// [`ViewState::nav_status`] независимо от карты снимков и переживает
/// LRU-эвикцию light-снимка (D2-B4). Раньше navigator читал `snapshot_of`
/// напрямую — эвикция мгновенно превращала бы Ready в Unknown, и цветная
/// карта после автоанализа деградировала бы у больших образов.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NavStatusBits {
    pub kind: NavStatusKind,
    /// Маска [`SuspiciousKind`] — та же, что в
    /// [`FunctionSnapshot::suspicious_kinds`]. Ненулевая только для
    /// Ready-статусов, в которых deobf-пассы что-то отметили.
    pub suspicious_kinds: u8,
}

/// Категория nav-статуса функции: Loading / Ready / Failed. `Unknown`
/// (функция ещё не пробовали) — отсутствие записи, не отдельный вариант.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NavStatusKind {
    Loading,
    Ready,
    Failed,
}

/// Старший бит id образа, открытого без `.vectre` («scratch»). Id образов
/// проекта — малые числа redb (с 1), так что scratch-вкладка никогда не
/// совпадает с образом проекта и переживает его открытие.
pub const SCRATCH_ID_BASE: u64 = 1 << 63;

/// Id scratch-вкладки — по SHA-256 файла: тот же файл, брошенный дважды, —
/// та же вкладка, а два разных файла — две вкладки, каждая со своим анализом.
pub fn scratch_image_id(digest: &[u8; 32]) -> u64 {
    let mut head = [0u8; 8];
    head.copy_from_slice(&digest[..8]);
    SCRATCH_ID_BASE | (u64::from_le_bytes(head) >> 1)
}

/// Вкладка без проекта — см. [`SCRATCH_ID_BASE`].
pub fn is_scratch(image_id: u64) -> bool {
    image_id & SCRATCH_ID_BASE != 0
}

/// Фиксированный scratch-id для тестов (в работе id идёт от digest).
#[cfg(test)]
pub const SCRATCH_IMAGE_ID: u64 = SCRATCH_ID_BASE | 1;

/// «RVA» вида — ключ аннотации [`vect_project::annotation_key`]: VA минус
/// база по модулю 2^64. Им ключуются строки Функций, снимки, выбор, история
/// и аннотации проекта. У PE — обычный RVA; у дампа функция ниже базы
/// (модуль ниже первого, JIT) получает свой ключ — прежнее `saturating_sub`
/// сводило их все к 0 (RV-H H3, находка 5). Порядок ключей с порядком
/// адресов не совпадает — строки ищутся по адресу ([`row_index_in`]).
pub fn rva_of(addr: u64, image_base: u64) -> u64 {
    vect_project::annotation_key(addr, image_base)
}

/// VA по ключу аннотации и базе ([`vect_project::annotation_va`]).
pub fn va_of(rva: u64, image_base: u64) -> u64 {
    vect_project::annotation_va(rva, image_base)
}

/// Ключ для людей: у PE — RVA в hex, у функции ниже базы дампа — со знаком
/// (`-1000`), а не 16 цифр завёрнутого числа.
pub fn rva_text(rva: u64) -> String {
    if rva > i64::MAX as u64 { format!("-{:X}", rva.wrapping_neg()) } else { format!("{rva:X}") }
}

/// Вкладка рабочей поверхности — один образ, не функция.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageTab {
    pub image_id: u64,
    pub name: String,
    pub path: PathBuf,
    pub kind: ImageKind,
    pub bits: u32,
    pub base: u64,
    /// VA точки входа образа. `None` до `Msg::Opened` / `Msg::Functions`,
    /// у dump/PE без entry — тоже `None`. Раньше жил в
    /// `App.image_entry: HashMap<u64, Option<u64>>` — параллельная карта,
    /// которую надо было вручную синхронизировать с `ImageTab` (D4-D2 в
    /// аудите 2026-09-23: любой не тот `insert/remove` — drift). Теперь
    /// принадлежит `ImageTab` рядом с `bits`/`base`; `remove_image_tab`
    /// уносит всё разом.
    pub entry: Option<u64>,
    /// SHA-256 of file bytes as stored in `.vectre` (or computed for scratch).
    pub sha256: [u8; 32],
}

impl ImageTab {
    pub fn from_path(image_id: u64, path: &Path, kind: ImageKind) -> Self {
        Self::from_path_with_hash(image_id, path, kind, [0u8; 32])
    }

    pub fn from_path_with_hash(
        image_id: u64,
        path: &Path,
        kind: ImageKind,
        sha256: [u8; 32],
    ) -> Self {
        let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        Self {
            image_id,
            name,
            path: path.to_path_buf(),
            kind,
            bits: 0,
            base: 0,
            entry: None,
            sha256,
        }
    }

    /// First 8 hex chars of the stored digest (for lists).
    pub fn short_sha(&self) -> String {
        self.sha256[..4].iter().map(|b| format!("{b:02x}")).collect::<String>()
    }

    pub fn has_stored_hash(&self) -> bool {
        self.sha256 != [0u8; 32]
    }

    /// VA точки входа образа — `None`, если entry не задана (dump/PE без
    /// `AddressOfEntryPoint`, либо `Msg::Opened` ещё не пришёл).
    #[must_use]
    pub fn entry_va(&self) -> Option<u64> {
        self.entry
    }
}

/// Строка таблицы Функций: имя и старт текущего образа. Длины нет с A11
/// (владелец: «от неё особо толку нет») — вместе с ней ушли заполнение из
/// `.pdata` / снимков и отдельная версия длин; сегмента нет с A8 — он
/// виден в колонке адреса листинга, таблица его не показывала.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FunctionRow {
    pub addr: u64,
    pub rva: u64,
    pub name: String,
    /// Разрядность образа (32 / 64) — ширина VA в колонке «Старт»: строка
    /// печатает свои ячейки сама (`egui_vtable::TableRow::cell` контекста
    /// таблицы не получает). Воркер ставит её из заголовков образа
    /// ([`Self::with_bits`]), [`ViewState`] держит её равной разрядности
    /// вкладки (та же, что у листинга и Сегментов); без образа
    /// [`Self::folded`] судит по адресам.
    pub bits: u32,
    /// Имя без overlay проекта ([`vect_db::plain_function_names`]), пока overlay
    /// его заменяет; `None` — overlay нет, `name` и есть это имя. Снятый
    /// overlay (reload после undo или удаления имени через MCP) возвращает
    /// его — прежде строка откатывалась к `sub_…`, и экспорт / PDB-имя
    /// пропадали до повторного открытия образа (RV-H H3).
    pub unnamed: Option<String>,
}

/// One PE import: IAT VA, optional ordinal, resolved name, source DLL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportRow {
    pub iat_addr: u64,
    pub ordinal: Option<u16>,
    pub name: String,
    pub library: String,
    /// Отложенный импорт (`/DELAYLOAD`, `Import::delay`) — в дереве с меткой.
    pub delay: bool,
    /// Модуль дампа, чья это таблица импорта (`Import::importer`, R2); у PE
    /// `None`. Дерево группирует по паре (импортёр, библиотека).
    pub importer: Option<String>,
}

/// One PE export. `is_entry` marks the image entry point (`[main entry]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportRow {
    /// Главное имя слота (первое по таблице имён, F14).
    pub name: String,
    /// Остальные имена того же слота (`ExportedSymbol::aliases`, F14): в
    /// колонке имени — через ` = `, фильтр находит строку и по ним.
    pub aliases: Vec<String>,
    pub addr: u64,
    pub ordinal: u16,
    pub is_entry: bool,
}

/// Kind of a Local Types row — only real arena structs, not a fake typedef list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalTypeKind {
    Struct,
}

/// One Local Types row: name, size, pre-rendered C definition from `vect-print`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypeRow {
    pub id: u32,
    pub name: String,
    pub size: u32,
    pub kind: LocalTypeKind,
    pub definition: String,
}

/// Строка окна «Строки» (B6): VA, сегмент, длина (в байтах), кодировка,
/// текст. Получается из `vect_db::strings` (salsa memo), сегмент — имя секции,
/// в которой лежит адрес.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StrRow {
    pub addr: u64,
    pub segment: String,
    /// Длина в БАЙТАХ (ASCII: chars, UTF-16: chars*2). Терминатор не входит.
    pub len: u64,
    pub kind: vect_db::StringKind,
    pub text: String,
}

/// Кодовый xref текущей функции: имя + RVA. Данных (dw в .rdata) нет.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XrefRow {
    pub addr: u64,
    pub rva: u64,
    pub name: String,
}

/// Находка поиска: адрес, вид, секция, полный текст, содержащая функция
/// (RVA), если есть. Строка таблицы окна поиска
/// ([`crate::search_window`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchHit {
    pub addr: u64,
    pub rva: u64,
    pub kind: vect_db::HitKind,
    /// Имя секции (у дампа — модуля региона); общий `Arc` на секцию.
    pub section: std::sync::Arc<str>,
    pub text: String,
    pub func_rva: Option<u64>,
}

impl FunctionRow {
    /// Overlay передаётся уже выбранным по `(image_id, rva)`, не по VA.
    /// `plain` — имя без overlay, свёрнутое воркером
    /// ([`vect_db::plain_function_names`]: экспорт ?? PDB ?? rdex ?? …, то же,
    /// что у `vectre functions`, MG-1); `None` — своего имени нет, `sub_…`.
    pub fn folded(addr: u64, image_base: u64, overlay: Option<&str>, plain: Option<&str>) -> Self {
        let rva = rva_of(addr, image_base);
        // Без образа — по адресам, как `App::va_bits` без пробы: за
        // `u32::MAX` только 64-битный образ.
        let bits = if addr.max(image_base) > u64::from(u32::MAX) { 64 } else { 32 };
        let plain = folded_function_name(addr, None, plain, None, None);
        let (name, unnamed) = match overlay.map(str::trim).filter(|s| !s.is_empty()) {
            Some(own) => (own.to_owned(), Some(plain)),
            None => (plain, None),
        };
        Self { addr, rva, name, bits, unnamed }
    }

    /// Имя overlay поверх имени без него (см. [`Self::unnamed`]); `None` —
    /// overlay снят.
    /// Пустое (после `trim`) имя — тоже «снят»: пустого имени строка не
    /// показывает никогда (F27).
    fn set_overlay(&mut self, overlay: Option<&str>) {
        match overlay.map(str::trim).filter(|s| !s.is_empty()) {
            Some(own) => {
                if self.unnamed.is_none() {
                    self.unnamed = Some(std::mem::take(&mut self.name));
                }
                self.name = own.to_owned();
            }
            None => {
                if let Some(plain) = self.unnamed.take() {
                    self.name = plain;
                }
            }
        }
    }

    /// Разрядность образа из его заголовков (см. поле `bits`).
    #[must_use]
    pub fn with_bits(mut self, bits: u32) -> Self {
        self.bits = bits;
        self
    }
}

/// Фоновая работа ещё идёт, либо снимок уже здесь, либо отказ.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoadState<T> {
    Loading,
    Ready(T),
    Failed(String),
}

/// Инструкция листинга: VA, байты и текст NASM. Строка таблицы, не заголовок блока.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ListingInsn {
    pub addr: u64,
    pub bytes: String,
    pub text: String,
    /// Токенизированная строка (как в листинге) для тела узла CFG. Только
    /// у полного снимка текущей функции; `None` — узел рисует `text`.
    pub line: Option<egui_listing::Line>,
}

/// Покрытие строки C из `Decompiled.spans`. `line` — 1-based в теле C
/// (`Decompiled.text`), не в заголовке `decompile_text`. Пустые `addrs` —
/// честный Partial: синхрон не выдумываем.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CSpan {
    pub line: u32,
    pub addrs: Vec<u64>,
}

/// Блок CFG из запроса `cfg`: `[start, end)` и преемники по id арены.
/// `succs[0]` — взятая ветвь, `succs[1]` — проваливание, когда их два.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CfgBlock {
    pub id: u32,
    pub start: u64,
    pub end: u64,
    pub succs: Vec<u32>,
}

/// Узел слоёной раскладки: Y — слой (RPO), X — слот внутри слоя.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CfgNode {
    pub id: u32,
    pub start: u64,
    pub end: u64,
    pub x: u16,
    pub y: usize,
}

/// Семантика дуги для отрисовки (цвета / подписи).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CfgEdgeKind {
    /// Единственный преемник (jmp / fall без ветвления).
    Uncond,
    /// `succs[0]` — взятая ветвь (true / taken).
    Taken,
    /// `succs[1]` — fall-through (false).
    Fall,
    /// Обратная дуга (цикл): RPO(to) ≤ RPO(from).
    Back,
}

/// Дуга CFG с семантикой ветвления.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CfgEdge {
    pub from: u32,
    pub to: u32,
    pub kind: CfgEdgeKind,
}

/// Слоёная раскладка снимка CFG. Пустой граф — пустые `nodes`/`edges`, не
/// фиктивный узел.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CfgLayout {
    pub nodes: Vec<CfgNode>,
    pub edges: Vec<CfgEdge>,
}

/// Текстовый снимок текущей функции: listing и C из принтеров, hex — строки
/// таблицы байт функции. Спаны B4 остаются в снимке — `decompile_text` их
/// отбрасывает. `cfg` — блоки запроса `cfg`, не листинг. `xrefs_from` /
/// `xrefs_to` — code xrefs из `call_graph`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FunctionSnapshot {
    pub listing: String,
    pub listing_insns: Vec<ListingInsn>,
    /// Disassembly of the previous function by VA (MVP neighbor context).
    pub listing_prev: Vec<ListingInsn>,
    pub listing_prev_name: String,
    /// Disassembly of the next function by VA (MVP neighbor context).
    pub listing_next: Vec<ListingInsn>,
    pub listing_next_name: String,
    /// Autoanalyze / map probe: a status report only — every presentation
    /// field is empty (the worker warmed the function's CFG in the database,
    /// layer L1 of `docs/architecture/2026-09-25-memory-model.md`). Selecting
    /// the function asks for the full snapshot; panels show «computing» until
    /// it arrives.
    pub light: bool,
    pub c: String,
    /// Сколько ведущих строк в `c` не входят в `Decompiled.text` (заголовок CLI).
    pub c_header_lines: u32,
    pub spans: Vec<CSpan>,
    /// RV-H H7: печать C обрезана пределом [`crate::c_view::C_PRINT_MAX_BYTES`]
    /// (сколько строк показано и было); `None` — целиком.
    pub c_truncated: Option<crate::c_view::CTruncated>,
    pub cfg: Vec<CfgBlock>,
    pub cfg_entry: Option<u32>,
    pub xrefs_from: Vec<XrefRow>,
    pub xrefs_to: Vec<XrefRow>,
    /// Stage G сигнал: битовая маска [`SuspiciousKind`], которые заявил
    /// `vect_deobf` через мемо-кэшированный `vect_db::high()`. Нулевая
    /// маска — либо deobf ничего не отметил, либо это light snapshot
    /// (autoanalyze) без вызова `high()`. `MapStatus::Suspicious` в
    /// navigator включается когда любой бит != 0; hover-подсказка
    /// расшифровывает биты в человекочитаемые слова
    /// ("opaque, flatten, vm").
    pub suspicious_kinds: u8,
    /// RV-H H3 (17): версия имён образа ([`ViewState::names_version`]), с
    /// которой снимок напечатан: C, листинг соседей, hex-подписи и
    /// перекрёстки несут имена **всех** функций, не только своей. Снимок
    /// со старой версией показывается, пока не придёт перепечатанный
    /// ([`ViewState::needs_snapshot`]); кэши графов ключуются ею.
    pub names_version: u64,
    /// RV-H H7: номер снимка — растёт на каждый [`ViewState::set_snapshot`]
    /// (ставит он сам). Ключ модели панели C: снимок той же функции,
    /// перепечатанный с новыми именами, — новая модель.
    pub seq: u64,
}

/// Битовая позиция диагностики Stage G в
/// [`FunctionSnapshot::suspicious_kinds`]. Один байт хранит до восьми
/// разных kind'ов; сейчас используется шесть — задел на будущие
/// deobf-пассы (напр. константная развёртка crypto-таблиц) занимает
/// оставшиеся биты без ломки формата.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SuspiciousKind {
    OpaquePredicate = 1 << 0,
    Flattening = 1 << 1,
    VmDispatcher = 1 << 2,
    IndirectUnresolved = 1 << 3,
    OverlappingInstructions = 1 << 4,
    SelfModifying = 1 << 5,
}

impl SuspiciousKind {
    /// Все шесть kind'ов в порядке битов — для перебора при формировании
    /// hover-подсказки.
    pub const ALL: [SuspiciousKind; 6] = [
        Self::OpaquePredicate,
        Self::Flattening,
        Self::VmDispatcher,
        Self::IndirectUnresolved,
        Self::OverlappingInstructions,
        Self::SelfModifying,
    ];

    /// Короткое слово для UI-подсказки (одно слово, нижним регистром).
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::OpaquePredicate => "opaque",
            Self::Flattening => "flatten",
            Self::VmDispatcher => "vm",
            Self::IndirectUnresolved => "indirect",
            Self::OverlappingInstructions => "overlap",
            Self::SelfModifying => "self-mod",
        }
    }

    /// Слова, соответствующие битам, установленным в `mask`, в
    /// каноническом порядке [`Self::ALL`]. Пустой вход — пустой выход;
    /// вызывающая сторона решает, показывать подсказку или нет.
    #[must_use]
    pub fn words_of(mask: u8) -> Vec<&'static str> {
        Self::ALL.iter().filter(|k| mask & (**k as u8) != 0).map(|k| k.word()).collect()
    }
}

/// User-visible analysis status (translated by the shell, not stored as text).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ViewStatus {
    /// Import click resolved to no image / export in this project.
    NotInProject,
    /// A function of a sample that is not in a project (no project open, or
    /// a scratch tab next to one) was renamed: the name lives only in this
    /// session.
    RenameSessionOnly,
    /// Переход по ссылке листинга не удался: адреса нет ни в одной строке
    /// (вне секций, символ без адреса).
    FollowFailed(u64),
    /// `N` на метке блока (`loc_…`), а не на функции: имена меток пока не
    /// хранятся.
    RenameLabelUnsupported,
    /// UI-C-13: `X` до конца discovery — перекрёстки ждут финального
    /// списка функций (иначе задание часами держало бы поток пула).
    XrefsWaitDiscovery,
}

/// Вид — чистая функция от снимка и этого состояния (архитектура §8.1).
#[derive(Debug, Clone, Default)]
pub struct ViewState {
    project_path: Option<PathBuf>,
    /// Имена данных и экспортов образа (`Msg::DataNames`): `Ctrl+G`
    /// листинга и переход по `mod!name` к экспорту другой вкладки по любому
    /// имени слота (F14).
    data_names: BTreeMap<u64, std::sync::Arc<crate::listing_source::DataNames>>,
    images: Vec<ImageTab>,
    current_tab: Option<u64>,
    functions: BTreeMap<u64, LoadState<Vec<FunctionRow>>>,
    current_rva: BTreeMap<u64, u64>,
    /// Ghidra-like back/forward through function selections (image_id, rva).
    nav_stack: Vec<(u64, u64)>,
    nav_index: usize,
    overlay: BTreeMap<(u64, u64), String>,
    /// MG-4: имена, данные или снятые без строки Функций
    /// ([`Self::set_function_name`]): пришедшие позже строки свёрнуты без
    /// них — [`Self::set_functions`] накладывает их сверху.
    unrowed_names: BTreeSet<(u64, u64)>,
    /// Full decompile requested for a light Ready slot — keep showing light.
    full_upgrade_pending: HashSet<(u64, u64)>,
    snapshots: BTreeMap<(u64, u64), LoadState<FunctionSnapshot>>,
    /// Nav-статус функции для карты навигатора: сохраняется даже после
    /// LRU-эвикции light-снимка (D2-B4). Обновляется всякий раз, когда
    /// меняется статус в [`Self::snapshots`], но живёт независимо от
    /// цены хранения (~16 байт/запись против ~5 КиБ снимка).
    nav_status: BTreeMap<(u64, u64), NavStatusBits>,
    /// Insertion-order очередь **light Ready** записей для LRU-эвикции
    /// (D2-B4). Инвариант: каждая light Ready в [`Self::snapshots`] имеет
    /// ровно одну запись здесь. Full-снимки в LRU не входят (их немного,
    /// каждый — интерактивный клик пользователя, ценнее). Loading/Failed
    /// тоже не в LRU: Loading заменяется быстро, Failed мал (String).
    snapshots_light_lru: LightLru,
    /// Растёт при любом изменении карты снимков или списков функций —
    /// навигатор пересчитывает статусы колонок только по ней, не на каждый кадр.
    snapshots_version: u64,
    /// UI-V-7: та же версия, но на образ.
    image_map_version: BTreeMap<u64, u64>,
    /// Версия строк функций на образ: растёт, когда меняется сам список
    /// (загрузка, частичный список, переименование, закрытие вкладки).
    /// Таблица Функций пересчитывает фильтр и сортировку только по ней —
    /// снимки меняются независимо от строк, поэтому счётчик отдельный, и
    /// автоанализ (снимок за снимком) не пересортировывает таблицу.
    functions_version: BTreeMap<u64, u64>,
    /// Образы, чей список функций ещё частичный (discovery идёт): снимков для
    /// них не просим — образ ещё не открыт у воркера, и ответ был бы
    /// «image is not loaded» навсегда.
    functions_partial: HashSet<u64>,
    /// Образы, чей слот воркер уже держит (пришёл `Msg::Opened`). D3:
    /// `request_chunks` открывается по этому флагу, а не по финальному
    /// `Msg::Functions`, — чанки листинга собираются линейной развёрткой,
    /// пока discovery считается в фоне.
    slot_open: HashSet<u64>,
    highlighted_listing_addrs: Vec<u64>,
    highlighted_c_lines: Vec<u32>,
    /// RV-H H7: последний номер снимка ([`FunctionSnapshot::seq`]).
    snapshot_seq: u64,
    /// RV-H H7: версия комментариев всех образов — растёт на каждое
    /// изменение карты; входит в версию источника панели C.
    comments_version: u64,
    /// MG-5: подсветка агента (`gui_highlight`) по образу — своя у каждой
    /// вкладки (фоновая не теряет её), клик пользователя её не снимает;
    /// рисуется отметкой в поле листинга (`DocSource::line_mark`).
    agent_highlights: BTreeMap<u64, BTreeSet<u64>>,
    imports: BTreeMap<u64, LoadState<Vec<ImportRow>>>,
    exports: BTreeMap<u64, LoadState<Vec<ExportRow>>>,
    types: BTreeMap<u64, LoadState<Vec<TypeRow>>>,
    /// Строки образа (окно «Строки», STR-UI): `Arc` — фильтр и сортировку
    /// окна считает фоновый поток над тем же срезом, без копии.
    strings: BTreeMap<u64, LoadState<Arc<[StrRow]>>>,
    /// Число перекрёстных ссылок на каждую строку (`Msg::StringXrefs`) и
    /// версия функций, с которой оно посчитано: `counts[i]` — строка `i`.
    string_xrefs: BTreeMap<u64, (u64, Arc<[u32]>)>,
    /// Версия данных окна строк образа (строки или их счёт ссылок): растёт
    /// на загрузку, готовность, ошибку, новый счёт и забывание.
    strings_version: BTreeMap<u64, u64>,
    /// Версия каталога образа (импорты, экспорты, типы): растёт на каждую
    /// загрузку, готовность и ошибку — таблицы каталожных окон пересобирают
    /// свой индекс только по ней.
    catalog_version: BTreeMap<u64, u64>,
    /// Статус-строка: [`ViewStatus::NotInProject`] после клика по импорту вне проекта.
    status: Option<ViewStatus>,
    /// Комментарии листинга на образ: VA → текст. Уходят воркеру вместе с
    /// именами при сборке чанка; в `.vectre` их пишет B9a.
    comments: BTreeMap<u64, Arc<BTreeMap<u64, String>>>,
    /// B9a: комментарии проекта, ждущие открытия своего образа. RVA →
    /// текст; ключ `(image_id, rva)`. После открытия образа (`Msg::Opened`
    /// D3 → `set_image_meta` с известной `base`) относящиеся к нему записи
    /// автоматически конвертируются в VA и переезжают в [`Self::comments`].
    /// Держится до `set_project` — открытие нового проекта чистит.
    pending_comments: BTreeMap<(u64, u64), String>,
    /// RV-H H4 (6): сколько строк функций обошли пути, принимающие список
    /// (`set_functions`, пачки discovery) — тесты сложности.
    #[cfg(test)]
    row_work: u64,
    /// RV-H H4 (14): «Функции [всего/проанализировано]» — число строк
    /// образа со статусом навигатора Ready. Ведётся по ходу: снимок —
    /// ±1 (двоичный поиск строки), смена набора строк — пересчёт по
    /// статусам образа. Прежде пересчёт всех строк шёл на каждую новую
    /// версию карты снимков — во время автоанализа это каждый кадр (1,4 мс
    /// на mshtml).
    analyzed: BTreeMap<u64, usize>,
    #[cfg(test)]
    analyzed_recounts: u64,
}

impl ViewState {
    pub fn new() -> Self {
        Self::default()
    }

    /// Версия карты снимков и списков функций (см. поле).
    pub fn snapshots_version(&self) -> u64 {
        self.snapshots_version
    }

    fn touch_map(&mut self) {
        self.snapshots_version = self.snapshots_version.wrapping_add(1);
    }

    /// Карта снимков / строк образа изменилась: глобальная версия и версия
    /// образа (UI-V-7 — навигатор текущей вкладки не пересчитывается от
    /// автоанализа фоновой).
    fn touch_image_map(&mut self, image_id: u64) {
        self.touch_map();
        let v = self.image_map_version.entry(image_id).or_insert(0);
        *v = v.wrapping_add(1);
    }

    /// Версия карты снимков и строк одного образа (см. [`Self::touch_image_map`]).
    #[must_use]
    pub fn image_map_version(&self, image_id: u64) -> u64 {
        self.image_map_version.get(&image_id).copied().unwrap_or(0)
    }

    /// UI-V-2 (аудит 2026-09-23): заменить overlay имён снимком с диска и
    /// **применить** его к строкам Функций — раньше reload менял только
    /// карту, строки / листинг / перекрёстки показывали старые имена. Имя,
    /// чей overlay исчез, возвращается к имени по адресу (`sub_…`): имя
    /// экспорта / PDB строка уже не помнит — его вернёт следующая загрузка
    /// функций (у строки есть [`FunctionRow::unnamed`]). Снимки с прежними
    /// именами (любой функции образа: C
    /// вызывающих несёт имя вызываемой) устаревают по версии имён и
    /// перепечатываются при показе (RV-H H3, 17). Возвращает образы, у
    /// которых что-то поменялось.
    ///
    /// RV-H H3 (8): имена вкладок scratch на диске не живут — снимок с диска
    /// их не заменяет (прежде reload стирал их), а scratch-строки снимка
    /// (сироты старых сборок) не принимаются.
    pub fn replace_overlay(&mut self, mut overlay: BTreeMap<(u64, u64), String>) -> BTreeSet<u64> {
        // F27: пустое имя — снятое имя, не overlay: в карте его не держим.
        overlay.retain(|&(id, _), name| !is_scratch(id) && !name.trim().is_empty());
        overlay.extend(
            self.overlay
                .iter()
                .filter(|((id, _), _)| is_scratch(*id))
                .map(|(k, v)| (*k, v.clone())),
        );
        let mut changed_keys: BTreeSet<(u64, u64)> = BTreeSet::new();
        for (k, name) in &overlay {
            if self.overlay.get(k) != Some(name) {
                changed_keys.insert(*k);
            }
        }
        for k in self.overlay.keys() {
            if !overlay.contains_key(k) {
                changed_keys.insert(*k);
            }
        }
        self.overlay = overlay;
        let mut images = BTreeSet::new();
        for &(image_id, rva) in &changed_keys {
            images.insert(image_id);
            if let Some(LoadState::Ready(rows)) = self.functions.get_mut(&image_id)
                && let Some(row) = row_index_in(rows, rva).and_then(|i| rows.get_mut(i))
            {
                row.set_overlay(self.overlay.get(&(image_id, rva)).map(String::as_str));
            }
        }
        for &image_id in &images {
            self.touch_functions(image_id);
            self.touch_image_map(image_id);
        }
        if !images.is_empty() {
            self.touch_map();
        }
        images
    }

    /// UI-V-2: заменить комментарии снимком с диска (`(image_id, rva) →
    /// текст`). Образы, у которых база уже известна (вкладка открыта и
    /// проба прошла), получают их сразу по VA — раньше reload отправлял всё
    /// в очередь ожидания, и комментарии открытых вкладок пропадали до
    /// повторного открытия. Возвращает образы, у которых что-то поменялось.
    ///
    /// RV-H H3 (8): комментарии вкладок scratch — только в памяти сессии:
    /// снимок с диска их не заменяет, его scratch-строки не принимаются.
    pub fn replace_comments(
        &mut self,
        mut comments: BTreeMap<(u64, u64), String>,
    ) -> BTreeSet<u64> {
        comments.retain(|&(id, _), _| !is_scratch(id));
        let old_pending = std::mem::take(&mut self.pending_comments);
        let old_live = std::mem::take(&mut self.comments);
        comments.extend(
            old_pending.iter().filter(|((id, _), _)| is_scratch(*id)).map(|(k, v)| (*k, v.clone())),
        );
        self.comments = old_live
            .iter()
            .filter(|(id, _)| is_scratch(**id))
            .map(|(k, v)| (*k, v.clone()))
            .collect();
        self.pending_comments = comments;
        let ids: Vec<u64> = self
            .images
            .iter()
            .filter(|img| img.base != 0 && matches!(img.bits, 32 | 64))
            .map(|img| img.image_id)
            .collect();
        for id in ids {
            self.drain_pending_comments(id);
        }
        let mut changed = BTreeSet::new();
        for id in old_live.keys().chain(self.comments.keys()) {
            if old_live.get(id) != self.comments.get(id) {
                changed.insert(*id);
            }
        }
        // RV-H H3 (18): ожидающие сравниваются по разу на образ — прежде
        // каждый ключ собирал в `Vec` весь диапазон своего образа (O(C²):
        // 50k комментариев закрытой вкладки — минуты на каждый reload).
        let pending_ids: BTreeSet<u64> =
            old_pending.keys().chain(self.pending_comments.keys()).map(|&(id, _)| id).collect();
        for id in pending_ids {
            let range = (id, 0)..=(id, u64::MAX);
            if !old_pending.range(range.clone()).eq(self.pending_comments.range(range)) {
                changed.insert(id);
            }
        }
        if !changed.is_empty() {
            self.touch_comments();
        }
        changed
    }

    /// Перенести ожидающие комментарии образа (RVA) в живую карту (VA) по
    /// базе его вкладки.
    fn drain_pending_comments(&mut self, image_id: u64) {
        let Some(base) = self.image_base(image_id) else {
            return;
        };
        let lo = (image_id, 0u64);
        let hi = (image_id, u64::MAX);
        let rvas: Vec<u64> =
            self.pending_comments.range(lo..=hi).map(|(&(_, rva), _)| rva).collect();
        for rva in rvas {
            let text = self.pending_comments.remove(&(image_id, rva)).unwrap_or_default();
            self.set_comment(image_id, va_of(rva, base), &text);
        }
    }

    /// Версия строк функций образа (см. поле). `0`, пока строк не было.
    pub fn functions_version(&self, image_id: u64) -> u64 {
        self.functions_version.get(&image_id).copied().unwrap_or(0)
    }

    /// RV-H H3 (17): версия имён функций образа — растёт при любой смене
    /// имени, видимой где угодно (переименование, reload overlay, новый
    /// или частичный список, «Сделать функцией», закрытие). Имена образа —
    /// ровно имена его строк Функций (карта `VA → имя` заданий
    /// воркера строится из них), поэтому это версия строк
    /// ([`Self::functions_version`]); отдельный метод — договор для всех,
    /// кто показывает имена: снимки (C, граф, hex, перекрёстки), кэш
    /// карты имён App, поиск, ответы перекрёстков ключуются ею.
    #[must_use]
    pub fn names_version(&self, image_id: u64) -> u64 {
        self.functions_version(image_id)
    }

    fn touch_functions(&mut self, image_id: u64) {
        let v = self.functions_version.entry(image_id).or_insert(0);
        *v = v.wrapping_add(1);
    }

    /// Без проекта — один файл, колонка библиотеки свёрнута.
    pub fn library_collapsed(&self) -> bool {
        self.project_path.is_none()
    }

    pub fn project_path(&self) -> Option<&Path> {
        self.project_path.as_deref()
    }

    pub fn images(&self) -> &[ImageTab] {
        &self.images
    }

    pub fn current_tab(&self) -> Option<u64> {
        self.current_tab
    }

    pub fn current_image(&self) -> Option<&ImageTab> {
        let id = self.current_tab?;
        self.images.iter().find(|img| img.image_id == id)
    }

    /// Открыть проект: его образы — вкладки; scratch-вкладки сессии остаются
    /// в конце списка со всем своим анализом. Текущая — первый образ
    /// проекта, а без них — первая (оставшаяся) scratch-вкладка.
    pub fn set_project(&mut self, path: PathBuf, images: Vec<ImageTab>) {
        self.project_path = Some(path);
        self.replace_project_tabs(images);
        // B9a: pending от прежнего проекта устарел (их image_id — из старого
        // digests, к новым не привяжется).
        self.pending_comments.clear();
    }

    /// Добавить образ без проекта. `project_path` не трогает: scratch живёт
    /// и рядом с открытым проектом. Вкладка с таким id уже есть (тот же файл
    /// брошен второй раз) — только выбирается, ничего не открывается заново.
    pub fn add_scratch(&mut self, image: ImageTab) {
        let id = image.image_id;
        if !self.images.iter().any(|img| img.image_id == id) {
            self.images.push(image);
        }
        if self.current_tab != Some(id) {
            self.clear_sync();
        }
        self.current_tab = Some(id);
        self.status = None;
    }

    /// Close project: drop its path and tabs; scratch tabs stay.
    pub fn close_project(&mut self) {
        self.project_path = None;
        self.replace_project_tabs(Vec::new());
    }

    /// UI-V-1 (аудит 2026-09-23): id образов проекта — маленькие целые
    /// redb (с 1), у двух проектов они совпадают. Смена проекта обязана
    /// забыть **всё** по каждому не-scratch id — иначе образ 1 нового
    /// проекта показывал бы функции / снимки / строки образа 1 старого.
    /// Забываются и проектные аннотации (overlay, комментарии, pending):
    /// новый проект приносит свои.
    fn replace_project_tabs(&mut self, images: Vec<ImageTab>) {
        let mut stale: BTreeSet<u64> = self.known_image_ids();
        stale.retain(|id| !is_scratch(*id));
        for id in stale {
            self.forget_image(id);
            self.drop_image_annotations(id);
        }
        self.pending_comments.retain(|&(id, _), _| is_scratch(id));
        let scratch: Vec<ImageTab> =
            self.images.drain(..).filter(|img| is_scratch(img.image_id)).collect();
        self.images = images;
        self.images.extend(scratch);
        self.current_tab = self.images.first().map(|img| img.image_id);
        self.clear_sync();
        self.status = None;
    }

    /// Все id, о которых вид что-то помнит (вкладки и любые карты по образу).
    fn known_image_ids(&self) -> BTreeSet<u64> {
        let mut ids: BTreeSet<u64> = self.images.iter().map(|img| img.image_id).collect();
        ids.extend(self.functions.keys().copied());
        ids.extend(self.current_rva.keys().copied());
        ids.extend(self.snapshots.keys().map(|&(id, _)| id));
        ids.extend(self.nav_status.keys().map(|&(id, _)| id));
        ids.extend(self.full_upgrade_pending.iter().map(|&(id, _)| id));
        ids.extend(self.functions_partial.iter().copied());
        ids.extend(self.slot_open.iter().copied());
        ids.extend(self.imports.keys().copied());
        ids.extend(self.exports.keys().copied());
        ids.extend(self.types.keys().copied());
        ids.extend(self.strings.keys().copied());
        ids.extend(self.string_xrefs.keys().copied());
        ids.extend(self.overlay.keys().map(|&(id, _)| id));
        ids.extend(self.comments.keys().copied());
        ids
    }

    /// UI-V-1: забыть всё, что вид держит о **сессии** образа — строки,
    /// выбор, историю навигации, снимки, nav-статус, LRU, флаги загрузки,
    /// каталог, строки. Проектные аннотации (overlay имён, комментарии)
    /// здесь не трогаются — см. [`Self::drop_image_annotations`]. Версии
    /// (`functions_version`, `catalog_version`, `snapshots_version`)
    /// только растут: кэши, ключённые `(image_id, version)`, не совпадут с
    /// тем, что было до забывания, даже если id вернётся.
    ///
    /// Единая точка для закрытия вкладки, удаления образа из проекта и
    /// смены / закрытия проекта. Новое поле «на образ» обязано чиститься
    /// здесь.
    pub fn forget_image(&mut self, image_id: u64) {
        self.functions.remove(&image_id);
        self.data_names.remove(&image_id);
        self.current_rva.remove(&image_id);
        let lo = (image_id, 0u64);
        let hi = (image_id, u64::MAX);
        let keys: Vec<(u64, u64)> = self.snapshots.range(lo..=hi).map(|(k, _)| *k).collect();
        for k in keys {
            self.snapshots.remove(&k);
        }
        let keys: Vec<(u64, u64)> = self.nav_status.range(lo..=hi).map(|(k, _)| *k).collect();
        for k in keys {
            self.nav_status.remove(&k);
        }
        self.snapshots_light_lru.forget_image(image_id);
        self.full_upgrade_pending.retain(|(id, _)| *id != image_id);
        // Строки образа уйдут — новые свернут overlay целиком.
        self.unrowed_names.retain(|(id, _)| *id != image_id);
        // История ◀ ▶ не должна вести на образ, которого нет (или на
        // чужой образ с тем же id после смены проекта).
        let before = self.nav_stack.len();
        let cur = self.nav_stack.get(self.nav_index).copied();
        self.nav_stack.retain(|(id, _)| *id != image_id);
        if self.nav_stack.len() != before {
            self.nav_index = cur
                .and_then(|c| self.nav_stack.iter().position(|e| *e == c))
                .unwrap_or_else(|| self.nav_stack.len().saturating_sub(1));
        }
        self.functions_partial.remove(&image_id);
        self.slot_open.remove(&image_id);
        self.agent_highlights.remove(&image_id);
        self.imports.remove(&image_id);
        self.exports.remove(&image_id);
        self.types.remove(&image_id);
        self.strings.remove(&image_id);
        self.string_xrefs.remove(&image_id);
        self.touch_strings(image_id);
        self.touch_image_map(image_id);
        self.touch_functions(image_id);
        self.recount_analyzed(image_id);
        self.touch_catalog(image_id);
    }

    /// Проектные аннотации образа: overlay имён, комментарии (VA и
    /// ожидающие по RVA). Scratch-образ и образ, удалённый из проекта,
    /// забывают их вместе с вкладкой; закрытая вкладка образа проекта — нет
    /// (см. [`Self::remove_image_tab`]).
    pub fn drop_image_annotations(&mut self, image_id: u64) {
        self.overlay.retain(|&(id, _), _| id != image_id);
        self.comments.remove(&image_id);
        self.pending_comments.retain(|&(id, _), _| id != image_id);
        self.touch_comments();
    }

    /// Переставить `images` в порядок, заданный `image_id`-ами: то, что
    /// применил drag-reorder в полосе вкладок (`egui_tabs::TabControl`
    /// сообщает новый порядок через [`crate::sample_tabs::SampleTabEvent::Reordered`]).
    /// Образы, которых нет в `order` (не должно случаться при живом sync),
    /// уходят в хвост в исходном относительном порядке; лишние `id` в
    /// `order` — молча пропускаются.
    pub fn reorder_images(&mut self, order: &[u64]) {
        if order.is_empty() {
            return;
        }
        self.images.sort_by_key(|img| {
            order.iter().position(|&iid| iid == img.image_id).unwrap_or(usize::MAX)
        });
    }

    /// Drop one image tab; select a neighbour if needed.
    ///
    /// Scratch-образ уносит и свои аннотации (они жили только в сессии).
    /// Образ проекта свои сохраняет: overlay остаётся, комментарии по VA
    /// возвращаются в очередь ожидания по RVA — повторное открытие той же
    /// вкладки из хаба покажет их снова (раньше они терялись до reload).
    pub fn remove_image_tab(&mut self, image_id: u64) {
        let base = self.image_base(image_id);
        self.images.retain(|img| img.image_id != image_id);
        self.forget_image(image_id);
        if is_scratch(image_id) {
            self.drop_image_annotations(image_id);
        } else if let Some(map) = self.comments.remove(&image_id) {
            self.touch_comments();
            let base = base.unwrap_or(0);
            for (va, text) in map.iter() {
                self.pending_comments.insert((image_id, rva_of(*va, base)), text.clone());
            }
        }
        if self.current_tab == Some(image_id) {
            self.current_tab = self.images.first().map(|img| img.image_id);
        }
    }

    /// Комментарий листинга по VA: пустой (после `trim`) текст снимает его.
    /// `true`, если карта изменилась.
    ///
    /// D4-D1 (аудит 2026-09-23): **намеренно** не бампает
    /// `snapshots_version` / `functions_version`. Комментарий не
    /// влияет на «проанализированность» функции — навигатор
    /// (`nav_cache`) и другие потребители версии игнорируют
    /// комментарии; сам виджет листинга пересобирает `Doc` через
    /// `ListingDoc::patch_line_comment`, у него своя версия. Если
    /// когда-нибудь появится consumer `snapshots_version`, которому
    /// нужны комментарии, — придётся добавить `touch_map()` сюда.
    pub fn set_comment(&mut self, image_id: u64, addr: u64, text: &str) -> bool {
        let text = text.trim();
        // UI-V-12: карта образа — `Arc`, её делят задания чанков; правка —
        // копия только если задание ещё держит прежнюю.
        let map = Arc::make_mut(self.comments.entry(image_id).or_default());
        let changed = if text.is_empty() {
            map.remove(&addr).is_some()
        } else if map.get(&addr).map(String::as_str) == Some(text) {
            false
        } else {
            map.insert(addr, text.to_string());
            true
        };
        if map.is_empty() {
            self.comments.remove(&image_id);
        }
        if changed {
            self.touch_comments();
        }
        changed
    }

    /// RV-H H7: версия комментариев (см. поле).
    #[must_use]
    pub fn comments_version(&self) -> u64 {
        self.comments_version
    }

    fn touch_comments(&mut self) {
        self.comments_version = self.comments_version.wrapping_add(1);
    }

    /// RV-H H7: комментарии образа по VA (панель C — без клона `Arc`).
    #[must_use]
    pub fn comments_map(&self, image_id: u64) -> Option<&BTreeMap<u64, String>> {
        self.comments.get(&image_id).map(|m| &**m)
    }

    pub fn comment(&self, image_id: u64, addr: u64) -> Option<&str> {
        self.comments.get(&image_id)?.get(&addr).map(String::as_str)
    }

    /// Комментарии образа `VA → текст` — то, что уходит воркеру с чанком.
    /// UI-V-12: `Arc` — задание получает ссылку, не копию карты на кадр.
    pub fn comments_of(&self, image_id: u64) -> Arc<BTreeMap<u64, String>> {
        self.comments.get(&image_id).cloned().unwrap_or_default()
    }

    /// Retarget the open project path after a rename on disk.
    pub fn set_project_path_only(&mut self, path: PathBuf) {
        self.project_path = Some(path);
    }

    /// Append an image tab (project add). Selects the new tab.
    pub fn push_image(&mut self, image: ImageTab) {
        self.push_image_ex(image, true);
    }

    /// Append an image tab. When `select` is false the current tab is left alone
    /// (project hub mass-add must not jump into analysis).
    pub fn push_image_ex(&mut self, image: ImageTab, select: bool) {
        let id = image.image_id;
        if let Some(existing) = self.images.iter_mut().find(|img| img.image_id == id) {
            *existing = image;
        } else {
            self.images.push(image);
        }
        if select {
            self.current_tab = Some(id);
        }
        self.status = None;
    }

    pub fn select_tab(&mut self, image_id: u64) -> bool {
        if !self.images.iter().any(|img| img.image_id == image_id) {
            return false;
        }
        if self.current_tab != Some(image_id) {
            self.clear_sync();
        }
        self.current_tab = Some(image_id);
        self.status = None;
        true
    }

    /// Разрядность и база образа — от пробы или списка функций. Строки
    /// Функций следуют за вкладкой (см. [`FunctionRow::bits`]): ширина VA
    /// в таблице та же, что у листинга и Сегментов.
    ///
    /// B9a: этот же вызов разгружает [`Self::pending_comments`] для
    /// `image_id` — RVA → VA через свежую `base`. Так `Msg::Opened` (D3)
    /// достаточно, чтобы сохранённые комментарии открылись под курсором.
    ///
    /// D4-D2 (2026-09-23): entry не входит — пробы образцов её не знают
    /// (даёт только `Msg::Opened`/`Msg::Functions`). Отдельный
    /// [`Self::set_image_entry`] пишет её, когда она приходит.
    pub fn set_image_meta(&mut self, image_id: u64, bits: u32, base: u64) {
        if let Some(img) = self.images.iter_mut().find(|img| img.image_id == image_id) {
            img.bits = bits;
            img.base = base;
        }
        if matches!(bits, 32 | 64)
            && let Some(LoadState::Ready(rows)) = self.functions.get_mut(&image_id)
        {
            for row in rows {
                row.bits = bits;
            }
        }
        self.drain_pending_comments(image_id);
    }

    /// Записать VA точки входа образа. `Msg::Opened` даёт entry сразу
    /// после парсинга PE; `Msg::Functions` перезаписывает тем же значением
    /// (discovery не меняет entry). Для образов без `AddressOfEntryPoint`
    /// (у минидампов встречается) вызов с `None` — легитимный.
    ///
    /// D4-D2 (2026-09-23): раньше `App.image_entry: HashMap<u64,
    /// Option<u64>>` был параллельной картой. Теперь entry живёт на
    /// `ImageTab`; `remove_image_tab` уносит запись без отдельной чистки.
    pub fn set_image_entry(&mut self, image_id: u64, entry: Option<u64>) {
        if let Some(img) = self.images.iter_mut().find(|img| img.image_id == image_id) {
            img.entry = entry;
        }
    }

    /// VA точки входа образа, если известна. `None` — образа нет во
    /// вкладках, либо entry ещё не пришла / отсутствует в PE.
    #[must_use]
    pub fn entry_of(&self, image_id: u64) -> Option<u64> {
        self.images.iter().find(|img| img.image_id == image_id).and_then(|img| img.entry)
    }

    /// B9a: положить комментарии проекта (`(image_id, rva) → text`) в
    /// очередь ожидания открытия образов. Существующие записи с теми же
    /// ключами перезаписываются — открытие того же проекта дважды не
    /// раздувает карту.
    pub fn queue_pending_comments(&mut self, comments: BTreeMap<(u64, u64), String>) {
        self.pending_comments.extend(comments);
    }

    /// Сколько комментариев ждут открытия своего образа. 0 в норме
    /// после того, как все образы проекта увидели `set_image_meta`.
    /// Полезно для диагностики (тесты, DiagHUD) и для чистки в UI, где
    /// «нежданные RVA» — сигнал битого `.vectre` или изменившегося digest.
    #[must_use]
    pub fn pending_comments_len(&self) -> usize {
        self.pending_comments.len()
    }

    /// Imagebase вкладки, если она есть в списке образов. Используется
    /// B9a для перевода VA курсора листинга в RVA перед `Job::SetComment`.
    pub fn image_base(&self, image_id: u64) -> Option<u64> {
        self.images.iter().find(|img| img.image_id == image_id).map(|img| img.base)
    }

    /// Разрядность вкладки, когда она известна (32 / 64).
    fn tab_bits(&self, image_id: u64) -> Option<u32> {
        self.images
            .iter()
            .find(|img| img.image_id == image_id)
            .map(|img| img.bits)
            .filter(|b| matches!(b, 32 | 64))
    }

    /// Overlay: ключ `(image_id, rva)`. Имя — value.
    /// Пустое (после `trim`) имя — не overlay (F27): не кладётся.
    pub fn set_overlay_name(&mut self, image_id: u64, rva: u64, name: impl Into<String>) {
        let name = name.into();
        if !name.trim().is_empty() {
            self.overlay.insert((image_id, rva), name);
        }
    }

    /// Переименовать функцию: строка списка и overlay `(image_id, rva)`.
    /// Версия имён образа растёт — снимки **всех** его функций (C
    /// вызывающих, перекрёстки, соседи в листинге) устаревают и
    /// перепечатываются при показе, старый остаётся на экране до прихода
    /// нового (RV-H H3, 17; прежде забывался только снимок самой функции).
    /// `false`, если такой функции нет.
    pub fn rename_function(&mut self, image_id: u64, rva: u64, name: &str) -> bool {
        let Some(LoadState::Ready(rows)) = self.functions.get_mut(&image_id) else {
            return false;
        };
        let Some(row) = row_index_in(rows, rva).and_then(|i| rows.get_mut(i)) else {
            return false;
        };
        row.set_overlay(Some(name));
        // F27: пустое имя снимает overlay (строка — к имени без него).
        if name.trim().is_empty() {
            self.overlay.remove(&(image_id, rva));
        } else {
            self.overlay.insert((image_id, rva), name.to_string());
        }
        self.touch_image_map(image_id);
        self.touch_functions(image_id);
        true
    }

    /// MG-4: имя функции по ключу `rva` — как [`Self::rename_function`], но
    /// и без строки (агент называет функцию, найденную базой слота, а строки
    /// ещё не пришли — [`Self::set_functions`] наложит overlay на них), и
    /// пустое (после `trim`) `name` снимает overlay. `true` — overlay
    /// изменился; тогда версия имён образа растёт.
    pub fn set_function_name(&mut self, image_id: u64, rva: u64, name: &str) -> bool {
        let name = name.trim();
        let changed = if name.is_empty() {
            self.overlay.remove(&(image_id, rva)).is_some()
        } else {
            self.overlay.insert((image_id, rva), name.to_owned()).as_deref() != Some(name)
        };
        let row = match self.functions.get_mut(&image_id) {
            Some(LoadState::Ready(rows)) => row_index_in(rows, rva).and_then(|i| rows.get_mut(i)),
            _ => None,
        };
        match row {
            Some(row) => row.set_overlay((!name.is_empty()).then_some(name)),
            // Строки нет (список ещё идёт, функция найдена базой слота): её
            // свёрнут без этого имени — `set_functions` наложит его сверху.
            None => {
                self.unrowed_names.insert((image_id, rva));
            }
        }
        if changed {
            self.touch_image_map(image_id);
            self.touch_functions(image_id);
        }
        changed
    }

    pub fn overlay_name(&self, image_id: u64, rva: u64) -> Option<&str> {
        self.overlay.get(&(image_id, rva)).map(String::as_str)
    }

    /// Overlay одного образа: `rva → name`. То, что уходит в worker.
    pub fn overlay_of_image(&self, image_id: u64) -> BTreeMap<u64, String> {
        let mut out = BTreeMap::new();
        for ((id, rva), name) in &self.overlay {
            if *id == image_id {
                out.insert(*rva, name.clone());
            }
        }
        out
    }

    pub fn set_functions_loading(&mut self, image_id: u64) {
        self.functions.insert(image_id, LoadState::Loading);
        self.touch_image_map(image_id);
        self.touch_functions(image_id);
        self.recount_analyzed(image_id);
    }

    /// B9b «Make function here» (P в IDA): добавить пользовательскую
    /// строку в таблицу Функций образа оптимистично, до подтверждения от
    /// воркера. Идемпотентно: если строка с таким `rva` уже есть,
    /// возвращает `false` (UI показывает подсказку «уже функция»).
    ///
    /// Seed в живой слот пишет App заданием `Job::ApplySeeds` (MG-1); список
    /// функций после записи приходит разницей
    /// ([`Self::apply_functions_delta`]) — строка видна сразу, до неё.
    #[must_use]
    pub fn add_user_function_row(&mut self, image_id: u64, addr: u64) -> bool {
        let base = match self.image_base(image_id) {
            Some(b) => b,
            None => return false,
        };
        let bits = self.tab_bits(image_id).unwrap_or(64);
        let rva = rva_of(addr, base);
        let rows = self.functions.entry(image_id).or_insert_with(|| LoadState::Ready(Vec::new()));
        let LoadState::Ready(rows) = rows else {
            // Loading / Failed — таблицы нет, вставлять некуда.
            return false;
        };
        let pos = rows.partition_point(|r| r.addr < addr);
        if rows.get(pos).is_some_and(|r| r.addr == addr) {
            return false;
        }
        // Дефолтное «sub_ADDR» — как в IDA до присвоения имени; своё имя
        // адреса (экспорт, PDB, rdex) приносит `Msg::FunctionsDelta` после
        // применения seed'а к живому слоту (MG-1). Overlay с этим адресом
        // (user rename до make-function; редкий кейс) побеждает.
        let overlay = self.overlay.get(&(image_id, rva)).map(String::as_str);
        let mut row = FunctionRow::folded(addr, base, overlay, None);
        row.bits = bits;
        // Держим таблицу отсортированной по адресу — таблица Функций
        // ожидает это (иначе бинпоиск / сортировка виджета съедет).
        rows.insert(pos, row);
        self.touch_image_map(image_id);
        self.touch_functions(image_id);
        self.recount_analyzed(image_id);
        true
    }

    /// Откат `add_user_function_row` — снимает строку с этим addr, если
    /// её там и правда добавили. Используется на `Msg::UserFunctionAdded
    /// { Err }`, когда persist в `.vectre` не удался.
    pub fn remove_user_function_row(&mut self, image_id: u64, addr: u64) -> bool {
        let Some(LoadState::Ready(rows)) = self.functions.get_mut(&image_id) else {
            return false;
        };
        let pos = rows.partition_point(|r| r.addr < addr);
        if rows.get(pos).is_none_or(|r| r.addr != addr) {
            return false;
        }
        rows.remove(pos);
        self.touch_image_map(image_id);
        self.touch_functions(image_id);
        self.recount_analyzed(image_id);
        true
    }

    /// MG-1: разница списка функций живого слота после записи seed'ов
    /// (`Msg::FunctionsDelta`). Новая функция — строка с именем без overlay
    /// `plain` (под overlay проекта, если он есть); строка, что уже есть
    /// (оптимистичная «Сделать функцией» с `sub_…`), получает `plain` своим
    /// именем без overlay. Снятые — строки убираются. Список не готов
    /// (discovery, ошибка) — ничего: полный список придёт своим путём.
    /// `true` — строки изменились (версия имён выросла).
    pub fn apply_functions_delta(
        &mut self,
        image_id: u64,
        added: Vec<(u64, String)>,
        removed: &[u64],
    ) -> bool {
        let Some(base) = self.image_base(image_id) else { return false };
        let bits = self.tab_bits(image_id);
        let overlay: Vec<Option<String>> = added
            .iter()
            .map(|(addr, _)| self.overlay.get(&(image_id, rva_of(*addr, base))).cloned())
            .collect();
        let Some(LoadState::Ready(rows)) = self.functions.get_mut(&image_id) else {
            return false;
        };
        let mut changed = false;
        for ((addr, plain), overlay) in added.into_iter().zip(overlay) {
            let pos = rows.partition_point(|r| r.addr < addr);
            match rows.get_mut(pos).filter(|r| r.addr == addr) {
                Some(row) => {
                    let slot = row.unnamed.as_mut().unwrap_or(&mut row.name);
                    if *slot != plain {
                        *slot = plain;
                        changed = true;
                    }
                }
                None => {
                    let mut row = FunctionRow::folded(addr, base, overlay.as_deref(), Some(&plain));
                    if let Some(bits) = bits {
                        row.bits = bits;
                    }
                    rows.insert(pos, row);
                    changed = true;
                }
            }
        }
        for &addr in removed {
            let pos = rows.partition_point(|r| r.addr < addr);
            if rows.get(pos).is_some_and(|r| r.addr == addr) {
                rows.remove(pos);
                changed = true;
            }
        }
        if changed {
            self.touch_image_map(image_id);
            self.touch_functions(image_id);
            self.recount_analyzed(image_id);
        }
        changed
    }

    /// Частичный список (discovery ещё идёт): строки показываются, функция
    /// выбирается, но снимки не запрашиваются до [`set_functions`](Self::set_functions).
    pub fn set_functions_partial(&mut self, image_id: u64, rows: Vec<FunctionRow>) {
        self.functions_partial.insert(image_id);
        self.set_functions(image_id, rows, None);
        self.functions_partial.insert(image_id);
    }

    /// UI-C-5: дописать пачку строк к частичному списку (discovery идёт).
    /// Первая пачка создаёт список; финальный `set_functions` заменит его.
    ///
    /// RV-H H4 (6): пачка дописывается на месте за O(пачки) — прежде каждая
    /// из ~1 200 пачек mshtml заново проходила весь накопленный список
    /// (`set_functions`: разрядность, проверка сортировки, имена без строк):
    /// O(n²/64), 116 мс работы UI-потока на 74k функциях. Discovery отдаёт
    /// строки по возрастанию адреса — пачка ложится в хвост; иначе (не
    /// бывает, но не ломаемся) — слияние с сортировкой.
    pub fn extend_functions_partial(&mut self, image_id: u64, mut delta: Vec<FunctionRow>) {
        if self.functions_final(image_id) {
            // Финальный список уже здесь — запоздалая пачка его не портит.
            return;
        }
        if !self.functions_partial.contains(&image_id)
            || !matches!(self.functions.get(&image_id), Some(LoadState::Ready(_)))
        {
            self.set_functions_partial(image_id, delta);
            return;
        }
        #[cfg(test)]
        {
            self.row_work += delta.len() as u64;
        }
        if let Some(bits) = self.tab_bits(image_id) {
            for row in &mut delta {
                row.bits = bits;
            }
        }
        if !delta.is_sorted_by_key(|r| r.addr) {
            delta.sort_by_key(|r| r.addr);
        }
        let Some(LoadState::Ready(rows)) = self.functions.get_mut(&image_id) else { return };
        let in_order = match (rows.last(), delta.first()) {
            (Some(last), Some(first)) => last.addr <= first.addr,
            _ => true,
        };
        let from = rows.len();
        rows.extend(delta);
        if !in_order {
            rows.sort_by_key(|r| r.addr);
        }
        // MG-4: имя, данное без строки, — на пришедшую строку (как в
        // `set_functions`); таких имён единицы, строк ищем двоичным поиском.
        let lo = (image_id, 0u64);
        let hi = (image_id, u64::MAX);
        let unrowed: Vec<u64> = self.unrowed_names.range(lo..=hi).map(|&(_, rva)| rva).collect();
        for rva in unrowed {
            let Some(i) = row_index_in(rows, rva) else { continue };
            if in_order && i < from {
                continue;
            }
            rows[i].set_overlay(self.overlay.get(&(image_id, rva)).map(String::as_str));
            self.unrowed_names.remove(&(image_id, rva));
        }
        self.touch_image_map(image_id);
        self.touch_functions(image_id);
        self.recount_analyzed(image_id);
    }

    pub fn set_functions(
        &mut self,
        image_id: u64,
        mut rows: Vec<FunctionRow>,
        prefer_entry: Option<u64>,
    ) {
        // D4-D2 (2026-09-23): entry образа приходит с `Msg::Functions`;
        // `set_functions_partial(rows)` внутри зовёт нас с `None` — тогда
        // ImageTab не трогаем, чтобы entry от `Msg::Opened` не терялся до
        // прихода финального списка. Иначе окно между partial и final —
        // `entry_of == None`; ни один текущий consumer этого не читает,
        // но контракт слабый — лучше не порождать пропасти вовсе.
        if let Some(entry) = prefer_entry {
            self.set_image_entry(image_id, Some(entry));
        }
        #[cfg(test)]
        {
            self.row_work += rows.len() as u64;
        }
        if let Some(bits) = self.tab_bits(image_id) {
            for row in &mut rows {
                row.bits = bits;
            }
        }
        // UI-V-13: строки держатся отсортированными по адресу — поиск
        // строки по RVA / адресу бинарный, а не проход 50k строк несколько
        // раз за кадр. Уже отсортированный список сортируется за O(n).
        if !rows.is_sorted_by_key(|r| r.addr) {
            rows.sort_by_key(|r| r.addr);
        }
        // MG-4: строки свёрнуты воркером с overlay момента запроса; имя,
        // данное или снятое без строки (агент пишет, не дожидаясь строк,
        // [`Self::set_function_name`]), — поверх, когда строка пришла.
        let lo = (image_id, 0u64);
        let hi = (image_id, u64::MAX);
        let unrowed: Vec<u64> = self.unrowed_names.range(lo..=hi).map(|&(_, rva)| rva).collect();
        for rva in unrowed {
            if let Some(row) = row_index_in(&rows, rva).and_then(|i| rows.get_mut(i)) {
                row.set_overlay(self.overlay.get(&(image_id, rva)).map(String::as_str));
                self.unrowed_names.remove(&(image_id, rva));
            }
        }
        if self.functions_partial.remove(&image_id) {
            // Отказы, полученные пока образ ещё не был открыт у воркера, — не
            // приговор функции: слот освобождается и будет запрошен заново.
            // UI-V-19: только ключи этого образа (диапазон BTreeMap), не
            // проход по снимкам всех вкладок.
            let lo = (image_id, 0u64);
            let hi = (image_id, u64::MAX);
            let transient: Vec<(u64, u64)> = self
                .snapshots
                .range(lo..=hi)
                .filter(|(_, st)| matches!(st, LoadState::Failed(e) if e == "image is not loaded"))
                .map(|(k, _)| *k)
                .collect();
            // D2-B4: у Failed('image is not loaded') был выставлен
            // nav_status=Failed — теперь слот вернулся в Unknown, чтобы
            // навигатор не подсвечивал функцию красным зря. RV-H H4: только
            // эти ключи — прежде снимался статус каждой функции без снимка,
            // и Ready вытесненного LRU light-снимка (D2-B4 держит его
            // нарочно) терял цвет и счёт «проанализировано».
            for &(_, rva) in &transient {
                self.snapshots.remove(&(image_id, rva));
                self.set_nav(image_id, rva, None);
            }
        }
        if let std::collections::btree_map::Entry::Vacant(e) = self.current_rva.entry(image_id) {
            let rva = prefer_entry
                .and_then(|entry| rows.iter().find(|r| r.addr == entry).map(|r| r.rva))
                .or_else(|| {
                    prefer_entry.and_then(|entry| {
                        rows.iter()
                            .filter(|r| r.addr <= entry)
                            .max_by_key(|r| r.addr)
                            .map(|r| r.rva)
                    })
                })
                .or_else(|| rows.first().map(|r| r.rva));
            if let Some(rva) = rva {
                e.insert(rva);
                self.push_nav(image_id, rva);
            }
        }
        self.functions.insert(image_id, LoadState::Ready(rows));
        self.touch_image_map(image_id);
        self.touch_functions(image_id);
        self.recount_analyzed(image_id);
    }

    pub fn set_functions_failed(&mut self, image_id: u64, err: impl Into<String>) {
        self.functions.insert(image_id, LoadState::Failed(err.into()));
        self.touch_image_map(image_id);
        self.touch_functions(image_id);
        self.recount_analyzed(image_id);
    }

    pub fn functions_of(&self, image_id: u64) -> Option<&LoadState<Vec<FunctionRow>>> {
        self.functions.get(&image_id)
    }

    /// Готовые строки образа (отсортированы по адресу).
    fn ready_rows(&self, image_id: u64) -> Option<&[FunctionRow]> {
        match self.functions.get(&image_id)? {
            LoadState::Ready(rows) => Some(rows),
            _ => None,
        }
    }

    /// UI-V-13: индекс строки функции по RVA — бинарный поиск (строки
    /// отсортированы по адресу, RVA растёт вместе с ним).
    #[must_use]
    pub fn row_index(&self, image_id: u64, rva: u64) -> Option<usize> {
        row_index_in(self.ready_rows(image_id)?, rva)
    }

    /// Строка функции, начинающейся ровно на `addr`.
    #[must_use]
    pub fn row_at_addr(&self, image_id: u64, addr: u64) -> Option<&FunctionRow> {
        let rows = self.ready_rows(image_id)?;
        let i = rows.partition_point(|r| r.addr < addr);
        rows.get(i).filter(|r| r.addr == addr)
    }

    /// Функция, которой принадлежит `addr` (наибольший старт ≤ `addr`).
    #[must_use]
    pub fn row_containing(&self, image_id: u64, addr: u64) -> Option<&FunctionRow> {
        let rows = self.ready_rows(image_id)?;
        let i = rows.partition_point(|r| r.addr <= addr);
        i.checked_sub(1).and_then(|i| rows.get(i))
    }

    /// Версия каталога образа (см. поле). `0`, пока каталог не запрашивали.
    pub fn catalog_version(&self, image_id: u64) -> u64 {
        self.catalog_version.get(&image_id).copied().unwrap_or(0)
    }

    fn touch_catalog(&mut self, image_id: u64) {
        let v = self.catalog_version.entry(image_id).or_insert(0);
        *v = v.wrapping_add(1);
    }

    pub fn set_catalog_loading(&mut self, image_id: u64) {
        self.imports.insert(image_id, LoadState::Loading);
        self.exports.insert(image_id, LoadState::Loading);
        self.types.insert(image_id, LoadState::Loading);
        self.touch_catalog(image_id);
    }

    pub fn set_catalog(
        &mut self,
        image_id: u64,
        imports: Vec<ImportRow>,
        exports: Vec<ExportRow>,
        types: Result<Vec<TypeRow>, String>,
    ) {
        self.imports.insert(image_id, LoadState::Ready(imports));
        self.exports.insert(image_id, LoadState::Ready(exports));
        self.types.insert(
            image_id,
            match types {
                Ok(rows) => LoadState::Ready(rows),
                Err(err) => LoadState::Failed(err),
            },
        );
        self.touch_catalog(image_id);
    }

    pub fn set_catalog_failed(&mut self, image_id: u64, err: impl Into<String>) {
        let err = err.into();
        self.imports.insert(image_id, LoadState::Failed(err.clone()));
        self.exports.insert(image_id, LoadState::Failed(err.clone()));
        self.types.insert(image_id, LoadState::Failed(err));
        self.touch_catalog(image_id);
    }

    pub fn imports_of(&self, image_id: u64) -> Option<&LoadState<Vec<ImportRow>>> {
        self.imports.get(&image_id)
    }

    /// Ответ воркера `Msg::DataNames` для образа.
    pub(crate) fn set_data_names(
        &mut self,
        image_id: u64,
        names: std::sync::Arc<crate::listing_source::DataNames>,
    ) {
        self.data_names.insert(image_id, names);
    }

    /// Имена данных и экспортов образа; `None` — воркер ещё не ответил.
    pub(crate) fn data_names_of(&self, image_id: u64) -> Option<&crate::listing_source::DataNames> {
        self.data_names.get(&image_id).map(|n| &**n)
    }

    pub fn exports_of(&self, image_id: u64) -> Option<&LoadState<Vec<ExportRow>>> {
        self.exports.get(&image_id)
    }

    pub fn types_of(&self, image_id: u64) -> Option<&LoadState<Vec<TypeRow>>> {
        self.types.get(&image_id)
    }

    /// B6 / STR-UI: строки образа для окна «Строки» — своя LoadState-карта,
    /// заполняется на `Msg::Strings` после `Job::LoadStrings`.
    pub fn strings_of(&self, image_id: u64) -> Option<&LoadState<Arc<[StrRow]>>> {
        self.strings.get(&image_id)
    }

    /// Версия данных окна строк (см. поле `strings_version`); `0` — не
    /// запрашивали.
    pub fn strings_version(&self, image_id: u64) -> u64 {
        self.strings_version.get(&image_id).copied().unwrap_or(0)
    }

    fn touch_strings(&mut self, image_id: u64) {
        let v = self.strings_version.entry(image_id).or_insert(0);
        *v = v.wrapping_add(1);
    }

    pub fn set_strings_loading(&mut self, image_id: u64) {
        self.strings.insert(image_id, LoadState::Loading);
        self.string_xrefs.remove(&image_id);
        self.touch_strings(image_id);
    }

    /// Новые строки образа; прежний счёт ссылок к ним не относится.
    pub fn set_strings(&mut self, image_id: u64, rows: Vec<StrRow>) {
        self.strings.insert(image_id, LoadState::Ready(rows.into()));
        self.string_xrefs.remove(&image_id);
        self.touch_strings(image_id);
    }

    pub fn set_strings_failed(&mut self, image_id: u64, err: impl Into<String>) {
        self.strings.insert(image_id, LoadState::Failed(err.into()));
        self.string_xrefs.remove(&image_id);
        self.touch_strings(image_id);
    }

    /// Счёт ссылок на строки образа (`counts[i]` — строка `i`) и версия
    /// функций, с которой он посчитан.
    pub fn string_xrefs_of(&self, image_id: u64) -> Option<(u64, &Arc<[u32]>)> {
        self.string_xrefs.get(&image_id).map(|(v, c)| (*v, c))
    }

    /// Ответ `Msg::StringXrefs`. Принимается, только если строки образа
    /// готовы и счёт им по длине (иначе он о другом наборе строк). Тот же
    /// счёт, что уже есть, лишь переносит отметку версии — окно не
    /// пересортировывает таблицу впустую после каждого переименования.
    pub fn set_string_xrefs(&mut self, image_id: u64, functions_version: u64, counts: Vec<u32>) {
        let Some(LoadState::Ready(rows)) = self.strings.get(&image_id) else {
            return;
        };
        if rows.len() != counts.len() {
            return;
        }
        if let Some((v, old)) = self.string_xrefs.get_mut(&image_id)
            && **old == counts[..]
        {
            *v = functions_version;
            return;
        }
        self.string_xrefs.insert(image_id, (functions_version, counts.into()));
        self.touch_strings(image_id);
    }

    /// True, если для образа ещё не запрашивали строки — App диспатчит
    /// `Job::LoadStrings` в этом случае, при первом открытии окна.
    pub fn needs_strings_load(&self, image_id: u64) -> bool {
        !self.strings.contains_key(&image_id)
            && self.images.iter().any(|img| img.image_id == image_id)
    }

    pub fn current_imports(&self) -> Option<&LoadState<Vec<ImportRow>>> {
        self.imports_of(self.current_tab?)
    }

    pub fn current_exports(&self) -> Option<&LoadState<Vec<ExportRow>>> {
        self.exports_of(self.current_tab?)
    }

    pub fn current_types(&self) -> Option<&LoadState<Vec<TypeRow>>> {
        self.types_of(self.current_tab?)
    }

    pub fn needs_catalog_load(&self, image_id: u64) -> bool {
        !self.imports.contains_key(&image_id)
            && self.images.iter().any(|img| img.image_id == image_id)
    }

    /// Functions **текущего** образа, не общая куча на проект.
    pub fn current_functions(&self) -> Option<&LoadState<Vec<FunctionRow>>> {
        self.functions_of(self.current_tab?)
    }

    /// То же вместе с id вкладки — для ключей кэша по образу: строки без
    /// текущей вкладки не бывают, и подставного id не нужно.
    pub fn current_functions_with_id(&self) -> Option<(u64, &LoadState<Vec<FunctionRow>>)> {
        let image_id = self.current_tab?;
        Some((image_id, self.functions_of(image_id)?))
    }

    pub fn select_function(&mut self, rva: u64) -> bool {
        self.select_function_ex(rva, true)
    }

    /// Select a function. When `record` is true, push onto nav history (user click).
    pub fn select_function_ex(&mut self, rva: u64, record: bool) -> bool {
        let Some(image_id) = self.current_tab else {
            return false;
        };
        if self.row_index(image_id, rva).is_none() {
            return false;
        }
        if self.current_rva.get(&image_id).copied() != Some(rva) {
            self.clear_sync();
        }
        self.current_rva.insert(image_id, rva);
        self.status = None;
        if record {
            self.push_nav(image_id, rva);
        }
        true
    }

    pub fn can_nav_back(&self) -> bool {
        self.nav_index > 0 && !self.nav_stack.is_empty()
    }

    pub fn can_nav_forward(&self) -> bool {
        !self.nav_stack.is_empty() && self.nav_index + 1 < self.nav_stack.len()
    }

    pub fn nav_back(&mut self) -> bool {
        if !self.can_nav_back() {
            return false;
        }
        self.nav_index -= 1;
        let (image_id, rva) = self.nav_stack[self.nav_index];
        self.apply_nav(image_id, rva)
    }

    pub fn nav_forward(&mut self) -> bool {
        if !self.can_nav_forward() {
            return false;
        }
        self.nav_index += 1;
        let (image_id, rva) = self.nav_stack[self.nav_index];
        self.apply_nav(image_id, rva)
    }

    fn push_nav(&mut self, image_id: u64, rva: u64) {
        let cur = (image_id, rva);
        if self.nav_stack.get(self.nav_index).copied() == Some(cur) {
            return;
        }
        if !self.nav_stack.is_empty() {
            self.nav_stack.truncate(self.nav_index.saturating_add(1));
        }
        self.nav_stack.push(cur);
        self.nav_index = self.nav_stack.len() - 1;
        const CAP: usize = 64;
        if self.nav_stack.len() > CAP {
            let drop_n = self.nav_stack.len() - CAP;
            self.nav_stack.drain(0..drop_n);
            self.nav_index = self.nav_index.saturating_sub(drop_n);
        }
    }

    fn apply_nav(&mut self, image_id: u64, rva: u64) -> bool {
        if !self.images.iter().any(|img| img.image_id == image_id) {
            return false;
        }
        self.current_tab = Some(image_id);
        self.select_function_ex(rva, false)
    }

    pub fn current_rva(&self) -> Option<u64> {
        self.current_rva.get(&self.current_tab?).copied()
    }

    pub fn current_row(&self) -> Option<&FunctionRow> {
        let image_id = self.current_tab?;
        let rva = *self.current_rva.get(&image_id)?;
        let rows = self.ready_rows(image_id)?;
        rows.get(row_index_in(rows, rva)?)
    }

    /// Previous / next function by VA around the current selection (not the whole image).
    pub fn neighbor_function_addrs(&self) -> (Option<u64>, Option<u64>) {
        // UI-V-13: строки уже по адресу — соседи по индексу, без
        // сортировки копии всего списка на каждый снимок.
        let (Some(image_id), Some(rva)) = (self.current_tab, self.current_rva()) else {
            return (None, None);
        };
        let (Some(rows), Some(idx)) = (self.ready_rows(image_id), self.row_index(image_id, rva))
        else {
            return (None, None);
        };
        let prev = idx.checked_sub(1).map(|i| rows[i].addr);
        let next = rows.get(idx + 1).map(|r| r.addr);
        (prev, next)
    }

    /// Function that owns `addr` (largest start VA <= addr), if any.
    pub fn function_row_for_addr(&self, addr: u64) -> Option<&FunctionRow> {
        self.row_containing(self.current_tab?, addr)
    }

    /// Статус навигатора функции (`None` — снять) и счёт «проанализировано».
    fn set_nav(&mut self, image_id: u64, rva: u64, bits: Option<NavStatusBits>) {
        let ready = |b: Option<&NavStatusBits>| b.is_some_and(|b| b.kind == NavStatusKind::Ready);
        let was = ready(self.nav_status.get(&(image_id, rva)));
        let now = ready(bits.as_ref());
        match bits {
            Some(bits) => self.nav_status.insert((image_id, rva), bits),
            None => self.nav_status.remove(&(image_id, rva)),
        };
        if was != now && self.row_index(image_id, rva).is_some() {
            let n = self.analyzed.entry(image_id).or_insert(0);
            *n = if now { *n + 1 } else { n.saturating_sub(1) };
        }
    }

    /// Пересчитать «проанализировано» образа по статусам навигатора — набор
    /// строк сменился. O(статусов образа · log строк).
    fn recount_analyzed(&mut self, image_id: u64) {
        #[cfg(test)]
        {
            self.analyzed_recounts += 1;
        }
        let n = match self.ready_rows(image_id) {
            Some(rows) => self
                .nav_status
                .range((image_id, 0)..=(image_id, u64::MAX))
                .filter(|((_, rva), b)| {
                    b.kind == NavStatusKind::Ready && row_index_in(rows, *rva).is_some()
                })
                .count(),
            None => 0,
        };
        if n == 0 {
            self.analyzed.remove(&image_id);
        } else {
            self.analyzed.insert(image_id, n);
        }
    }

    /// Сколько функций образа проанализировано (снимок Ready, light или
    /// full; LRU-вытеснение снимка счёт не уменьшает — D2-B4). O(log n).
    #[must_use]
    pub fn analyzed_count(&self, image_id: u64) -> usize {
        self.analyzed.get(&image_id).copied().unwrap_or(0)
    }

    pub fn set_snapshot_loading(&mut self, image_id: u64, rva: u64) {
        self.snapshots.insert((image_id, rva), LoadState::Loading);
        self.set_nav(
            image_id,
            rva,
            Some(NavStatusBits { kind: NavStatusKind::Loading, suspicious_kinds: 0 }),
        );
        // Loading выбивает предыдущий light Ready из LRU: цвет навигатора
        // временно уходит в Loading, снимок больше не нужен.
        self.snapshots_light_lru.remove((image_id, rva));
        self.touch_image_map(image_id);
    }

    /// Снимок функции: карту снимков трогает, строки Функций — нет (их
    /// версия — только за списком, см. `functions_version`).
    ///
    /// D2-B4 (LRU 2026-09-23): light Ready становится в конец
    /// [`Self::snapshots_light_lru`]; при переполнении
    /// [`SNAPSHOTS_LIGHT_CAP`] передний элемент удаляется из
    /// [`Self::snapshots`]. Full snapshot из LRU выкидывается: у него
    /// приоритет — не эвиктим то, что пользователь только что открыл.
    pub fn set_snapshot(&mut self, image_id: u64, rva: u64, mut snap: FunctionSnapshot) {
        self.snapshot_seq = self.snapshot_seq.wrapping_add(1);
        snap.seq = self.snapshot_seq;
        if !snap.light {
            self.full_upgrade_pending.remove(&(image_id, rva));
        }
        let kinds = snap.suspicious_kinds;
        let is_light = snap.light;
        self.snapshots.insert((image_id, rva), LoadState::Ready(snap));
        self.set_nav(
            image_id,
            rva,
            Some(NavStatusBits { kind: NavStatusKind::Ready, suspicious_kinds: kinds }),
        );
        if is_light {
            // push_back с предварительным remove — LRU-инвариант: одна
            // запись на (image_id, rva).
            self.snapshots_light_lru.touch((image_id, rva));
            while self.snapshots_light_lru.len() > SNAPSHOTS_LIGHT_CAP {
                if let Some(k) = self.snapshots_light_lru.pop_oldest() {
                    // Инвариант ослабляется только для эвиктированной
                    // записи: nav_status остаётся Ready — цвет навигатора
                    // сохраняется, клик по функции честно перезапросит
                    // snapshot (needs_snapshot увидит None).
                    self.snapshots.remove(&k);
                }
            }
        } else {
            // Full snapshot заменил light: убираем из LRU, чтобы full не
            // могли эвиктнуть (он не light — inconsistent, если бы попал).
            self.snapshots_light_lru.remove((image_id, rva));
        }
        self.touch_image_map(image_id);
    }

    pub fn set_snapshot_failed(&mut self, image_id: u64, rva: u64, err: impl Into<String>) {
        self.full_upgrade_pending.remove(&(image_id, rva));
        self.snapshots.insert((image_id, rva), LoadState::Failed(err.into()));
        self.set_nav(
            image_id,
            rva,
            Some(NavStatusBits { kind: NavStatusKind::Failed, suspicious_kinds: 0 }),
        );
        self.snapshots_light_lru.remove((image_id, rva));
        self.touch_image_map(image_id);
    }

    /// Drop a Loading slot (stale interactive Snapshot after gen bump).
    /// Также убирает nav_status: слот вернулся в Unknown, ни цвета,
    /// ни LRU-строки после этого быть не должно.
    pub fn clear_snapshot_if_loading(&mut self, image_id: u64, rva: u64) {
        if matches!(self.snapshots.get(&(image_id, rva)), Some(LoadState::Loading)) {
            self.snapshots.remove(&(image_id, rva));
            self.set_nav(image_id, rva, None);
            self.touch_image_map(image_id);
        }
    }

    pub fn snapshot_of(&self, image_id: u64, rva: u64) -> Option<&LoadState<FunctionSnapshot>> {
        self.snapshots.get(&(image_id, rva))
    }

    /// D2-B4: nav-статус функции — независимо от того, жив ли snapshot в
    /// [`Self::snapshots`]. Используется навигатором для окрашивания
    /// колонок (Ready / Loading / Failed / Suspicious), чтобы
    /// LRU-эвикция light-снимков не деградировала цветную карту.
    #[must_use]
    pub fn nav_status_of(&self, image_id: u64, rva: u64) -> Option<NavStatusBits> {
        self.nav_status.get(&(image_id, rva)).copied()
    }

    /// Число light snapshot'ов в LRU — для тестов и диагностики.
    #[cfg(test)]
    pub(crate) fn snapshots_light_lru_len(&self) -> usize {
        self.snapshots_light_lru.len()
    }

    pub fn current_snapshot(&self) -> Option<&LoadState<FunctionSnapshot>> {
        let image_id = self.current_tab?;
        let rva = self.current_rva.get(&image_id)?;
        self.snapshot_of(image_id, *rva)
    }

    /// Список функций получен целиком (не частичный live-fill): образ открыт у воркера.
    pub fn functions_final(&self, image_id: u64) -> bool {
        matches!(self.functions.get(&image_id), Some(LoadState::Ready(_)))
            && !self.functions_partial.contains(&image_id)
    }

    /// D3: слот воркера открыт (`Msg::Opened`), но discovery ещё может идти.
    /// UI просит чанки листинга по этому флагу — построятся линейной
    /// развёрткой; после `Msg::Functions` документ очищается и просит их
    /// повторно с заголовками.
    pub fn is_slot_open(&self, image_id: u64) -> bool {
        self.slot_open.contains(&image_id)
    }

    pub fn mark_slot_open(&mut self, image_id: u64) {
        self.slot_open.insert(image_id);
    }

    pub fn mark_slot_closed(&mut self, image_id: u64) {
        self.slot_open.remove(&image_id);
    }

    pub fn needs_functions_load(&self, image_id: u64) -> bool {
        !self.functions.contains_key(&image_id)
            && self.images.iter().any(|img| img.image_id == image_id)
    }

    pub fn needs_snapshot(&self) -> Option<(u64, u64, u64)> {
        let image_id = self.current_tab?;
        if self.functions_partial.contains(&image_id) {
            return None;
        }
        let rva = *self.current_rva.get(&image_id)?;
        let row = self.current_row()?;
        let names = self.names_version(image_id);
        match self.snapshots.get(&(image_id, rva)) {
            None => Some((image_id, row.addr, rva)),
            // Light AA probe: upgrade once; keep showing light until full arrives.
            // RV-H H3 (17): full snapshot printed with older names — the same:
            // ask once, keep it on screen until the reprinted one arrives.
            Some(LoadState::Ready(snap))
                if (snap.light || snap.names_version != names)
                    && !self.full_upgrade_pending.contains(&(image_id, rva)) =>
            {
                Some((image_id, row.addr, rva))
            }
            Some(LoadState::Loading) | Some(LoadState::Ready(_)) | Some(LoadState::Failed(_)) => {
                None
            }
        }
    }

    pub fn mark_full_upgrade_pending(&mut self, image_id: u64, rva: u64) {
        self.full_upgrade_pending.insert((image_id, rva));
    }

    pub fn clear_full_upgrade_pending(&mut self, image_id: u64, rva: u64) {
        self.full_upgrade_pending.remove(&(image_id, rva));
    }

    pub fn has_displayable_snapshot(&self, image_id: u64, rva: u64) -> bool {
        matches!(self.snapshots.get(&(image_id, rva)), Some(LoadState::Ready(_)))
    }

    pub fn snapshot_state(&self, image_id: u64, rva: u64) -> Option<&LoadState<FunctionSnapshot>> {
        self.snapshots.get(&(image_id, rva))
    }

    /// Клик по строке C (1-based в `Decompiled.text` / `CSpan.line`).
    /// Подсветка листинга — объединение `span.addrs` этой строки; пустые
    /// `addrs` не маппятся на соседние инструкции.
    pub fn select_c_line(&mut self, line: u32) -> Vec<u64> {
        self.highlighted_c_lines = vec![line];
        let mut addrs = BTreeSet::new();
        if let Some(snap) = self.ready_snapshot() {
            for span in &snap.spans {
                if span.line == line {
                    addrs.extend(span.addrs.iter().copied());
                }
            }
        }
        self.highlighted_listing_addrs = addrs.into_iter().collect();
        self.highlighted_listing_addrs.clone()
    }

    /// Клик по строке листинга (VA инструкции). Подсветка C — строки, чьи
    /// спаны содержат этот адрес. Адреса без спана не выдумывают карту.
    pub fn select_listing(&mut self, addr: u64) -> Vec<u32> {
        self.highlighted_listing_addrs = vec![addr];
        let mut lines = BTreeSet::new();
        if let Some(snap) = self.ready_snapshot() {
            for span in &snap.spans {
                if span.addrs.contains(&addr) {
                    lines.insert(span.line);
                }
            }
        }
        self.highlighted_c_lines = lines.into_iter().collect();
        self.highlighted_c_lines.clone()
    }

    /// Клик по блоку графа: тот же синхрон, что listing/C — `select_listing(start)`.
    pub fn select_graph_block(&mut self, start: u64) -> Vec<u32> {
        self.select_listing(start)
    }

    /// Клик по находке: содержащая функция, затем listing (hex подсветит строку).
    pub fn select_search_hit(&mut self, hit: &SearchHit) -> Vec<u32> {
        if let Some(rva) = hit.func_rva {
            let _ = self.select_function(rva);
        }
        self.select_listing(hit.addr)
    }

    pub fn set_status(&mut self, status: Option<ViewStatus>) {
        self.status = status;
    }

    pub fn status(&self) -> Option<ViewStatus> {
        self.status
    }

    /// Клик по `mod!name` / `mod!OrdN`: вкладка проекта + `select_function`.
    /// Нет такого файла/экспорта среди образов вида — «не в проекте», не System32.
    pub fn click_import(&mut self, token: &str) -> bool {
        let Some((module, symbol)) = parse_import_ref(token) else {
            return false;
        };
        let Some((image_id, rva)) = self.resolve_import(&module, &symbol) else {
            self.status = Some(ViewStatus::NotInProject);
            return false;
        };
        self.select_tab(image_id) && self.select_function(rva)
    }

    /// Клик по строке C: если в тексте есть `mod!name`, прыжок по импорту.
    pub fn click_import_in_c_line(&mut self, line: u32) -> bool {
        let Some(text) = self.c_body_line(line) else {
            return false;
        };
        parse_import_ref(&text).is_some() && self.click_import(&text)
    }

    /// Клик по инструкции листинга: если в тексте есть `mod!name`, прыжок.
    pub fn click_import_in_listing(&mut self, addr: u64) -> bool {
        let Some(text) = self.listing_text_at(addr) else {
            return false;
        };
        parse_import_ref(&text).is_some() && self.click_import(&text)
    }

    fn c_body_line(&self, line: u32) -> Option<String> {
        let snap = self.ready_snapshot()?;
        let skip = snap.c_header_lines.saturating_add(line.saturating_sub(1));
        snap.c.lines().nth(skip as usize).map(str::to_owned)
    }

    fn listing_text_at(&self, addr: u64) -> Option<String> {
        let snap = self.ready_snapshot()?;
        snap.listing_insns.iter().find(|i| i.addr == addr).map(|i| i.text.clone())
    }

    /// Только образы вида, не файловая система и не System32. Имя — строки
    /// функций (главное имя экспорта, PDB, overlay…), а если там нет —
    /// любое имя слота экспорта (F14: псевдоним, по которому
    /// `GetProcAddress` отвечает тем же слотом) — функция по его адресу.
    fn resolve_import(&self, module: &str, symbol: &str) -> Option<(u64, u64)> {
        let image_id = self.images.iter().find(|img| image_file_matches(img, module))?.image_id;
        let LoadState::Ready(rows) = self.functions.get(&image_id)? else {
            return None;
        };
        if let Some(row) = rows.iter().find(|row| symbol_matches(&row.name, symbol)) {
            return Some((image_id, row.rva));
        }
        let addr = self.data_names.get(&image_id)?.export_named(symbol)?;
        let i = rows.binary_search_by_key(&addr, |r| r.addr).ok()?;
        Some((image_id, rows[i].rva))
    }

    pub fn highlighted_listing_addrs(&self) -> &[u64] {
        &self.highlighted_listing_addrs
    }

    /// MG-5: подсветка агента вкладки `image_id` после `mode` с `addrs`
    /// (`Clear` с пустыми `addrs` — снять всю). Итог — адресов в подсветке;
    /// `Err(n)` — вышло бы `n` больше `max`, подсветка не тронута.
    pub fn set_agent_highlight(
        &mut self,
        image_id: u64,
        addrs: &[u64],
        mode: vect_mcp::HighlightMode,
        max: usize,
    ) -> Result<usize, usize> {
        use vect_mcp::HighlightMode as M;
        let old = self.agent_highlights.get(&image_id);
        let next: BTreeSet<u64> = match mode {
            M::Replace => addrs.iter().copied().collect(),
            M::Add => old.into_iter().flatten().chain(addrs).copied().collect(),
            M::Clear if addrs.is_empty() => BTreeSet::new(),
            M::Clear => {
                let gone: BTreeSet<u64> = addrs.iter().copied().collect();
                old.into_iter().flatten().filter(|a| !gone.contains(a)).copied().collect()
            }
        };
        if next.len() > max {
            return Err(next.len());
        }
        let count = next.len();
        if next.is_empty() {
            self.agent_highlights.remove(&image_id);
        } else {
            self.agent_highlights.insert(image_id, next);
        }
        Ok(count)
    }

    /// MG-5: подсветка агента вкладки (`None` — нет).
    pub fn agent_highlight(&self, image_id: u64) -> Option<&BTreeSet<u64>> {
        self.agent_highlights.get(&image_id)
    }

    /// MG-5: адресов в подсветке агента вкладки.
    pub fn agent_highlight_count(&self, image_id: u64) -> usize {
        self.agent_highlights.get(&image_id).map_or(0, BTreeSet::len)
    }

    pub fn highlighted_c_lines(&self) -> &[u32] {
        &self.highlighted_c_lines
    }

    fn ready_snapshot(&self) -> Option<&FunctionSnapshot> {
        match self.current_snapshot()? {
            LoadState::Ready(snap) => Some(snap),
            _ => None,
        }
    }

    fn clear_sync(&mut self) {
        self.highlighted_listing_addrs.clear();
        self.highlighted_c_lines.clear();
    }
}

/// Индекс строки с этим ключом ([`rva_of`]) в отсортированных по адресу
/// строках образа. Ключ ниже базы дампа «завёрнут» и с адресом не растёт —
/// поэтому ключ переводится в адрес (база одна на образ, любая строка её
/// знает: `addr − rva`), и поиск бинарный по адресу: промах тоже O(log n).
fn row_index_in(rows: &[FunctionRow], rva: u64) -> Option<usize> {
    let first = rows.first()?;
    let addr = va_of(rva, first.addr.wrapping_sub(first.rva));
    let i = rows.partition_point(|r| r.addr < addr);
    rows.get(i).filter(|r| r.rva == rva).map(|_| i)
}

/// UI-V-18 (аудит 2026-09-23): LRU light-снимков без линейного поиска.
/// Раньше каждое касание / удаление искало ключ в `VecDeque` из 2000
/// записей. Теперь очередь хранит `(ключ, штамп)`, а карта — текущий штамп
/// ключа: удаление — снятие из карты, устаревшие записи очереди
/// пропускаются при вытеснении и периодически вычищаются.
#[derive(Debug, Clone, Default)]
struct LightLru {
    order: VecDeque<((u64, u64), u64)>,
    live: std::collections::HashMap<(u64, u64), u64>,
    next: u64,
}

impl LightLru {
    fn len(&self) -> usize {
        self.live.len()
    }

    fn remove(&mut self, key: (u64, u64)) {
        self.live.remove(&key);
        self.compact();
    }

    fn touch(&mut self, key: (u64, u64)) {
        self.next = self.next.wrapping_add(1);
        self.live.insert(key, self.next);
        self.order.push_back((key, self.next));
        self.compact();
    }

    /// Самая давняя живая запись — снимается.
    fn pop_oldest(&mut self) -> Option<(u64, u64)> {
        while let Some((key, stamp)) = self.order.pop_front() {
            if self.live.get(&key) == Some(&stamp) {
                self.live.remove(&key);
                return Some(key);
            }
        }
        None
    }

    fn forget_image(&mut self, image_id: u64) {
        self.live.retain(|(id, _), _| *id != image_id);
        self.compact();
    }

    /// Очередь не растёт без предела из-за устаревших записей.
    fn compact(&mut self) {
        if self.order.len() > 2 * self.live.len() + 64 {
            let live = &self.live;
            self.order.retain(|(key, stamp)| live.get(key) == Some(stamp));
        }
    }
}

/// Первый `mod!name` / `mod!OrdN` в тексте. Модуль — имя файла с точкой
/// (`bar.dll`), чтобы `if (!x)` и `a != b` не считались импортом.
pub fn parse_import_ref(text: &str) -> Option<(String, String)> {
    let bytes = text.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b != b'!' {
            continue;
        }
        let Some(module) = module_suffix(&text[..i]) else {
            continue;
        };
        let Some(symbol) = symbol_prefix(&text[i + 1..]) else {
            continue;
        };
        return Some((module, symbol));
    }
    None
}

fn module_suffix(left: &str) -> Option<String> {
    let start = left
        .char_indices()
        .rev()
        .take_while(|(_, c)| c.is_ascii_alphanumeric() || *c == '.' || *c == '_' || *c == '-')
        .last()
        .map(|(i, _)| i)?;
    let module = &left[start..];
    (module.contains('.') && module.len() > 1).then(|| module.to_owned())
}

fn symbol_prefix(right: &str) -> Option<String> {
    if let Some(n) = parse_ord_token(right) {
        return Some(format!("Ord{n}"));
    }
    let end = right
        .char_indices()
        .take_while(|(_, c)| {
            c.is_ascii_alphanumeric() || *c == '_' || *c == '?' || *c == '@' || *c == '$'
        })
        .last()
        .map(|(i, c)| i + c.len_utf8())?;
    let s = &right[..end];
    (!s.is_empty()).then(|| s.to_owned())
}

fn parse_ord_token(s: &str) -> Option<u16> {
    let rest = s
        .strip_prefix("Ord")
        .or_else(|| s.strip_prefix("ORD"))
        .or_else(|| s.strip_prefix("ord"))?;
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        return None;
    }
    let after = &rest[digits.len()..];
    let next_is_id = after
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_' || c == '?' || c == '@' || c == '$');
    if next_is_id {
        return None;
    }
    digits.parse().ok()
}

fn image_file_matches(img: &ImageTab, module: &str) -> bool {
    if img.name.eq_ignore_ascii_case(module) {
        return true;
    }
    img.path.file_name().is_some_and(|n| n.eq_ignore_ascii_case(module))
}

fn symbol_matches(name: &str, symbol: &str) -> bool {
    if name.eq_ignore_ascii_case(symbol) {
        return true;
    }
    match (ord_number(name), ord_number(symbol)) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    }
}

fn ord_number(s: &str) -> Option<u16> {
    let rest = s
        .strip_prefix("Ord")
        .or_else(|| s.strip_prefix("ORD"))
        .or_else(|| s.strip_prefix("ord"))?;
    let rest = rest.strip_prefix('_').unwrap_or(rest);
    if rest.is_empty() || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    rest.parse().ok()
}

/// Слоёная раскладка: Y = reverse-postorder, X = 0/1 у двух преемников
/// (taken, затем fall). Пустой вход — пустой результат, не фейковый узел.
pub fn layout_cfg(blocks: &[CfgBlock], entry: Option<u32>) -> CfgLayout {
    if blocks.is_empty() {
        return CfgLayout::default();
    }
    let rpo = reverse_postorder(blocks, entry);
    let by_id: BTreeMap<u32, &CfgBlock> = blocks.iter().map(|b| (b.id, b)).collect();
    let mut y_of: BTreeMap<u32, usize> =
        rpo.iter().copied().enumerate().map(|(y, id)| (id, y)).collect();

    // Soft X: taken=0, fall=1 from binary branches; later packed per layer.
    let mut soft_x: BTreeMap<u32, f32> = rpo.iter().copied().map(|id| (id, 0.0)).collect();
    for &id in &rpo {
        let Some(block) = by_id.get(&id) else {
            continue;
        };
        if let [taken, fall] = block.succs.as_slice() {
            soft_x.insert(*taken, 0.0);
            soft_x.insert(*fall, 1.0);
            // IDA-like: put both forward successors on the same layer under the branch.
            let from_y = y_of.get(&id).copied().unwrap_or(0);
            let yt = y_of.get(taken).copied().unwrap_or(0);
            let yf = y_of.get(fall).copied().unwrap_or(0);
            if yt > from_y && yf > from_y {
                let y = from_y + 1;
                y_of.insert(*taken, y);
                y_of.insert(*fall, y);
            }
        }
    }
    // Compact layer ranks to 0..n after sibling merges.
    {
        let mut ranks: Vec<usize> = y_of.values().copied().collect();
        ranks.sort_unstable();
        ranks.dedup();
        let map: BTreeMap<usize, usize> =
            ranks.iter().copied().enumerate().map(|(i, y)| (y, i)).collect();
        for y in y_of.values_mut() {
            *y = map[y];
        }
    }

    // Pack unique slots per layer, ordered by soft_x then id (stable, less overlap).
    let mut by_layer: BTreeMap<usize, Vec<u32>> = BTreeMap::new();
    for &id in &rpo {
        let y = y_of.get(&id).copied().unwrap_or(0);
        by_layer.entry(y).or_default().push(id);
    }
    let mut x_of: BTreeMap<u32, u16> = BTreeMap::new();
    for ids in by_layer.values_mut() {
        ids.sort_by(|a, b| {
            soft_x
                .get(a)
                .copied()
                .unwrap_or(0.0)
                .partial_cmp(&soft_x.get(b).copied().unwrap_or(0.0))
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.cmp(b))
        });
        for (slot, id) in ids.iter().enumerate() {
            x_of.insert(*id, slot as u16);
        }
    }

    let nodes = rpo
        .iter()
        .filter_map(|id| {
            let block = by_id.get(id)?;
            Some(CfgNode {
                id: block.id,
                start: block.start,
                end: block.end,
                x: x_of.get(&block.id).copied().unwrap_or(0),
                y: y_of.get(&block.id).copied().unwrap_or(0),
            })
        })
        .collect();

    let mut edges = Vec::new();
    for &id in &rpo {
        let Some(block) = by_id.get(&id) else {
            continue;
        };
        let from_y = y_of.get(&id).copied().unwrap_or(0);
        let n = block.succs.len();
        for (i, &succ) in block.succs.iter().enumerate() {
            let Some(&to_y) = y_of.get(&succ) else {
                continue;
            };
            let kind = if to_y <= from_y {
                CfgEdgeKind::Back
            } else if n == 1 {
                CfgEdgeKind::Uncond
            } else if i == 0 {
                CfgEdgeKind::Taken
            } else if i == 1 {
                CfgEdgeKind::Fall
            } else {
                CfgEdgeKind::Uncond
            };
            edges.push(CfgEdge { from: id, to: succ, kind });
        }
    }
    CfgLayout { nodes, edges }
}

fn reverse_postorder(blocks: &[CfgBlock], entry: Option<u32>) -> Vec<u32> {
    let by_id: BTreeMap<u32, &CfgBlock> = blocks.iter().map(|b| (b.id, b)).collect();
    let mut visited = BTreeSet::new();
    let mut post = Vec::new();
    if let Some(id) = entry {
        dfs_post(id, &by_id, &mut visited, &mut post);
    }
    for block in blocks {
        dfs_post(block.id, &by_id, &mut visited, &mut post);
    }
    post.reverse();
    post
}

fn dfs_post(
    id: u32,
    by_id: &BTreeMap<u32, &CfgBlock>,
    visited: &mut BTreeSet<u32>,
    post: &mut Vec<u32>,
) {
    if !visited.insert(id) {
        return;
    }
    if let Some(block) = by_id.get(&id) {
        for &succ in &block.succs {
            dfs_post(succ, by_id, visited, post);
        }
    }
    post.push(id);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tab(id: u64, base: u64) -> ImageTab {
        ImageTab {
            image_id: id,
            name: "foo.exe".into(),
            path: PathBuf::from("foo.exe"),
            kind: ImageKind::Pe,
            bits: 64,
            base,
            entry: None,
            sha256: [0u8; 32],
        }
    }

    fn ready_rows(v: &ViewState, image_id: u64) -> &[FunctionRow] {
        match v.functions_of(image_id) {
            Some(LoadState::Ready(rows)) => rows,
            other => panic!("expected Ready rows, got {other:?}"),
        }
    }

    /// F14: `mod!name` с псевдонимом экспорта (второе имя слота) выбирает
    /// функцию слота на вкладке модуля: строка функций знает главное имя,
    /// псевдоним — из имён экспортов воркера (`Msg::DataNames`).
    #[test]
    fn click_import_by_an_export_alias_selects_the_slot_function() {
        let base = 0x1400_0000;
        let mut v = ViewState::new();
        let mut bar = tab(2, base);
        bar.name = "bar.dll".into();
        bar.path = PathBuf::from("bar.dll");
        v.set_project(PathBuf::from("foo.vectre"), vec![tab(1, base), bar]);
        v.set_functions(
            1,
            vec![FunctionRow::folded(base + 0x1000, base, None, Some("main"))],
            None,
        );
        v.set_functions(
            2,
            vec![
                FunctionRow::folded(base + 0x1000, base, None, Some("DllMain")),
                FunctionRow::folded(base + 0x2000, base, None, Some("Alpha")),
            ],
            None,
        );
        assert!(!v.click_import("bar.dll!Beta"), "no export names yet");
        let names = crate::listing_source::DataNames::new(
            Vec::new(),
            vec![("Alpha".into(), base + 0x2000), ("Beta".into(), base + 0x2000)],
        );
        v.set_data_names(2, std::sync::Arc::new(names));
        assert!(v.click_import("bar.dll!Beta"));
        assert_eq!(v.current_tab(), Some(2));
        assert_eq!(v.current_rva(), Some(0x2000));
        assert_eq!(v.current_row().unwrap().name, "Alpha", "the row keeps the primary name");
        v.forget_image(2);
        assert!(v.data_names_of(2).is_none());
    }

    #[test]
    fn function_rows_take_the_bitness_of_their_tab_when_it_is_known() {
        // Строки печатают VA сами: их разрядность — разрядность вкладки, а
        // не догадка по адресам (образ x86 весь ниже 4 GiB и наоборот).
        let mut v = ViewState::default();
        let base = 0x40_0000;
        let row = FunctionRow::folded(base + 0x1000, base, None, None);
        assert_eq!(row.bits, 32, "below 4 GiB the guess is 32");
        assert_eq!(row.clone().with_bits(64).bits, 64);

        // Вкладка с известной разрядностью правит строки при их приходе…
        v.set_project(PathBuf::from("foo.vectre"), vec![tab(1, base)]);
        v.set_functions(1, vec![row.clone()], None);
        assert_eq!(ready_rows(&v, 1)[0].bits, 64, "the tab says 64");

        // …а разрядность, пришедшая позже строк (проба после частичного
        // списка), правит уже лежащие строки. Неизвестная (0) — нет.
        let mut v = ViewState::default();
        let mut unknown = tab(2, base);
        unknown.bits = 0;
        v.set_project(PathBuf::from("foo.vectre"), vec![unknown]);
        v.set_functions_partial(2, vec![row]);
        assert_eq!(ready_rows(&v, 2)[0].bits, 32, "no tab bitness → the guess stays");
        v.set_image_meta(2, 0, base);
        assert_eq!(ready_rows(&v, 2)[0].bits, 32);
        v.set_image_meta(2, 64, base);
        assert_eq!(ready_rows(&v, 2)[0].bits, 64, "meta after rows restamps them");
    }

    #[test]
    fn a_snapshot_leaves_the_functions_rows_and_their_version_alone_and_a_rename_bumps_it() {
        // The rows version is what the Functions index keys on; an autoanalyze
        // lands one snapshot after another and must not re-sort the table on
        // every frame. Only the list itself (rename, reload) bumps it.
        let mut v = ViewState::default();
        let base = 0x1_4000_0000;
        v.set_project(PathBuf::from("foo.vectre"), vec![tab(1, base)]);
        let rows = vec![
            FunctionRow::folded(base + 0x1000, base, None, None),
            FunctionRow::folded(base + 0x2000, base, None, None),
        ];
        v.set_functions(1, rows.clone(), None);
        let rows_v = v.functions_version(1);
        assert!(rows_v > 0, "set_functions bumps the rows version");
        let map_v = v.snapshots_version();

        v.set_snapshot(1, 0x2000, FunctionSnapshot { listing: "l".into(), ..Default::default() });
        assert_eq!(ready_rows(&v, 1), rows.as_slice(), "the rows are untouched");
        assert_eq!(v.functions_version(1), rows_v, "…and so is their version");
        assert_ne!(v.snapshots_version(), map_v, "the snapshot map moved");

        assert!(v.rename_function(1, 0x1000, "parse"));
        assert!(v.functions_version(1) > rows_v, "rename bumps the rows version");
        assert_eq!(ready_rows(&v, 1)[0].name, "parse");
        assert_eq!(ready_rows(&v, 1)[0].bits, 64, "the bits survive a rename");
    }

    /// RV-H H3 (5): a dump's base is its first module; functions below it
    /// (modules below the first, JIT, unpacked regions) each keep a key of
    /// their own. `saturating_sub` collapsed them all onto RVA 0: the row
    /// lookup picked one of them, a rename named all of them after a reload,
    /// a comment or a user function landed at the base.
    #[test]
    fn functions_below_a_dumps_base_keep_their_own_keys() {
        let base = 0x7ff6_0000_0000u64;
        let (low_b, low_a, high) = (0x0000_0200_1000u64, 0x7ff5_1000_0000u64, base + 0x1000);
        let mut v = ViewState::default();
        let mut t = tab(1, base);
        t.kind = ImageKind::Minidump;
        v.set_project(PathBuf::from("d.vectre"), vec![t]);
        let rows: Vec<FunctionRow> = [low_b, low_a, high]
            .into_iter()
            .map(|a| FunctionRow::folded(a, base, None, None))
            .collect();
        v.set_functions(1, rows.clone(), None);
        let keys: BTreeSet<u64> = rows.iter().map(|r| r.rva).collect();
        assert_eq!(keys.len(), 3, "three functions, three keys");
        assert!(!keys.contains(&0), "nothing is keyed at the base");
        for (i, row) in rows.iter().enumerate() {
            assert_eq!(va_of(row.rva, base), row.addr);
            assert_eq!(v.row_index(1, row.rva), Some(i), "{:#x}", row.addr);
            assert!(v.select_function(row.rva));
            assert_eq!(v.current_row().map(|r| r.addr), Some(row.addr));
        }
        assert_eq!(rva_text(rva_of(low_a, base)), format!("-{:X}", base - low_a));
        assert_eq!(rva_text(0x1000), "1000");

        // A rename names that one function, in the rows and in the overlay.
        assert!(v.rename_function(1, rva_of(low_a, base), "jit_a"));
        let names: Vec<&str> = ready_rows(&v, 1).iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, [format!("sub_{low_b:X}").as_str(), "jit_a", &format!("sub_{high:X}")]);
        assert_eq!(
            v.overlay_of_image(1).into_iter().collect::<Vec<_>>(),
            [(rva_of(low_a, base), "jit_a".to_owned())]
        );
        // A reload from disk lands on the right rows too.
        v.replace_overlay([((1, rva_of(low_b, base)), "mod_b".to_owned())].into());
        let names: Vec<&str> = ready_rows(&v, 1).iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, ["mod_b", &format!("sub_{low_a:X}"), &format!("sub_{high:X}")]);

        // A comment below the base survives the tab closing (back to a key)
        // and reopening (key → the same VA).
        assert!(v.set_comment(1, low_a + 4, "jit stub"));
        v.remove_image_tab(1);
        assert_eq!(v.pending_comments_len(), 1);
        let mut t = tab(1, base);
        t.kind = ImageKind::Minidump;
        v.push_image(t);
        v.set_image_meta(1, 64, base);
        assert_eq!(v.comment(1, low_a + 4), Some("jit stub"));
        assert_eq!(v.comment(1, base), None);

        // Make function below the base: its own key, not the base's.
        v.set_functions(1, rows, None);
        assert!(v.add_user_function_row(1, low_a + 0x100));
        let row = v.row_at_addr(1, low_a + 0x100).expect("the user row").clone();
        assert_eq!(row.rva, rva_of(low_a + 0x100, base));
        assert_eq!(v.row_index(1, row.rva).map(|i| ready_rows(&v, 1)[i].addr), Some(row.addr));
    }

    /// RV-H H3: an overlay removed on disk (undo, a name cleared through
    /// MCP) gives the row back its export / PDB name, not `sub_…`.
    #[test]
    fn a_removed_overlay_restores_the_export_name() {
        let base = 0x1_4000_0000;
        let mut v = ViewState::default();
        v.push_image(tab(1, base));
        let rows = vec![
            FunctionRow::folded(base + 0x1000, base, Some("mine"), Some("CreateFileW")),
            FunctionRow::folded(base + 0x2000, base, None, Some("pdb_name")),
        ];
        v.set_functions(1, rows, None);
        v.set_overlay_name(1, 0x1000, "mine");
        assert!(v.rename_function(1, 0x2000, "renamed"));
        let names = |v: &ViewState| -> Vec<String> {
            ready_rows(v, 1).iter().map(|r| r.name.clone()).collect()
        };
        assert_eq!(names(&v), ["mine", "renamed"]);
        v.replace_overlay([((1, 0x2000), "again".to_owned())].into());
        assert_eq!(names(&v), ["CreateFileW", "again"]);
        v.replace_overlay(BTreeMap::new());
        assert_eq!(names(&v), ["CreateFileW", "pdb_name"]);
        // F27: an empty name anywhere is «no overlay», never an empty row.
        v.replace_overlay([((1, 0x2000), "again".to_owned())].into());
        v.replace_overlay([((1, 0x2000), " ".to_owned())].into());
        assert_eq!(names(&v), ["CreateFileW", "pdb_name"]);
        v.set_overlay_name(1, 0x1000, "");
        assert!(v.rename_function(1, 0x2000, "x") && v.rename_function(1, 0x2000, ""));
        assert_eq!(names(&v), ["CreateFileW", "pdb_name"]);
        assert!(v.overlay_of_image(1).is_empty());
    }

    /// MG-4: an agent names (or un-names) a function before its row arrived —
    /// the rows the worker folded with the older overlay get it on arrival.
    #[test]
    fn a_name_given_before_the_rows_lands_on_them() {
        let base = 0x1_4000_0000;
        let mut v = ViewState::default();
        v.push_image(tab(1, base));
        assert!(v.set_function_name(1, 0x1000, "early"));
        assert!(!v.set_function_name(1, 0x1000, " early "), "the same name is no change");
        v.set_overlay_name(1, 0x3000, "stale");
        assert!(v.set_function_name(1, 0x3000, ""), "a clear is a change");
        let rows = vec![
            FunctionRow::folded(base + 0x1000, base, None, Some("plain")),
            FunctionRow::folded(base + 0x3000, base, Some("stale"), Some("p3")),
        ];
        v.set_functions(1, rows, None);
        let names = |v: &ViewState| -> Vec<String> {
            ready_rows(v, 1).iter().map(|r| r.name.clone()).collect()
        };
        assert_eq!(names(&v), ["early", "p3"]);
        // With a row: the row itself, no later fix-up.
        assert!(v.set_function_name(1, 0x1000, ""));
        assert_eq!(names(&v), ["plain", "p3"]);
        assert!(v.unrowed_names.is_empty());
    }

    /// RV-H H4 (6): discovery batches append in place — the work is the
    /// batch, not the list so far (was 64·(1+2+…+k): 323 200 rows walked for
    /// 100 batches, 2.7·10⁷ for mshtml's 1 159). Rows stay sorted, take the
    /// tab's bitness, and a name given before its row lands on it.
    #[test]
    fn discovery_batches_cost_the_batch_not_the_list() {
        let base = 0x1400_0000;
        let mut v = ViewState::new();
        let mut t = tab(1, base);
        t.bits = 32;
        v.set_project(PathBuf::from("b.vectre"), vec![t]);
        assert!(v.set_function_name(1, 64 * 70 * 0x10 + 0x10, "early"));
        let row = |i: u64| FunctionRow::folded(base + 0x10 + i * 0x10, base, None, None);
        for b in 0..100u64 {
            v.extend_functions_partial(1, (b * 64..(b + 1) * 64).map(row).collect());
        }
        assert!(v.row_work <= 2 * 6_400, "rows walked: {}", v.row_work);
        let rows = ready_rows(&v, 1);
        assert_eq!(rows.len(), 6_400);
        assert!(rows.is_sorted_by_key(|r| r.addr));
        assert!(rows.iter().all(|r| r.bits == 32));
        assert_eq!(rows[64 * 70].name, "early");
        assert!(v.unrowed_names.is_empty());
        assert!(!v.functions_final(1), "still partial");
        // A late out-of-order batch still leaves the rows sorted.
        v.extend_functions_partial(
            1,
            vec![row(10_000), FunctionRow::folded(base + 8, base, None, None)],
        );
        let rows = ready_rows(&v, 1);
        assert!(rows.is_sorted_by_key(|r| r.addr) && rows.len() == 6_402);
    }

    /// RV-H H4 (14): «проанализировано» ведётся по ходу — снимки не
    /// пересчитывают строки (прежде каждый снимок автоанализа давал новую
    /// версию карты и пересчёт всех строк на кадр), а счёт всегда равен
    /// прямому перебору: строки со статусом Ready.
    #[test]
    fn the_analyzed_count_follows_snapshots_without_recounting_rows() {
        let base = 0x1400_0000;
        let mut v = ViewState::new();
        v.set_project(PathBuf::from("a.vectre"), vec![tab(1, base)]);
        let rows: Vec<FunctionRow> = (1..=2_000u64)
            .map(|i| FunctionRow::folded(base + i * 0x10, base, None, None))
            .collect();
        v.set_functions(1, rows, None);
        let brute = |v: &ViewState| {
            ready_rows(v, 1)
                .iter()
                .filter(|r| {
                    v.nav_status_of(1, r.rva).is_some_and(|b| b.kind == NavStatusKind::Ready)
                })
                .count()
        };
        let recounts = v.analyzed_recounts;
        let light = FunctionSnapshot { light: true, ..Default::default() };
        for i in 1..=500u64 {
            v.set_snapshot_loading(1, i * 0x10);
            v.set_snapshot(1, i * 0x10, light.clone());
        }
        v.set_snapshot_failed(1, 0x20, "boom");
        v.set_snapshot(1, 0x30, light.clone()); // twice Ready — counted once
        v.set_snapshot_loading(1, 0x40);
        v.clear_snapshot_if_loading(1, 0x40);
        v.set_snapshot(1, 0x9_9990, light.clone()); // no row there
        assert_eq!(v.analyzed_recounts, recounts, "no recount on snapshots");
        assert_eq!(v.analyzed_count(1), brute(&v));
        assert_eq!(v.analyzed_count(1), 498, "500 - failed 0x20 - loading 0x40");
        // The set of rows changes: the count follows.
        assert!(v.remove_user_function_row(1, base + 0x50));
        assert_eq!(v.analyzed_count(1), brute(&v));
        assert_eq!(v.analyzed_count(1), 497);
        v.forget_image(1);
        assert_eq!(v.analyzed_count(1), 0);
    }

    /// RV-H H4: the partial→final switch drops only the transient «image is
    /// not loaded» failures; a Ready status whose light snapshot the LRU
    /// evicted keeps its colour (it was dropped with them before).
    #[test]
    fn the_final_list_keeps_ready_statuses_of_evicted_snapshots() {
        let base = 0x1400_0000;
        let mut v = ViewState::new();
        v.set_project(PathBuf::from("e.vectre"), vec![tab(1, base)]);
        let rows = |n: u64| -> Vec<FunctionRow> {
            (1..=n).map(|i| FunctionRow::folded(base + i * 0x10, base, None, None)).collect()
        };
        v.set_functions_partial(1, rows(10));
        let light = FunctionSnapshot { light: true, ..Default::default() };
        v.set_snapshot(1, 0x10, light.clone());
        v.set_snapshot_failed(1, 0x20, "image is not loaded");
        // Evict 0x10's light snapshot: its nav status stays Ready (D2-B4).
        for i in 0..SNAPSHOTS_LIGHT_CAP as u64 {
            v.set_snapshot(2, i, light.clone());
        }
        assert!(v.snapshot_of(1, 0x10).is_none(), "evicted");
        v.set_functions(1, rows(10), None);
        assert!(
            v.nav_status_of(1, 0x10).is_some_and(|b| b.kind == NavStatusKind::Ready),
            "the evicted Ready keeps its status"
        );
        assert!(v.nav_status_of(1, 0x20).is_none(), "the transient failure is gone");
        assert_eq!(v.analyzed_count(1), 1);
    }

    /// RV-H H3 (18): a reload compares the pending comments once per image,
    /// not a whole image range per comment. 60k comments of a closed tab:
    /// the O(C²) version collected 3.6·10⁹ entries (minutes in debug), this
    /// one sorts through them once.
    #[test]
    fn a_comment_reload_is_linear_in_the_comments() {
        let mut v = ViewState::default();
        v.set_project(PathBuf::from("c.vectre"), Vec::new());
        let many = |text: &str| -> BTreeMap<(u64, u64), String> {
            (0..60_000u64).map(|i| ((1, i * 4), text.to_owned())).collect()
        };
        let started = std::time::Instant::now();
        assert_eq!(v.replace_comments(many("a")), BTreeSet::from([1]));
        assert!(v.replace_comments(many("a")).is_empty(), "nothing changed");
        let mut one_more = many("a");
        one_more.insert((2, 0), "b".into());
        assert_eq!(v.replace_comments(one_more), BTreeSet::from([2]));
        assert_eq!(v.pending_comments_len(), 60_001);
        let took = started.elapsed();
        assert!(took < std::time::Duration::from_secs(10), "three reloads took {took:?}");
    }

    fn scratch(digest_byte: u8, name: &str) -> ImageTab {
        let digest = [digest_byte; 32];
        ImageTab {
            image_id: scratch_image_id(&digest),
            name: name.into(),
            path: PathBuf::from(name),
            kind: ImageKind::Pe,
            bits: 64,
            base: 0x1_4000_0000,
            entry: None,
            sha256: digest,
        }
    }

    #[test]
    fn scratch_ids_come_from_the_digest_and_carry_the_scratch_bit() {
        let a = scratch_image_id(&[0x11; 32]);
        let b = scratch_image_id(&[0x22; 32]);
        assert_eq!(a, scratch_image_id(&[0x11; 32]), "same digest → same id");
        assert_ne!(a, b);
        assert!(is_scratch(a) && is_scratch(b));
        assert!(!is_scratch(1) && !is_scratch(0), "project ids are small redb numbers");
        assert_eq!(a & SCRATCH_ID_BASE, SCRATCH_ID_BASE);
        assert_eq!(scratch_image_id(&[0xff; 32]), SCRATCH_ID_BASE | (u64::MAX >> 1));
    }

    #[test]
    fn a_second_scratch_image_is_added_not_substituted() {
        // Владелец 2026-09-18: второй брошенный модуль без проекта заменял
        // первый, и его анализ пропадал.
        let base = 0x1_4000_0000;
        let mut v = ViewState::default();
        let a = scratch(0xaa, "a.exe");
        let b = scratch(0xbb, "b.exe");
        v.add_scratch(a.clone());
        v.set_functions(
            a.image_id,
            vec![FunctionRow::folded(base + 0x1000, base, Some("alpha"), None)],
            None,
        );
        v.set_snapshot(
            a.image_id,
            0x1000,
            FunctionSnapshot { listing: "alpha list".into(), ..Default::default() },
        );

        v.add_scratch(b.clone());
        assert_eq!(v.images().len(), 2, "both samples are open");
        assert_eq!(v.images()[0].image_id, a.image_id);
        assert_eq!(v.images()[1].image_id, b.image_id);
        assert_eq!(v.current_tab(), Some(b.image_id), "the new sample is selected");
        assert!(v.library_collapsed(), "still no project");
        assert_eq!(
            ready_rows(&v, a.image_id)[0].name,
            "alpha",
            "the first sample keeps its functions"
        );
        assert!(
            matches!(v.snapshot_of(a.image_id, 0x1000), Some(LoadState::Ready(_))),
            "…and its analysis"
        );
        assert!(v.select_tab(a.image_id));
        assert_eq!(v.current_rva(), Some(0x1000), "each tab keeps its own position");
    }

    #[test]
    fn the_same_file_dropped_twice_selects_its_tab() {
        let mut v = ViewState::default();
        let a = scratch(0xaa, "a.exe");
        let b = scratch(0xbb, "b.exe");
        v.add_scratch(a.clone());
        v.add_scratch(b.clone());
        assert_eq!(v.current_tab(), Some(b.image_id));
        // Same digest, dropped from another path: no second tab, just select.
        let mut again = a.clone();
        again.path = PathBuf::from("copy/a.exe");
        v.add_scratch(again);
        assert_eq!(v.images().len(), 2, "no duplicate tab");
        assert_eq!(v.current_tab(), Some(a.image_id), "its existing tab is selected");
        assert_eq!(v.images()[0].path, PathBuf::from("a.exe"), "the open tab is left as is");
    }

    #[test]
    fn opening_a_project_keeps_scratch_tabs() {
        let base = 0x1_4000_0000;
        let mut v = ViewState::default();
        let s = scratch(0xcc, "solo.exe");
        v.add_scratch(s.clone());
        v.set_functions(
            s.image_id,
            vec![FunctionRow::folded(base + 0x1000, base, Some("solo"), None)],
            None,
        );
        v.set_project(PathBuf::from("foo.vectre"), vec![tab(1, base), tab(2, base)]);
        let ids: Vec<u64> = v.images().iter().map(|i| i.image_id).collect();
        assert_eq!(ids, vec![1, 2, s.image_id], "scratch tabs trail the project's images");
        assert_eq!(v.current_tab(), Some(1));
        assert!(!v.library_collapsed());
        assert_eq!(ready_rows(&v, s.image_id)[0].name, "solo", "the scratch analysis is kept");

        // A project with no working tabs yet (how the app opens one): the
        // scratch tab stays current instead of the workspace going empty.
        let mut v = ViewState::default();
        v.add_scratch(s.clone());
        v.set_project(PathBuf::from("foo.vectre"), Vec::new());
        assert_eq!(v.current_tab(), Some(s.image_id));
        assert_eq!(v.images().len(), 1);

        // Closing the project drops its tabs, not the session's scratch tabs.
        v.push_image(tab(1, base));
        assert_eq!(v.current_tab(), Some(1));
        v.close_project();
        let ids: Vec<u64> = v.images().iter().map(|i| i.image_id).collect();
        assert_eq!(ids, vec![s.image_id]);
        assert_eq!(v.current_tab(), Some(s.image_id));
        assert!(v.library_collapsed());
    }

    #[test]
    fn current_functions_with_id_pairs_the_rows_with_the_current_tab() {
        let mut v = ViewState::default();
        assert!(v.current_functions_with_id().is_none(), "no tab → nothing");
        let base = 0x1_4000_0000;
        v.set_project(PathBuf::from("foo.vectre"), vec![tab(1, base), tab(2, base)]);
        v.set_functions(2, vec![FunctionRow::folded(base + 0x1000, base, None, None)], None);
        assert!(v.current_functions_with_id().is_none(), "tab 1 has no rows yet");
        assert!(v.select_tab(2));
        let (id, state) = v.current_functions_with_id().expect("tab 2 rows");
        assert_eq!(id, 2);
        assert!(matches!(state, LoadState::Ready(rows) if rows.len() == 1));
    }

    // --- D2-B4: LRU + nav_status bitmap ------------------------------------

    fn light_snap_with_kinds(kinds: u8) -> FunctionSnapshot {
        FunctionSnapshot { light: true, suspicious_kinds: kinds, ..Default::default() }
    }

    #[test]
    fn nav_status_mirrors_snapshot_state_across_all_setters() {
        let mut v = ViewState::default();
        v.set_snapshot_loading(1, 0x1000);
        assert!(matches!(v.nav_status_of(1, 0x1000), Some(b) if b.kind == NavStatusKind::Loading));
        v.set_snapshot(1, 0x1000, light_snap_with_kinds(0b0101));
        let b = v.nav_status_of(1, 0x1000).expect("Ready mirrors");
        assert_eq!(b.kind, NavStatusKind::Ready);
        assert_eq!(b.suspicious_kinds, 0b0101, "suspicious_kinds propagate to nav_status");
        v.set_snapshot_failed(1, 0x1000, "boom");
        let b = v.nav_status_of(1, 0x1000).expect("Failed mirrors");
        assert_eq!(b.kind, NavStatusKind::Failed);
        assert_eq!(b.suspicious_kinds, 0);
    }

    #[test]
    fn lru_evicts_the_oldest_light_snapshot_but_keeps_nav_status() {
        let mut v = ViewState::default();
        // Заполняем cap + 1 разными адресами.
        for i in 0..SNAPSHOTS_LIGHT_CAP {
            v.set_snapshot(1, i as u64 * 4, light_snap_with_kinds(0));
        }
        assert_eq!(v.snapshots_light_lru_len(), SNAPSHOTS_LIGHT_CAP, "LRU filled to cap");
        // Первый — самый старый — ещё в карте.
        assert!(v.snapshot_of(1, 0).is_some(), "oldest is present before overflow");
        // Ещё один — эвиктит первый.
        v.set_snapshot(1, SNAPSHOTS_LIGHT_CAP as u64 * 4, light_snap_with_kinds(0));
        assert_eq!(v.snapshots_light_lru_len(), SNAPSHOTS_LIGHT_CAP, "cap holds");
        assert!(v.snapshot_of(1, 0).is_none(), "oldest evicted from snapshots");
        assert!(
            v.nav_status_of(1, 0).is_some(),
            "…but nav_status survives — navigator keeps its Ready color"
        );
    }

    #[test]
    fn a_full_snapshot_is_never_evicted_and_upgrades_kick_light_out_of_lru() {
        let mut v = ViewState::default();
        // Light сначала (в LRU), потом апгрейд до full — светлый уходит из LRU.
        v.set_snapshot(1, 0x1000, light_snap_with_kinds(0));
        assert_eq!(v.snapshots_light_lru_len(), 1);
        let full = FunctionSnapshot { light: false, ..Default::default() };
        v.set_snapshot(1, 0x1000, full);
        assert_eq!(v.snapshots_light_lru_len(), 0, "full upgrade removed from LRU");
        // Даже переполнив LRU другими light-функциями, full не эвиктится.
        for i in 1..=SNAPSHOTS_LIGHT_CAP + 5 {
            v.set_snapshot(1, i as u64 * 4, light_snap_with_kinds(0));
        }
        assert!(v.snapshot_of(1, 0x1000).is_some(), "full snapshot survives LRU pressure");
    }

    #[test]
    fn rename_keeps_the_light_snapshot_and_nav_status() {
        // A light snapshot is a status only (no names): a rename keeps it,
        // its LRU slot and the navigator colour.
        let mut v = ViewState::default();
        let base = 0x1_4000_0000;
        v.push_image(tab(1, base));
        v.set_functions(1, vec![FunctionRow::folded(base + 0x1000, base, None, None)], None);
        v.set_snapshot(1, 0x1000, light_snap_with_kinds(0b0010));
        assert!(v.rename_function(1, 0x1000, "parse"));
        assert!(v.snapshot_of(1, 0x1000).is_some(), "the status snapshot stays");
        assert_eq!(v.snapshots_light_lru_len(), 1, "…in its LRU slot");
        let b = v.nav_status_of(1, 0x1000).expect("nav_status kept");
        assert_eq!(b.kind, NavStatusKind::Ready, "rename does not change analysis status");
        assert_eq!(b.suspicious_kinds, 0b0010, "suspicious_kinds survive rename");
    }

    /// RV-H H3 (17): a rename makes every full snapshot of the image stale —
    /// the caller's C, its neighbours in the listing, its xrefs carry the
    /// callee's name. The current one is asked again once and stays on
    /// screen until the reprinted one arrives; a reprint that raced with
    /// another rename is asked again too.
    #[test]
    fn a_rename_makes_every_full_snapshot_of_the_image_stale() {
        let mut v = ViewState::default();
        let base = 0x1_4000_0000;
        v.push_image(tab(1, base));
        let rows: Vec<FunctionRow> = [0x1000, 0x2000]
            .into_iter()
            .map(|r| FunctionRow::folded(base + r, base, None, None))
            .collect();
        v.set_functions(1, rows, None);
        let printed = |names_version| FunctionSnapshot {
            c: "sub_140002000();".into(),
            names_version,
            ..Default::default()
        };
        assert!(v.select_function(0x1000));
        v.set_snapshot(1, 0x1000, printed(v.names_version(1)));
        assert_eq!(v.needs_snapshot(), None, "printed with the current names");

        assert!(v.rename_function(1, 0x2000, "parse"), "the callee, not the shown function");
        assert_eq!(v.needs_snapshot(), Some((1, base + 0x1000, 0x1000)), "the caller reprints");
        assert!(v.has_displayable_snapshot(1, 0x1000), "the old text stays until then");
        v.mark_full_upgrade_pending(1, 0x1000);
        assert_eq!(v.needs_snapshot(), None, "asked once");

        let asked_with = v.names_version(1);
        assert!(v.rename_function(1, 0x2000, "parse2"), "renamed again while printing");
        v.set_snapshot(1, 0x1000, printed(asked_with));
        assert_eq!(v.needs_snapshot(), Some((1, base + 0x1000, 0x1000)), "a stale reprint");
        v.mark_full_upgrade_pending(1, 0x1000);
        v.set_snapshot(1, 0x1000, printed(v.names_version(1)));
        assert_eq!(v.needs_snapshot(), None);

        // A reload that changes a name on disk does the same.
        v.replace_overlay([((1, 0x2000), "from_mcp".to_owned())].into());
        assert_eq!(v.needs_snapshot(), Some((1, base + 0x1000, 0x1000)));
    }

    #[test]
    fn remove_image_tab_clears_nav_status_and_lru_for_that_image() {
        let mut v = ViewState::default();
        let base = 0x1_4000_0000;
        v.push_image(tab(1, base));
        v.push_image(tab(2, base));
        v.set_snapshot(1, 0x1000, light_snap_with_kinds(0));
        v.set_snapshot(2, 0x1000, light_snap_with_kinds(0));
        assert_eq!(v.snapshots_light_lru_len(), 2);
        v.remove_image_tab(1);
        assert_eq!(v.snapshots_light_lru_len(), 1, "only image 1 was purged from LRU");
        assert!(v.nav_status_of(1, 0x1000).is_none(), "nav_status of dropped image cleared");
        assert!(v.nav_status_of(2, 0x1000).is_some(), "…and untouched for the other image");
    }

    /// MG-5: подсветка агента — своя у каждой вкладки, по режимам, с
    /// пределом (вышло бы больше — не тронута), клик пользователя её не
    /// снимает, закрытие вкладки — снимает.
    #[test]
    fn the_agent_highlight_is_per_tab_and_survives_clicks() {
        use vect_mcp::HighlightMode as M;
        let mut v = ViewState::new();
        v.images = vec![tab(1, 0x1_4000_0000), tab(2, 0x1_4000_0000)];
        assert_eq!(v.set_agent_highlight(1, &[3, 1, 2, 2], M::Replace, 8), Ok(3));
        assert_eq!(v.set_agent_highlight(2, &[9], M::Add, 8), Ok(1));
        assert_eq!(v.set_agent_highlight(1, &[4], M::Add, 8), Ok(4));
        assert_eq!(v.set_agent_highlight(1, &[5, 6, 7, 8, 9], M::Add, 8), Err(9));
        assert_eq!(v.agent_highlight_count(1), 4, "an overflow changes nothing");
        assert_eq!(v.set_agent_highlight(1, &[1, 99], M::Clear, 8), Ok(3));
        v.select_listing(0x1_4000_1000);
        assert_eq!(
            v.agent_highlight(1).map(|s| s.iter().copied().collect::<Vec<_>>()),
            Some(vec![2, 3, 4]),
            "a user click leaves the agent highlight alone"
        );
        assert_eq!(v.agent_highlight_count(2), 1, "each tab has its own");
        assert_eq!(v.set_agent_highlight(2, &[], M::Clear, 8), Ok(0));
        assert!(v.agent_highlight(2).is_none());
        v.forget_image(1);
        assert_eq!(v.agent_highlight_count(1), 0, "a closed tab drops its highlight");
    }
}
