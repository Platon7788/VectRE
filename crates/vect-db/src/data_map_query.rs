//! Карта данных модуля (rdex K3, FACTS 21) для листинга, MCP и
//! диагностики. Граница: что за байты и чем доказано — rdex
//! ([`vect_image::Image::module_data_map`], три двери); что из этого
//! следует для программы — здесь: тип и имя строки данных листинга,
//! условное имя заголовочного глобала (`__security_cookie`, `_tls_used` —
//! соглашение MSVC CRT, rdex меток не предлагает), строки диагностики.
//!
//! **Где карта в графе salsa** (F21, вердикт в отчёте пачки): один запрос
//! на модуль ([`module_data_types`], ключ — [`ModuleBase`], как
//! `module_layout`/`module_types`). Карта rdex — транзитна: запрос строит
//! её, сворачивает в компактную проекцию [`DataTypes`] (строка на элемент,
//! доказательство — текстом) и отпускает. Мемо — только проекция: она не
//! вытесняется (не слой L2) и сравнима (откат дат salsa). Полная карта
//! (дерево `DataItem` с доказательствами и значениями) в мемо не живёт:
//! у модуля браузера в дампе она — сотни мегабайт, а держать её было бы
//! некому — ни листингу, ни MCP не нужно больше проекции. Запрос по
//! секции не взят: единица rdex — модуль (заявки ссылаются через секции:
//! группы POGO `.CRT$X*`, поля RTTI), карта секции строила бы модуль
//! заново или резала бы готовый — то же, что проекция.
//!
//! **L1 никогда не читает L2** (MEM-1a): запрос читает только факты образа
//! (типы модуля, карту функций rdex у PE, набор модулей дампа) — ни одного
//! мемо слоя L2. Бюджеты — потолки rdex (`rdex::limits::MAX_DATA_*`):
//! достигнутый — `PE0259` и статус «частично», не отказ.

use std::sync::Arc;

use rdex::facts::{
    DataItem, DataMap, DataMapStatus, GlobalType, HeaderGlobal, HeaderStructure, ItemExtent,
    ItemKind, ModuleSet, PartialReason, ProofStep, ValueOrigin,
};
use vect_image::DataMapDoor;

use crate::{Db, ImageInput, ModuleBase};

#[cfg(test)]
mod tests;

/// Сколько доказательств элемента идёт в текст [`DataTypeRow::proof`]
/// (прочие — числом): подсказке листинга и строке MCP хватает первых.
pub const PROOFS_SHOWN: usize = 3;
/// Длина текста одного доказательства до обрезки.
const PROOF_CHARS: usize = 160;

/// Один элемент карты — строка проекции, в порядке обхода дерева rdex
/// (родитель, затем его дети): по возрастанию начала.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataTypeRow {
    /// Адрес начала и конец (исключая).
    pub start: u64,
    pub end: u64,
    /// Глубина в дереве: 0 — элемент верхнего уровня.
    pub depth: u8,
    /// Вид rdex (`ItemKind::name`: `global`, `structure`, `string`, …).
    pub kind: &'static str,
    /// Тип в написании C (`uintptr_t`, `char[12]`, `IMAGE_TLS_DIRECTORY`,
    /// `Foo[4]`); `None` — у вида типа нет (`unknown`, `vtable`, `rtti`).
    pub ty: Option<String>,
    /// Имя из артефакта (экспорт, импорт, RTTI, структура карты функций) —
    /// как сказал rdex.
    pub name: Option<String>,
    /// Имя по соглашению MSVC CRT для заголовочного элемента без имени из
    /// артефакта (`__security_cookie`, `_tls_index`, `_tls_used`) — наше.
    pub conventional: Option<&'static str>,
    /// Ступень доказательства (`proven`, `inferred`, `candidate`,
    /// `observed (…)`).
    pub tier: String,
    /// Первые [`PROOFS_SHOWN`] доказательств текстом rdex через `; `, и
    /// `(+N more)`; пусто — доказательств нет.
    pub proof: String,
    /// Виды тех же первых [`PROOFS_SHOWN`] доказательств — устойчивые коды
    /// варианта `ProofStep` ([`proof_kind`]: `string_terminator`,
    /// `code_reference`, …; `other` — вид, которого этот VectRE не знает):
    /// по ним подсказка листинга пишет доказательство на языке интерфейса,
    /// а не английским текстом rdex.
    pub proof_kinds: Vec<&'static str>,
    /// Сколько доказательств сверх показанных (то же `N`, что `(+N more)`).
    pub proofs_more: u64,
    /// Конец сказан (`false` — `ItemExtent::AtLeast`: «не меньше»).
    pub stated: bool,
    /// Откуда значение (`file`, `zero-fill`, `dump=file`, `dump≠file`,
    /// `not-captured`, `memory`).
    pub value: &'static str,
    /// Текущее значение ширины указателя у дампа (`DumpValue::word`).
    pub word: Option<u64>,
    /// Сколько спорных заявок rdex оставил на элементе (`PE0257`).
    pub contested: u32,
}

impl DataTypeRow {
    /// Имя для листинга: из артефакта, иначе по соглашению.
    #[must_use]
    pub fn label(&self) -> Option<&str> {
        self.name.as_deref().or(self.conventional)
    }
}

/// Проекция карты данных модуля ([`module_data_types`]).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DataTypes {
    /// База модуля.
    pub base: u64,
    /// Дверь rdex (`file`, `dump-module`, `memory`); `None` — карты нет
    /// (не модуль образа).
    pub door: Option<&'static str>,
    /// Строки по возрастанию начала (обход дерева).
    pub rows: Vec<DataTypeRow>,
    /// Индексы строк верхнего уровня в [`Self::rows`].
    top: Vec<u32>,
    /// `complete` или `partial: …` (потолки и отказавшие источники).
    pub status: String,
    /// Строки диагностики карты — по одной на запись rdex (`PE0244`…`PE0262`
    /// и прочие), с местом: `data map: …` у PE, `data map of <модуль> at
    /// <база>: …` у дампа. Код первым, без выбора по коду.
    pub diagnostics: Vec<String>,
    /// Таблиц CRT найдено / не найдено, обёрток CRT, регистраций `atexit`.
    pub crt_found: usize,
    pub crt_not_found: usize,
    pub crt_wrappers: usize,
    pub atexit: usize,
}

impl DataTypes {
    /// Строки, начинающиеся ровно на `addr`, снаружи внутрь.
    pub fn starting_at(&self, addr: u64) -> &[DataTypeRow] {
        let from = self.rows.partition_point(|r| r.start < addr);
        let to = from + self.rows[from..].iter().take_while(|r| r.start == addr).count();
        &self.rows[from..to]
    }

    /// Элемент верхнего уровня, внутри которого (или на начале которого)
    /// лежит `addr`.
    #[must_use]
    pub fn top_containing(&self, addr: u64) -> Option<&DataTypeRow> {
        let i =
            self.top.partition_point(|&t| self.rows[t as usize].start <= addr).checked_sub(1)?;
        let row = &self.rows[self.top[i] as usize];
        (addr < row.end).then_some(row)
    }

    /// Первая строка с типом или именем, начинающаяся на `addr` (снаружи
    /// внутрь) — то, что листинг показывает строкой данных.
    #[must_use]
    pub fn typed_at(&self, addr: u64) -> Option<&DataTypeRow> {
        self.starting_at(addr).iter().find(|r| r.label().is_some() || r.ty.is_some())
    }

    /// Строк проекции.
    #[must_use]
    pub fn len(&self) -> usize {
        self.rows.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }
}

/// Набор модулей дампа по rdex — раз на образ (вход двери модуля дампа).
/// PE — `None`; отказ rdex — `Some(Err(фраза))`.
#[salsa::tracked(returns(ref))]
pub fn dump_module_set(db: &dyn Db, img: ImageInput) -> Option<Result<Arc<ModuleSet>, String>> {
    let set = crate::cancel::rdex(db, |cancel| img.parsed(db).dump_module_set(cancel));
    set.map(|r| r.map(Arc::new))
}

/// Проекция карты данных модуля с базой `m` (модульный комментарий): PE —
/// дверь по файлу с типами модуля и картой функций rdex; модуль дампа —
/// дверь модуля дампа (база в наборе rdex) или по памяти. Не модуль образа
/// — пустая проекция без двери. Отменяемо (R8): отмена — без memo.
#[salsa::tracked(returns(ref))]
pub fn module_data_types<'db>(db: &'db dyn Db, img: ImageInput, m: ModuleBase<'db>) -> DataTypes {
    let base = m.base(db);
    let image = img.parsed(db);
    let Some(module) = image.module_at(base).filter(|x| x.base == base) else {
        return DataTypes { base, ..DataTypes::default() };
    };
    let place = if image.is_dump() {
        let name = module.name.rsplit_once(['/', '\\']).map_or(module.name.as_str(), |(_, n)| n);
        format!("data map of {name} at {base:#x}")
    } else {
        "data map".to_owned()
    };
    let set = dump_module_set(db, img).as_ref().and_then(|r| r.as_ref().ok()).cloned();
    // Дверь модуля дампа строит типы сама (входов у неё нет): типы модуля
    // здесь — только PE и двери по памяти (замер F21: Engine.dll в дампе
    // 4,0 с с лишним `module_types` против 1,6 с без).
    let dump_door = set.as_ref().is_some_and(|s| s.by_base(base).is_some());
    let types = if dump_door { None } else { crate::module_types(db, img, m).clone() };
    let functions = if image.is_dump() { None } else { crate::function_map(db, img).clone() };
    let built = crate::cancel::rdex(db, |cancel| {
        image.module_data_map(base, types.as_deref(), functions.as_deref(), set.as_deref(), cancel)
    });
    let Some((map, door)) = built else {
        return DataTypes { base, ..DataTypes::default() };
    };
    let mut out = project(&map, door, &place);
    if let Some(Err(why)) = dump_module_set(db, img) {
        // Набор модулей rdex не прочитан: модуль шёл дверью по памяти.
        out.diagnostics
            .push(format!("{place}: dump module set unavailable ({why}); read as memory"));
    }
    out
}

/// Строки диагностики карты данных образа: у PE — его карты (одна на
/// образ); у дампа — пусто: карта строится по модулю, по запросу (листинг,
/// MCP `data_map`), и собрать карты всех модулей ради списка диагностик —
/// десятки секунд и гигабайт на большом дампе (замер F21: `libcef.dll` —
/// 12 с и +1,2 ГиБ пика одна). Строки модулей дампа несёт их проекция
/// ([`DataTypes::diagnostics`]); GUI добавляет их в окно «Диагностики» по
/// мере того, как листинг строит карты.
#[salsa::tracked(returns(ref))]
pub fn data_map_diagnostics(db: &dyn Db, img: ImageInput) -> Vec<String> {
    let image = img.parsed(db);
    if image.is_dump() {
        return Vec::new();
    }
    module_data_types(db, img, ModuleBase::new(db, image.base())).diagnostics.clone()
}

/// [`module_data_types`] модуля, которому принадлежит `addr` (PE — сам
/// образ), или `None` вне модулей.
pub fn data_types_near(db: &dyn Db, img: ImageInput, addr: u64) -> Option<&DataTypes> {
    let base = crate::module_base_of(img.parsed(db), addr)?;
    Some(module_data_types(db, img, ModuleBase::new(db, base)))
}

/// Карта rdex → проекция.
pub(crate) fn project(map: &DataMap, door: DataMapDoor, place: &str) -> DataTypes {
    let base = map.base();
    let mut rows = Vec::new();
    let mut top = Vec::new();
    let mut stack: Vec<(&DataItem, u8)> = map.items().iter().rev().map(|i| (i, 0u8)).collect();
    while let Some((item, depth)) = stack.pop() {
        if depth == 0 {
            top.push(u32::try_from(rows.len()).unwrap_or(u32::MAX));
        }
        rows.push(row(item, base, depth));
        stack.extend(item.children.iter().rev().map(|c| (c, depth.saturating_add(1))));
    }
    let crt = map.crt_tables();
    DataTypes {
        base,
        door: Some(door.key()),
        rows,
        top,
        status: status_text(map.status()),
        diagnostics: map.diagnostics().iter().map(|r| format!("{place}: {r}")).collect(),
        crt_found: crt.found.len(),
        crt_not_found: crt.not_found.len(),
        crt_wrappers: crt.wrappers.len(),
        atexit: map.atexit().len(),
    }
}

fn row(item: &DataItem, base: u64, depth: u8) -> DataTypeRow {
    let mut proof: Vec<String> =
        item.proofs.iter().take(PROOFS_SHOWN).map(|p| clip(&p.to_string())).collect();
    let more = item.proofs.len().saturating_sub(PROOFS_SHOWN) as u64
        + item.repeated_proofs.iter().map(|(_, n)| n).sum::<u64>();
    if more > 0 {
        proof.push(format!("(+{more} more)"));
    }
    let proof_kinds = item.proofs.iter().take(PROOFS_SHOWN).map(proof_kind).collect();
    DataTypeRow {
        start: base.saturating_add(u64::from(item.start)),
        end: base.saturating_add(u64::from(item.end)),
        depth,
        kind: item.kind.name(),
        ty: item.type_text().map(|t| t.into_owned()).or_else(|| structure_type(&item.kind)),
        name: item.name.as_ref().map(|n| n.text.clone()),
        conventional: conventional_name(&item.kind),
        tier: item.tier.to_string(),
        proof: proof.join("; "),
        proof_kinds,
        proofs_more: more,
        stated: matches!(item.extent, ItemExtent::Stated),
        value: value_key(item.value),
        word: item.current.as_ref().and_then(|c| c.word),
        contested: u32::try_from(item.contested.len()).unwrap_or(u32::MAX),
    }
}

/// Устойчивый код вида доказательства rdex (вариант `ProofStep`, без
/// полей): ключ перевода в интерфейсе. Новый вариант rdex — `other`, и
/// подсказка показывает его текст rdex цитатой.
#[must_use]
pub fn proof_kind(step: &ProofStep) -> &'static str {
    match step {
        ProofStep::ReceiverClass { .. } => "receiver_class",
        ProofStep::RttiHierarchy { .. } => "rtti_hierarchy",
        ProofStep::VtableSubobject { .. } => "vtable_subobject",
        ProofStep::VtableSlot { .. } => "vtable_slot",
        ProofStep::ThunkFollowed { .. } => "thunk_followed",
        ProofStep::JumpStubFollowed { .. } => "jump_stub_followed",
        ProofStep::ImportStub { .. } => "import_stub",
        ProofStep::SubobjectUnresolved { .. } => "subobject_unresolved",
        ProofStep::AmbiguousVtable { .. } => "ambiguous_vtable",
        ProofStep::SlotShapeOnly { .. } => "slot_shape_only",
        ProofStep::XfgMatch { .. } => "xfg_match",
        ProofStep::CfgValid => "cfg_valid",
        ProofStep::ObservedInDump { .. } => "observed_in_dump",
        ProofStep::ExportName { .. } => "export_name",
        ProofStep::SymbolName { .. } => "symbol_name",
        ProofStep::VptrStore { .. } => "vptr_store",
        ProofStep::ConstructorStore { .. } => "constructor_store",
        ProofStep::PogoGroup { .. } => "pogo_group",
        ProofStep::Relocation { .. } => "relocation",
        ProofStep::HeaderStated { .. } => "header_stated",
        ProofStep::RttiObject { .. } => "rtti_object",
        ProofStep::PointerTableScan { .. } => "pointer_table_scan",
        ProofStep::JumpTableDispatch { .. } => "jump_table_dispatch",
        ProofStep::CodeReference { .. } => "code_reference",
        ProofStep::PointerReference { .. } => "pointer_reference",
        ProofStep::StringTerminator { .. } => "string_terminator",
        ProofStep::AccessWidth { .. } => "access_width",
        ProofStep::CrtConsumer { .. } => "crt_consumer",
        ProofStep::CrtBracket { .. } => "crt_bracket",
        ProofStep::CrtEmulationCertificate { .. } => "crt_emulation_certificate",
        ProofStep::InitFinalStore { .. } => "init_final_store",
        ProofStep::InitConstructorSummary { .. } => "init_constructor_summary",
        ProofStep::InitAtexitDestructor { .. } => "init_atexit_destructor",
        ProofStep::InitAtexitCall { .. } => "init_atexit_call",
        ProofStep::InitCensusGlobal { .. } => "init_census_global",
        ProofStep::AtexitDecodedEntry { .. } => "atexit_decoded_entry",
        _ => "other",
    }
}

fn clip(text: &str) -> String {
    match text.char_indices().nth(PROOF_CHARS) {
        Some((at, _)) => format!("{}…", &text[..at]),
        None => text.to_owned(),
    }
}

/// Имя заголовочного элемента по соглашению MSVC CRT (то, что линкер
/// называет этим символом в `.pdb`; IDA пишет те же): только для
/// элементов, которые сказал заголовок (`HeaderStated`), — не догадка о
/// байтах, а имя для поля каталога.
fn conventional_name(kind: &ItemKind) -> Option<&'static str> {
    Some(match kind {
        ItemKind::Global { ty: GlobalType::Header(h), .. } => match h {
            HeaderGlobal::SecurityCookie => "__security_cookie",
            HeaderGlobal::TlsIndex => "_tls_index",
            HeaderGlobal::GuardCheckIcall => "__guard_check_icall_fptr",
            _ => return None,
        },
        ItemKind::Structure(HeaderStructure::TlsDirectory) => "_tls_used",
        ItemKind::Structure(HeaderStructure::LoadConfig) => "_load_config_used",
        _ => return None,
    })
}

/// Тип структуры заголовка в написании `winnt.h` (у rdex `type_text` для
/// `Structure` нет).
fn structure_type(kind: &ItemKind) -> Option<String> {
    let ItemKind::Structure(s) = kind else { return None };
    Some(
        match s {
            HeaderStructure::ExportDirectory => "IMAGE_EXPORT_DIRECTORY",
            HeaderStructure::ImportDirectory => "IMAGE_IMPORT_DESCRIPTOR[]",
            HeaderStructure::ImportAddressTable => "IMAGE_THUNK_DATA[]",
            HeaderStructure::DelayImportDirectory => "IMAGE_DELAYLOAD_DESCRIPTOR[]",
            HeaderStructure::ResourceDirectory => "IMAGE_RESOURCE_DIRECTORY",
            HeaderStructure::ExceptionDirectory => "RUNTIME_FUNCTION[]",
            HeaderStructure::BaseRelocations => "IMAGE_BASE_RELOCATION[]",
            HeaderStructure::DebugDirectory => "IMAGE_DEBUG_DIRECTORY[]",
            HeaderStructure::DebugPayload { kind, .. } => return Some(debug_payload_type(*kind)),
            HeaderStructure::TlsDirectory => "IMAGE_TLS_DIRECTORY",
            HeaderStructure::LoadConfig => "IMAGE_LOAD_CONFIG_DIRECTORY",
            HeaderStructure::GuardTable => "IMAGE_GUARD_TABLE",
            HeaderStructure::ClrHeader => "IMAGE_COR20_HEADER",
            _ => return None,
        }
        .to_owned(),
    )
}

fn debug_payload_type(kind: u32) -> String {
    match kind {
        2 => "CV_INFO_PDB70".to_owned(),
        13 => "IMAGE_DEBUG_POGO".to_owned(),
        16 => "IMAGE_DEBUG_REPRO".to_owned(),
        _ => format!("IMAGE_DEBUG_TYPE_{kind}"),
    }
}

fn value_key(origin: ValueOrigin) -> &'static str {
    match origin {
        ValueOrigin::File => "file",
        ValueOrigin::ZeroFill => "zero-fill",
        ValueOrigin::DumpEqualsFile => "dump=file",
        ValueOrigin::DumpDiffers => "dump≠file",
        ValueOrigin::NotCaptured => "not-captured",
        ValueOrigin::Memory => "memory",
        _ => "other",
    }
}

fn status_text(status: &DataMapStatus) -> String {
    match status {
        DataMapStatus::Complete => "complete".to_owned(),
        DataMapStatus::Partial(reasons) => {
            let why: Vec<String> = reasons
                .iter()
                .map(|r| match r {
                    PartialReason::Ceiling { limit, cap, reached, .. } => {
                        format!("{limit} (cap {cap}, reached {reached})")
                    }
                    PartialReason::SourceRefused { source, .. } => format!("{source} refused"),
                    other => format!("{other:?}"),
                })
                .collect();
            format!("partial: {}", why.join(", "))
        }
        other => format!("{other:?}"),
    }
}
