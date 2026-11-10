//! Раскладка данных образа для листинга — запросами: где лежат абсолютные
//! адреса (base relocations), какие слоты данных указывают на другие данные
//! (ссылки «данные → данные»), где vftable'ы и структуры RTTI модуля, где
//! `UNWIND_INFO` x64.
//!
//! Граница с rdex: что за байты — RTTI, vftable, их экстенты и имена
//! (`??_7Foo@@6B@`), — говорит rdex: типы — `recover_types_*` без карты
//! функций ([`vect_image::Image::module_types`], R17.2), прочие именованные
//! структуры — карта функций (у PE — общая [`crate::function_map`], у модуля
//! дампа — [`vect_image::Image::dump_module_map`]); цепочку релокаций читает
//! `vect-image`. Что из этого следует для программы — «этот слот —
//! указатель на те данные, и значит, у тех данных есть ссылка», — здесь.
//!
//! Всё считается один раз на образ (или на модуль дампа — RTTI), лениво:
//! листинг спрашивает только то, что видно.

use rdex::facts::{Abi, DataKind, DataSymbol, RttiKind, TypeInfo};

use crate::data_query::{DataRef, DataRefKind, DataRefs};
use crate::{Db, ImageInput};

/// Слоты-указатели по base relocations, по возрастанию адреса (см.
/// [`vect_image::PointerRelocations`]). У дампа — модуль за модулем из
/// захваченных страниц; отменяемо (R8, `crate::cancel`).
#[salsa::tracked(returns(ref))]
pub fn pointer_relocations(db: &dyn Db, img: ImageInput) -> vect_image::PointerRelocations {
    crate::cancel::rdex(db, |cancel| img.parsed(db).pointer_relocations(cancel))
}

/// Диагностика образа, которую видит пользователь (баннер листинга):
/// [`vect_image::Image::diagnostics`] открытия и, у дампа, что сказал обход
/// цепочки релокаций каждого модуля — строки [`pointer_relocations`]
/// `refused` (`relocation directory of <модуль> at <база>: PE1001: …`,
/// срез у потолка `PE0134`, отказ — все, как есть, без выбора по коду; F26).
///
/// Почему здесь, а не при открытии: модуль дампа обходится над
/// `PeImage::from_mapped_memory_with` — чтением всех его страниц (у
/// msedge.dll — треть гигабайта, 274 мс), а обход одной директории дал бы
/// другой потолок записей, не тот, по которому режутся слоты. Этот обход и
/// так делает первый чанк листинга (`pointer_relocations` — для строк
/// данных) раньше баннера, так что ответ здесь — из memo, без второго
/// обхода. У PE те же строки уже в `Image::diagnostics` (F12b), и второй
/// раз они не добавляются. Отмена — как у `pointer_relocations`.
///
/// F17: у дампа — и что сказал обход его куч ([`crate::dump_heaps`]):
/// отказы и заметки rdex строкой на код ([`vect_image::heap_diagnostics`]),
/// после строк релокаций. Обход здесь и случается в GUI — в фоне, в
/// задании баннера (см. `heaps_query`).
/// Что сказали читатели семян rdex ([`vect_image::Image::seed_diagnostics_with`]):
/// строки появляются, когда семена прочитаны. Продукт кэша анализа (CAS-1b).
#[salsa::tracked(returns(ref))]
pub fn seed_diagnostics(db: &dyn Db, img: ImageInput) -> Vec<String> {
    crate::cache::serve::<crate::cache::products::SeedNotes>(db, img, 0, || {
        seed_diagnostics_compute(db, img)
    })
}

/// Тело [`seed_diagnostics`] — без кэша.
pub(crate) fn seed_diagnostics_compute(db: &dyn Db, img: ImageInput) -> Vec<String> {
    let image = img.parsed(db);
    crate::cancel::rdex(db, |c| image.seed_diagnostics_with(c)).to_vec()
}

#[salsa::tracked(returns(ref))]
pub fn image_diagnostics(db: &dyn Db, img: ImageInput) -> Vec<String> {
    let image = img.parsed(db);
    let mut out = image.diagnostics().to_vec();
    // CAS-1b: отказы читателей семян — лениво, вместе с семенами.
    out.extend(seed_diagnostics(db, img).iter().cloned());
    out.extend(crate::pdb_query::debug_directory_diagnostics(db, img).iter().cloned());
    if let crate::PdbStatus::Rejected(message) = crate::pdb_status(db, img) {
        out.push(message.clone());
    }
    if let Err(message) = crate::pdb_query::pdb_symbols(db, img) {
        out.push(message.clone());
    }
    if image.is_dump() {
        out.extend(pointer_relocations(db, img).refused.iter().cloned());
        if let Some(heaps) = crate::dump_heaps(db, img).heaps() {
            out.extend(vect_image::heap_diagnostics(heaps));
        }
    }
    out
}

/// Места base relocations внутри кода, по возрастанию адреса
/// ([`vect_image::Image::code_relocations`]): по ним отпечаток функции
/// ([`crate::fingerprints`]) маскирует абсолютные адреса в инструкциях.
#[salsa::tracked(returns(ref))]
pub fn code_relocations(db: &dyn Db, img: ImageInput) -> vect_image::PointerRelocations {
    crate::cancel::rdex(db, |cancel| img.parsed(db).code_relocations(cancel))
}

/// Секция в индексе [`section_index`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SectionSpan {
    pub start: u64,
    pub end: u64,
    pub executable: bool,
}

/// Секции образа по возрастанию начала — для поиска двоичным поиском (у
/// дампа их 10^4–10^5, и порядок в `Image::sections` — не по адресу:
/// модули впереди).
#[salsa::tracked(returns(ref))]
pub fn section_index(db: &dyn Db, img: ImageInput) -> Vec<SectionSpan> {
    let mut out: Vec<SectionSpan> = img
        .parsed(db)
        .sections()
        .iter()
        .filter(|s| s.end > s.start)
        .map(|s| SectionSpan { start: s.start, end: s.end, executable: s.executable })
        .collect();
    out.sort_by_key(|s| s.start);
    out
}

/// Секция, содержащая `addr`, в отсортированном индексе.
pub fn section_at(index: &[SectionSpan], addr: u64) -> Option<&SectionSpan> {
    let i = index.partition_point(|s| s.start <= addr).checked_sub(1)?;
    index.get(i).filter(|s| addr < s.end)
}

/// Ссылки «данные → данные»: слот по релокации (в неисполняемой секции
/// модуля — см. [`vect_image::Image::pointer_relocations`]; в коде
/// релокации стоят внутри инструкций, а таблицы `switch` уже названы
/// ссылкой кода), значение которого — адрес внутри секций образа
/// ([`DataRefKind::Pointer`], `from` — слот, `size` — ширина указателя).
/// От discovery запрос не зависит — это факт о байтах, он есть и до конца
/// анализа.
#[salsa::tracked(returns(ref))]
pub fn data_pointer_refs(db: &dyn Db, img: ImageInput) -> DataRefs {
    let image = img.parsed(db);
    let ptr = (image.bits() / 8) as usize;
    let index = section_index(db, img);
    let mut refs = Vec::new();
    for &site in &pointer_relocations(db, img).sites {
        let Some(sec) = section_at(index, site) else { continue };
        if site.saturating_add(ptr as u64) > sec.end {
            continue;
        }
        let Some(value) = read_ptr(image, site, ptr) else { continue };
        if section_at(index, value).is_some() {
            refs.push(DataRef {
                to: value,
                from: site,
                kind: DataRefKind::Pointer,
                size: ptr as u8,
            });
        }
    }
    DataRefs::from_refs(refs)
}

/// Сколько байт данных просматривает [`fallback_pointer_refs`] у образа без
/// релокаций — потолок на случай дампа без модулей с `.reloc`.
const FALLBACK_SCAN_MAX: u64 = 256 << 20;

/// Образ без единой релокации (x64 EXE без `DYNAMIC_BASE`, снятая
/// `.reloc`): слоты-указатели угадываются по цели — выровненный слот в
/// неисполняемой секции, значение которого — начало функции (`funcs`,
/// отсортированы) или строки (`strings`, по адресу). Цель, которую ничто
/// не называет, так не признаётся: без релокации это число, а не адрес.
pub(crate) fn fallback_pointer_refs(
    db: &dyn Db,
    img: ImageInput,
    funcs: &[u64],
    strings: &[crate::FoundString],
) -> Vec<DataRef> {
    let relocs = pointer_relocations(db, img);
    if !relocs.sites.is_empty() || !relocs.refused.is_empty() {
        return Vec::new();
    }
    let image = img.parsed(db);
    let ptr = (image.bits() / 8) as usize;
    let index = section_index(db, img);
    let known = |v: u64| {
        funcs.binary_search(&v).is_ok() || strings.binary_search_by_key(&v, |s| s.addr).is_ok()
    };
    let mut out = Vec::new();
    let mut budget = FALLBACK_SCAN_MAX;
    for sec in index.iter().filter(|s| !s.executable) {
        // RV-B (11): секция у потолка адресного пространства (регион
        // дампа) — выровненного слота в ней нет, а не переполнение.
        let Some(start) = sec.start.checked_next_multiple_of(ptr as u64) else { continue };
        let len = sec.end.saturating_sub(start).min(budget);
        budget -= len;
        // F12 (rdex 12): отрезки байт, которые образ держит, а не плоский
        // буфер секции. Слот целиком в заполнении нулями — значение 0, не
        // указатель; слот на краю отрезка читается `read_ptr` (нули хвоста
        // секции — нули, байт вне образа — не слот). Слоты те же, что у
        // плоского скана.
        let end = start + len - len % ptr as u64;
        for stretch in image.stretches(start, len) {
            let s_end = stretch.addr + stretch.bytes.len() as u64;
            let first = stretch.addr - (stretch.addr - start) % ptr as u64;
            let mut slot = first;
            while slot < s_end && slot + ptr as u64 <= end {
                let value = if slot >= stretch.addr && slot + ptr as u64 <= s_end {
                    let off = (slot - stretch.addr) as usize;
                    let mut v = [0u8; 8];
                    v[..ptr].copy_from_slice(&stretch.bytes[off..off + ptr]);
                    Some(u64::from_le_bytes(v))
                } else {
                    read_ptr(image, slot, ptr)
                };
                if let Some(value) = value
                    && value != 0
                    && known(value)
                {
                    out.push(DataRef {
                        to: value,
                        from: slot,
                        kind: DataRefKind::Pointer,
                        size: ptr as u8,
                    });
                }
                slot += ptr as u64;
            }
        }
        if budget == 0 {
            break;
        }
    }
    out
}

fn read_ptr(image: &vect_image::Image, at: u64, ptr: usize) -> Option<u64> {
    let b = image.bytes_at(at, ptr)?;
    let mut v = [0u8; 8];
    v[..ptr].copy_from_slice(&b);
    Some(u64::from_le_bytes(v))
}

/// База модуля — ключ запроса RTTI модуля.
#[salsa::interned(debug)]
pub struct ModuleBase<'db> {
    #[returns(copy)]
    pub base: u64,
}

/// Что за структура rdex назвал.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LayoutKind {
    /// Точка адреса vftable (`??_7Foo@@6B@`): слоты за ней.
    VTable,
    /// `TypeDescriptor` (`??_R0`).
    TypeDescriptor,
    /// `RTTIBaseClassDescriptor` (`??_R1`).
    BaseClassDescriptor,
    /// `RTTIBaseClassArray` (`??_R2`).
    BaseClassArray,
    /// `RTTIClassHierarchyDescriptor` (`??_R3`).
    ClassHierarchyDescriptor,
    /// `RTTICompleteObjectLocator` (`??_R4`).
    CompleteObjectLocator,
    /// Другая именованная структура (Itanium `_ZTI`/`_ZTS`, таблица Guard,
    /// каталог TLS, конфигурация загрузки, каталог экспорта…).
    Other,
}

/// Одна именованная структура данных модуля.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LayoutItem {
    pub start: u64,
    /// Конец, если он где-то сказан (у vftable — за последним слотом).
    pub end: Option<u64>,
    /// Имя в написании линкера/RTTI (`??_7Foo@@6B@`, `_tls_used`).
    pub symbol: String,
    pub kind: LayoutKind,
}

/// Именованные структуры модуля по возрастанию адреса.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LayoutItems {
    items: Vec<LayoutItem>,
}

impl LayoutItems {
    pub fn all(&self) -> &[LayoutItem] {
        &self.items
    }

    /// Структура, начинающаяся ровно на `addr`.
    pub fn at(&self, addr: u64) -> Option<&LayoutItem> {
        let i = self.items.partition_point(|x| x.start < addr);
        self.items.get(i).filter(|x| x.start == addr)
    }

    /// Первая структура с началом в `(after, before)`.
    pub fn next_start(&self, after: u64, before: u64) -> Option<u64> {
        let i = self.items.partition_point(|x| x.start <= after);
        self.items.get(i).map(|x| x.start).filter(|&s| s < before)
    }

    /// Структура с известным концом, внутри которой (не на начале) лежит
    /// `addr`.
    pub fn containing(&self, addr: u64) -> Option<&LayoutItem> {
        let i = self.items.partition_point(|x| x.start < addr);
        self.items[..i].iter().rev().take(8).find(|x| x.end.is_some_and(|e| addr < e))
    }
}

/// Вид по записи карты rdex (прочие структуры: RTTI идёт из типов,
/// [`rtti_items`]): vftable — по `DataKind`, слот IAT — не здесь.
fn layout_kind(kind: DataKind) -> Option<LayoutKind> {
    Some(match kind {
        DataKind::VTable => LayoutKind::VTable,
        DataKind::IatSlot => return None,
        _ => LayoutKind::Other,
    })
}

/// Вид объекта RTTI по типам rdex (`RttiObject::kind`, `Abi`) — F30:
/// прежде угадывался по префиксу имени `??_R0`..`??_R4`. Раскладка полей
/// листинга — MSVC, поэтому объекты Itanium (`_ZTI`, `_ZTV`, …) — `Other`.
fn rtti_layout_kind(abi: Abi, kind: RttiKind) -> LayoutKind {
    if abi != Abi::Msvc {
        return LayoutKind::Other;
    }
    match kind {
        RttiKind::TypeDescriptor => LayoutKind::TypeDescriptor,
        RttiKind::BaseClassDescriptor => LayoutKind::BaseClassDescriptor,
        RttiKind::BaseClassArray => LayoutKind::BaseClassArray,
        RttiKind::ClassHierarchyDescriptor => LayoutKind::ClassHierarchyDescriptor,
        RttiKind::CompleteObjectLocator => LayoutKind::CompleteObjectLocator,
        _ => LayoutKind::Other,
    }
}

/// vftable'ы, RTTI и прочие именованные структуры модуля с базой `m`.
/// Модуль, которого rdex не принял, — пусто.
///
/// R17.2: RTTI — из типов rdex (`recover_types_*`, [`rtti_items`]) без
/// сборки карты функций ради них: прежде здесь строилась вторая, полная
/// карта с восстановлением типов (`FunctionMap::of_with_type_recovery`) —
/// 740 мс на mshtml.dll против 109 мс одних типов. Прочие структуры
/// (конфигурация загрузки, таблицы Guard/SafeSEH, TLS, каталог экспорта,
/// экспортируемые данные) типов не требуют: у PE они из общей
/// [`crate::function_map`] (её строит и свёртка имён), у модуля дампа — из
/// его карты над памятью с уже готовыми типами (двери без карты у rdex нет,
/// просьба R23). Ответ тот же, что у прежней карты с типами, кроме одного:
/// на адресе, который карта знает дважды — структурой RTTI и экспортом
/// данных, — остаётся структура RTTI
/// (`facts_query_test::module_layout_equals_the_map_with_type_recovery`).
#[salsa::tracked(returns(ref))]
pub fn module_layout<'db>(db: &'db dyn Db, img: ImageInput, m: ModuleBase<'db>) -> LayoutItems {
    let base = m.base(db);
    let image = img.parsed(db);
    let Some(module) = image.module_at(base).filter(|x| x.base == base) else {
        return LayoutItems::default();
    };
    let end = module.base.saturating_add(module.size);
    // R8: отменяемо (`crate::cancel`), отказ — отмена запроса без memo.
    // MCP-2: типы модуля — общий запрос (их читают и инструменты классов).
    let types = crate::module_types(db, img, m).clone();
    // RTTI — первыми: на одном адресе структура из типов (vftable с концом
    // слотов) сильнее записи карты о том же месте — экспортируемых данных
    // (msvcp140 экспортирует свои vftable'ы: прежняя карта оставляла от них
    // `Other` без конца). Сортировка устойчива, дедуп — первое по адресу.
    let mut items = types.as_deref().map(|t| rtti_items(t, end)).unwrap_or_default();
    items.sort_by(|a, b| a.start.cmp(&b.start).then(a.symbol.cmp(&b.symbol)));
    let rtti = items.len();
    let mut other = |map_base: u64, data: &[DataSymbol]| {
        let at = |rva: u32| map_base.saturating_add(u64::from(rva));
        items.extend(data.iter().filter(|d| !is_rtti(d.kind)).filter_map(|d| {
            let kind = layout_kind(d.kind)?;
            Some(LayoutItem {
                start: at(d.start),
                end: d.extent.as_ref().map(|r| at(r.end)).filter(|&e| e > at(d.start)),
                symbol: d.name.clone(),
                kind,
            })
        }));
    };
    if image.dump_meta().is_none() {
        if let Some(map) = crate::function_map(db, img) {
            other(map.base(), map.data());
        }
    } else if let Some(map) =
        crate::cancel::rdex(db, |cancel| image.dump_module_map(base, types.as_deref(), cancel))
    {
        other(map.base(), map.data());
    }
    items[rtti..].sort_by(|a, b| a.start.cmp(&b.start).then(a.symbol.cmp(&b.symbol)));
    items.sort_by_key(|x| x.start);
    items.dedup_by_key(|x| x.start);
    LayoutItems { items }
}

/// Структура RTTI в карте rdex — её даёт [`rtti_items`] из типов.
fn is_rtti(kind: DataKind) -> bool {
    matches!(kind, DataKind::VTable | DataKind::Rtti | DataKind::TypeDescriptor)
}

/// vftable'ы, объекты RTTI и дескрипторы типов из `TypeInfo` rdex — те же
/// символы и экстенты, что карта rdex выводит из тех же типов (её
/// `rtti_data`): vftable — от символа до конца слотов, объект RTTI — его
/// длина, `TypeDescriptor` MSVC (`??_R0`) — `pVFTable`, `spare`, имя с NUL;
/// дескриптор, который уже объект класса, второй раз не идёт. Адрес вне
/// модуля `[image_base, end)` отброшен, как у карты.
fn rtti_items(types: &TypeInfo, end: u64) -> Vec<LayoutItem> {
    let base = types.image_base;
    let width: u64 = if types.is_64_bit { 8 } else { 4 };
    let inside = |va: u64| (base..end).contains(&va);
    let mut out = Vec::new();
    for v in &types.vtables {
        let Some(symbol) = &v.symbol else { continue };
        if !inside(v.symbol_va) {
            continue;
        }
        let slots = u64::try_from(v.slots.len()).unwrap_or(u64::MAX);
        let stop =
            slots.checked_mul(width).and_then(|n| v.va.checked_add(n)).filter(|_| inside(v.va));
        out.push(LayoutItem {
            start: v.symbol_va,
            end: stop.filter(|&e| e > v.symbol_va),
            symbol: symbol.clone(),
            kind: LayoutKind::VTable,
        });
    }
    let mut owned = std::collections::BTreeSet::new();
    for class in &types.classes {
        for object in &class.rtti_objects {
            owned.insert(object.va);
            let kind = rtti_layout_kind(class.abi, object.kind);
            if inside(object.va) {
                out.push(LayoutItem {
                    start: object.va,
                    end: object.va.checked_add(u64::from(object.len)).filter(|&e| e > object.va),
                    symbol: object.symbol.clone(),
                    kind,
                });
            }
        }
    }
    for d in &types.type_descriptors {
        if owned.contains(&d.va) || !inside(d.va) {
            continue;
        }
        let kind = rtti_layout_kind(d.abi, RttiKind::TypeDescriptor);
        let len = (kind == LayoutKind::TypeDescriptor)
            .then(|| u64::try_from(d.raw_name.len()).ok()?.checked_add(1 + 2 * width))
            .flatten();
        out.push(LayoutItem {
            start: d.va,
            end: len.and_then(|n| d.va.checked_add(n)).filter(|&e| e > d.va),
            symbol: d.symbol.clone(),
            kind,
        });
    }
    out
}

/// Структуры модуля, которому принадлежит `addr` (PE — сам образ), или
/// `None` вне модулей.
pub fn layout_near(db: &dyn Db, img: ImageInput, addr: u64) -> Option<&LayoutItems> {
    let base = module_base_of(img.parsed(db), addr)?;
    Some(module_layout(db, img, ModuleBase::new(db, base)))
}

/// Ссылки полей-RVA модуля с базой `m` (x64): поля структур RTTI —
/// `pTypeDescriptor`/`pClassDescriptor`/`pSelf` у COL, `pBaseClassArray` у
/// CHD, элементы BCA, `pTypeDescriptor`/`pClassDescriptor` у BCD — и у PE
/// поле `UnwindInfoAddress` записей `.pdata`. Начало и конец функции в
/// `.pdata` — не ссылки на данные: это код (функции у него свои `CODE
/// XREF`), а метка данных на начале фрагмента превратила бы его в `db`.
/// [`DataRefKind::Rva`], `from` — поле. Цель — адрес внутри секций. У x86
/// поля RTTI — абсолютные адреса с релокациями ([`data_pointer_refs`]).
/// Ссылки внутри модуля — поэтому по модулю, как [`module_layout`].
#[salsa::tracked(returns(ref))]
pub fn module_rva_refs<'db>(db: &'db dyn Db, img: ImageInput, m: ModuleBase<'db>) -> DataRefs {
    let image = img.parsed(db);
    if image.bits() != 64 {
        return DataRefs::default();
    }
    let base = m.base(db);
    let index = section_index(db, img);
    let rd = |at: u64| {
        image.bytes_at(at, 4).map(|b| u64::from(u32::from_le_bytes([b[0], b[1], b[2], b[3]])))
    };
    let mut refs = Vec::new();
    let mut field = |from: u64| {
        if let Some(rva) = rd(from).filter(|&r| r != 0) {
            let to = base.saturating_add(rva);
            if section_at(index, to).is_some() {
                refs.push(DataRef { to, from, kind: DataRefKind::Rva, size: 4 });
            }
        }
    };
    for item in module_layout(db, img, m).all() {
        rtti_rva_fields(item, &mut field);
    }
    // `UnwindInfoAddress` записей директории исключений модуля (место — из
    // заголовков, `Image::exception_directory_at`, F30; не секция по имени
    // `.pdata`); RVA с битом `RUNTIME_FUNCTION_INDIRECT` — другая запись.
    if let Some((start, end)) = image.exception_directory_at(base) {
        for at in (start..end.saturating_sub(11)).step_by(12) {
            if rd(at) == Some(0) && rd(at + 4) == Some(0) {
                break;
            }
            if rd(at + 8)
                .is_some_and(|u| u & u64::from(rdex::facts::RUNTIME_FUNCTION_INDIRECT) == 0)
            {
                field(at + 8);
            }
        }
    }
    DataRefs::from_refs(refs)
}

/// Поля-RVA структуры RTTI x64 `item` — адреса, по одному в `field`:
/// `pTypeDescriptor`/`pClassDescriptor`/`pSelf` у COL (+12/+16/+20),
/// `pBaseClassArray` у CHD (+12), `pTypeDescriptor`/`pClassDescriptor` у BCD
/// (+0/+24), элементы BCA. Адрес поля — `checked_add` (RV-B, находка 21):
/// структура у потолка адресного пространства (модуль дампа там, где его
/// положил писатель) не роняет запрос переполнением — поле за потолком
/// пропускается.
fn rtti_rva_fields(item: &LayoutItem, field: impl FnMut(u64)) {
    let at = item.start;
    let offsets: &[u64] = match item.kind {
        LayoutKind::CompleteObjectLocator => &[12, 16, 20],
        LayoutKind::ClassHierarchyDescriptor => &[12],
        LayoutKind::BaseClassDescriptor => &[0, 24],
        LayoutKind::BaseClassArray => {
            let end = item.end.unwrap_or(at.saturating_add(4));
            (at..end).step_by(4).for_each(field);
            return;
        }
        _ => &[],
    };
    offsets.iter().filter_map(|&o| at.checked_add(o)).for_each(field);
}

/// [`module_rva_refs`] модуля, которому принадлежит `addr`.
pub fn rva_refs_near(db: &dyn Db, img: ImageInput, addr: u64) -> Option<&DataRefs> {
    let base = module_base_of(img.parsed(db), addr)?;
    Some(module_rva_refs(db, img, ModuleBase::new(db, base)))
}

/// База модуля, содержащего `addr` (из содержащих — с наибольшей базой).
/// Двоичный поиск [`vect_image::Image::module_at`], не обход модулей: зовут
/// на каждую строку листинга (RV-B, находка 22).
pub fn module_base_of(image: &vect_image::Image, addr: u64) -> Option<u64> {
    image.module_at(addr).map(|m| m.base)
}

/// `UNWIND_INFO` x64 — адреса из записей `.pdata` (`UnwindInfoAddress` без
/// бита `RUNTIME_FUNCTION_INDIRECT`), по возрастанию, без повторов. Таблица
/// — та, что rdex прочитал из директории исключений при открытии
/// ([`vect_image::FunctionBounds::unwind_info`]; RV-B, граница rdex 29), а
/// не байты секции с именем `.pdata`: у PE и у каждого модуля дампа с
/// захваченными заголовками одинаково. У x86 — пусто (`.pdata` нет).
#[salsa::tracked(returns(ref))]
pub fn unwind_infos(db: &dyn Db, img: ImageInput) -> Vec<u64> {
    let mut out: Vec<u64> =
        img.parsed(db).function_bounds_slice().iter().filter_map(|b| b.unwind_info).collect();
    out.sort_unstable();
    out.dedup();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_kinds_follow_the_typed_rtti_kinds() {
        assert_eq!(layout_kind(DataKind::VTable), Some(LayoutKind::VTable));
        assert_eq!(layout_kind(DataKind::IatSlot), None, "imports are named elsewhere");
        let msvc = |k| rtti_layout_kind(Abi::Msvc, k);
        assert_eq!(msvc(RttiKind::CompleteObjectLocator), LayoutKind::CompleteObjectLocator);
        assert_eq!(msvc(RttiKind::TypeDescriptor), LayoutKind::TypeDescriptor);
        assert_eq!(msvc(RttiKind::ClassHierarchyDescriptor), LayoutKind::ClassHierarchyDescriptor);
        assert_eq!(msvc(RttiKind::BaseClassArray), LayoutKind::BaseClassArray);
        assert_eq!(msvc(RttiKind::BaseClassDescriptor), LayoutKind::BaseClassDescriptor);
        assert_eq!(
            rtti_layout_kind(Abi::Itanium, RttiKind::TypeDescriptor),
            LayoutKind::Other,
            "the listing lays out MSVC structures only"
        );
    }

    #[test]
    fn items_answer_at_next_and_containing() {
        let item = |start, end: Option<u64>, symbol: &str| LayoutItem {
            start,
            end,
            symbol: symbol.into(),
            kind: LayoutKind::Other,
        };
        let l = LayoutItems {
            items: vec![
                item(0x10, Some(0x20), "a"),
                item(0x30, None, "b"),
                item(0x40, Some(0x48), "c"),
            ],
        };
        assert_eq!(l.at(0x30).map(|x| x.symbol.as_str()), Some("b"));
        assert!(l.at(0x31).is_none());
        assert_eq!(l.next_start(0x10, 0x100), Some(0x30));
        assert_eq!(l.next_start(0x30, 0x40), None, "the bound is exclusive");
        assert_eq!(l.containing(0x18).map(|x| x.symbol.as_str()), Some("a"));
        assert!(l.containing(0x10).is_none(), "the start is not inside");
        assert!(l.containing(0x35).is_none(), "no stated end: nothing is inside");
    }

    /// RV-B (21): поля RTTI структуры в последних байтах адресного
    /// пространства — поле за потолком пропускается, а не переполняет.
    #[test]
    fn rtti_fields_near_the_top_of_the_address_space_do_not_overflow() {
        let item = |start, kind, end| LayoutItem { start, end, symbol: String::new(), kind };
        let fields = |i: &LayoutItem| {
            let mut out = Vec::new();
            rtti_rva_fields(i, |a| out.push(a));
            out
        };
        let top = u64::MAX - 15;
        assert_eq!(
            fields(&item(top, LayoutKind::CompleteObjectLocator, None)),
            vec![top + 12],
            "+16 and +20 are past the top"
        );
        assert_eq!(fields(&item(top, LayoutKind::BaseClassDescriptor, None)), vec![top]);
        assert_eq!(
            fields(&item(u64::MAX - 3, LayoutKind::BaseClassArray, None)),
            vec![u64::MAX - 3]
        );
        assert_eq!(
            fields(&item(0x1000, LayoutKind::BaseClassArray, Some(0x100C))),
            vec![0x1000, 0x1004, 0x1008]
        );
        assert_eq!(fields(&item(0x1000, LayoutKind::ClassHierarchyDescriptor, None)), vec![0x100C]);
        assert!(fields(&item(0x1000, LayoutKind::VTable, None)).is_empty());
    }

    #[test]
    fn section_at_is_a_binary_search_over_sorted_spans() {
        let s = |start, end| SectionSpan { start, end, executable: false };
        let index = [s(0x1000, 0x2000), s(0x3000, 0x3010)];
        assert_eq!(section_at(&index, 0x1000).map(|x| x.start), Some(0x1000));
        assert_eq!(section_at(&index, 0x1FFF).map(|x| x.start), Some(0x1000));
        assert!(section_at(&index, 0x2000).is_none(), "the hole");
        assert!(section_at(&index, 0x0FFF).is_none());
        assert_eq!(section_at(&index, 0x300F).map(|x| x.start), Some(0x3000));
        assert!(section_at(&index, 0x3010).is_none());
    }
}
