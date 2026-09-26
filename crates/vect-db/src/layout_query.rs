//! Раскладка данных образа для листинга — запросами: где лежат абсолютные
//! адреса (base relocations), какие слоты данных указывают на другие данные
//! (ссылки «данные → данные»), где vftable'ы и структуры RTTI модуля, где
//! `UNWIND_INFO` x64.
//!
//! Граница с rdex: что за байты — RTTI, vftable, их экстенты и имена
//! (`??_7Foo@@6B@`), — говорит rdex (`FunctionMap::of_with_type_recovery`
//! через [`vect_image::Image::module_type_map`]); цепочку релокаций читает
//! `vect-image`. Что из этого следует для программы — «этот слот —
//! указатель на те данные, и значит, у тех данных есть ссылка», — здесь.
//!
//! Всё считается один раз на образ (или на модуль дампа — RTTI), лениво:
//! листинг спрашивает только то, что видно.

use rdex::facts::DataKind;

use crate::data_query::{DataRef, DataRefKind, DataRefs};
use crate::{Db, ImageInput};

/// Слоты-указатели по base relocations, по возрастанию адреса (см.
/// [`vect_image::PointerRelocations`]). У дампа — модуль за модулем из
/// захваченных страниц; отменяемо (R8, `crate::cancel`).
#[salsa::tracked(returns(ref))]
pub fn pointer_relocations(db: &dyn Db, img: ImageInput) -> vect_image::PointerRelocations {
    crate::cancel::rdex(db, |cancel| img.parsed(db).pointer_relocations(cancel))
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
        let Some(bytes) = usize::try_from(len).ok().and_then(|n| image.bytes_at(start, n)) else {
            continue;
        };
        for (i, slot) in bytes.chunks_exact(ptr).enumerate() {
            let mut v = [0u8; 8];
            v[..ptr].copy_from_slice(slot);
            let value = u64::from_le_bytes(v);
            if value != 0 && known(value) {
                let from = start + (i * ptr) as u64;
                out.push(DataRef { to: value, from, kind: DataRefKind::Pointer, size: ptr as u8 });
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
    v[..ptr].copy_from_slice(b);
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

/// Вид по записи карты rdex: vftable — по `DataKind`, объект RTTI MSVC —
/// по префиксу имени (`??_R0`..`??_R4`).
fn layout_kind(kind: DataKind, symbol: &str) -> Option<LayoutKind> {
    Some(match kind {
        DataKind::VTable => LayoutKind::VTable,
        DataKind::IatSlot => return None,
        _ => match symbol.get(..5) {
            Some("??_R0") => LayoutKind::TypeDescriptor,
            Some("??_R1") => LayoutKind::BaseClassDescriptor,
            Some("??_R2") => LayoutKind::BaseClassArray,
            Some("??_R3") => LayoutKind::ClassHierarchyDescriptor,
            Some("??_R4") => LayoutKind::CompleteObjectLocator,
            _ => LayoutKind::Other,
        },
    })
}

/// vftable'ы, RTTI и прочие именованные структуры модуля с базой `m` — по
/// карте rdex с восстановлением типов. Модуль, которого rdex не принял, —
/// пусто.
#[salsa::tracked(returns(ref))]
pub fn module_layout<'db>(db: &'db dyn Db, img: ImageInput, m: ModuleBase<'db>) -> LayoutItems {
    let base = m.base(db);
    // R8: сборка карты с RTTI — секунды на большом модуле; отменяема
    // (`crate::cancel`), отказ — отмена запроса без memo.
    let Some(map) = crate::cancel::rdex(db, |cancel| img.parsed(db).module_type_map(base, cancel))
    else {
        return LayoutItems::default();
    };
    let at = |rva: u32| map.base().saturating_add(u64::from(rva));
    let mut items: Vec<LayoutItem> = map
        .data()
        .iter()
        .filter_map(|d| {
            let kind = layout_kind(d.kind, &d.name)?;
            Some(LayoutItem {
                start: at(d.start),
                end: d.extent.as_ref().map(|r| at(r.end)).filter(|&e| e > at(d.start)),
                symbol: d.name.clone(),
                kind,
            })
        })
        .collect();
    items.sort_by(|a, b| a.start.cmp(&b.start).then(a.symbol.cmp(&b.symbol)));
    items.dedup_by_key(|x| x.start);
    LayoutItems { items }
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
    if image.modules().len() == 1 && base == image.base() {
        for s in image.sections().iter().filter(|s| s.name == ".pdata") {
            for at in (s.start..s.end.saturating_sub(11)).step_by(12) {
                if rd(at) == Some(0) && rd(at + 4) == Some(0) {
                    break;
                }
                if rd(at + 8).is_some_and(|u| u & 1 == 0) {
                    field(at + 8);
                }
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

/// `UNWIND_INFO` x64 — адреса из записей `.pdata` PE (`UnwindInfoAddress`
/// без бита `RUNTIME_FUNCTION_INDIRECT`), по возрастанию, без повторов.
/// У x86 и у дампа (секции дампа — регионы, не секции модуля) — пусто.
#[salsa::tracked(returns(ref))]
pub fn unwind_infos(db: &dyn Db, img: ImageInput) -> Vec<u64> {
    let image = img.parsed(db);
    if image.bits() != 64 {
        return Vec::new();
    }
    let base = image.base();
    let mut out = Vec::new();
    for s in image.sections().iter().filter(|s| s.name == ".pdata") {
        let Some(bytes) =
            usize::try_from(s.end - s.start).ok().and_then(|n| image.bytes_at(s.start, n))
        else {
            continue;
        };
        for e in bytes.as_chunks::<12>().0 {
            let rd = |i: usize| u32::from_le_bytes([e[i], e[i + 1], e[i + 2], e[i + 3]]);
            let (begin, end, unwind) = (rd(0), rd(4), rd(8));
            if begin == 0 && end == 0 {
                break;
            }
            if unwind != 0 && unwind & 1 == 0 {
                out.push(base.saturating_add(u64::from(unwind)));
            }
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_kinds_follow_the_msvc_prefixes() {
        assert_eq!(layout_kind(DataKind::VTable, "??_7Foo@@6B@"), Some(LayoutKind::VTable));
        assert_eq!(
            layout_kind(DataKind::Rtti, "??_R4Foo@@6B@"),
            Some(LayoutKind::CompleteObjectLocator)
        );
        assert_eq!(
            layout_kind(DataKind::Rtti, "??_R0?AVFoo@@@8"),
            Some(LayoutKind::TypeDescriptor)
        );
        assert_eq!(
            layout_kind(DataKind::Rtti, "??_R3Foo@@8"),
            Some(LayoutKind::ClassHierarchyDescriptor)
        );
        assert_eq!(layout_kind(DataKind::Rtti, "??_R2Foo@@8"), Some(LayoutKind::BaseClassArray));
        assert_eq!(
            layout_kind(DataKind::Rtti, "??_R1A@?0A@EA@Foo@@8"),
            Some(LayoutKind::BaseClassDescriptor)
        );
        assert_eq!(layout_kind(DataKind::Rtti, "_ZTI3Foo"), Some(LayoutKind::Other));
        assert_eq!(layout_kind(DataKind::IatSlot, "__imp_f"), None, "imports are named elsewhere");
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
