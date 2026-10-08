//! Снимок TPI: `LF_STRUCTURE` / `LF_POINTER` / примитивы, без арены `TypeStore`.
//!
//! Один проход строит [`TypeFinder`], второй материализует примитивы, на которые
//! ссылаются поля и указатели. Незнакомый LF_* — [`TpiRec::Unknown`], не ошибка.

use std::collections::BTreeMap;
use std::io::Cursor;

use pdb2::{
    FallibleIterator, Indirection, MachineType, PDB, PrimitiveKind, PrimitiveType, TypeData,
    TypeFinder, TypeIndex,
};

use crate::SymbolsError;

/// Поле агрегата в терминах индекса TPI.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TpiField {
    /// Имя члена, как в PDB.
    pub name: String,
    /// Смещение в байтах.
    pub offset: u32,
    /// `TypeIndex` типа поля.
    pub ty: u32,
}

/// Упрощённая запись TPI. Модификаторы и typedef — [`TpiRec::Alias`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TpiRec {
    /// `void`.
    Void,
    /// Целое.
    Int { signed: bool, size: u16 },
    /// С плавающей точкой.
    Float { size: u16 },
    /// Указатель на `pointee` (индекс TPI).
    Ptr { pointee: u32, size: u16 },
    /// Структура. `forward` — неполное определение (size 0, полей нет).
    Struct { name: String, size: u32, fields: Vec<TpiField>, forward: bool },
    /// Union keeps overlapping member identity independently of structures.
    Union { name: String, size: u32, fields: Vec<TpiField>, forward: bool },
    /// Массив: `byte_len` — размер в байтах, как в PDB, не число элементов.
    Array { elem: u32, byte_len: u32 },
    /// `const`/`volatile`/typedef/enum/bitfield — смотреть `underlying`.
    Alias { underlying: u32 },
    /// Не разобрали.
    Unknown { size: u16 },
}

/// Граф TPI: индекс → запись. Примитивы, на которые есть ссылки, тоже здесь.
///
/// `BTreeMap`, не `HashMap` (TYP-1): обход идёт по возрастанию индекса, и
/// всё, что строится обходом (`TypeStore::from_tpi`: выбор полного
/// определения среди одноимённых, номера `TypeId`), одинаково от запуска к
/// запуску — у `HashMap` с `RandomState` порядок менялся каждый раз.
#[derive(Clone, Debug)]
pub struct TpiGraph {
    ptr_width: u16,
    records: BTreeMap<u32, TpiRec>,
}

impl TpiGraph {
    /// Ширина указателя образа: 8 на amd64, иначе 4.
    pub fn ptr_width(&self) -> u16 {
        self.ptr_width
    }

    /// Запись по индексу TPI, если она есть.
    pub fn get(&self, idx: u32) -> Option<&TpiRec> {
        self.records.get(&idx)
    }

    /// Все пары (индекс, запись) по возрастанию индекса.
    pub fn iter(&self) -> impl Iterator<Item = (u32, &TpiRec)> {
        self.records.iter().map(|(k, v)| (*k, v))
    }
}

/// Один проход TPI плюс добор примитивов по ссылкам.
pub fn pdb_tpi(pdb_bytes: &[u8]) -> Result<TpiGraph, SymbolsError> {
    let mut pdb = PDB::open(Cursor::new(pdb_bytes))?;
    let ptr_width: u16 = match pdb.debug_information()?.machine_type()? {
        MachineType::Amd64 => 8,
        _ => 4,
    };

    let type_info = pdb.type_information()?;
    let mut finder = type_info.finder();
    let mut types = type_info.iter();
    let mut records: BTreeMap<u32, TpiRec> = BTreeMap::new();
    while let Some(item) = types.next()? {
        finder.update(&types);
        let idx = item.index().0;
        let rec = match item.parse() {
            Ok(data) => rec_from_data(idx, data, &finder, ptr_width),
            Err(_) => TpiRec::Unknown { size: 0 },
        };
        records.insert(idx, rec);
    }

    // Поля и указатели ссылаются на примитивы, которых в потоке нет.
    // SYM-2: список работ, а не 64 полных прохода по всем записям: ссылки
    // собираются один раз, а дальше — только у добавленных записей. Каждый
    // индекс добавляется не больше одного раза, так что цикл конечен и без
    // потолка на глубину.
    let mut work: Vec<u32> = Vec::new();
    for rec in records.values() {
        push_refs(rec, &mut work);
    }
    while let Some(idx) = work.pop() {
        if records.contains_key(&idx) {
            continue;
        }
        let rec = match finder.find(TypeIndex(idx)).and_then(|t| t.parse()) {
            Ok(data) => rec_from_data(idx, data, &finder, ptr_width),
            Err(_) => TpiRec::Unknown { size: 0 },
        };
        push_refs(&rec, &mut work);
        records.insert(idx, rec);
    }

    Ok(TpiGraph { ptr_width, records })
}

fn push_refs(rec: &TpiRec, out: &mut Vec<u32>) {
    match rec {
        TpiRec::Ptr { pointee, .. } => out.push(*pointee),
        TpiRec::Array { elem, .. } => out.push(*elem),
        TpiRec::Alias { underlying } => out.push(*underlying),
        TpiRec::Struct { fields, .. } | TpiRec::Union { fields, .. } => {
            out.extend(fields.iter().map(|f| f.ty))
        }
        TpiRec::Void | TpiRec::Int { .. } | TpiRec::Float { .. } | TpiRec::Unknown { .. } => {}
    }
}

fn rec_from_data(idx: u32, data: TypeData<'_>, finder: &TypeFinder<'_>, ptr_width: u16) -> TpiRec {
    match data {
        TypeData::Primitive(pt) => primitive_rec(idx, pt, ptr_width),
        TypeData::Pointer(pt) => {
            let size = pt.attributes.size();
            let size = if size == 0 { ptr_width } else { u16::from(size) };
            TpiRec::Ptr { pointee: pt.underlying_type.0, size }
        }
        TypeData::Modifier(m) => TpiRec::Alias { underlying: m.underlying_type.0 },
        TypeData::Enumeration(e) => TpiRec::Alias { underlying: e.underlying_type.0 },
        TypeData::Alias(a) => TpiRec::Alias { underlying: a.underlying_type.0 },
        TypeData::Bitfield(b) => TpiRec::Alias { underlying: b.underlying_type.0 },
        TypeData::Class(c) => {
            let forward = c.properties.forward_reference();
            let fields = if forward {
                Vec::new()
            } else {
                c.fields.map(|i| collect_fields(finder, i)).unwrap_or_default()
            };
            TpiRec::Struct {
                name: c.name.to_string().into_owned(),
                size: if forward { 0 } else { trunc_u32(c.size) },
                fields,
                forward,
            }
        }
        TypeData::Union(u) => {
            let forward = u.properties.forward_reference();
            let fields = if forward { Vec::new() } else { collect_fields(finder, u.fields) };
            TpiRec::Union {
                name: u.name.to_string().into_owned(),
                size: if forward { 0 } else { trunc_u32(u.size) },
                fields,
                forward,
            }
        }
        TypeData::Array(a) => {
            let byte_len = a.dimensions.first().copied().unwrap_or(0);
            TpiRec::Array { elem: a.element_type.0, byte_len }
        }
        _ => TpiRec::Unknown { size: 0 },
    }
}

fn primitive_rec(idx: u32, pt: PrimitiveType, ptr_width: u16) -> TpiRec {
    if let Some(ind) = pt.indirection {
        return TpiRec::Ptr {
            pointee: idx & 0xff,
            size: indirection_width(ind, u32::from(ptr_width)) as u16,
        };
    }
    match primitive_kind_layout(pt.kind) {
        Some(Prim::Void) => TpiRec::Void,
        Some(Prim::Int { signed, size }) => TpiRec::Int { signed, size },
        Some(Prim::Float { size }) => TpiRec::Float { size },
        None => TpiRec::Unknown { size: 0 },
    }
}

fn collect_fields(finder: &TypeFinder<'_>, start: TypeIndex) -> Vec<TpiField> {
    let mut out = Vec::new();
    let mut current = Some(start);
    for _ in 0..64 {
        let Some(idx) = current else { break };
        let Ok(TypeData::FieldList(list)) = finder.find(idx).and_then(|t| t.parse()) else {
            break;
        };
        for field in list.fields {
            if let TypeData::Member(m) = field {
                out.push(TpiField {
                    name: m.name.to_string().into_owned(),
                    offset: trunc_u32(m.offset),
                    ty: m.field_type.0,
                });
            }
        }
        current = list.continuation;
    }
    out
}

fn trunc_u32(v: u64) -> u32 {
    u32::try_from(v).unwrap_or(u32::MAX)
}

/// Раскладка примитива без косвенности. `None` — не целое, не float, не void.
pub(crate) enum Prim {
    Void,
    Int { signed: bool, size: u16 },
    Float { size: u16 },
}

pub(crate) fn primitive_kind_layout(kind: PrimitiveKind) -> Option<Prim> {
    use PrimitiveKind::*;
    Some(match kind {
        Char | RChar | I8 => Prim::Int { signed: true, size: 1 },
        UChar | U8 | Bool8 | Char8 => Prim::Int { signed: false, size: 1 },
        Short | I16 => Prim::Int { signed: true, size: 2 },
        UShort | U16 | WChar | RChar16 | Bool16 => Prim::Int { signed: false, size: 2 },
        Long | I32 | HRESULT => Prim::Int { signed: true, size: 4 },
        ULong | U32 | Bool32 | RChar32 => Prim::Int { signed: false, size: 4 },
        Quad | I64 => Prim::Int { signed: true, size: 8 },
        UQuad | U64 | Bool64 => Prim::Int { signed: false, size: 8 },
        F32 => Prim::Float { size: 4 },
        F64 => Prim::Float { size: 8 },
        F80 => Prim::Float { size: 10 },
        Void => Prim::Void,
        _ => return None,
    })
}

/// Ширина указателя-примитива по его `Indirection`; неизвестное — ширина образа.
pub(crate) fn indirection_width(ind: Indirection, ptr_width: u32) -> u32 {
    match ind {
        Indirection::Near16 => 2,
        Indirection::Near32 | Indirection::Far32 => 4,
        Indirection::Near64 => 8,
        Indirection::Near128 => 16,
        _ => ptr_width,
    }
}
