//! Снимок TPI: `LF_STRUCTURE` / `LF_POINTER` / примитивы, без арены `TypeStore`.
//!
//! Один проход строит [`TypeFinder`], второй материализует примитивы, на которые
//! ссылаются поля и указатели. Незнакомый LF_* — [`TpiRec::Unknown`], не ошибка.

use std::collections::BTreeMap;
use std::io::Cursor;

use pdb2::{
    ClassKind, FallibleIterator, Indirection, MachineType, PDB, PrimitiveKind, PrimitiveType,
    SymbolData, TypeData, TypeFinder, TypeIndex, TypeProperties,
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
    /// `unique_name` — декорированное имя (`.?AUpoint@@`), если компилятор
    /// его записал: одноимённые типы разных областей им различаются.
    /// `plain` — запись сама по себе C-подобна (как у [`TpiRec::Union`]).
    Struct {
        name: String,
        unique_name: Option<String>,
        size: u32,
        fields: Vec<TpiField>,
        forward: bool,
        plain: bool,
    },
    /// Union keeps overlapping member identity independently of structures.
    /// `plain`: the record itself is C-like — `LF_STRUCTURE`/`LF_UNION` (not
    /// `LF_CLASS`/`LF_INTERFACE`), no constructor/destructor, overloaded
    /// assignment, cast or operator, not an intrinsic (`__m128`), no base
    /// class, no vfptr, no private/protected or reference member. The
    /// members' own types are not looked at here.
    Union {
        name: String,
        unique_name: Option<String>,
        size: u32,
        fields: Vec<TpiField>,
        forward: bool,
        plain: bool,
    },
    /// Массив: `byte_len` — размер в байтах, как в PDB, не число элементов.
    Array { elem: u32, byte_len: u32 },
    /// `const`/`volatile`/typedef/enum/bitfield — смотреть `underlying`.
    Alias { underlying: u32 },
    /// Не разобрали.
    Unknown { size: u16 },
}

/// Объявленный прототип процедуры: типы аргументов по порядку, как их
/// записал компилятор (`LF_PROCEDURE` / `LF_MFUNCTION`, у метода первым —
/// `this`). Многоточие — не аргумент, а `variadic`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TpiProto {
    /// `TypeIndex` аргументов по порядку.
    pub args: Vec<u32>,
    /// Список кончается `T_NOTYPE` (`...`).
    pub variadic: bool,
    /// `TypeIndex` возвращаемого типа; `None` — `T_NOTYPE` (не записан).
    pub ret: Option<u32>,
    /// `CV_call_e` записи: 0x00 near C, 0x04 near fast, 0x07 near std,
    /// 0x0b thiscall, 0x18 near vector, прочие — как есть.
    pub call: u8,
    /// `CV_funcattr_t::cxxreturnudt`: агрегат возвращается по-C++ (через
    /// скрытый указатель на буфер возврата), каким бы ни был его размер.
    pub cxx_return_udt: bool,
    /// Метод: `this` — первый из `args`, со сдвигом `this_adjustment`.
    pub this_adjustment: Option<u32>,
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
    prototypes: BTreeMap<u32, TpiProto>,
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

    /// Граф без PDB (синтетический вход, тесты): записи и прототипы как есть.
    pub fn from_parts(
        ptr_width: u16,
        records: BTreeMap<u32, TpiRec>,
        prototypes: BTreeMap<u32, TpiProto>,
    ) -> Self {
        Self { ptr_width, records, prototypes }
    }

    /// Прототипы процедур по RVA начала (`S_GPROC32`/`S_LPROC32` и их
    /// `type_index`). Две процедуры одного RVA с разными прототипами (ICF)
    /// не дают ни одного: какой из них у кода — PDB не говорит.
    pub fn prototypes(&self) -> impl Iterator<Item = (u32, &TpiProto)> {
        self.prototypes.iter().map(|(k, v)| (*k, v))
    }
}

/// Один проход TPI плюс добор примитивов по ссылкам и прототипы процедур
/// ([`TpiGraph::prototypes`]).
pub fn pdb_tpi(pdb_bytes: &[u8]) -> Result<TpiGraph, SymbolsError> {
    read_tpi(pdb_bytes, true, &[], &[]).map(|(graph, _)| graph)
}

/// [`pdb_tpi`] without procedure prototypes: the type records alone, for a
/// type listing that never binds parameters (no pass over the symbol
/// streams of every module).
pub fn pdb_tpi_types(pdb_bytes: &[u8]) -> Result<TpiGraph, SymbolsError> {
    read_tpi(pdb_bytes, false, &[], &[]).map(|(graph, _)| graph)
}

/// Read TPI with procedure prototypes and additional reference type roots.
///
/// A simple type absent from TPI, prototypes and fields is otherwise not
/// materialized. Any local type indices supplied must come from the same PDB.
pub fn pdb_tpi_with_roots(pdb_bytes: &[u8], roots: &[u32]) -> Result<TpiGraph, SymbolsError> {
    read_tpi(pdb_bytes, true, roots, &[]).map(|(graph, _)| graph)
}

/// Read the types of one PDB and the requested declarations by exact TPI index.
///
/// Both input slices contain indices from this PDB, not RVAs or IPI IDs.
/// Only decodable procedure types enter the returned map; an unavailable,
/// out-of-range or non-procedure index has no entry. Argument and return
/// references of accepted prototypes join `local_roots` in the type graph.
/// This does not scan module symbols or populate [`TpiGraph::prototypes`].
/// If two procedure records share a body through ICF, both declarations can
/// coexist in the map without assigning either one to that body by address.
pub fn pdb_tpi_for_procedures(
    pdb_bytes: &[u8],
    local_roots: &[u32],
    procedure_type_indices: &[u32],
) -> Result<(TpiGraph, BTreeMap<u32, TpiProto>), SymbolsError> {
    read_tpi(pdb_bytes, false, local_roots, procedure_type_indices)
}

fn read_tpi(
    pdb_bytes: &[u8],
    with_prototypes: bool,
    roots: &[u32],
    procedure_type_indices: &[u32],
) -> Result<(TpiGraph, BTreeMap<u32, TpiProto>), SymbolsError> {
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
    let prototypes =
        if with_prototypes { procedure_prototypes(&mut pdb, &finder) } else { BTreeMap::new() };
    let exact_prototypes: BTreeMap<_, _> = procedure_type_indices
        .iter()
        .filter_map(|&idx| prototype(TypeIndex(idx), &finder).map(|proto| (idx, proto)))
        .collect();
    let mut work = roots.to_vec();
    for rec in records.values() {
        push_refs(rec, &mut work);
    }
    // Аргументы прототипов (`char *` — примитив вне потока) тоже материализуются.
    for proto in prototypes.values().chain(exact_prototypes.values()) {
        work.extend(proto.args.iter().copied());
        work.extend(proto.ret);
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

    Ok((TpiGraph { ptr_width, records, prototypes }, exact_prototypes))
}

/// `S_LPROC32_ID`, `S_GPROC32_ID`, `S_LPROC32_DPC_ID`: их `type_index` —
/// номер записи IPI (`LF_FUNC_ID`), не TPI; читать его как тип TPI нельзя.
const PROC_ID_KINDS: [u16; 3] = [0x1146, 0x1147, 0x1156];

/// Прототипы процедур всех модулей и глобального потока по RVA. Лучшее из
/// возможного: битый модуль или поток символов даёт меньше прототипов, но
/// не отказ всей загрузки типов PDB — прототипы лишь уточняют параметры.
fn procedure_prototypes<'s, S: pdb2::Source<'s> + 's>(
    pdb: &mut PDB<'s, S>,
    finder: &TypeFinder<'_>,
) -> BTreeMap<u32, TpiProto> {
    let Ok(map) = pdb.address_map() else { return BTreeMap::new() };
    // ICF is best-effort: folded procedures with different prototypes cancel
    // each other when the PDB lists each at the shared RVA, and a body that
    // two public function names share (the linker kept one procedure record,
    // the twin is only an `S_PUB32`) has no prototype either. A folded static
    // twin with neither record leaves the other's prototype standing.
    let mut found: BTreeMap<u32, Option<TpiProto>> = BTreeMap::new();
    let mut add = |mut symbols: pdb2::SymbolIter<'_>| {
        // Ошибка разбора потока — конец этого потока, найденное остаётся.
        while let Ok(Some(symbol)) = symbols.next() {
            if PROC_ID_KINDS.contains(&symbol.raw_kind()) {
                continue;
            }
            // Незнакомый вид символа — не повод бросать модуль.
            let Ok(SymbolData::Procedure(p)) = symbol.parse() else { continue };
            let Some(rva) = p.offset.to_rva(&map) else { continue };
            let Some(proto) = prototype(p.type_index, finder) else { continue };
            match found.get(&rva.0) {
                Some(Some(old)) if *old != proto => {
                    found.insert(rva.0, None);
                }
                Some(_) => {}
                None => {
                    found.insert(rva.0, Some(proto));
                }
            }
        }
    };
    if let Ok(dbi) = pdb.debug_information()
        && let Ok(mut modules) = dbi.modules()
    {
        while let Ok(Some(module)) = modules.next() {
            if let Ok(Some(info)) = pdb.module_info(&module)
                && let Ok(symbols) = info.symbols()
            {
                add(symbols);
            }
        }
    }
    let mut publics: Vec<(u32, String)> = Vec::new();
    if let Ok(globals) = pdb.global_symbols() {
        add(globals.iter());
        let mut symbols = globals.iter();
        while let Ok(Some(symbol)) = symbols.next() {
            if let Ok(SymbolData::Public(p)) = symbol.parse()
                && p.function
                && let Some(rva) = p.offset.to_rva(&map)
                && found.contains_key(&rva.0)
            {
                publics.push((rva.0, p.name.to_string().into_owned()));
            }
        }
    }
    let mut found: BTreeMap<u32, TpiProto> =
        found.into_iter().filter_map(|(rva, proto)| Some((rva, proto?))).collect();
    drop_shared_bodies(&mut found, publics);
    found
}

/// Removes the prototype of every procedure whose RVA more than one distinct
/// public function name reaches: identical-code folding gave that body to
/// several functions, and the PDB does not say whose declaration it obeys.
fn drop_shared_bodies(found: &mut BTreeMap<u32, TpiProto>, publics: Vec<(u32, String)>) {
    let mut names: BTreeMap<u32, String> = BTreeMap::new();
    for (rva, name) in publics {
        match names.get(&rva) {
            Some(old) if *old != name => {
                found.remove(&rva);
            }
            Some(_) => {}
            None => {
                names.insert(rva, name);
            }
        }
    }
}

/// Аргументы типа процедуры. `None` — тип не процедура, список не
/// разобран или `T_NOTYPE` стоит не последним: прототипа нет.
fn prototype(type_index: TypeIndex, finder: &TypeFinder<'_>) -> Option<TpiProto> {
    let (list, this, ret, attributes, this_adjustment) =
        match finder.find(type_index).ok()?.parse().ok()? {
            TypeData::Procedure(p) => (p.argument_list, None, p.return_type, p.attributes, None),
            TypeData::MemberFunction(m) => (
                m.argument_list,
                m.this_pointer_type,
                Some(m.return_type),
                m.attributes,
                m.this_pointer_type.map(|_| m.this_adjustment),
            ),
            _ => return None,
        };
    let TypeData::ArgumentList(list) = finder.find(list).ok()?.parse().ok()? else {
        return None;
    };
    let mut args: Vec<u32> = this.map(|t| t.0).into_iter().collect();
    let mut variadic = false;
    for (i, &arg) in list.arguments.iter().enumerate() {
        let ellipsis = matches!(
            finder.find(arg).and_then(|t| t.parse()),
            Ok(TypeData::Primitive(pt)) if pt.indirection.is_none() && pt.kind == PrimitiveKind::NoType
        );
        if ellipsis {
            if i + 1 != list.arguments.len() {
                return None;
            }
            variadic = true;
        } else {
            args.push(arg.0);
        }
    }
    Some(TpiProto {
        args,
        variadic,
        ret: ret.map(|t| t.0).filter(|&t| t != 0),
        call: attributes.calling_convention(),
        cxx_return_udt: attributes.cxx_return_udt(),
        this_adjustment,
    })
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
            // A pointer to member (`CV_PTR_MODE_PMEM`/`PMFUNC`) is an offset
            // or a member-function record, not an address of its pointee.
            if pt.containing_class.is_some() {
                return TpiRec::Unknown { size };
            }
            TpiRec::Ptr { pointee: pt.underlying_type.0, size }
        }
        TypeData::Modifier(m) => TpiRec::Alias { underlying: m.underlying_type.0 },
        TypeData::Enumeration(e) => TpiRec::Alias { underlying: e.underlying_type.0 },
        TypeData::Alias(a) => TpiRec::Alias { underlying: a.underlying_type.0 },
        TypeData::Bitfield(b) => TpiRec::Alias { underlying: b.underlying_type.0 },
        TypeData::Class(c) => {
            let forward = c.properties.forward_reference();
            let (fields, plain_members) = if forward {
                (Vec::new(), false)
            } else {
                c.fields.map(|i| collect_fields(finder, i)).unwrap_or((Vec::new(), true))
            };
            let plain = plain_members
                && c.kind == ClassKind::Struct
                && c.derived_from.is_none()
                && c.vtable_shape.is_none()
                && plain_properties(c.properties);
            TpiRec::Struct {
                name: c.name.to_string().into_owned(),
                unique_name: c.unique_name.map(|n| n.to_string().into_owned()),
                size: if forward { 0 } else { trunc_u32(c.size) },
                fields,
                forward,
                plain,
            }
        }
        TypeData::Union(u) => {
            let forward = u.properties.forward_reference();
            let (fields, plain_members) =
                if forward { (Vec::new(), false) } else { collect_fields(finder, u.fields) };
            TpiRec::Union {
                name: u.name.to_string().into_owned(),
                unique_name: u.unique_name.map(|n| n.to_string().into_owned()),
                size: if forward { 0 } else { trunc_u32(u.size) },
                fields,
                forward,
                plain: plain_members && plain_properties(u.properties),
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

/// No `CV_prop_t` bit that makes MSVC treat the record as a C++ class:
/// constructor/destructor, overloaded assignment, cast or operators, or an
/// intrinsic (`__m128`, returned in a vector register).
fn plain_properties(p: TypeProperties) -> bool {
    !(p.constructors()
        || p.overloaded_assignment()
        || p.overloaded_casting()
        || p.overloaded_operators()
        || p.intrinsic_type())
}

/// Data members, and whether the list is C-like: no base class, no vfptr,
/// no private/protected or reference member, nothing left unread.
fn collect_fields(finder: &TypeFinder<'_>, start: TypeIndex) -> (Vec<TpiField>, bool) {
    let mut out = Vec::new();
    let mut plain = true;
    let mut current = Some(start);
    for _ in 0..64 {
        let Some(idx) = current else { break };
        let Ok(TypeData::FieldList(list)) = finder.find(idx).and_then(|t| t.parse()) else {
            plain = false;
            break;
        };
        for field in list.fields {
            match field {
                TypeData::Member(m) => {
                    let reference = matches!(
                        finder.find(m.field_type).and_then(|t| t.parse()),
                        Ok(TypeData::Pointer(pt)) if pt.attributes.is_reference()
                    );
                    plain &= !reference && !matches!(m.attributes.access(), 1 | 2);
                    out.push(TpiField {
                        name: m.name.to_string().into_owned(),
                        offset: trunc_u32(m.offset),
                        ty: m.field_type.0,
                    });
                }
                TypeData::BaseClass(_)
                | TypeData::VirtualBaseClass(_)
                | TypeData::VirtualFunctionTablePointer(_) => plain = false,
                _ => {}
            }
        }
        current = list.continuation;
    }
    (out, plain && current.is_none())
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

#[cfg(test)]
mod tests {
    use super::*;

    fn proto(ret: u32) -> TpiProto {
        TpiProto {
            args: Vec::new(),
            variadic: false,
            ret: Some(ret),
            call: 0,
            cxx_return_udt: false,
            this_adjustment: None,
        }
    }

    /// `0x10` is one function under one name (listed twice); `0x20` is a body
    /// two functions share after ICF: its prototype is dropped.
    #[test]
    fn a_body_reached_by_two_public_names_has_no_prototype() {
        let mut found = BTreeMap::from([(0x10, proto(0x74)), (0x20, proto(0x74))]);
        let publics = vec![
            (0x10, "lua_gettop".to_owned()),
            (0x10, "lua_gettop".to_owned()),
            (0x20, "luaH_new".to_owned()),
            (0x20, "luaF_newproto".to_owned()),
        ];
        drop_shared_bodies(&mut found, publics);
        assert_eq!(found.keys().copied().collect::<Vec<_>>(), [0x10]);
    }
}
