//! Система типов VectRE — арена [`TypeStore`], без salsa.
//!
//! PDB сюда попадает через [`TypeStore::from_pdb`]: разбор TPI живёт в
//! `vect-symbols`, этот крейт только интернирует записи в [`Type`].
//! `vect-decomp` принимает `&TypeStore` и `pdb2` не видит.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use vect_symbols::{TpiGraph, TpiRec};

/// Индекс типа в арене [`TypeStore`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TypeId(pub u32);

/// Поле агрегата: имя, смещение в байтах, тип.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Field {
    /// Имя, как в PDB (для C-структур корпуса — без демангла).
    pub name: String,
    /// Смещение от начала структуры в байтах.
    pub offset: u32,
    /// Тип поля.
    pub ty: TypeId,
}

/// Тип в арене. Незнакомый LF_* становится [`Type::Unknown`], не паникой.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Type {
    /// Целое: знак и размер в байтах.
    Int { signed: bool, size: u16 },
    /// Указатель: 4 или 8 байт.
    Ptr { pointee: TypeId, size: u16 },
    /// Структура с именованными полями.
    Struct { name: String, size: u32, fields: Vec<Field> },
    /// Union with overlapping members, preserving PDB aggregate kind.
    Union { name: String, size: u32, fields: Vec<Field> },
    /// Массив: `count` — число элементов, если его удалось вывести из размера.
    Array { elem: TypeId, count: Option<u32> },
    /// `void`.
    Void,
    /// С плавающей точкой: размер в байтах.
    Float { size: u16 },
    /// Не разобрали: известен только размер, иногда 0.
    Unknown { size: u16 },
}

/// Aggregate kind is independent of field offsets: an empty union is still a union.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AggregateKind {
    Struct,
    Union,
}

/// Borrowed aggregate facts, shared by all consumers of the type arena.
pub struct AggregateRef<'a> {
    /// Structure or union.
    pub kind: AggregateKind,
    /// Original nominal name; anonymous placeholders are not C identifiers.
    pub name: &'a str,
    /// Declared byte size.
    pub size: u32,
    /// Members and their original byte offsets.
    pub fields: &'a [Field],
}

impl Type {
    /// Aggregate facts, retaining the structure/union distinction.
    pub fn aggregate(&self) -> Option<AggregateRef<'_>> {
        let (kind, name, size, fields) = match self {
            Self::Struct { name, size, fields } => (AggregateKind::Struct, name, size, fields),
            Self::Union { name, size, fields } => (AggregateKind::Union, name, size, fields),
            _ => return None,
        };
        Some(AggregateRef { kind, name, size: *size, fields })
    }
}

/// Объявленный прототип функции: типы параметров по порядку, как их записал
/// компилятор. Это правда о параметрах — в отличие от подбора структуры по
/// форме доступов, который правдой не является. Где лежит каждый параметр,
/// решает соглашение о вызове ([`CallConv`]) и скрытый буфер возврата
/// (агрегат, возвращаемый по значению) — `params` его не содержат.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Prototype {
    /// Типы параметров по порядку (у метода первым — `this`).
    pub params: Vec<TypeId>,
    /// Прототип кончается многоточием.
    pub variadic: bool,
    /// Возвращаемый тип; `None` — не записан (`T_NOTYPE`).
    pub ret: Option<TypeId>,
    /// Соглашение о вызове, как его записал компилятор.
    pub convention: CallConv,
    /// `cxxreturnudt`: агрегат возвращается через скрытый указатель при
    /// любом размере.
    pub cxx_return_udt: bool,
    /// Первый из `params` — `this` метода.
    pub this: ThisArg,
    /// Возвращаемый агрегат C-подобен вглубь (`plain` у записи TPI и у
    /// агрегатов-членов): только такой MSVC отдаёт в `eax`/`rax`, если он в
    /// 1, 2, 4 или 8 байт. `false` — не C-подобен или не известно.
    pub ret_pod: bool,
}

/// Соглашение о вызове записи PDB (`CV_call_e`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CallConv {
    /// `__cdecl` (x86); на x64 — единственное соглашение Win64.
    #[default]
    NearC,
    /// `__stdcall`.
    NearStd,
    /// `__fastcall`.
    NearFast,
    /// `__thiscall`.
    ThisCall,
    /// `__vectorcall`.
    Vector,
    /// Иное значение `CV_call_e`, как есть.
    Other(u8),
}

impl CallConv {
    /// По байту `CV_call_e`.
    pub fn from_cv(call: u8) -> Self {
        match call {
            0x00 => Self::NearC,
            0x04 => Self::NearFast,
            0x07 => Self::NearStd,
            0x0b => Self::ThisCall,
            0x18 => Self::Vector,
            other => Self::Other(other),
        }
    }
}

/// `this` метода в прототипе.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ThisArg {
    /// Не метод (или статический): `this` нет.
    #[default]
    None,
    /// `this` — первый параметр и указывает на начало объекта.
    Plain,
    /// `this` сдвинут (`this_adjustment != 0`, метод базы при множественном
    /// наследовании): адрес — не начало объявленного класса.
    Adjusted,
}

/// Почему PDB не стал [`TypeStore`].
#[derive(Debug, thiserror::Error)]
pub enum TypesError {
    /// Разбор TPI в `vect-symbols` не удался — формат, обрезанный файл.
    #[error("{0}")]
    Symbols(#[from] vect_symbols::SymbolsError),
}

/// Арена типов. Индексация — [`TypeId`], поиск структуры по имени — [`Self::struct_named`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TypeStore {
    types: Vec<Type>,
    by_name: HashMap<String, TypeId>,
    /// Прототипы процедур PDB по RVA начала. `Arc`: арена клонируется на
    /// каждую функцию (слияние с выводом), карта прототипов — нет.
    prototypes: Arc<BTreeMap<u32, Prototype>>,
    /// Прототип функции, для которой нарезана эта арена (срез одной функции).
    function: Option<Prototype>,
}

impl TypeStore {
    /// Пустая арена.
    pub fn new() -> Self {
        Self::default()
    }

    /// Типы из TPI PDB. Битый файл — ошибка, не паника; незнакомый LF_* — [`Type::Unknown`].
    pub fn from_pdb(bytes: &[u8]) -> Result<Self, TypesError> {
        Ok(Self::from_tpi(&vect_symbols::pdb_tpi(bytes)?))
    }

    /// [`Self::from_pdb`] without procedure prototypes
    /// ([`Self::prototype_at`] is always `None`): a listing of the PDB's
    /// types that skips the pass over every module's symbols.
    pub fn from_pdb_types(bytes: &[u8]) -> Result<Self, TypesError> {
        Ok(Self::from_tpi(&vect_symbols::pdb_tpi_types(bytes)?))
    }

    /// Тип по идентификатору. Паникует, если `id` не из этой арены.
    pub fn get(&self, id: TypeId) -> &Type {
        &self.types[id.0 as usize]
    }

    /// Кладёт тип в арену и возвращает его [`TypeId`]. Именованная структура
    /// становится видна [`Self::struct_named`].
    pub fn intern(&mut self, ty: Type) -> TypeId {
        let id = TypeId(self.types.len() as u32);
        self.remember(id, &ty);
        self.types.push(ty);
        id
    }

    /// [`TypeId`] полной структуры с этим именем, если она есть.
    pub fn struct_named(&self, name: &str) -> Option<TypeId> {
        self.by_name.get(name).copied()
    }

    /// Число записей в арене.
    pub fn len(&self) -> usize {
        self.types.len()
    }

    /// Пустая арена.
    pub fn is_empty(&self) -> bool {
        self.types.is_empty()
    }

    /// Типы по возрастанию [`TypeId`].
    pub fn iter(&self) -> impl Iterator<Item = (TypeId, &Type)> {
        self.types.iter().enumerate().map(|(i, ty)| (TypeId(i as u32), ty))
    }

    /// Прототип процедуры PDB, начинающейся по этому RVA.
    pub fn prototype_at(&self, rva: u32) -> Option<&Prototype> {
        self.prototypes.get(&rva)
    }

    /// Прототипы процедур PDB по возрастанию RVA.
    pub fn prototypes(&self) -> impl Iterator<Item = (u32, &Prototype)> {
        self.prototypes.iter().map(|(rva, proto)| (*rva, proto))
    }

    /// Записывает прототип процедуры по RVA; его [`TypeId`] — из этой арены.
    pub fn set_prototype(&mut self, rva: u32, proto: Prototype) {
        Arc::make_mut(&mut self.prototypes).insert(rva, proto);
    }

    /// Объявленный прототип функции, для которой нарезана эта арена. Есть —
    /// типы параметров берутся только из него; нет — PDB о параметрах
    /// ничего не доказал.
    pub fn function(&self) -> Option<&Prototype> {
        self.function.as_ref()
    }

    /// Задаёт прототип функции этой арены; его [`TypeId`] — из этой арены.
    pub fn set_function(&mut self, proto: Option<Prototype>) {
        self.function = proto;
    }

    /// Заменяет тип по уже выделенному [`TypeId`]. Циклы (`node.next` → тот же
    /// id): сначала placeholder через [`Self::intern`], потом это.
    pub fn set(&mut self, id: TypeId, ty: Type) {
        self.remember(id, &ty);
        self.types[id.0 as usize] = ty;
    }

    fn remember(&mut self, id: TypeId, ty: &Type) {
        if let Type::Struct { name, .. } | Type::Union { name, .. } = ty
            && !anonymous_name(name)
        {
            self.by_name.insert(name.clone(), id);
        }
    }

    /// Типы из уже разобранного TPI ([`vect_symbols::pdb_tpi`] или
    /// [`TpiGraph::from_parts`]).
    pub fn from_tpi(tpi: &TpiGraph) -> Self {
        let mut store = Self::new();
        let mut map: HashMap<u32, TypeId> = HashMap::new();

        let mut complete = Complete::default();
        for (idx, rec) in tpi.iter() {
            let (TpiRec::Struct { name, unique_name, forward: false, .. }
            | TpiRec::Union { name, unique_name, forward: false, .. }) = rec
            else {
                continue;
            };
            if anonymous_name(name) {
                continue;
            }
            let union = matches!(rec, TpiRec::Union { .. });
            if let Some(unique) = unique_name {
                // Одно уникальное имя — один тип: первое полное определение.
                complete.by_unique.entry((union, unique.clone())).or_insert(idx);
            }
            // C records carry no unique name, so one name may be two types
            // (`struct state` of two translation units). A name whose
            // complete definitions differ resolves to neither: its forward
            // references stay incomplete. Identical copies (a header in
            // many units) are one type.
            let key = (union, name.clone());
            if complete.ambiguous.contains(&key) {
                continue;
            }
            match complete.by_name.get(&key) {
                Some(&old) => {
                    if !same_layout(tpi.get(old), rec) {
                        complete.by_name.remove(&key);
                        complete.ambiguous.insert(key);
                    }
                }
                None => {
                    complete.by_name.insert(key, idx);
                }
            }
        }
        complete.spread_ambiguity(tpi);

        for (idx, _) in tpi.iter() {
            let c = canonical(tpi, &complete, idx);
            map.entry(c).or_insert_with(|| store.intern(Type::Unknown { size: 0 }));
        }
        for (idx, _) in tpi.iter() {
            let c = canonical(tpi, &complete, idx);
            if let Some(&id) = map.get(&c) {
                map.insert(idx, id);
            }
        }

        let recs: Vec<(u32, TpiRec)> = tpi.iter().map(|(i, r)| (i, r.clone())).collect();
        for (idx, rec) in recs {
            if canonical(tpi, &complete, idx) != idx {
                continue;
            }
            let Some(&id) = map.get(&idx) else { continue };
            let mut resolve = |ti: u32| resolve_id(ti, tpi, &complete, &mut map, &mut store);
            let ty = match rec {
                TpiRec::Void => Type::Void,
                TpiRec::Int { signed, size } => Type::Int { signed, size },
                TpiRec::Float { size } => Type::Float { size },
                TpiRec::Unknown { size } => Type::Unknown { size },
                TpiRec::Ptr { pointee, size } => Type::Ptr { pointee: resolve(pointee), size },
                TpiRec::Array { elem, byte_len } => {
                    let elem_id = resolve(elem);
                    // Элемент — typedef неполного объявления (`jmp_buf` x64:
                    // `_JBTYPE` → forward `_SETJMP_FLOAT128`): размер — у полного.
                    let count = tpi_size(tpi, canonical(tpi, &complete, elem)).and_then(|sz| {
                        if sz > 0 && byte_len % sz == 0 { Some(byte_len / sz) } else { None }
                    });
                    Type::Array { elem: elem_id, count }
                }
                TpiRec::Struct { name, size, fields, .. } => Type::Struct {
                    name,
                    size,
                    fields: fields
                        .into_iter()
                        .map(|f| Field { name: f.name, offset: f.offset, ty: resolve(f.ty) })
                        .collect(),
                },
                TpiRec::Union { name, size, fields, .. } => Type::Union {
                    name,
                    size,
                    fields: fields
                        .into_iter()
                        .map(|f| Field { name: f.name, offset: f.offset, ty: resolve(f.ty) })
                        .collect(),
                },
                TpiRec::Alias { .. } => continue,
            };
            store.set(id, ty);
        }
        // Many prototypes return the same type: its POD answer once.
        let mut pod: HashMap<u32, bool> = HashMap::new();
        for (rva, proto) in tpi.prototypes() {
            let params = proto
                .args
                .iter()
                .map(|&ti| resolve_id(ti, tpi, &complete, &mut map, &mut store))
                .collect();
            let ret = proto.ret.map(|ti| resolve_id(ti, tpi, &complete, &mut map, &mut store));
            let ret_pod = proto
                .ret
                .is_some_and(|ti| *pod.entry(ti).or_insert_with(|| tpi_pod(tpi, &complete, ti, 0)));
            let this = match proto.this_adjustment {
                None => ThisArg::None,
                Some(0) => ThisArg::Plain,
                Some(_) => ThisArg::Adjusted,
            };
            let proto = Prototype {
                params,
                variadic: proto.variadic,
                ret,
                convention: CallConv::from_cv(proto.call),
                cxx_return_udt: proto.cxx_return_udt,
                this,
                ret_pod,
            };
            Arc::make_mut(&mut store.prototypes).insert(rva, proto);
        }
        store
    }
}

/// Полные определения агрегатов: по уникальному (декорированному) имени и
/// по имени.
#[derive(Default)]
struct Complete {
    by_unique: HashMap<(bool, String), u32>,
    by_name: HashMap<(bool, String), u32>,
    /// Names with complete definitions of different layouts.
    ambiguous: HashSet<(bool, String)>,
}

/// Two complete aggregate records describe the same layout: size and every
/// member's name, offset and type index. The linker merges identical type
/// records, so the same member type of two units is one index; a bitfield's
/// position and width live in its own `LF_BITFIELD` record, so they are
/// compared too.
fn same_layout(a: Option<&TpiRec>, b: &TpiRec) -> bool {
    let layout = |rec: &TpiRec| match rec {
        TpiRec::Struct { size, fields, .. } | TpiRec::Union { size, fields, .. } => Some((
            *size,
            fields.iter().map(|f| (f.name.clone(), f.offset, f.ty)).collect::<Vec<_>>(),
        )),
        _ => None,
    };
    a.and_then(layout).is_some_and(|a| Some(a) == layout(b))
}

/// The member type `ty` holds, by value (through typedefs, modifiers and
/// arrays), a forward reference to an aggregate name that is ambiguous.
/// Such a member is spelled with the same (merged) forward record in every
/// unit while meaning a different layout in each.
fn embeds_ambiguous(tpi: &TpiGraph, ambiguous: &HashSet<(bool, String)>, mut ty: u32) -> bool {
    for _ in 0..32 {
        match tpi.get(ty) {
            Some(TpiRec::Alias { underlying }) => ty = *underlying,
            Some(TpiRec::Array { elem, .. }) => ty = *elem,
            Some(
                rec @ (TpiRec::Struct { name, forward: true, .. }
                | TpiRec::Union { name, forward: true, .. }),
            ) => {
                let union = matches!(rec, TpiRec::Union { .. });
                return ambiguous.contains(&(union, name.clone()));
            }
            _ => return false,
        }
    }
    false
}

impl Complete {
    /// A C name whose complete definition holds, by value, a member of an
    /// ambiguous aggregate name is ambiguous as well: `struct outer { struct
    /// inner in; }` is one record when `inner` differs per unit, yet two
    /// layouts. Repeated until nothing changes (nesting goes deeper).
    fn spread_ambiguity(&mut self, tpi: &TpiGraph) {
        loop {
            let spread: Vec<(bool, String)> = self
                .by_name
                .iter()
                .filter(|(_, idx)| match tpi.get(**idx) {
                    Some(TpiRec::Struct { fields, .. } | TpiRec::Union { fields, .. }) => {
                        fields.iter().any(|f| embeds_ambiguous(tpi, &self.ambiguous, f.ty))
                    }
                    _ => false,
                })
                .map(|(key, _)| key.clone())
                .collect();
            if spread.is_empty() {
                return;
            }
            for key in spread {
                self.by_name.remove(&key);
                self.ambiguous.insert(key);
            }
        }
    }

    /// Полное определение для неполного объявления. Есть уникальное имя —
    /// по нему; по простому имени — лишь определение без уникального имени:
    /// одноимённые типы разных областей (`A::Node`, `B::Node`) не сливаются.
    fn get(&self, tpi: &TpiGraph, union: bool, name: &str, unique: Option<&String>) -> Option<u32> {
        if let Some(unique) = unique
            && let Some(&c) = self.by_unique.get(&(union, unique.clone()))
        {
            return Some(c);
        }
        let c = *self.by_name.get(&(union, name.to_owned()))?;
        let defined_unique = matches!(
            tpi.get(c),
            Some(
                TpiRec::Struct { unique_name: Some(_), .. }
                    | TpiRec::Union { unique_name: Some(_), .. }
            )
        );
        (unique.is_none() || !defined_unique).then_some(c)
    }
}

fn canonical(tpi: &TpiGraph, complete: &Complete, mut idx: u32) -> u32 {
    for _ in 0..32 {
        match tpi.get(idx) {
            Some(TpiRec::Alias { underlying }) => idx = *underlying,
            Some(
                rec @ (TpiRec::Struct { name, unique_name, forward: true, .. }
                | TpiRec::Union { name, unique_name, forward: true, .. }),
            ) if !anonymous_name(name) => {
                let union = matches!(rec, TpiRec::Union { .. });
                match complete.get(tpi, union, name, unique_name.as_ref()) {
                    Some(c) if c != idx => idx = c,
                    _ => break,
                }
            }
            _ => break,
        }
    }
    idx
}

fn resolve_id(
    ti: u32,
    tpi: &TpiGraph,
    complete: &Complete,
    map: &mut HashMap<u32, TypeId>,
    store: &mut TypeStore,
) -> TypeId {
    let c = canonical(tpi, complete, ti);
    if let Some(&id) = map.get(&c) {
        return id;
    }
    if let Some(&id) = map.get(&ti) {
        return id;
    }
    let id = store.intern(Type::Unknown { size: 0 });
    map.insert(c, id);
    map.insert(ti, id);
    id
}

/// The aggregate at `idx` (through typedefs and forward declarations) is
/// C-like all the way down: it and every aggregate member are `plain`. A
/// non-aggregate is trivially so; anything unresolved or too deep is not.
fn tpi_pod(tpi: &TpiGraph, complete: &Complete, idx: u32, depth: u32) -> bool {
    if depth > 8 {
        return false;
    }
    match tpi.get(canonical(tpi, complete, idx)) {
        Some(
            TpiRec::Struct { plain, fields, forward: false, .. }
            | TpiRec::Union { plain, fields, forward: false, .. },
        ) => *plain && fields.iter().all(|f| tpi_pod(tpi, complete, f.ty, depth + 1)),
        Some(TpiRec::Array { elem, .. }) => tpi_pod(tpi, complete, *elem, depth + 1),
        Some(TpiRec::Void | TpiRec::Int { .. } | TpiRec::Float { .. } | TpiRec::Ptr { .. }) => true,
        Some(
            TpiRec::Struct { .. }
            | TpiRec::Union { .. }
            | TpiRec::Alias { .. }
            | TpiRec::Unknown { .. },
        )
        | None => false,
    }
}

fn tpi_size(tpi: &TpiGraph, idx: u32) -> Option<u32> {
    let mut idx = idx;
    for _ in 0..16 {
        match tpi.get(idx)? {
            TpiRec::Int { size, .. }
            | TpiRec::Float { size }
            | TpiRec::Unknown { size }
            | TpiRec::Ptr { size, .. } => return Some(u32::from(*size)),
            TpiRec::Void => return Some(0),
            TpiRec::Struct { size, .. }
            | TpiRec::Union { size, .. }
            | TpiRec::Array { byte_len: size, .. } => {
                return Some(*size);
            }
            TpiRec::Alias { underlying } => idx = *underlying,
        }
    }
    None
}

/// Anonymous placeholders are not nominal type identities and must not merge.
fn anonymous_name(name: &str) -> bool {
    name.is_empty() || name.starts_with("<unnamed") || name.starts_with("<anonymous")
}
