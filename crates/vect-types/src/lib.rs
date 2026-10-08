//! Система типов VectRE — арена [`TypeStore`], без salsa.
//!
//! PDB сюда попадает через [`TypeStore::from_pdb`]: разбор TPI живёт в
//! `vect-symbols`, этот крейт только интернирует записи в [`Type`].
//! `vect-decomp` принимает `&TypeStore` и `pdb2` не видит.

#![forbid(unsafe_code)]

use std::collections::HashMap;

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

    fn from_tpi(tpi: &TpiGraph) -> Self {
        let mut store = Self::new();
        let mut map: HashMap<u32, TypeId> = HashMap::new();

        let mut complete: HashMap<(bool, String), u32> = HashMap::new();
        for (idx, rec) in tpi.iter() {
            let (TpiRec::Struct { name, fields, forward: false, .. }
            | TpiRec::Union { name, fields, forward: false, .. }) = rec
            else {
                continue;
            };
            if anonymous_name(name) {
                continue;
            }
            let key = (matches!(rec, TpiRec::Union { .. }), name.clone());
            match complete.get(&key) {
                Some(&old) => {
                    let old_n = match tpi.get(old) {
                        Some(TpiRec::Struct { fields, .. } | TpiRec::Union { fields, .. }) => {
                            fields.len()
                        }
                        _ => 0,
                    };
                    if fields.len() > old_n {
                        complete.insert(key, idx);
                    }
                }
                None => {
                    complete.insert(key, idx);
                }
            }
        }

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
                    let count = tpi_size(tpi, elem).and_then(|sz| {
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
        store
    }
}

fn canonical(tpi: &TpiGraph, complete: &HashMap<(bool, String), u32>, mut idx: u32) -> u32 {
    for _ in 0..32 {
        match tpi.get(idx) {
            Some(TpiRec::Alias { underlying }) => idx = *underlying,
            Some(
                rec @ (TpiRec::Struct { name, forward: true, .. }
                | TpiRec::Union { name, forward: true, .. }),
            ) if !anonymous_name(name) => {
                match complete.get(&(matches!(rec, TpiRec::Union { .. }), name.clone())) {
                    Some(&c) if c != idx => idx = c,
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
    complete: &HashMap<(bool, String), u32>,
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
