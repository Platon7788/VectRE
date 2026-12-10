//! Правда о функциях образа — из его PDB.
//!
//! Декомпилятор проверяется против того, что знает компилятор: каждая
//! процедура, которую MSVC записал в PDB, — это функция, которую
//! `discover_functions` обязан найти. Крейт читает PDB через `pdb2` и отдаёт
//! список `(адрес, длина, имя)` — по модулям и общим списком.
//!
//! Основа — `Procedure`-символы (`S_GPROC32`/`S_LPROC32`): у них есть длина
//! и они описывают именно тело функции. `Public`-символы (`S_PUB32`) —
//! отдельно, [`pdb_public_functions`]: длины у них нет, зато это всё, что
//! остаётся в PDB с сервера символов Microsoft, — и всё, чем можно судить
//! `discover_functions` на системных DLL.
//!
//! Типы агрегатов — [`pdb_tpi`]: один проход TPI в граф `LF_STRUCTURE` /
//! `LF_POINTER` / примитивов. Арену `TypeStore` собирает `vect-types`;
//! `pdb2` в декомпилятор не копируется.
//!
//! Локальные наблюдения — [`pdb_procedure_locals`]: исходные координаты
//! секций PDB, тип и записанные компилятором диапазоны хранения. Этот вход
//! для сверки не подключает PDB к анализу образа.

#![forbid(unsafe_code)]

use std::io::Cursor;

use pdb2::{
    FallibleIterator, MachineType, PDB, PrimitiveKind, SymbolData, TypeData, TypeFinder, TypeIndex,
};

mod function_symbols;
mod identity;
mod locals;
mod source_lines;
mod tpi;
pub use function_symbols::pdb_function_symbols;
pub use identity::{PdbIdentity, pdb_identity};
pub use locals::{
    PdbCodeOffset, PdbCodeRange, PdbFrameEvidence, PdbFrameProcedure, PdbLocal, PdbLocalLifetime,
    PdbLocalLocation, PdbLocalOrigin, PdbLocalRole, PdbLocalStorage, PdbProcedureLocals,
    PdbProcedurePrototype, pdb_procedure_locals,
};
pub use source_lines::{
    PdbSourceFile, PdbSourceMap, PdbSourceProcedure, PdbSourceSection, PdbSourceUnit,
    pdb_source_map,
};
pub use tpi::{
    TpiField, TpiGraph, TpiProto, TpiRec, pdb_tpi, pdb_tpi_for_procedures, pdb_tpi_types,
    pdb_tpi_with_roots,
};

/// Функция, как её описывает PDB.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PdbFunction {
    /// Виртуальный адрес начала: `image_base + RVA`.
    pub addr: u64,
    /// Длина тела в байтах — `len` символа `Procedure`.
    pub len: u32,
    /// Имя, как в PDB (у C-функций — без декорации).
    pub name: String,
}

/// Соглашение вызова, как его кодирует `CV_call_e` в младшем байте
/// `FunctionAttributes`. Именуем те четыре, что порождает MSVC для нашего
/// корпуса; всё прочее — `Other` с сырым кодом, чтобы Задача 7 видела правду,
/// а не подставленное значение.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PdbConvention {
    /// `__cdecl` — `NEAR_C` (0x00).
    NearC,
    /// `__fastcall` — `NEAR_FAST` (0x04). Не 0x02: под 0x02 в `CV_call_e`
    /// стоит `NEAR_PASCAL`, и с ним `__fastcall` приходил как `Other(4)` —
    /// ошибку нашёл замер задачи 7 на `conv-x86-Od`.
    NearFast,
    /// `__stdcall` — `NEAR_STD` (0x07).
    NearStd,
    /// `__thiscall` — `THISCALL` (0x0b).
    ThisCall,
    /// Прочий код `CV_call_e` — как есть.
    Other(u8),
}

/// Грубый класс аргумента или возврата: в какой регистровый файл его кладёт
/// ABI. Больше стадии B1 не нужно — сверяется именно это.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArgClass {
    /// Целое или указатель — общерегистровый.
    Int,
    /// С плавающей точкой — SSE/x87.
    Float,
    /// Агрегат (struct/union) — передаётся по значению или ссылке.
    Struct,
}

/// Аргумент или возврат: класс и размер в байтах (для агрегата — размер типа,
/// 0 у forward-reference).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PdbArg {
    /// Регистровый класс.
    pub class: ArgClass,
    /// Размер в байтах.
    pub size: u32,
}

/// Прототип функции, как его записал компилятор в TPI.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PdbSignature {
    /// Виртуальный адрес начала: `image_base + RVA`.
    pub addr: u64,
    /// Имя, как в PDB.
    pub name: String,
    /// Соглашение вызова.
    pub convention: PdbConvention,
    /// Аргументы по порядку; у `MemberFunction` первым идёт `this` (Int ptr).
    pub args: Vec<PdbArg>,
    /// Последний аргумент списка — `T_NOTYPE` (`...`).
    pub variadic: bool,
    /// Возврат; `None` — `void`.
    pub ret: Option<PdbArg>,
    /// `ProcedureFlags::never` — функция не возвращает управление.
    pub noreturn: bool,
}

/// Модуль PDB (обычно один `.obj`) и его процедуры.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PdbModule {
    /// Имя модуля — путь к `.obj`, или `Import:<dll>`, или `* Linker *`.
    pub name: String,
    /// Имя объектного файла: для `.obj`, переданного линкеру напрямую, —
    /// то же, что `name`; для члена библиотеки — путь к `.lib`.
    pub object: String,
    /// Процедуры модуля, отсортированы по адресу, без дублей.
    pub functions: Vec<PdbFunction>,
}

/// Почему PDB не прочитался.
#[derive(Debug, thiserror::Error)]
pub enum SymbolsError {
    /// Ошибка `pdb2` — формат, обрезанный файл, неизвестный вид символа.
    #[error("pdb: {0}")]
    Pdb(#[from] pdb2::Error),
}

/// Все процедуры всех модулей плюс процедуры глобального потока символов.
/// Адрес — `image_base + RVA` через карту адресов PDB; отсортировано по
/// адресу, дубли (одна функция, упомянутая дважды) сняты.
pub fn pdb_functions(pdb_bytes: &[u8], image_base: u64) -> Result<Vec<PdbFunction>, SymbolsError> {
    // SYM-2: PDB открывается и карта адресов строится один раз — и для
    // модулей, и для глобального потока.
    let mut pdb = PDB::open(Cursor::new(pdb_bytes))?;
    let map = pdb.address_map()?;
    let mut out: Vec<PdbFunction> = Vec::new();
    for module in modules_of(&mut pdb, &map, image_base)? {
        out.extend(module.functions);
    }
    let globals = pdb.global_symbols()?;
    collect_procedures(globals.iter(), &map, image_base, &mut out)?;
    dedup_sorted(&mut out);
    Ok(out)
}

/// Процедуры по модулям — в порядке модулей PDB. Модули без потока символов
/// (`Import:*`, некоторые члены CRT) отдаются с пустым списком.
pub fn pdb_modules(pdb_bytes: &[u8], image_base: u64) -> Result<Vec<PdbModule>, SymbolsError> {
    let mut pdb = PDB::open(Cursor::new(pdb_bytes))?;
    let map = pdb.address_map()?;
    modules_of(&mut pdb, &map, image_base)
}

/// [`pdb_modules`] над уже открытым PDB и готовой картой адресов.
fn modules_of<'s, S: pdb2::Source<'s> + 's>(
    pdb: &mut PDB<'s, S>,
    map: &pdb2::AddressMap<'_>,
    image_base: u64,
) -> Result<Vec<PdbModule>, SymbolsError> {
    let dbi = pdb.debug_information()?;
    let mut modules = dbi.modules()?;
    let mut out = Vec::new();
    while let Some(module) = modules.next()? {
        let mut functions = Vec::new();
        if let Some(info) = pdb.module_info(&module)? {
            collect_procedures(info.symbols()?, map, image_base, &mut functions)?;
        }
        dedup_sorted(&mut functions);
        out.push(PdbModule {
            name: module.module_name().into_owned(),
            object: module.object_file_name().into_owned(),
            functions,
        });
    }
    Ok(out)
}

fn collect_procedures(
    mut symbols: pdb2::SymbolIter<'_>,
    map: &pdb2::AddressMap<'_>,
    image_base: u64,
    out: &mut Vec<PdbFunction>,
) -> Result<(), SymbolsError> {
    while let Some(symbol) = symbols.next()? {
        // Символ незнакомого вида — не повод бросать весь модуль: `pdb2`
        // отвечает `UnimplementedSymbolKind` на редкие записи новых MSVC, и
        // процедуры вокруг них от этого не перестают быть процедурами.
        if !is_procedure(symbol.raw_kind()) {
            continue;
        }
        let Ok(SymbolData::Procedure(p)) = symbol.parse() else { continue };
        // Процедура вне карты адресов (секция 0 — отброшенный ICF код) — не
        // функция образа.
        let Some(rva) = p.offset.to_rva(map) else { continue };
        // SYM-1: база — из образа и ничем не ограничена; адрес за потолком
        // `u64` — не функция образа (в debug `+` здесь паниковал).
        let Some(addr) = image_base.checked_add(u64::from(rva.0)) else { continue };
        out.push(PdbFunction { addr, len: p.len, name: p.name.to_string().into_owned() });
    }
    Ok(())
}

/// Запись процедуры (`S_[GL]PROC32[_ST|_ID|_DPC|_DPC_ID]`). Разбирать
/// стоит только нужные виды: разбор `pdb2` у иных записей не обязан быть
/// надёжным (у `S_CALLERS` в PDB Microsoft он проверяет `debug_assert!`,
/// которое ломается — паника в отладочной сборке на `wkernelbase.pdb`).
/// `S_LPROC32_ID` — тоже: `pdb2` его разбирает, хотя `starts_scope` не знает.
pub(crate) fn is_procedure(kind: u16) -> bool {
    matches!(kind, 0x100a | 0x100b | 0x110f | 0x1110 | 0x1146 | 0x1147 | 0x1155 | 0x1156)
}

/// Публичный символ (`S_PUB32`, `S_PUB32_ST`).
pub(crate) fn is_public(kind: u16) -> bool {
    matches!(kind, 0x110e | 0x1009)
}

fn dedup_sorted(v: &mut Vec<PdbFunction>) {
    v.sort_by(|a, b| a.addr.cmp(&b.addr).then_with(|| a.name.cmp(&b.name)));
    v.dedup_by(|a, b| a.addr == b.addr);
}

/// Публичные символы с признаком функции (`S_PUB32` с `function`) — то,
/// что есть в урезанных PDB (сервер символов Microsoft): без длин (`len`
/// = 0), с декорированными именами, включая thunks и метки CRT.
/// Отсортировано по адресу, без дублей.
pub fn pdb_public_functions(
    pdb_bytes: &[u8],
    image_base: u64,
) -> Result<Vec<PdbFunction>, SymbolsError> {
    let mut pdb = PDB::open(Cursor::new(pdb_bytes))?;
    let map = pdb.address_map()?;
    let globals = pdb.global_symbols()?;
    let mut symbols = globals.iter();
    let mut out = Vec::new();
    while let Some(symbol) = symbols.next()? {
        if !is_public(symbol.raw_kind()) {
            continue;
        }
        let Ok(SymbolData::Public(p)) = symbol.parse() else { continue };
        if !p.function {
            continue;
        }
        let Some(rva) = p.offset.to_rva(&map) else { continue };
        // SYM-1: см. `collect_procedures`.
        let Some(addr) = image_base.checked_add(u64::from(rva.0)) else { continue };
        out.push(PdbFunction { addr, len: 0, name: p.name.to_string().into_owned() });
    }
    dedup_sorted(&mut out);
    Ok(out)
}

/// Публичные символы данных (`S_PUB32` без признака функции): глобальные
/// переменные с внешней компоновкой и литералы MSVC `??_C@…` — адрес и
/// декорированное имя (`len` = 0). STR-1: правда о строках образа
/// (`strings_gate`). Отсортировано по адресу, без дублей адреса.
pub fn pdb_public_data(
    pdb_bytes: &[u8],
    image_base: u64,
) -> Result<Vec<PdbFunction>, SymbolsError> {
    let mut pdb = PDB::open(Cursor::new(pdb_bytes))?;
    let map = pdb.address_map()?;
    let globals = pdb.global_symbols()?;
    let mut symbols = globals.iter();
    let mut out = Vec::new();
    while let Some(symbol) = symbols.next()? {
        if !is_public(symbol.raw_kind()) {
            continue;
        }
        let Ok(SymbolData::Public(p)) = symbol.parse() else { continue };
        if p.function {
            continue;
        }
        let Some(rva) = p.offset.to_rva(&map) else { continue };
        let Some(addr) = image_base.checked_add(u64::from(rva.0)) else { continue };
        out.push(PdbFunction { addr, len: 0, name: p.name.to_string().into_owned() });
    }
    dedup_sorted(&mut out);
    Ok(out)
}

/// Прототипы функций — правда компилятора из TPI, для сверки против того, что
/// стадия B1 вывела из машинного кода.
///
/// Берём каждую процедуру (`S_GPROC32`/`S_LPROC32`) всех модулей и глобального
/// потока, у которой `type_index` указывает на `Procedure` (обычная C-функция)
/// или `MemberFunction` (у неё `this` становится первым аргументом Int-ptr).
/// Процедуры без такого типа (`T_NOTYPE`, ассемблерные вставки CRT) пропускаем
/// — прототипа компилятор для них не записал.
///
/// Ширину указателя берём из самого PDB — `machine_type()` образа, — а не из
/// флага вызывающего: правда о размерах не должна зависеть от того, как её
/// решили спросить, и один и тот же PDB обязан давать один и тот же ответ.
pub fn pdb_signatures(
    pdb_bytes: &[u8],
    image_base: u64,
) -> Result<Vec<PdbSignature>, SymbolsError> {
    let mut pdb = PDB::open(Cursor::new(pdb_bytes))?;
    let map = pdb.address_map()?;
    let ptr_width: u32 = match pdb.debug_information()?.machine_type()? {
        MachineType::Amd64 => 8,
        _ => 4,
    };

    // Один проход по TPI строит `finder`; дальше `finder.find(idx)?.parse()?`
    // разрешает любой тип, включая примитивы (они живут вне потока).
    let type_info = pdb.type_information()?;
    let mut finder = type_info.finder();
    let mut types = type_info.iter();
    while types.next()?.is_some() {
        finder.update(&types);
    }

    let mut out: Vec<PdbSignature> = Vec::new();
    // Область — чтобы заём `dbi`/`modules` кончился до `global_symbols`.
    {
        let dbi = pdb.debug_information()?;
        let mut modules = dbi.modules()?;
        while let Some(module) = modules.next()? {
            if let Some(info) = pdb.module_info(&module)? {
                collect_signatures(
                    info.symbols()?,
                    &map,
                    &finder,
                    ptr_width,
                    image_base,
                    &mut out,
                )?;
            }
        }
    }
    let globals = pdb.global_symbols()?;
    collect_signatures(globals.iter(), &map, &finder, ptr_width, image_base, &mut out)?;

    out.sort_by(|a, b| a.addr.cmp(&b.addr).then_with(|| a.name.cmp(&b.name)));
    out.dedup_by(|a, b| a.addr == b.addr);
    Ok(out)
}

fn collect_signatures(
    mut symbols: pdb2::SymbolIter<'_>,
    map: &pdb2::AddressMap<'_>,
    finder: &TypeFinder<'_>,
    ptr_width: u32,
    image_base: u64,
    out: &mut Vec<PdbSignature>,
) -> Result<(), SymbolsError> {
    while let Some(symbol) = symbols.next()? {
        // Незнакомый вид символа — не повод бросать модуль (см. `collect_procedures`).
        if !is_procedure(symbol.raw_kind()) {
            continue;
        }
        let Ok(SymbolData::Procedure(p)) = symbol.parse() else { continue };
        let Some(rva) = p.offset.to_rva(map) else { continue };
        // Прототип есть только у процедур с типом `Procedure`/`MemberFunction`.
        let Some((convention, args, variadic, ret)) =
            resolve_signature(p.type_index, finder, ptr_width)
        else {
            continue;
        };
        // SYM-1: см. `collect_procedures`.
        let Some(addr) = image_base.checked_add(u64::from(rva.0)) else { continue };
        out.push(PdbSignature {
            addr,
            name: p.name.to_string().into_owned(),
            convention,
            args,
            variadic,
            ret,
            noreturn: p.flags.never,
        });
    }
    Ok(())
}

/// Разбирает тип процедуры в `(соглашение, аргументы, вариадичность, возврат)`.
/// `None` — тип не `Procedure`/`MemberFunction`: прототипа нет.
#[allow(clippy::type_complexity)]
fn resolve_signature(
    type_index: TypeIndex,
    finder: &TypeFinder<'_>,
    ptr_width: u32,
) -> Option<(PdbConvention, Vec<PdbArg>, bool, Option<PdbArg>)> {
    let data = finder.find(type_index).ok()?.parse().ok()?;
    let (attributes, return_type, argument_list, this_arg) = match data {
        TypeData::Procedure(proc) => (proc.attributes, proc.return_type, proc.argument_list, false),
        // `this` у метода — первый аргумент, целочисленный указатель.
        TypeData::MemberFunction(m) => (m.attributes, Some(m.return_type), m.argument_list, true),
        _ => return None,
    };

    let convention = match attributes.calling_convention() {
        0x00 => PdbConvention::NearC,
        0x04 => PdbConvention::NearFast,
        0x07 => PdbConvention::NearStd,
        0x0b => PdbConvention::ThisCall,
        other => PdbConvention::Other(other),
    };

    let ret = return_type.and_then(|t| classify(t, finder, ptr_width, 0));

    let mut args = Vec::new();
    let mut variadic = false;
    if this_arg {
        args.push(PdbArg { class: ArgClass::Int, size: ptr_width });
    }
    if let Ok(TypeData::ArgumentList(list)) = finder.find(argument_list).and_then(|i| i.parse()) {
        for &arg in &list.arguments {
            // `T_NOTYPE` в списке — многоточие, а не настоящий аргумент.
            if is_ellipsis(arg, finder) {
                variadic = true;
                continue;
            }
            if let Some(a) = classify(arg, finder, ptr_width, 0) {
                args.push(a);
            }
        }
    }
    Some((convention, args, variadic, ret))
}

/// `true`, если тип — примитив `T_NOTYPE` (маркер многоточия в списке аргументов).
fn is_ellipsis(idx: TypeIndex, finder: &TypeFinder<'_>) -> bool {
    matches!(
        finder.find(idx).and_then(|i| i.parse()),
        Ok(TypeData::Primitive(pt)) if pt.indirection.is_none() && pt.kind == PrimitiveKind::NoType
    )
}

/// Класс и размер типа. `None` — `void` (возврат без значения). Всё, чего
/// классификация не описывает (незнакомый примитив, тип, который не удалось
/// разобрать), честно становится `Struct 0`, а не правдоподобной догадкой:
/// Задача 7 сверяет вывод B1 именно с этим.
fn classify(idx: TypeIndex, finder: &TypeFinder<'_>, ptr_width: u32, depth: u8) -> Option<PdbArg> {
    // Рекурсия идёт только через `Modifier`/`Enumeration`; предел — страховка
    // от порченого PDB, не рабочий путь.
    if depth > 16 {
        return Some(PdbArg { class: ArgClass::Struct, size: 0 });
    }
    let Ok(data) = finder.find(idx).and_then(|i| i.parse()) else {
        return Some(PdbArg { class: ArgClass::Struct, size: 0 });
    };
    let int = |size: u32| Some(PdbArg { class: ArgClass::Int, size });
    let float = |size: u32| Some(PdbArg { class: ArgClass::Float, size });
    let agg = |size: u32| Some(PdbArg { class: ArgClass::Struct, size });
    match data {
        TypeData::Primitive(pt) => {
            if let Some(ind) = pt.indirection {
                return int(crate::tpi::indirection_width(ind, ptr_width));
            }
            match crate::tpi::primitive_kind_layout(pt.kind) {
                Some(crate::tpi::Prim::Int { size, .. }) => int(u32::from(size)),
                Some(crate::tpi::Prim::Float { size }) => float(u32::from(size)),
                Some(crate::tpi::Prim::Void) => None,
                None => agg(0),
            }
        }
        TypeData::Pointer(pt) => {
            let size = u32::from(pt.attributes.size());
            int(if size == 0 { ptr_width } else { size })
        }
        TypeData::Modifier(m) => classify(m.underlying_type, finder, ptr_width, depth + 1),
        TypeData::Enumeration(e) => classify(e.underlying_type, finder, ptr_width, depth + 1),
        // Агрегат по значению; у forward-reference полного размера нет — 0.
        TypeData::Class(c) => agg(if c.properties.forward_reference() { 0 } else { c.size as u32 }),
        TypeData::Union(u) => agg(if u.properties.forward_reference() { 0 } else { u.size as u32 }),
        // Массив-параметр в C распадается в указатель.
        TypeData::Array(_) => int(ptr_width),
        _ => agg(0),
    }
}
