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
//! На стадии C отсюда же придут типы; сегодня крейт — только про функции.

#![forbid(unsafe_code)]

use std::io::Cursor;

use pdb2::{FallibleIterator, PDB, SymbolData};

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
    let mut out: Vec<PdbFunction> = Vec::new();
    for module in pdb_modules(pdb_bytes, image_base)? {
        out.extend(module.functions);
    }
    let mut pdb = PDB::open(Cursor::new(pdb_bytes))?;
    let map = pdb.address_map()?;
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
    let dbi = pdb.debug_information()?;
    let mut modules = dbi.modules()?;
    let mut out = Vec::new();
    while let Some(module) = modules.next()? {
        let mut functions = Vec::new();
        if let Some(info) = pdb.module_info(&module)? {
            collect_procedures(info.symbols()?, &map, image_base, &mut functions)?;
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
        let Ok(SymbolData::Procedure(p)) = symbol.parse() else { continue };
        // Процедура вне карты адресов (секция 0 — отброшенный ICF код) — не
        // функция образа.
        let Some(rva) = p.offset.to_rva(map) else { continue };
        out.push(PdbFunction {
            addr: image_base + u64::from(rva.0),
            len: p.len,
            name: p.name.to_string().into_owned(),
        });
    }
    Ok(())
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
        let Ok(SymbolData::Public(p)) = symbol.parse() else { continue };
        if !p.function {
            continue;
        }
        let Some(rva) = p.offset.to_rva(&map) else { continue };
        out.push(PdbFunction {
            addr: image_base + u64::from(rva.0),
            len: 0,
            name: p.name.to_string().into_owned(),
        });
    }
    dedup_sorted(&mut out);
    Ok(out)
}
