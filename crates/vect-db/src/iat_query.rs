//! Имена слотов IAT по двум независимым путям (F24, требование владельца).
//!
//! **Путь 2 — загрузчик (основной).** Снимок процесса (минидамп, папка
//! дампа) — вся память процесса: слот исходной IAT держит адрес, который
//! разрешил загрузчик. Адрес на начало экспорта модуля того же снимка —
//! доказанное имя, без таблицы импорта вовсе. Адрес внутри модуля, но не на
//! экспорт, — hook или trampoline; адрес в памяти вне модулей — trampoline
//! или заглушка протектора: такой слот **не называется** (причина — в
//! ответе). Адреса нет в снимке (модуль назначения не снят) или слот не
//! читается — путь 2 невозможен.
//!
//! **Путь 1 — таблица импорта (свидетель).** Запись импорта с этим слотом
//! (`FirstThunk`): у PE — таблица файла, у модуля дампа — то, что дампер
//! записал или перестроил (`.idata2` v1). Дампы старые, таблицу делал
//! дампер — она может быть кривой: путь 1 решает, только если путь 2
//! невозможен (источник «дампер»). Оба дали имя — оно должно совпасть (имя
//! экспорта или любой его псевдоним; форвардер по таблице — по его цели, до
//! четырёх шагов); не совпало — имя пути 2, несогласие — в источнике.
//!
//! [`iat_name`] — дешёвый ответ по одному слоту (операнд листинга, печать
//! C): индексы образа строятся раз, дальше — несколько байт памяти.
//! [`crate::iat_table`] — таблица по образу (MCP `imports`, сверка,
//! счётчики): по всем ссылкам кода на данные, на пути первого экрана не
//! стоит.

use std::collections::BTreeMap;

use crate::{Db, ImageInput};

/// Откуда имя слота.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IatSource {
    /// Оба пути дали одно имя.
    Both,
    /// Только загрузчик (записи импорта у слота нет).
    Loader,
    /// Загрузчик; таблица дампера называет слот иначе (её имя — здесь).
    LoaderOverDumper(String),
    /// Только таблица импорта папки дампа — её писал дампер: путь 2
    /// невозможен (модуля назначения нет в снимке, слот не читается).
    Dumper,
    /// Только таблица импорта образа: PE-файл (адресов загрузчика в нём нет)
    /// или минидамп, у которого путь 2 невозможен.
    Table,
    /// Загрузчик через заглушку: слот ведёт в память вне модулей, а она —
    /// прыжками `jmp [mem]` / `jmp rel32` / `push imm; ret` — ровно на
    /// начало экспорта (перенаправление импортов протектором или хуком).
    /// Поле — адрес заглушки.
    Stub(u64),
}

impl IatSource {
    /// Слово провенанса для листинга и MCP.
    #[must_use]
    pub fn word(&self) -> String {
        match self {
            IatSource::Both => "loader+table".into(),
            IatSource::Loader => "loader".into(),
            IatSource::LoaderOverDumper(d) => format!("loader (dumper disagrees: {d})"),
            IatSource::Dumper => "dumper".into(),
            IatSource::Table => "import table".into(),
            IatSource::Stub(at) => format!("loader through stub {at:#x}"),
        }
    }
}

/// Имя слота.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IatName {
    /// `Dll!Name` (`Dll!Ord5` у импорта по ординалу).
    pub token: String,
    pub source: IatSource,
}

/// Почему у слота нет имени.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IatUnnamed {
    /// Адрес внутри модуля, но не начало его экспорта: hook / trampoline.
    NotAnExport { module: String, value: u64 },
    /// Адрес в памяти снимка вне модулей: trampoline / заглушка.
    OutsideModules { value: u64 },
    /// Ни один путь имени не дал.
    NoPath,
}

impl IatUnnamed {
    /// Строка причины (MCP, диагностика таблицы).
    #[must_use]
    pub fn reason(&self) -> String {
        match self {
            IatUnnamed::NotAnExport { module, value } => {
                format!("{value:#x} is inside {module} but not an export (a hook or trampoline)")
            }
            IatUnnamed::OutsideModules { value } => {
                format!("{value:#x} is mapped memory outside every module (a trampoline or stub)")
            }
            IatUnnamed::NoPath => "neither the import table nor the loaded address names it".into(),
        }
    }
}

/// Индексы образа для [`iat_name`]: экспорты по адресу (имя модуля и все
/// имена слота), записи импорта по слоту, модули по базе.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct IatIndex {
    exports: BTreeMap<u64, (String, Vec<String>)>,
    imports: BTreeMap<u64, (String, Option<String>, Option<u16>)>,
    modules: Vec<(u64, u64, String)>,
}

/// Файл модуля по пути (`C:\…\USER32.dll` → `USER32.dll`).
fn file_name(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

/// Имя библиотеки без расширения, в нижнем регистре: так сравниваются имя
/// модуля, имя в таблице импорта и библиотека строки форвардера.
fn lib_key(name: &str) -> String {
    let f = file_name(name).to_ascii_lowercase();
    f.strip_suffix(".dll").map_or(f.clone(), str::to_owned)
}

#[salsa::tracked(returns(ref))]
pub fn iat_index(db: &dyn Db, img: ImageInput) -> IatIndex {
    let image = img.parsed(db);
    let mut modules: Vec<(u64, u64, String)> = image
        .modules()
        .iter()
        .filter(|m| !m.name.is_empty())
        .map(|m| (m.base, m.base.saturating_add(m.size), file_name(&m.name).to_owned()))
        .collect();
    modules.sort();
    let module_of = |a: u64| {
        let i = modules.partition_point(|m| m.0 <= a).checked_sub(1)?;
        (a < modules[i].1).then(|| modules[i].2.clone())
    };
    let mut exports: BTreeMap<u64, (String, Vec<String>)> = BTreeMap::new();
    for e in image.exports_slice() {
        let Some(module) = module_of(e.addr) else { continue };
        let entry = exports.entry(e.addr).or_insert_with(|| (module, Vec::new()));
        entry.1.push(e.name.clone());
        entry.1.extend(e.aliases.iter().cloned());
    }
    let imports = image
        .imports_slice()
        .iter()
        .map(|i| (i.iat_addr, (i.dll.clone(), i.name.clone(), i.ordinal)))
        .collect();
    IatIndex { exports, imports, modules }
}

impl IatIndex {
    /// Адрес внутри модуля образа.
    pub(crate) fn contains(&self, a: u64) -> bool {
        self.module_at(a).is_some()
    }

    /// У слота есть запись импорта.
    pub(crate) fn imports_at(&self, slot: u64) -> bool {
        self.imports.contains_key(&slot)
    }

    fn module_at(&self, a: u64) -> Option<&str> {
        let i = self.modules.partition_point(|m| m.0 <= a).checked_sub(1)?;
        let m = &self.modules[i];
        (a < m.1).then_some(m.2.as_str())
    }

    fn base_of(&self, lib: &str) -> Option<u64> {
        let key = lib_key(lib);
        self.modules.iter().find(|m| lib_key(&m.2) == key).map(|m| m.0)
    }
}

/// Путь 2 по слоту.
enum Loaded<'a> {
    Export { module: &'a str, names: &'a [String] },
    Stub { module: &'a str, names: &'a [String], stub: u64 },
    Refused(IatUnnamed),
    Impossible,
}

fn loaded<'a>(image: &vect_image::Image, ix: &'a IatIndex, slot: u64) -> Loaded<'a> {
    let width = if image.bits() == 64 { 8 } else { 4 };
    let Some(bytes) = image.bytes_at(slot, width) else { return Loaded::Impossible };
    let mut v = [0u8; 8];
    v[..width].copy_from_slice(&bytes[..width]);
    let value = u64::from_le_bytes(v);
    if value == 0 {
        return Loaded::Impossible;
    }
    if let Some((module, names)) = ix.exports.get(&value) {
        return Loaded::Export { module, names };
    }
    if let Some(module) = ix.module_at(value) {
        return Loaded::Refused(IatUnnamed::NotAnExport { module: module.to_owned(), value });
    }
    if image.bytes_at(value, 1).is_some() {
        if let Some((module, names)) = through_stub(image, ix, value) {
            return Loaded::Stub { module, names, stub: value };
        }
        return Loaded::Refused(IatUnnamed::OutsideModules { value });
    }
    Loaded::Impossible
}

/// A stub outside every module that only jumps on: up to three hops of
/// `jmp [mem]` (RIP-relative on x64), `jmp rel32` or `push imm32; ret`
/// (x86), named only if they land exactly on an export's start. Landing
/// anywhere else inside a module, or on code that does anything but jump,
/// names nothing.
fn through_stub<'a>(
    image: &vect_image::Image,
    ix: &'a IatIndex,
    stub: u64,
) -> Option<(&'a str, &'a [String])> {
    let x64 = image.bits() == 64;
    let width = if x64 { 8 } else { 4 };
    let mut at = stub;
    for _ in 0..3 {
        let code = image.bytes_at(at, 6)?;
        let d32 = |i: usize| i32::from_le_bytes([code[i], code[i + 1], code[i + 2], code[i + 3]]);
        at = match code[..2] {
            [0xFF, 0x25] => {
                let cell = if x64 {
                    at.wrapping_add(6).wrapping_add_signed(i64::from(d32(2)))
                } else {
                    u64::from(d32(2) as u32)
                };
                let p = image.bytes_at(cell, width)?;
                let mut v = [0u8; 8];
                v[..width].copy_from_slice(&p[..width]);
                u64::from_le_bytes(v)
            }
            [0xE9, ..] => at.wrapping_add(5).wrapping_add_signed(i64::from(d32(1))),
            [0x68, ..] if !x64 && code[5] == 0xC3 => u64::from(d32(1) as u32),
            _ => return None,
        };
        if let Some((module, names)) = ix.exports.get(&at) {
            return Some((module.as_str(), names.as_slice()));
        }
        if ix.module_at(at).is_some() {
            return None;
        }
    }
    None
}

/// Имя из таблицы импорта `dll!name` совпадает с экспортом `names`: прямо
/// (имя или псевдоним) или через форвардеры модуля `dll` в снимке.
fn agrees(
    db: &dyn Db,
    img: ImageInput,
    ix: &IatIndex,
    dll: &str,
    name: &str,
    names: &[String],
) -> bool {
    if names.iter().any(|n| n == name) {
        return true;
    }
    let (mut lib, mut name) = (dll.to_owned(), name.to_owned());
    for _ in 0..4 {
        let Some(base) = ix.base_of(&lib) else { return false };
        let forwarders = module_forwarders(db, img, crate::ModuleBase::new(db, base));
        match forwarders.get(&name).cloned() {
            Some(vect_image::ForwardTarget::Name { library, name: to }) => {
                if names.contains(&to) {
                    return true;
                }
                (lib, name) = (library, to);
            }
            _ => return false,
        }
    }
    false
}

/// Форвардеры модуля дампа с базой `base` (имя → цель): директория
/// экспорта читается раз на модуль. Прежде каждый слот, чьё имя по таблице
/// разошлось с экспортом, разбирал её заново, до четырёх раз на слот, и на
/// большой папке дампа (сотни тысяч слотов) счёт уходил в часы.
#[salsa::tracked(returns(ref))]
fn module_forwarders<'db>(
    db: &'db dyn Db,
    img: ImageInput,
    base: crate::ModuleBase<'db>,
) -> BTreeMap<String, vect_image::ForwardTarget> {
    let mut out = BTreeMap::new();
    for (name, target) in img.parsed(db).export_forwarders(base.base(db)) {
        out.entry(name).or_insert(target);
    }
    out
}

/// Имя слота `slot` образа `img` — см. модуль.
///
/// # Errors
/// [`IatUnnamed`] — почему слот не назван.
pub fn iat_name(db: &dyn Db, img: ImageInput, slot: u64) -> Result<IatName, IatUnnamed> {
    let image = img.parsed(db);
    let ix = iat_index(db, img);
    let table = ix.imports.get(&slot);
    let table_token = table.and_then(|(dll, name, ord)| match (name, ord) {
        (Some(n), _) if !n.is_empty() => Some(format!("{dll}!{n}")),
        (_, Some(o)) => Some(format!("{dll}!Ord{o}")),
        _ => None,
    });
    // У PE (не снимка процесса) слот держит байты файла, не адрес
    // загрузчика: путь 2 — только у дампа.
    let path2 = if image.is_dump() { loaded(image, ix, slot) } else { Loaded::Impossible };
    match path2 {
        Loaded::Export { module, names } => {
            let token = format!("{module}!{}", names[0]);
            let source = match table {
                Some((dll, Some(n), _)) if agrees(db, img, ix, dll, n, names) => IatSource::Both,
                Some(_) => match table_token {
                    Some(t) => IatSource::LoaderOverDumper(t),
                    None => IatSource::Loader,
                },
                None => IatSource::Loader,
            };
            Ok(IatName { token, source })
        }
        Loaded::Stub { module, names, stub } => {
            Ok(IatName { token: format!("{module}!{}", names[0]), source: IatSource::Stub(stub) })
        }
        Loaded::Refused(why) => Err(why),
        Loaded::Impossible => match table_token {
            Some(token) => {
                let source = if image.is_snapshot() { IatSource::Dumper } else { IatSource::Table };
                Ok(IatName { token, source })
            }
            None => Err(IatUnnamed::NoPath),
        },
    }
}

/// Имена слотов IAT, к которым обращается функция `f` (печать C, DEC-4):
/// слот → имя функции без библиотеки. Все обращения шириной указателя
/// ([`crate::function_data_refs`]) — по [`iat_name`]; слоты таблицы
/// импорта, к которым функция не обращается, печати не нужны.
#[salsa::tracked(returns(ref))]
pub fn function_slot_names<'db>(
    db: &'db dyn Db,
    img: ImageInput,
    f: crate::queries::Function<'db>,
) -> BTreeMap<u64, String> {
    let width: u8 = if img.parsed(db).bits() == 64 { 8 } else { 4 };
    let mut out = BTreeMap::new();
    for r in crate::function_data_refs(db, img, f) {
        if r.kind != crate::DataRefKind::Access || r.size != width || out.contains_key(&r.to) {
            continue;
        }
        if let Ok(n) = iat_name(db, img, r.to)
            && let Some((_, name)) = n.token.split_once('!')
            && !name.is_empty()
        {
            out.insert(r.to, name.to_owned());
        }
    }
    out
}
