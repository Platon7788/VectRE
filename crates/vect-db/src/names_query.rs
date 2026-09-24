//! Имена функций образа из его собственных источников — экспорты и sidecar
//! PDB — запросами **по образу**.
//!
//! Раньше CLI и MCP разбирали PDB целиком на каждый вызов `functions` /
//! `xrefs` / `search` / `decompile`. Здесь разбор — один раз на базу: оба
//! запроса читают только `ImageInput.parsed` и `ImageInput.pdb` (оба
//! `HIGH`), так что и сами получают `HIGH`, и патч страницы их даже не
//! перепроверяет. Свёртка с overlay проекта — не запрос (overlay живёт вне
//! salsa): `vect_print::fold_names` поверх этих двух карт.

use std::collections::BTreeMap;

use crate::{Db, ImageInput};

/// VA → имя экспорта (форвардеры образ уже отбросил).
#[salsa::tracked(returns(ref))]
pub fn export_names(db: &dyn Db, img: ImageInput) -> BTreeMap<u64, String> {
    img.parsed(db).exports_slice().iter().map(|e| (e.addr, e.name.clone())).collect()
}

/// Адрес ячейки IAT (обычной и отложенной) → имя импорта (DEC-4): печать C
/// называет косвенный вызов через ячейку именем импорта. Импорт по ординалу
/// имени в файле не несёт — его в карте нет.
#[salsa::tracked(returns(ref))]
pub fn import_slot_names(db: &dyn Db, img: ImageInput) -> BTreeMap<u64, String> {
    img.parsed(db)
        .imports_slice()
        .iter()
        .filter_map(|i| Some((i.iat_addr, i.name.clone()?)))
        .filter(|(_, n)| !n.is_empty())
        .collect()
}

/// VA → имя функции из sidecar PDB. Нет PDB или он битый — пустая карта
/// (битый PDB честно диагностирует [`crate::types`]; для имён он просто
/// молчит, как молчал и раньше).
#[salsa::tracked(returns(ref))]
pub fn pdb_names(db: &dyn Db, img: ImageInput) -> BTreeMap<u64, String> {
    let Some(bytes) = img.pdb(db) else {
        return BTreeMap::new();
    };
    match vect_symbols::pdb_functions(bytes, img.parsed(db).base()) {
        Ok(fns) => fns.into_iter().map(|f| (f.addr, f.name)).collect(),
        Err(_) => BTreeMap::new(),
    }
}

/// Имя функции по старшинству: overlay проекта ?? экспорт ?? PDB ??
/// `sub_{ADDR}`. Пустое имя источника — как его отсутствие.
pub fn folded_function_name(
    addr: u64,
    overlay: Option<&str>,
    export: Option<&str>,
    pdb: Option<&str>,
) -> String {
    if let Some(n) = overlay.filter(|s| !s.is_empty()) {
        return n.to_owned();
    }
    if let Some(n) = export.filter(|s| !s.is_empty()) {
        return n.to_owned();
    }
    if let Some(n) = pdb.filter(|s| !s.is_empty()) {
        return n.to_owned();
    }
    format!("sub_{addr:X}")
}

/// VA → свёрнутое имя ([`folded_function_name`]) для найденных функций
/// `found` и всех адресов overlay. `overlay` — `RVA → имя` проекта (ключ,
/// как у `vect_project::overlay_rva`: VA минус база, если VA не ниже базы).
///
/// Общая для CLI и MCP: одинаковые имена у `vectre` и сервера — договор
/// зеркала.
pub fn fold_names(
    db: &dyn Db,
    img: ImageInput,
    found: &[u64],
    overlay: &BTreeMap<u64, String>,
) -> BTreeMap<u64, String> {
    let base = img.parsed(db).base();
    let exports = export_names(db, img);
    let pdb = pdb_names(db, img);
    let mut addrs: Vec<u64> = found.to_vec();
    addrs.extend(overlay.keys().map(|&rva| rva.saturating_add(base)));
    addrs.sort_unstable();
    addrs.dedup();
    addrs
        .into_iter()
        .map(|addr| {
            let rva = if addr >= base { addr - base } else { addr };
            let name = folded_function_name(
                addr,
                overlay.get(&rva).map(String::as_str),
                exports.get(&addr).map(String::as_str),
                pdb.get(&addr).map(String::as_str),
            );
            (addr, name)
        })
        .collect()
}
