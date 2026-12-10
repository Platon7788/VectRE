//! SYM-2: PDB модулей дампа при открытии — имена функций системных DLL в
//! листинге и в стеках нитей.
//!
//! Для каждого модуля с ключом `RSDS`: те же места, что у PE (rdex
//! `find_pdb`: путь компоновщика, хранилище VectRE, `_NT_SYMBOL_PATH`), а
//! если там нет и это модуль Windows этой машины (файл по записанному пути
//! внутри `%SystemRoot%` с тем же ключом) — скачивание с сервера символов.
//! Каждый PDB сверяется с ключом модуля; в образ уходят только имена
//! (`Image::attach_module_symbols`), байты PDB не держатся. Диагностика —
//! сводными строками, не строкой на модуль.

use std::fmt::Write as _;

use vect_image::{Image, ModulePdbKey, ModuleSymbol};

/// Сколько имён модулей перечислить в сводной строке.
const NAMES_SHOWN: usize = 12;

/// Найти PDB модулей дампа `image`, положить их имена в образ и сводку — в
/// его диагностику. У PE и при выключенных файлах модулей — ничего.
pub fn attach_dump_symbols(image: &mut Image) {
    if !image.is_dump() || !vect_image::module_files() {
        return;
    }
    let keys = image.module_pdb_keys();
    let mut symbols = Vec::new();
    let mut attached = Vec::new();
    let mut downloaded = 0usize;
    let mut missing = Vec::new();
    let mut failed = Vec::new();
    for m in &keys {
        match module_pdb(m, image.bits()) {
            Found::Bytes(bytes, fetched) => {
                match vect_symbols::pdb_function_symbols(&bytes, m.base) {
                    Ok(list) => {
                        symbols.extend(list.into_iter().map(|f| ModuleSymbol {
                            addr: f.addr,
                            len: f.len,
                            name: f.name,
                        }));
                        attached.push(short(&m.recorded));
                        downloaded += usize::from(fetched);
                    }
                    Err(e) => failed.push(format!("{}: {e}", short(&m.recorded))),
                }
            }
            Found::Missing => missing.push(short(&m.recorded)),
            Found::Failed(why) => failed.push(why),
        }
    }
    image.attach_module_symbols(symbols);
    if !attached.is_empty() {
        let mut line = format!("PDB of {} dump module(s) attached", attached.len());
        if downloaded > 0 {
            let _ = write!(line, " ({downloaded} downloaded from the Microsoft symbol server)");
        }
        let _ = write!(line, ": {}", list(&attached));
        image.push_diagnostic(line);
    }
    if !missing.is_empty() {
        image.push_diagnostic(format!(
            "PDB of {} dump module(s) not found (next to nothing, in no local store; no Windows component of this machine with that PDB, so not downloaded): {}",
            missing.len(),
            list(&missing)
        ));
    }
    for why in failed {
        image.push_diagnostic(why);
    }
}

enum Found {
    /// Проверенные байты; `true` — скачаны.
    Bytes(Vec<u8>, bool),
    Missing,
    Failed(String),
}

fn module_pdb(m: &ModulePdbKey, bits: u32) -> Found {
    let (found, _notes) = vect_image::find_pdb(&m.key);
    if let Some(bytes) = found.and_then(|p| vect_perf::recorded_path::read_own(&p).ok())
        && crate::pdb_query::pdb_matches(&m.key, &bytes).is_ok()
    {
        return Found::Bytes(bytes, false);
    }
    if !vect_image::is_this_machines_windows_module(m, bits, vect_symsrv::is_windows_module) {
        return Found::Missing;
    }
    match crate::pdb_query::download_pdb(&m.key) {
        Ok(Some((bytes, _line))) => Found::Bytes(bytes, true),
        Ok(None) => Found::Missing,
        Err(why) => Found::Failed(format!("{}: {why}", short(&m.recorded))),
    }
}

/// Имя файла модуля из пути дампа (текст гостя — через фильтр).
fn short(recorded: &str) -> String {
    let name = recorded.rsplit(['\\', '/']).next().unwrap_or(recorded);
    vect_image::GuestText::new(name).display()
}

fn list(names: &[String]) -> String {
    let mut out = names.iter().take(NAMES_SHOWN).cloned().collect::<Vec<_>>().join(", ");
    if names.len() > NAMES_SHOWN {
        let _ = write!(out, " and {} more", names.len() - NAMES_SHOWN);
    }
    out
}
