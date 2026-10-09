//! Ключ PDB образа — запись `RSDS` каталога отладки
//! (`IMAGE_DIRECTORY_ENTRY_DEBUG`), прочитанная rdex (FACTS 20: R30, R30.1,
//! R30-CODES). Формат разбирает rdex: PE-файл — его дверь по образу
//! (`read_pe_debug_directory_typed`), модуль дампа — дверь по памяти
//! (`read_pe_debug_directory_from_memory_typed`). Здесь — только наше
//! правило поверх фактов: две разные записи `RSDS` — не ключ (PDB к такому
//! образу не прикладывается), и какое имя из записи можно искать рядом с
//! файлом ([`pdb_basename`]). Отказ rdex — строкой с его кодом
//! (`PE0236`…`PE0243`, `Refusal` как есть) в
//! [`debug_directory_diagnostics`](Image::debug_directory_diagnostics), без
//! особых случаев по коду.
use std::fmt;

use rdex::facts::{
    DebugEntry, DebugPayload, PdbInfo, PeDebugError, read_pe_debug_directory_from_memory_typed,
    read_pe_debug_directory_typed,
};

use crate::Image;
use crate::pe::Inner;

/// Почему у образа нет ключа PDB, хотя каталог отладки объявлен.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PdbKeyError {
    /// rdex отказался читать каталог (код — `PeDebugError::code`).
    Refused(PeDebugError),
    /// Записей `RSDS` с разными GUID/age/именем — столько; какая из них
    /// ключ, байты не говорят.
    Ambiguous(usize),
}

impl fmt::Display for PdbKeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PdbKeyError::Refused(e) => write!(f, "{}", e.to_refusal()),
            PdbKeyError::Ambiguous(n) => write!(
                f,
                "{n} distinct RSDS identities in the debug directory; no PDB is matched to it"
            ),
        }
    }
}

/// Единственная запись `RSDS` среди записей каталога (повторы одной и той
/// же — одна).
fn key_of(entries: Result<Vec<DebugEntry>, PeDebugError>) -> Result<Option<PdbInfo>, PdbKeyError> {
    let mut keys: Vec<PdbInfo> = Vec::new();
    for entry in entries.map_err(PdbKeyError::Refused)? {
        if let DebugPayload::CodeView(info) = entry.payload
            && !keys.contains(&info)
        {
            keys.push(info);
        }
    }
    match keys.len() {
        0 | 1 => Ok(keys.pop()),
        n => Err(PdbKeyError::Ambiguous(n)),
    }
}

impl Image {
    /// Ключ PDB PE-файла (GUID, age, записанный путь): `Ok(None)` — каталога
    /// или записи `RSDS` нет, а также у дампа (у него ключ — у каждого
    /// модуля, [`module_pdb_key`](Self::module_pdb_key)).
    pub fn pdb_key(&self) -> Result<Option<PdbInfo>, PdbKeyError> {
        match &self.inner {
            Inner::Pe(pe) => key_of(read_pe_debug_directory_typed(pe)),
            Inner::Dump(_) => Ok(None),
        }
    }

    /// Ключ PDB модуля дампа с базой `base` — по отображённым страницам
    /// (дверь rdex по памяти). У PE-файла `Ok(None)`.
    pub fn module_pdb_key(&self, base: u64) -> Result<Option<PdbInfo>, PdbKeyError> {
        match &self.inner {
            Inner::Pe(_) => Ok(None),
            Inner::Dump(d) => key_of(read_pe_debug_directory_from_memory_typed(d.memory(), base)),
        }
    }

    /// Строки диагностики каталога отладки: PE — `debug directory: …`; дамп
    /// — по строке на модуль с захваченным `MZ`, чей каталог отвергнут
    /// (`debug directory of <модуль> at <база>: …`). Модуль без заголовков
    /// молчит здесь, как в чтении остальных директорий дампа.
    pub fn debug_directory_diagnostics(&self) -> Vec<String> {
        match &self.inner {
            Inner::Pe(_) => {
                self.pdb_key().err().map(|e| format!("debug directory: {e}")).into_iter().collect()
            }
            Inner::Dump(_) => self
                .modules()
                .iter()
                .filter(|m| self.bytes_at(m.base, 2).as_deref() == Some(b"MZ"))
                .filter_map(|m| {
                    let e = self.module_pdb_key(m.base).err()?;
                    let name = crate::minidump::file_name_of(&m.name);
                    Some(format!("debug directory of {name} at {:#x}: {e}", m.base))
                })
                .collect(),
        }
    }
}

/// Only the basename may be searched next to an image. Build-machine paths
/// from RSDS never grant access to a share, device, parent, or alternate stream.
pub fn pdb_basename(recorded: &str) -> Option<&str> {
    let name = recorded.rsplit(['\\', '/']).next()?;
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.chars().any(|c| c.is_control() || ":*?\"<>|".contains(c))
        || name.ends_with([' ', '.'])
        || !name.to_ascii_lowercase().ends_with(".pdb")
    {
        return None;
    }
    let stem = name.split('.').next()?.trim_end().to_ascii_uppercase();
    if ["CON", "PRN", "AUX", "NUL"].contains(&stem.as_str())
        || stem.strip_prefix("COM").or_else(|| stem.strip_prefix("LPT")).is_some_and(|suffix| {
            matches!(suffix, "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³")
        })
    {
        return None;
    }
    Some(name)
}
