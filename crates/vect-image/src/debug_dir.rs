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
//! особых случаев по коду. FACTS 21 (R30.2): нагрузка одной записи, которую
//! rdex не прочитал (`DebugPayload::NotRead` — тот же отказ с кодом,
//! `FileOnly` — только в файле), — строка о ней, а не отказ всего каталога.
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

/// Что сказал каталог отладки: ключ (или почему его нет) и по строке на
/// запись, полезную нагрузку которой rdex не прочитал (R30.2).
struct DebugRead {
    key: Result<Option<PdbInfo>, PdbKeyError>,
    /// `NotRead` — отказ rdex с его кодом (`PE0239`…`PE0243` о
    /// `DebugRange::Payload`), как есть; `FileOnly` — фраза без кода.
    entries: Vec<String>,
}

/// Единственная запись `RSDS` среди прочитанных записей каталога (повторы
/// одной и той же — одна) и строки о непрочитанных. С FACTS 21 (R30.2)
/// плохая полезная нагрузка одной записи — её `DebugPayload::NotRead`, а не
/// отказ всего каталога: целая `RSDS` рядом остаётся ключом. Отказ каталога
/// или самой записи — по-прежнему весь ответ.
fn read_of(entries: Result<Vec<DebugEntry>, PeDebugError>) -> DebugRead {
    let entries = match entries {
        Ok(entries) => entries,
        Err(e) => return DebugRead { key: Err(PdbKeyError::Refused(e)), entries: Vec::new() },
    };
    let mut keys: Vec<PdbInfo> = Vec::new();
    let mut notes = Vec::new();
    for (index, entry) in entries.into_iter().enumerate() {
        match entry.payload {
            DebugPayload::CodeView(info) => {
                if !keys.contains(&info) {
                    keys.push(info);
                }
            }
            DebugPayload::NotRead { refusal, .. } => notes.push(refusal.to_refusal().to_string()),
            DebugPayload::FileOnly { size, file_offset } => notes.push(format!(
                "the payload of debug directory entry {index} (type {}) is only in the file                  ({size} bytes at file offset {file_offset:#x}): not mapped, not read",
                entry.kind
            )),
            _ => {}
        }
    }
    let key = match keys.len() {
        0 | 1 => Ok(keys.pop()),
        n => Err(PdbKeyError::Ambiguous(n)),
    };
    DebugRead { key, entries: notes }
}

impl Image {
    fn debug_read(&self) -> DebugRead {
        match &self.inner {
            Inner::Pe(pe) => read_of(read_pe_debug_directory_typed(pe)),
            Inner::Dump(_) => DebugRead { key: Ok(None), entries: Vec::new() },
        }
    }

    fn module_debug_read(&self, base: u64) -> DebugRead {
        match &self.inner {
            Inner::Pe(_) => DebugRead { key: Ok(None), entries: Vec::new() },
            Inner::Dump(d) => read_of(read_pe_debug_directory_from_memory_typed(d.memory(), base)),
        }
    }

    /// Ключ PDB PE-файла (GUID, age, записанный путь): `Ok(None)` — каталога
    /// или записи `RSDS` нет, а также у дампа (у него ключ — у каждого
    /// модуля, [`module_pdb_key`](Self::module_pdb_key)).
    pub fn pdb_key(&self) -> Result<Option<PdbInfo>, PdbKeyError> {
        self.debug_read().key
    }

    /// Ключ PDB модуля дампа с базой `base` — по отображённым страницам
    /// (дверь rdex по памяти). У PE-файла `Ok(None)`.
    pub fn module_pdb_key(&self, base: u64) -> Result<Option<PdbInfo>, PdbKeyError> {
        self.module_debug_read(base).key
    }

    /// Строки диагностики каталога отладки: PE — `debug directory: …`; дамп
    /// — `debug directory of <модуль> at <база>: …` у модулей с захваченным
    /// `MZ`. Строка — на отказ каталога, на неоднозначный ключ и (R30.2) на
    /// каждую запись, чья полезная нагрузка не прочитана: `NotRead` — отказ
    /// rdex с кодом как есть, `FileOnly` — фраза без кода. Модуль без
    /// заголовков молчит здесь, как в чтении остальных директорий дампа.
    pub fn debug_directory_diagnostics(&self) -> Vec<String> {
        let lines = |head: &str, read: DebugRead| {
            let mut out: Vec<String> =
                read.key.err().map(|e| format!("{head}: {e}")).into_iter().collect();
            out.extend(read.entries.into_iter().map(|e| format!("{head}: {e}")));
            out
        };
        match &self.inner {
            Inner::Pe(_) => lines("debug directory", self.debug_read()),
            Inner::Dump(_) => self
                .modules()
                .iter()
                .filter(|m| self.bytes_at(m.base, 2).as_deref() == Some(b"MZ"))
                .flat_map(|m| {
                    let name = crate::minidump::file_name_of(&m.name);
                    let head = format!("debug directory of {name} at {:#x}", m.base);
                    lines(&head, self.module_debug_read(m.base))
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
