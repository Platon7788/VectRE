//! Экспорты **модулей дампа** — через `rdex::read_pe_exports_from_memory_with_notes_typed`.
//!
//! Своего парсера здесь больше нет (handoff §1.4, item 1): rdex читает
//! директорию по отображённым заголовкам, держит потолки
//! (`MAX_EXPORT_ENTRIES`, `MAX_EXPORT_NAME_LENGTH`) и отказывает по имени.
//! Прежний reader брал потолок на `NumberOfFunctions` от объёма всего дампа —
//! на враждебном `0xFFFFFFFF` это были гигабайтные резервы и 10⁸ пустых
//! итераций. Экспорты PE-файла читает rdex (`directories`).

use rdex::facts::{MemoryTrait, read_pe_exports_from_memory_with_notes_typed};

use crate::directories::{ExportedSymbol, Read, export_note_lines};

/// Экспорты одного модуля дампа, у которого захвачена заголовочная страница.
/// Форвардеры и слоты с RVA 0 — не код, пропускаются; безымянный слот —
/// `ord_N`. Отказ rdex — одна строка, с именем модуля. Второе в ответе —
/// заметки обхода (F14), строкой каждая, с именем модуля.
pub(crate) fn exports_of_dump_module(
    memory: &dyn MemoryTrait,
    name: &str,
    base: u64,
) -> (Read<ExportedSymbol>, Vec<String>) {
    let (raw, notes) = match read_pe_exports_from_memory_with_notes_typed(memory, base) {
        Ok(pair) => pair,
        Err(e) => {
            let read = Read {
                items: Vec::new(),
                refused: vec![format!("export directory of {name} at {base:#x}: {e:#}")],
            };
            return (read, Vec::new());
        }
    };
    let items = raw.iter().filter_map(|e| ExportedSymbol::of_rdex(base, e)).collect();
    let notes = export_note_lines(&notes, &format!("export directory of {name} at {base:#x}"));
    (Read { items, refused: Vec::new() }, notes)
}
