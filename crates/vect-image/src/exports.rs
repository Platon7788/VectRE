//! Экспорты **модулей дампа** — через `rdex::read_pe_exports_from_memory`.
//!
//! Своего парсера здесь больше нет (handoff §1.4, item 1): rdex читает
//! директорию по отображённым заголовкам, держит потолки
//! (`MAX_EXPORT_ENTRIES`, `MAX_EXPORT_NAME_LENGTH`) и отказывает по имени.
//! Прежний reader брал потолок на `NumberOfFunctions` от объёма всего дампа —
//! на враждебном `0xFFFFFFFF` это были гигабайтные резервы и 10⁸ пустых
//! итераций. Экспорты PE-файла читает rdex (`directories`).

use rdex::pe_exports::{PeExportTarget, read_pe_exports_from_memory};
use remu64::memory::MemoryTrait;

use crate::directories::{ExportedSymbol, Read};

/// Экспорты одного модуля дампа, у которого захвачена заголовочная страница.
/// Форвардеры и слоты с RVA 0 — не код, пропускаются; безымянный слот —
/// `ord_N`. Отказ rdex — одна строка, с именем модуля.
pub(crate) fn exports_of_dump_module(
    memory: &dyn MemoryTrait,
    name: &str,
    base: u64,
) -> Read<ExportedSymbol> {
    let raw = match read_pe_exports_from_memory(memory, base) {
        Ok(raw) => raw,
        Err(e) => {
            return Read {
                items: Vec::new(),
                refused: Some(format!("export directory of {name} at {base:#x}: {e:#}")),
            };
        }
    };
    let items = raw
        .into_iter()
        .filter_map(|e| {
            let PeExportTarget::Address { rva } = e.target else {
                return None;
            };
            if rva == 0 {
                return None;
            }
            // checked: база модуля — из дампа и ничем не ограничена.
            let addr = base.checked_add(u64::from(rva))?;
            let name = e.name.unwrap_or_else(|| format!("ord_{}", e.ordinal));
            Some(ExportedSymbol { name, addr, ordinal: e.ordinal })
        })
        .collect();
    Read { items, refused: None }
}
