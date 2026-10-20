//! Форвардеры экспортов модуля дампа (F24, имена слотов IAT): экспорт,
//! который загрузчик разрешает в чужой (`KERNEL32!HeapAlloc` →
//! `NTDLL!RtlAllocateHeap`). Списки экспортов образа их не держат (это не
//! код), а сверке имени слота по таблице дампера и по адресу загрузчика
//! они нужны: имя из таблицы — имя форвардера, адрес — его цели. Читаются
//! по требованию, через rdex, по памяти образа.

use rdex::facts::{PeExportTarget, read_pe_exports_from_memory};

use super::{Image, Inner};

/// Цель форвардера.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ForwardTarget {
    /// По имени: `library.name`.
    Name { library: String, name: String },
    /// По ординалу: `library.#ordinal`.
    Ordinal { library: String, ordinal: u16 },
}

impl ForwardTarget {
    /// Библиотека цели, как её пишет строка форвардера (без `.dll`).
    #[must_use]
    pub fn library(&self) -> &str {
        match self {
            ForwardTarget::Name { library, .. } | ForwardTarget::Ordinal { library, .. } => library,
        }
    }
}

impl Image {
    /// Форвардер экспорта `name` модуля дампа с базой `base`, если этот
    /// экспорт — форвардер; у PE и модуля без читаемой директории — `None`.
    #[must_use]
    pub fn export_forwarder(&self, base: u64, name: &str) -> Option<ForwardTarget> {
        let Inner::Dump(dump) = &self.inner else { return None };
        let exports = read_pe_exports_from_memory(dump.memory(), base).ok()?;
        let e = exports.iter().find(|e| e.names().any(|n| n == name))?;
        match &e.target {
            PeExportTarget::ForwardByName { library, name } => {
                Some(ForwardTarget::Name { library: library.clone(), name: name.clone() })
            }
            PeExportTarget::ForwardByOrdinal { library, ordinal } => {
                Some(ForwardTarget::Ordinal { library: library.clone(), ordinal: *ordinal })
            }
            _ => None,
        }
    }
}
