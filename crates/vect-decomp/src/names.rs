//! Имена функций для печати C ([`crate::emit_c_named`]) — по адресу, а не
//! картой всех имён образа (MEM-2, INV-2 п. 6: с проектом каждый вызов
//! `decompile` MCP сворачивал имена всех функций, +6 мс на вызов).

use std::collections::BTreeMap;

/// Имя функции по адресу входа; `None` — печать даёт `sub_{ADDR}`.
pub trait NameLookup {
    fn function_name(&self, addr: u64) -> Option<String>;
}

impl NameLookup for BTreeMap<u64, String> {
    fn function_name(&self, addr: u64) -> Option<String> {
        self.get(&addr).cloned()
    }
}

/// Имя данных образа для печати C ([`crate::emit_c_full`]): строка (имя —
/// её адрес) или ячейка известной ширины (имя — сама ячейка). Печать
/// объявляет имя макросом над тем же адресом (`#define aFoo 0x42D2E8`,
/// `#define dword_4400A0 (*(uint32_t *)0x4400A0)`): текст C читается
/// именами, а значение — то же число, что в образе (оракулы исполняют C
/// на адресах образа).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataSym {
    /// Имя C — идентификатор, не похожий на локальное имя печати.
    pub name: String,
    /// По адресу — строка с этим текстом: имя — адрес строки.
    pub string: Option<String>,
    /// Ширина ячейки, для которой имя — сама ячейка (чтение и запись этой
    /// ширины по этому адресу).
    pub cell: Option<u16>,
}

/// Имена данных функции по адресу.
pub type DataNames = BTreeMap<u64, DataSym>;
