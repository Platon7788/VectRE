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
