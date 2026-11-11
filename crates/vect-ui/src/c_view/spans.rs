//! C-SPAN: имена символов строки C по спанам печати.
//!
//! Печать знает, где какое имя напечатано (`Decompiled.symbols`), — ссылка
//! строится по этой позиции, а не по совпадению текста. Сопоставление имён
//! в тексте (`CModel::longest_name_at`, имена данных, автоимена) осталось
//! для имён без спана; сколько ссылок построено им, считает построитель
//! слоёв ([`super::layers::Built::fallback`]).

use crate::view::{CSymbol, CSymbolTarget};

/// Имя символа в строке тела: байты `[start, end)` строки.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct LineSymbol {
    pub line: u32,
    pub start: u32,
    pub end: u32,
    pub target: CSymbolTarget,
}

/// Имена символов тела по строкам.
#[derive(Debug, Default)]
pub(super) struct Symbols {
    /// По `(line, start)`.
    by_line: Vec<LineSymbol>,
}

impl Symbols {
    /// Спаны снимка на `lines` строк тела; спан вне тела или пустой — мимо.
    pub(super) fn new(symbols: &[CSymbol], lines: usize) -> Self {
        let mut by_line: Vec<LineSymbol> = symbols
            .iter()
            .filter_map(|s| {
                let line = s.line.checked_sub(1).filter(|&l| (l as usize) < lines)?;
                let start = s.col_start.checked_sub(1)?;
                let end = s.col_end.checked_sub(1)?;
                (start < end).then_some(LineSymbol { line, start, end, target: s.target })
            })
            .collect();
        by_line.sort_unstable_by_key(|s| (s.line, s.start));
        Self { by_line }
    }

    /// Имена строки `line` (0-based) по возрастанию начала.
    pub(super) fn on_line(&self, line: usize) -> &[LineSymbol] {
        let line = u32::try_from(line).unwrap_or(u32::MAX);
        let from = self.by_line.partition_point(|s| s.line < line);
        let to = self.by_line.partition_point(|s| s.line <= line);
        &self.by_line[from..to]
    }

    /// Имён со спаном.
    pub(super) fn len(&self) -> usize {
        self.by_line.len()
    }

    #[cfg(test)]
    pub(super) fn heap_bytes(&self) -> usize {
        self.by_line.capacity() * std::mem::size_of::<LineSymbol>()
    }
}
