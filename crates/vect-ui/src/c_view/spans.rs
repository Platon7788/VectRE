//! C-SPAN: имена символов строки C по спанам печати и счёт запасного пути.
//!
//! Печать знает, где какое имя напечатано (`Decompiled.symbols`), — ссылка
//! строится по этой позиции, а не по совпадению текста. Сопоставление имён
//! в тексте (`CModel::longest_name_at`, `CSource::symbol_addr`) осталось
//! для имён без спана; сколько ссылок построено им, модель считает.

use std::sync::atomic::{AtomicU8, Ordering};

use crate::view::{CSymbol, CSymbolTarget};

/// Имя символа в строке тела: байты `[start, end)` строки.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct LineSymbol {
    pub line: u32,
    pub start: u32,
    pub end: u32,
    pub target: CSymbolTarget,
}

/// Имена символов тела по строкам и ссылки запасного пути на строку.
#[derive(Debug, Default)]
pub(super) struct Symbols {
    /// По `(line, start)`.
    by_line: Vec<LineSymbol>,
    /// Ссылок, построенных текстом, в последней сборке строки.
    fallback: Vec<AtomicU8>,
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
        Self { by_line, fallback: (0..lines).map(|_| AtomicU8::new(0)).collect() }
    }

    /// Имена строки `line` (0-based) по возрастанию начала.
    pub(super) fn on_line(&self, line: usize) -> &[LineSymbol] {
        let line = u32::try_from(line).unwrap_or(u32::MAX);
        let from = self.by_line.partition_point(|s| s.line < line);
        let to = self.by_line.partition_point(|s| s.line <= line);
        &self.by_line[from..to]
    }

    /// Строка `line` построила `n` ссылок текстом.
    pub(super) fn note_fallback(&self, line: usize, n: usize) {
        if let Some(c) = self.fallback.get(line) {
            c.store(u8::try_from(n).unwrap_or(u8::MAX), Ordering::Relaxed);
        }
    }

    /// Ссылок запасного пути в построенных строках.
    pub(super) fn fallback_refs(&self) -> usize {
        self.fallback.iter().map(|c| usize::from(c.load(Ordering::Relaxed))).sum()
    }

    /// Имён со спаном.
    pub(super) fn len(&self) -> usize {
        self.by_line.len()
    }

    #[cfg(test)]
    pub(super) fn heap_bytes(&self) -> usize {
        self.by_line.capacity() * std::mem::size_of::<LineSymbol>() + self.fallback.capacity()
    }
}
