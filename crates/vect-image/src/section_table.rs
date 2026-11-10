//! Таблица секций модуля, отображённого в памяти: её читает rdex
//! (`mapped_sections`, FACTS 27 — R20); здесь — секции в адресах и
//! непересекающиеся куски для поиска по адресу.

use rdex::facts::{MemoryTrait, mapped_sections};

pub(crate) const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
pub(crate) const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;

/// Секция модуля в адресах: `[start, end)` (конец — по `SectionAlignment`) и её
/// `Characteristics`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SectionRange {
    pub start: u64,
    pub end: u64,
    pub characteristics: u32,
}

/// Секции модуля с базой `base` по его таблице секций в `memory`, в порядке
/// таблицы, без пустых. Таблицу читает rdex (`mapped_sections`): размер —
/// отображаемый (`VirtualSize`, а у пустого — `SizeOfRawData`, по
/// `SectionAlignment`), как его отображает загрузчик; таблица за
/// `SizeOfHeaders` (`PE0327`) и незахваченный заголовок (`PE0328`) —
/// отказ. F30: свой разбор 40-байтовых записей (размер `max(VS, raw)` по
/// странице) удалён. `None` — отказ rdex.
pub(crate) fn sections(memory: &dyn MemoryTrait, base: u64) -> Option<Vec<SectionRange>> {
    let table = mapped_sections(memory, base).ok()?;
    Some(
        table
            .iter()
            .filter(|s| s.mapped_size != 0)
            .filter_map(|s| {
                let start = base.checked_add(u64::from(s.rva))?;
                let end = start.checked_add(u64::from(s.mapped_size))?;
                Some(SectionRange { start, end, characteristics: s.characteristics })
            })
            .collect(),
    )
}

/// Куски `(начало, конец, метка)` как непересекающиеся, по возрастанию
/// начала: каждый адрес — за первым (по `(начало, конец, метка)`) куском,
/// который его содержит. У враждебной таблицы секции пересекаются и
/// вкладываются, а `NumberOfSections` — до 65535, и поиск по кускам —
/// двоичный (RV-B, находка 12).
pub(crate) fn disjoint<T: Ord + Copy>(mut spans: Vec<(u64, u64, T)>) -> Vec<(u64, u64, T)> {
    spans.sort_unstable();
    let mut out: Vec<(u64, u64, T)> = Vec::with_capacity(spans.len());
    let mut floor = 0u64;
    for (start, end, tag) in spans {
        let start = start.max(floor);
        if start < end {
            out.push((start, end, tag));
            floor = end;
        }
    }
    out
}
