//! Таблица секций модуля, отображённого в памяти: заголовки читает rdex
//! (`mapped_headers`), здесь — только 40-байтовые записи за опциональным
//! заголовком (адрес, размер, `Characteristics`).

use rdex::facts::{MemoryTrait, mapped_headers};

pub(crate) const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
pub(crate) const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;

/// Секция модуля в адресах: `[start, end)` (конец — по странице) и её
/// `Characteristics`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SectionRange {
    pub start: u64,
    pub end: u64,
    pub characteristics: u32,
}

/// Секции модуля с базой `base` по его таблице секций в `memory`, в порядке
/// таблицы, без пустых. Заголовки проверяет rdex (`mapped_headers`);
/// таблица — `SizeOfOptionalHeader` байт за опциональным заголовком, по 40
/// байт на секцию. `None` — заголовков нет или таблица не читается.
pub(crate) fn sections(memory: &dyn MemoryTrait, base: u64) -> Option<Vec<SectionRange>> {
    let h = mapped_headers(memory, base).ok()?;
    let opt = base.checked_add(u64::from(h.optional_header_rva))?;
    let mut opt_size = [0u8; 2];
    memory.read(opt.checked_sub(4)?, &mut opt_size).ok()?;
    let opt_size = u64::from(u16::from_le_bytes(opt_size));
    let mut table = vec![0u8; usize::from(h.section_count).checked_mul(40)?];
    memory.read(opt.checked_add(opt_size)?, &mut table).ok()?;
    let rd = |e: &[u8], i: usize| u32::from_le_bytes([e[i], e[i + 1], e[i + 2], e[i + 3]]);
    Some(
        table
            .as_chunks::<40>()
            .0
            .iter()
            .filter_map(|e| {
                let size = rd(e, 8).max(rd(e, 16));
                let start = base.checked_add(u64::from(rd(e, 12)))?;
                let end = start.checked_add(u64::from(size).next_multiple_of(0x1000))?;
                (size != 0).then_some(SectionRange { start, end, characteristics: rd(e, 36) })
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
