//! Диапазоны `.pdata` для вопросов обнаружения.

use vect_ir::ImageHashMap;

/// Диапазоны `.pdata` с индексами для трёх вопросов обнаружения (ANA-1):
/// конец записи, начинающейся ровно здесь; начало ближайшей записи после
/// адреса; лежит ли адрес внутри какой-нибудь записи. Ответы — те же, что у
/// линейного прохода по срезу, при любом порядке и любых пересечениях
/// записей.
pub(crate) struct Bounds {
    /// Начало → конец первой (по исходному порядку) записи с этим началом.
    end_by_start: ImageHashMap<u64, u64>,
    /// Записи по возрастанию начала.
    sorted: Vec<(u64, u64)>,
    /// `max_end[i]` — наибольший конец среди `sorted[..=i]`.
    max_end: Vec<u64>,
}

impl Bounds {
    pub(crate) fn new(bounds: &[(u64, u64)]) -> Self {
        let mut end_by_start: ImageHashMap<u64, u64> = ImageHashMap::default();
        for &(s, e) in bounds {
            end_by_start.entry(s).or_insert(e);
        }
        let mut sorted = bounds.to_vec();
        sorted.sort_unstable();
        let mut max_end = Vec::with_capacity(sorted.len());
        let mut m = 0u64;
        for &(_, e) in &sorted {
            m = m.max(e);
            max_end.push(m);
        }
        Self { end_by_start, sorted, max_end }
    }

    /// Конец записи, начинающейся ровно в `start`.
    pub(crate) fn end_of(&self, start: u64) -> Option<u64> {
        self.end_by_start.get(&start).copied()
    }

    /// Начало ближайшей записи строго после `addr`.
    pub(crate) fn next_start_after(&self, addr: u64) -> Option<u64> {
        let i = self.sorted.partition_point(|&(s, _)| s <= addr);
        self.sorted.get(i).map(|&(s, _)| s)
    }

    /// Лежит ли `addr` в `[s, e)` какой-нибудь записи.
    pub(crate) fn contains(&self, addr: u64) -> bool {
        let i = self.sorted.partition_point(|&(s, _)| s <= addr);
        i.checked_sub(1).is_some_and(|i| self.max_end[i] > addr)
    }
}
