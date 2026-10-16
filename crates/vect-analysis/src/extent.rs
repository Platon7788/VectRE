//! Где лежит код одной функции: до конца её первичной записи `.pdata` и в
//! её кусках — записях с `UNW_FLAG_CHAININFO`, чья цепочка ведёт к ней.
//!
//! MSVC `/O2` выносит эпилог, холодные пути и обёрнутый прологом хвост в
//! такие куски (shrink-wrapping, PGO): `find_pair` корпуса `goto-x64-O2` —
//! первичная запись `[1000, 100f)` и четыре куска подряд до `106b`; в
//! `combase.dll` из 1383 кусков 717 лежат не рядом с родителем. Спуск,
//! которому предел — только конец первичной записи, обрывал функцию на
//! первом же переходе в кусок: кадр выходил «несбалансированным», вызовы из
//! кусков не находились.
//!
//! И обратное: прямой `jmp` на начало **чужой** записи `.pdata` — хвостовой
//! вызов, а не продолжение функции. Спуск, шедший за ним, забирал тело
//! другой функции целиком (`lua-x64-O2`: `0x140025390` → `0x140024f40` с её
//! `jmp rcx`) — и чужие выходы становились своими.

/// Пределы спуска по одной функции: `limit` — конец первичной записи
/// `.pdata` (`None` — не известен, спуск идёт, пока идёт поток), `chunks` —
/// её куски по возрастанию начала, не пересекаются; `entries` — начала всех
/// записей `.pdata` образа по возрастанию, `own` — начало этой функции.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Extent<'a> {
    limit: Option<u64>,
    chunks: &'a [(u64, u64)],
    own: u64,
    entries: &'a [u64],
}

impl<'a> Extent<'a> {
    /// Функция до `limit` и её куски `chunks` (по возрастанию, без
    /// пересечений — как их отдаёт [`FunctionChunks::of`]).
    #[must_use]
    pub const fn new(limit: Option<u64>, chunks: &'a [(u64, u64)]) -> Self {
        Self { limit, chunks, own: 0, entries: &[] }
    }

    /// Функция без кусков: только предел `limit`.
    #[must_use]
    pub const fn up_to(limit: Option<u64>) -> Self {
        Self::new(limit, &[])
    }

    /// Прямой переход на начало чужой записи из `entries` (по возрастанию)
    /// — хвостовой вызов: спуск по функции `own` за ним не идёт.
    #[must_use]
    pub const fn stopping_at(self, own: u64, entries: &'a [u64]) -> Self {
        Self { own, entries, ..self }
    }

    /// `target` прямого перехода — начало чужой записи `.pdata`: не своя
    /// функция и не свой кусок.
    pub(crate) fn foreign(&self, target: u64) -> bool {
        target != self.own
            && self.entries.binary_search(&target).is_ok()
            && self.chunk_at(target).is_none()
    }

    /// Конец первичной записи.
    #[must_use]
    pub const fn limit(&self) -> Option<u64> {
        self.limit
    }

    /// Куски функции.
    #[must_use]
    pub const fn chunks(&self) -> &'a [(u64, u64)] {
        self.chunks
    }

    /// Кусок, в котором лежит `addr`.
    fn chunk_at(&self, addr: u64) -> Option<(u64, u64)> {
        let i = self.chunks.partition_point(|&(s, _)| s <= addr);
        i.checked_sub(1).map(|i| self.chunks[i]).filter(|&(_, e)| addr < e)
    }

    /// `addr` — в пределах функции: до `limit` или в одном из кусков.
    pub(crate) fn contains(&self, addr: u64) -> bool {
        self.chunk_at(addr).is_some() || self.limit.is_none_or(|l| addr < l)
    }

    /// Докуда читать инструкцию с `addr`: конец её куска, иначе `limit`.
    pub(crate) fn end_at(&self, addr: u64) -> Option<u64> {
        self.chunk_at(addr).map(|(_, e)| e).or(self.limit)
    }
}

/// Куски функций образа по началу их владельца — первичной записи, к
/// которой ведёт цепочка `UNW_FLAG_CHAININFO`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FunctionChunks {
    /// Куски, сгруппированные по владельцу, внутри группы — по началу.
    ranges: Vec<(u64, u64)>,
    /// `(владелец, начало группы в ranges, конец группы)` по владельцу.
    index: Vec<(u64, usize, usize)>,
    /// Начала всех записей `.pdata` по возрастанию ([`Extent::foreign`]).
    entries: Vec<u64>,
}

impl FunctionChunks {
    /// Из троек `(владелец, начало, конец)` в любом порядке. Пустой кусок
    /// (`конец <= начало`) пропускается; пересекающиеся куски одного
    /// владельца обрезаются по началу следующего.
    #[must_use]
    pub fn new(chunks: impl IntoIterator<Item = (u64, u64, u64)>) -> Self {
        let mut all: Vec<(u64, u64, u64)> = chunks.into_iter().filter(|&(_, s, e)| s < e).collect();
        all.sort_unstable();
        all.dedup_by_key(|&mut (o, s, _)| (o, s));
        let mut out = Self::default();
        let mut i = 0;
        while i < all.len() {
            let owner = all[i].0;
            let lo = out.ranges.len();
            while i < all.len() && all[i].0 == owner {
                let (_, s, mut e) = all[i];
                if let Some(&(_, next, _)) = all.get(i + 1).filter(|n| n.0 == owner) {
                    e = e.min(next);
                }
                out.ranges.push((s, e));
                i += 1;
            }
            out.index.push((owner, lo, out.ranges.len()));
        }
        out
    }

    /// Куски функции с началом `owner`, по возрастанию.
    #[must_use]
    pub fn of(&self, owner: u64) -> &[(u64, u64)] {
        match self.index.binary_search_by_key(&owner, |&(o, _, _)| o) {
            Ok(i) => &self.ranges[self.index[i].1..self.index[i].2],
            Err(_) => &[],
        }
    }

    /// Начала всех записей `.pdata` (первичных и кусков, в любом порядке):
    /// прямой переход на чужое начало — хвост ([`Extent`] за ним не идёт).
    #[must_use]
    pub fn with_entries(mut self, entries: impl IntoIterator<Item = u64>) -> Self {
        self.entries = entries.into_iter().collect();
        self.entries.sort_unstable();
        self.entries.dedup();
        self
    }

    /// Пределы спуска по функции `owner` с концом первичной записи `limit`.
    #[must_use]
    pub fn extent(&self, owner: u64, limit: Option<u64>) -> Extent<'_> {
        Extent::new(limit, self.of(owner)).stopping_at(owner, &self.entries)
    }

    /// Сколько всего кусков.
    #[must_use]
    pub fn len(&self) -> usize {
        self.ranges.len()
    }

    /// Кусков нет.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }
}

/// Границы `.pdata` для анализа: запись, чей конец заходит за начало
/// следующей (по адресу) записи, кончается там, где та начинается. Порядок
/// и число записей — как на входе.
///
/// Корректная `.pdata` отсортирована и не перекрывается (PE spec) — на
/// ней это тождество. Враждебная (fuzz `slow-unit`, `image_open`: 1064
/// записи, каждая до конца `.text`) иначе делает предел CFG каждой функции
/// концом секции: обнаружение и каждый `cfg` проходят один и тот же код
/// сотни раз — квадрат от размера (45,4 с в release на 196-КБ `.text` из
/// NOP, 164 мс после усечения). Начало каждой записи остаётся
/// началом функции; усекается только предел её обхода.
pub fn clamp_overlapping_bounds(bounds: &[(u64, u64)]) -> Vec<(u64, u64)> {
    let mut starts: Vec<u64> = bounds.iter().map(|&(s, _)| s).collect();
    starts.sort_unstable();
    starts.dedup();
    bounds
        .iter()
        .map(|&(s, e)| {
            let i = starts.partition_point(|&x| x <= s);
            match starts.get(i) {
                Some(&next) if next < e => (s, next),
                _ => (s, e),
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_well_formed_pdata_is_not_clamped() {
        let table = [(0x1000, 0x1020), (0x1020, 0x1080), (0x1100, 0x1200)];
        assert_eq!(clamp_overlapping_bounds(&table), table.to_vec());
        assert!(clamp_overlapping_bounds(&[]).is_empty());
    }

    /// fuzz `slow-unit`: каждая запись тянется до конца `.text` — предел
    /// обхода каждой становится началом следующей; порядок входа (у дампа
    /// модули не по адресу) и записи с одним началом сохраняются.
    #[test]
    fn an_entry_overlapping_the_next_ends_where_the_next_begins() {
        let table = [(0x1000, 0x9000), (0x1001, 0x9000), (0x1001, 0x1002), (0x8000, 0x9000)];
        assert_eq!(
            clamp_overlapping_bounds(&table),
            vec![(0x1000, 0x1001), (0x1001, 0x8000), (0x1001, 0x1002), (0x8000, 0x9000)]
        );
        let unsorted = [(0x5000, 0x6000), (0x1000, 0x5800)];
        assert_eq!(clamp_overlapping_bounds(&unsorted), vec![(0x5000, 0x6000), (0x1000, 0x5000)]);
        // Сумма пределов не больше самого диапазона: обход линеен.
        let hostile: Vec<(u64, u64)> = (0..1000).map(|i| (0x1000 + i, 0x40000)).collect();
        let clamped = clamp_overlapping_bounds(&hostile);
        let total: u64 = clamped.iter().map(|&(s, e)| e - s).sum();
        assert_eq!(total, 0x40000 - 0x1000);
    }

    #[test]
    fn an_address_is_within_the_primary_entry_or_one_of_its_chunks() {
        let chunks = FunctionChunks::new([(0x1000, 0x5000, 0x5010), (0x1000, 0x100f, 0x1055)]);
        let e = chunks.extent(0x1000, Some(0x100f));
        assert_eq!(e.chunks(), &[(0x100f, 0x1055), (0x5000, 0x5010)]);
        assert!(e.contains(0x1000) && e.contains(0x100e) && e.contains(0x1054));
        assert!(e.contains(0x5000) && !e.contains(0x5010) && !e.contains(0x2000));
        assert_eq!(e.end_at(0x1000), Some(0x100f));
        assert_eq!(e.end_at(0x1020), Some(0x1055));
        assert_eq!(e.end_at(0x5008), Some(0x5010));
        assert!(chunks.of(0x2000).is_empty());
    }

    #[test]
    fn empty_and_overlapping_chunks_are_cleaned() {
        let chunks = FunctionChunks::new([(1, 10, 10), (1, 20, 40), (1, 30, 50), (2, 5, 6)]);
        assert_eq!(chunks.of(1), &[(20, 30), (30, 50)]);
        assert_eq!(chunks.of(2), &[(5, 6)]);
        assert_eq!(chunks.len(), 3);
    }

    #[test]
    fn a_jump_to_a_foreign_entry_stops_but_not_to_its_own_start_or_chunk() {
        let chunks = FunctionChunks::new([(0x1000, 0x5000, 0x5010)])
            .with_entries([0x3000, 0x1000, 0x5000, 0x2000]);
        let e = chunks.extent(0x1000, Some(0x1100));
        assert!(e.foreign(0x2000) && e.foreign(0x3000));
        assert!(!e.foreign(0x1000) && !e.foreign(0x5000) && !e.foreign(0x1050));
        assert!(!Extent::up_to(None).foreign(0x2000));
    }

    #[test]
    fn no_limit_and_no_chunks_is_everything() {
        let e = Extent::up_to(None);
        assert!(e.contains(u64::MAX - 1));
        assert_eq!(e.end_at(7), None);
    }
}
