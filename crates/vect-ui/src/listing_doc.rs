//! Непрерывный листинг: один документ по всему адресному пространству образа,
//! как Listing в Ghidra / IDA View. Позиция — адрес, не номер строки; строки
//! приходят кусками (чанками) по [`CHUNK`] байт, считаются лениво воркером.
//!
//! Здесь только модель и обход — без egui: обход через границы чанков и
//! секций, заглушки для несчитанных чанков, адрес ↔ доля скроллбара.
//! Спек: `docs/superpowers/specs/2026-09-18-continuous-listing-design.md`.

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;

/// Размер чанка в байтах адресного пространства.
pub const CHUNK: u64 = 4096;
/// Сколько чанков UI держит одновременно.
pub const CHUNK_CACHE: usize = 64;

/// Секция как её видит документ.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DocSection {
    pub name: String,
    pub start: u64,
    pub end: u64,
    pub executable: bool,
}

/// Строка листинга. `Pending` — единственная строка, которой нет в чанке:
/// её подставляет обход вместо несчитанного чанка.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Line {
    Section { name: String, start: u64, end: u64, executable: bool },
    Entry { addr: u64 },
    Function { addr: u64, name: String },
    Insn { addr: u64, bytes: String, text: String, owned: bool },
    Data { addr: u64, bytes: Vec<u8> },
    Gap { start: u64, end: u64 },
    Pending { start: u64, end: u64 },
}

impl Line {
    /// Адрес строки — то, к чему она относится.
    pub fn addr(&self) -> u64 {
        match self {
            Line::Section { start, .. } | Line::Gap { start, .. } | Line::Pending { start, .. } => {
                *start
            }
            Line::Entry { addr }
            | Line::Function { addr, .. }
            | Line::Insn { addr, .. }
            | Line::Data { addr, .. } => *addr,
        }
    }
}

/// Позиция в документе: чанк и индекс строки в нём. У несчитанного чанка
/// ровно одна строка — `Pending`, индекс 0.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Pos {
    pub chunk: u64,
    pub line: usize,
}

#[derive(Debug, Clone)]
pub struct ListingDoc {
    sections: Vec<DocSection>,
    chunks: BTreeMap<u64, Arc<Vec<Line>>>,
    lru: VecDeque<u64>,
}

impl ListingDoc {
    /// Секции сортируются по адресу; пустые выбрасываются.
    pub fn new(mut sections: Vec<DocSection>) -> Self {
        sections.retain(|s| s.end > s.start);
        sections.sort_by_key(|s| s.start);
        Self { sections, chunks: BTreeMap::new(), lru: VecDeque::new() }
    }

    pub fn sections(&self) -> &[DocSection] {
        &self.sections
    }

    pub fn is_empty(&self) -> bool {
        self.sections.is_empty()
    }

    /// Ключ чанка, в который попадает адрес: выравнивание по [`CHUNK`].
    pub fn chunk_key(addr: u64) -> u64 {
        addr & !(CHUNK - 1)
    }

    /// Диапазон адресов чанка `key` внутри секций: `[start, end)` или `None`,
    /// если чанк не пересекает ни одну секцию.
    pub fn chunk_range(&self, key: u64) -> Option<(u64, u64)> {
        let hi = key.saturating_add(CHUNK);
        let mut lo_hit = None;
        let mut hi_hit = None;
        for s in &self.sections {
            let a = s.start.max(key);
            let b = s.end.min(hi);
            if a < b {
                lo_hit = Some(lo_hit.map_or(a, |x: u64| x.min(a)));
                hi_hit = Some(hi_hit.map_or(b, |x: u64| x.max(b)));
            }
        }
        Some((lo_hit?, hi_hit?))
    }

    /// Первый чанк документа.
    pub fn first_key(&self) -> Option<u64> {
        self.sections.first().map(|s| Self::chunk_key(s.start))
    }

    /// Следующий чанк после `key`: `key + CHUNK`, если он ещё пересекает
    /// секции, иначе первый чанк следующей секции; `None` за последней.
    pub fn next_key(&self, key: u64) -> Option<u64> {
        let cand = key.checked_add(CHUNK)?;
        if self.chunk_range(cand).is_some() {
            return Some(cand);
        }
        self.sections.iter().filter(|s| s.start >= cand).map(|s| Self::chunk_key(s.start)).min()
    }

    /// Предыдущий чанк перед `key`, `None` перед первым.
    pub fn prev_key(&self, key: u64) -> Option<u64> {
        let cand = key.checked_sub(CHUNK)?;
        if self.chunk_range(cand).is_some() {
            return Some(cand);
        }
        self.sections.iter().filter(|s| s.end <= key).map(|s| Self::chunk_key(s.end - 1)).max()
    }

    pub fn has_chunk(&self, key: u64) -> bool {
        self.chunks.contains_key(&key)
    }

    /// Забыть все чанки — строки несли имена, которые изменились.
    pub fn clear_chunks(&mut self) {
        self.chunks.clear();
        self.lru.clear();
    }

    /// Положить чанк; старейшие сверх [`CHUNK_CACHE`] выбрасываются.
    pub fn insert_chunk(&mut self, key: u64, lines: Vec<Line>) {
        self.chunks.insert(key, Arc::new(lines));
        self.lru.retain(|k| *k != key);
        self.lru.push_back(key);
        while self.lru.len() > CHUNK_CACHE {
            if let Some(old) = self.lru.pop_front() {
                self.chunks.remove(&old);
            }
        }
    }

    /// Строки чанка или одна `Pending`, если он не посчитан.
    fn lines_of(&self, key: u64) -> Arc<Vec<Line>> {
        if let Some(lines) = self.chunks.get(&key) {
            return Arc::clone(lines);
        }
        let (start, end) = self.chunk_range(key).unwrap_or((key, key + CHUNK));
        Arc::new(vec![Line::Pending { start, end }])
    }

    /// Позиция для адреса: чанк адреса, первая строка с `addr() >= addr`
    /// (или последняя, если все раньше). Адрес вне секций — ближайший чанк
    /// не раньше него, иначе `None`.
    pub fn pos_for_addr(&self, addr: u64) -> Option<Pos> {
        let key = if self.chunk_range(Self::chunk_key(addr)).is_some() {
            Self::chunk_key(addr)
        } else {
            self.sections
                .iter()
                .filter(|s| s.start > addr)
                .map(|s| Self::chunk_key(s.start))
                .min()?
        };
        let lines = self.lines_of(key);
        let line =
            lines.iter().position(|l| l.addr() >= addr).unwrap_or(lines.len().saturating_sub(1));
        Some(Pos { chunk: key, line })
    }

    /// Строки от `pos` вперёд, не больше `n`, вместе с их позициями.
    pub fn lines_from(&self, pos: Pos, n: usize) -> Vec<(Pos, Line)> {
        let mut out = Vec::with_capacity(n);
        let mut key = pos.chunk;
        let mut idx = pos.line;
        loop {
            if out.len() >= n {
                break;
            }
            let lines = self.lines_of(key);
            while idx < lines.len() && out.len() < n {
                out.push((Pos { chunk: key, line: idx }, lines[idx].clone()));
                idx += 1;
            }
            match self.next_key(key) {
                Some(k) => {
                    key = k;
                    idx = 0;
                }
                None => break,
            }
        }
        out
    }

    /// Позиция через `n` строк вперёд (упирается в конец документа).
    pub fn step_forward(&self, pos: Pos, n: usize) -> Pos {
        let mut cur = pos;
        let mut left = n;
        while left > 0 {
            let len = self.lines_of(cur.chunk).len();
            if cur.line + 1 < len {
                cur.line += 1;
            } else if let Some(k) = self.next_key(cur.chunk) {
                cur = Pos { chunk: k, line: 0 };
            } else {
                break;
            }
            left -= 1;
        }
        cur
    }

    /// Позиция через `n` строк назад (упирается в начало).
    pub fn step_back(&self, pos: Pos, n: usize) -> Pos {
        let mut cur = pos;
        let mut left = n;
        while left > 0 {
            if cur.line > 0 {
                cur.line -= 1;
            } else if let Some(k) = self.prev_key(cur.chunk) {
                let len = self.lines_of(k).len();
                cur = Pos { chunk: k, line: len.saturating_sub(1) };
            } else {
                break;
            }
            left -= 1;
        }
        cur
    }

    /// Адрес строки в позиции.
    pub fn addr_at(&self, pos: Pos) -> u64 {
        self.lines_of(pos.chunk).get(pos.line).map(Line::addr).unwrap_or(pos.chunk)
    }

    /// Доля адреса в адресном пространстве документа (0..=1) для скроллбара:
    /// секции считаются подряд, без дыр между ними.
    pub fn fraction_of(&self, addr: u64) -> f32 {
        let total = self.span();
        if total == 0 {
            return 0.0;
        }
        let mut acc = 0u64;
        for s in &self.sections {
            if addr < s.start {
                // Дыра между секциями: та же доля, что у начала следующей.
                return acc as f32 / total as f32;
            }
            if addr < s.end {
                acc += addr - s.start;
                return acc as f32 / total as f32;
            }
            acc += s.end - s.start;
        }
        1.0
    }

    /// Адрес по доле — обратное к [`fraction_of`](Self::fraction_of).
    pub fn addr_at_fraction(&self, f: f32) -> Option<u64> {
        let total = self.span();
        if total == 0 {
            return None;
        }
        let mut want = (f.clamp(0.0, 1.0) as f64 * total as f64) as u64;
        for s in &self.sections {
            let len = s.end - s.start;
            if want < len {
                return Some(s.start + want);
            }
            want -= len;
        }
        self.sections.last().map(|s| s.end - 1)
    }

    /// Ключи чанков вокруг `pos`, которых ещё нет: сам, `ahead` вперёд, `behind` назад.
    pub fn missing_around(&self, pos: Pos, ahead: usize, behind: usize) -> Vec<u64> {
        let mut want = vec![pos.chunk];
        let mut k = pos.chunk;
        for _ in 0..ahead {
            match self.next_key(k) {
                Some(n) => {
                    want.push(n);
                    k = n;
                }
                None => break,
            }
        }
        let mut k = pos.chunk;
        for _ in 0..behind {
            match self.prev_key(k) {
                Some(p) => {
                    want.push(p);
                    k = p;
                }
                None => break,
            }
        }
        want.retain(|k| !self.chunks.contains_key(k));
        want
    }

    fn span(&self) -> u64 {
        self.sections.iter().map(|s| s.end - s.start).sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sec(name: &str, start: u64, end: u64, exec: bool) -> DocSection {
        DocSection { name: name.into(), start, end, executable: exec }
    }

    fn insn(addr: u64) -> Line {
        Line::Insn { addr, bytes: "90".into(), text: "nop".into(), owned: true }
    }

    /// `.text` в двух чанках, дыра, `.data` в одном.
    fn doc() -> ListingDoc {
        ListingDoc::new(vec![
            sec(".data", 0x3000, 0x4000, false),
            sec(".text", 0x1000, 0x3000, true),
        ])
    }

    #[test]
    fn chunk_keys_walk_sections_and_skip_holes() {
        let d = ListingDoc::new(vec![
            sec(".text", 0x1000, 0x3000, true),
            sec(".data", 0x9000, 0xa000, false),
        ]);
        assert_eq!(d.first_key(), Some(0x1000));
        assert_eq!(d.next_key(0x1000), Some(0x2000));
        assert_eq!(d.next_key(0x2000), Some(0x9000), "the hole 0x3000..0x9000 is skipped");
        assert_eq!(d.next_key(0x9000), None);
        assert_eq!(d.prev_key(0x9000), Some(0x2000));
        assert_eq!(d.prev_key(0x1000), None);
        assert_eq!(d.chunk_range(0x5000), None);
    }

    #[test]
    fn a_chunk_that_is_not_computed_reads_as_one_pending_line() {
        let d = doc();
        let pos = d.pos_for_addr(0x1000).unwrap();
        let lines = d.lines_from(pos, 3);
        assert_eq!(lines.len(), 3, "three chunks, three pending lines");
        assert!(matches!(lines[0].1, Line::Pending { start: 0x1000, end: 0x2000 }));
        assert!(matches!(lines[1].1, Line::Pending { start: 0x2000, end: 0x3000 }));
        assert!(matches!(lines[2].1, Line::Pending { start: 0x3000, end: 0x4000 }));
    }

    #[test]
    fn walking_crosses_chunk_and_section_borders_both_ways() {
        let mut d = doc();
        d.insert_chunk(0x1000, vec![insn(0x1000), insn(0x1002), insn(0x1004)]);
        d.insert_chunk(0x2000, vec![insn(0x2000)]);
        let start = d.pos_for_addr(0x1004).unwrap();
        assert_eq!(start, Pos { chunk: 0x1000, line: 2 });
        let fwd = d.lines_from(start, 4);
        let addrs: Vec<u64> = fwd.iter().map(|(_, l)| l.addr()).collect();
        assert_eq!(addrs, vec![0x1004, 0x2000, 0x3000], "insn, next chunk, pending .data");
        assert_eq!(d.step_forward(start, 1), Pos { chunk: 0x2000, line: 0 });
        assert_eq!(d.step_forward(start, 10), Pos { chunk: 0x3000, line: 0 }, "stops at the end");
        assert_eq!(d.step_back(Pos { chunk: 0x2000, line: 0 }, 1), Pos { chunk: 0x1000, line: 2 });
        assert_eq!(d.step_back(start, 10), Pos { chunk: 0x1000, line: 0 }, "stops at the start");
    }

    #[test]
    fn pos_for_addr_lands_on_the_first_line_at_or_after_the_address() {
        let mut d = doc();
        d.insert_chunk(
            0x1000,
            vec![Line::Function { addr: 0x1000, name: "f".into() }, insn(0x1000), insn(0x1005)],
        );
        assert_eq!(d.pos_for_addr(0x1000).unwrap().line, 0, "function header comes first");
        assert_eq!(d.pos_for_addr(0x1003).unwrap().line, 2, "inside an insn → next line");
        assert_eq!(d.pos_for_addr(0x1fff).unwrap().line, 2, "past the last → last");
        assert_eq!(d.pos_for_addr(0x5000), None, "past every section");
        assert_eq!(d.pos_for_addr(0x0800).unwrap().chunk, 0x1000, "before the first → first chunk");
    }

    #[test]
    fn scrollbar_fraction_ignores_holes_between_sections() {
        let d = ListingDoc::new(vec![
            sec(".text", 0x1000, 0x2000, true),
            sec(".data", 0x9000, 0xa000, false),
        ]);
        assert_eq!(d.fraction_of(0x1000), 0.0);
        assert!((d.fraction_of(0x9000) - 0.5).abs() < 1e-6, "second section starts at the middle");
        assert_eq!(d.addr_at_fraction(0.0), Some(0x1000));
        assert_eq!(d.addr_at_fraction(0.5), Some(0x9000));
        assert_eq!(d.addr_at_fraction(1.0), Some(0x9fff));
        assert_eq!(
            d.fraction_of(0x5000),
            0.5,
            "an address in the hole reads as the next section start"
        );
    }

    #[test]
    fn missing_chunks_are_requested_around_the_viewport_only_once() {
        let mut d = doc();
        let pos = d.pos_for_addr(0x2000).unwrap();
        let mut want = d.missing_around(pos, 2, 2);
        want.sort_unstable();
        assert_eq!(want, vec![0x1000, 0x2000, 0x3000]);
        d.insert_chunk(0x2000, vec![insn(0x2000)]);
        let mut want = d.missing_around(pos, 2, 2);
        want.sort_unstable();
        assert_eq!(want, vec![0x1000, 0x3000], "a present chunk is not asked again");
    }

    #[test]
    fn the_cache_evicts_the_oldest_chunk() {
        let d0 = ListingDoc::new(vec![sec("big", 0x0, CHUNK * (CHUNK_CACHE as u64 + 4), true)]);
        let mut d = d0;
        for i in 0..(CHUNK_CACHE as u64 + 2) {
            d.insert_chunk(i * CHUNK, vec![insn(i * CHUNK)]);
        }
        assert!(!d.has_chunk(0), "the first chunk was evicted");
        assert!(d.has_chunk(CHUNK * 2));
        assert!(d.has_chunk(CHUNK * (CHUNK_CACHE as u64 + 1)));
    }
}
