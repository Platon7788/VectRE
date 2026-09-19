//! Непрерывный листинг: один документ по всему адресному пространству образа,
//! как Listing в Ghidra / IDA View. Позиция — адрес, не номер строки; строки
//! приходят кусками (чанками) по [`CHUNK`] байт, считаются лениво воркером.
//!
//! Строки — `egui_listing::Line` (виджет владельца рисует их как есть, см.
//! `listing_source.rs`). Документ держит **глобальный индекс строк** по всем
//! чанкам всех секций: несчитанный чанк — одна строка-заглушка
//! («; … считается»), так что номер строки у любого адреса есть всегда, а
//! `version()` растёт на каждое изменение индекса — виджет по ней переносит
//! курсор и прокрутку по адресам.
//!
//! Здесь только модель и индекс — без egui. Спек:
//! `docs/superpowers/specs/2026-09-18-continuous-listing-design.md`.

use std::borrow::Cow;
use std::collections::{BTreeMap, VecDeque};
use std::ops::Range;
use std::sync::Arc;

use egui_listing::{ArrowKind, JumpArrow, Line, LineBuilder, LineKind};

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

/// Переход внутри чанка парой адресов: воркер знает адреса, а номера строк
/// зависят от того, какие чанки посчитаны, — их документ выводит на запрос
/// ([`ListingDoc::arrows_in`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChunkArrow {
    pub from: u64,
    pub to: u64,
    pub kind: ArrowKind,
}

/// Позиция в документе: чанк и индекс строки в нём. У несчитанного чанка
/// ровно одна строка — заглушка, индекс 0. Нужна старому виду
/// (`listing_doc_view.rs`); виджет работает глобальными индексами.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Pos {
    pub chunk: u64,
    pub line: usize,
}

/// Запись глобального индекса: чанк `key` занимает строки
/// `first_line..first_line + lines` (несчитанный — одну).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ChunkSpan {
    key: u64,
    first_line: usize,
    lines: u32,
}

/// Посчитанный чанк: строки, индексы заголовков функций (для
/// [`ListingDoc::function_header_before`]) и переходы.
#[derive(Debug, Clone)]
struct Chunk {
    lines: Arc<Vec<Line>>,
    headers: Vec<u32>,
    arrows: Vec<ChunkArrow>,
}

#[derive(Debug, Clone)]
pub struct ListingDoc {
    sections: Vec<DocSection>,
    /// Все чанки всех секций по возрастанию ключа с префиксными суммами
    /// строк; пересчитывается при каждом изменении набора чанков.
    index: Vec<ChunkSpan>,
    chunks: BTreeMap<u64, Chunk>,
    lru: VecDeque<u64>,
    /// Заглушка несчитанного чанка (без адреса — он подставляется по чанку).
    pending: Line,
    version: u64,
}

impl ListingDoc {
    /// Секции сортируются по адресу; пустые выбрасываются. `pending_text` —
    /// текст комментария строки-заглушки несчитанного чанка (без `; `,
    /// его добавляет виджет), уже на языке интерфейса.
    pub fn new(mut sections: Vec<DocSection>, pending_text: String) -> Self {
        sections.retain(|s| s.end > s.start);
        sections.sort_by_key(|s| s.start);
        let mut pending = Line::default();
        LineBuilder::new(&mut pending).kind(LineKind::Comment).comment(&pending_text);
        let mut doc = Self {
            sections,
            index: Vec::new(),
            chunks: BTreeMap::new(),
            lru: VecDeque::new(),
            pending,
            version: 1,
        };
        let mut key = doc.first_key();
        while let Some(k) = key {
            doc.index.push(ChunkSpan { key: k, first_line: 0, lines: 1 });
            key = doc.next_key(k);
        }
        doc.recount();
        doc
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
        self.recount();
    }

    /// Положить чанк со стрелками; старейшие сверх [`CHUNK_CACHE`]
    /// выбрасываются. Чанк вне секций (не в индексе) игнорируется.
    pub fn insert_chunk(&mut self, key: u64, lines: Vec<Line>, arrows: Vec<ChunkArrow>) {
        if self.span_of_key(key).is_none() {
            return;
        }
        let headers = lines
            .iter()
            .enumerate()
            .filter(|(_, l)| l.kind == LineKind::FunctionHeader)
            .map(|(i, _)| i as u32)
            .collect();
        self.chunks.insert(key, Chunk { lines: Arc::new(lines), headers, arrows });
        self.lru.retain(|k| *k != key);
        self.lru.push_back(key);
        while self.lru.len() > CHUNK_CACHE {
            if let Some(old) = self.lru.pop_front() {
                self.chunks.remove(&old);
            }
        }
        self.recount();
    }

    /// Версия структуры: растёт на каждое изменение набора чанков
    /// (вставка, вытеснение, сброс) и никогда не повторяется.
    pub fn version(&self) -> u64 {
        self.version
    }

    /// Общее число строк по всем чанкам (несчитанный — одна).
    pub fn line_count(&self) -> usize {
        self.index.last().map_or(0, |s| s.first_line + s.lines as usize)
    }

    /// Строка по глобальному индексу. У несчитанного чанка — заглушка с
    /// адресом начала чанка (она одна на документ, поэтому `Cow::Owned`).
    pub fn line(&self, global: usize) -> Option<Cow<'_, Line>> {
        let si = self.span_of_line(global)?;
        let span = self.index[si];
        let local = global - span.first_line;
        match self.chunks.get(&span.key) {
            Some(c) => c.lines.get(local).map(Cow::Borrowed),
            None => (local == 0).then(|| Cow::Owned(self.pending_line(span.key))),
        }
    }

    /// Глобальный индекс строки по адресу: точное совпадение — первая строка
    /// с этим адресом (заголовок раньше инструкции), адрес внутри
    /// инструкции — её строка; несчитанный чанк — его заглушка; адрес вне
    /// всех секций — `None`.
    pub fn line_of_addr(&self, addr: u64) -> Option<usize> {
        if !self.sections.iter().any(|s| (s.start..s.end).contains(&addr)) {
            return None;
        }
        let si = self.span_of_key(Self::chunk_key(addr))?;
        let span = self.index[si];
        let Some(chunk) = self.chunks.get(&span.key) else {
            return Some(span.first_line);
        };
        Some(span.first_line + Self::local_line_of_addr(&chunk.lines, addr))
    }

    /// Строка адреса только в посчитанном чанке; для стрелок — предпочитая
    /// инструкцию (или данные) заголовку на том же адресе.
    fn computed_line_of_addr(&self, addr: u64) -> Option<usize> {
        let si = self.span_of_key(Self::chunk_key(addr))?;
        let span = self.index[si];
        let chunk = self.chunks.get(&span.key)?;
        let mut i = Self::local_line_of_addr(&chunk.lines, addr);
        while i + 1 < chunk.lines.len()
            && chunk.lines[i].address == Some(addr)
            && !matches!(chunk.lines[i].kind, LineKind::Instruction | LineKind::Data)
            && chunk.lines[i + 1].address == Some(addr)
        {
            i += 1;
        }
        Some(span.first_line + i)
    }

    /// Индекс строки адреса внутри чанка: первая с точным адресом, иначе
    /// последняя с меньшим (она покрывает адрес — каждый байт чанка ровно в
    /// одной строке). Адреса строк не убывают.
    fn local_line_of_addr(lines: &[Line], addr: u64) -> usize {
        let i = lines.partition_point(|l| l.address.unwrap_or(0) < addr);
        if i < lines.len() && lines[i].address == Some(addr) { i } else { i.saturating_sub(1) }
    }

    /// Ближайший заголовок функции на строке `global` или раньше — только по
    /// посчитанным чанкам и не дальше начала секции. Несчитанный чанк на
    /// пути — `None`: сказать нечего.
    pub fn function_header_before(&self, global: usize) -> Option<usize> {
        let mut si = self.span_of_line(global)?;
        let section_key = {
            let (start, _) = self.chunk_range(self.index[si].key)?;
            let sec = self.sections.iter().find(|s| (s.start..s.end).contains(&start))?;
            Self::chunk_key(sec.start)
        };
        let mut local = (global - self.index[si].first_line) as u32;
        loop {
            let span = self.index[si];
            let chunk = self.chunks.get(&span.key)?;
            let n = chunk.headers.partition_point(|&h| h <= local);
            if n > 0 {
                return Some(span.first_line + chunk.headers[n - 1] as usize);
            }
            if si == 0 || self.index[si - 1].key < section_key {
                return None;
            }
            si -= 1;
            local = self.index[si].lines.saturating_sub(1);
        }
    }

    /// Стрелки переходов, хотя бы один конец которых попадает в `range`
    /// строк. Концы в несчитанных чанках отбрасываются вместе со стрелкой.
    pub fn arrows_in(&self, range: Range<usize>) -> Vec<JumpArrow> {
        let touches = |span: &ChunkSpan| {
            span.first_line < range.end && span.first_line + span.lines as usize > range.start
        };
        let mut out = Vec::new();
        for (key, chunk) in &self.chunks {
            let Some(si) = self.span_of_key(*key) else { continue };
            let own = touches(&self.index[si]);
            for a in &chunk.arrows {
                if !own {
                    // Чужой чанк: стрелка видна, только если её цель в чанке,
                    // пересекающем диапазон, — проверка дешевле поиска строк.
                    let Some(ti) = self.span_of_key(Self::chunk_key(a.to)) else { continue };
                    if !touches(&self.index[ti]) {
                        continue;
                    }
                }
                let (Some(from), Some(to)) =
                    (self.computed_line_of_addr(a.from), self.computed_line_of_addr(a.to))
                else {
                    continue;
                };
                if range.contains(&from) || range.contains(&to) {
                    out.push(JumpArrow { from_line: from, to_line: to, kind: a.kind });
                }
            }
        }
        out
    }

    /// Запись индекса по ключу чанка.
    fn span_of_key(&self, key: u64) -> Option<usize> {
        self.index.binary_search_by_key(&key, |s| s.key).ok()
    }

    /// Запись индекса по глобальному номеру строки.
    fn span_of_line(&self, global: usize) -> Option<usize> {
        let i = self.index.partition_point(|s| s.first_line <= global).checked_sub(1)?;
        let s = self.index[i];
        (global < s.first_line + s.lines as usize).then_some(i)
    }

    /// Пересчитать длины и префиксные суммы после изменения набора чанков и
    /// поднять версию.
    fn recount(&mut self) {
        let mut acc = 0usize;
        for span in &mut self.index {
            span.lines = match self.chunks.get(&span.key) {
                Some(c) => c.lines.len().max(1) as u32,
                None => 1,
            };
            span.first_line = acc;
            acc += span.lines as usize;
        }
        self.version += 1;
    }

    /// Заглушка для чанка `key`: общая строка с адресом начала чанка.
    fn pending_line(&self, key: u64) -> Line {
        let mut l = self.pending.clone();
        l.address = Some(self.chunk_range(key).map_or(key, |(start, _)| start));
        l
    }

    /// Строки чанка или одна заглушка, если он не посчитан.
    fn lines_of(&self, key: u64) -> Arc<Vec<Line>> {
        if let Some(c) = self.chunks.get(&key) {
            return Arc::clone(&c.lines);
        }
        Arc::new(vec![self.pending_line(key)])
    }

    /// Позиция для адреса: чанк адреса, первая строка с адресом `>= addr`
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
        let line = lines
            .iter()
            .position(|l| l.address.unwrap_or(0) >= addr)
            .unwrap_or(lines.len().saturating_sub(1));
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
        self.lines_of(pos.chunk).get(pos.line).and_then(|l| l.address).unwrap_or(pos.chunk)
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
    use egui_listing::{LineBuilder, LineKind, SymbolId};

    fn sec(name: &str, start: u64, end: u64, exec: bool) -> DocSection {
        DocSection { name: name.into(), start, end, executable: exec }
    }

    fn insn(addr: u64, len: usize) -> Line {
        let mut l = Line::default();
        LineBuilder::new(&mut l)
            .kind(LineKind::Instruction)
            .address(addr)
            .segment(".text")
            .bytes(&vec![0x90; len])
            .mnemonic("nop");
        l
    }

    fn header(addr: u64) -> Line {
        let mut l = Line::default();
        LineBuilder::new(&mut l)
            .kind(LineKind::FunctionHeader)
            .address(addr)
            .segment(".text")
            .label(&format!("sub_{addr:X}"), SymbolId(addr))
            .keyword(" proc near");
        l
    }

    fn data(addr: u64, len: usize) -> Line {
        let mut l = Line::default();
        LineBuilder::new(&mut l)
            .kind(LineKind::Data)
            .address(addr)
            .segment(".data")
            .bytes(&vec![0; len])
            .mnemonic("db");
        l
    }

    /// `.text` в двух чанках, дыра, `.data` в одном.
    fn doc() -> ListingDoc {
        ListingDoc::new(
            vec![sec(".data", 0x3000, 0x4000, false), sec(".text", 0x1000, 0x3000, true)],
            "computing".into(),
        )
    }

    #[test]
    fn chunk_keys_walk_sections_and_skip_holes() {
        let d = ListingDoc::new(
            vec![sec(".text", 0x1000, 0x3000, true), sec(".data", 0x9000, 0xa000, false)],
            String::new(),
        );
        assert_eq!(d.first_key(), Some(0x1000));
        assert_eq!(d.next_key(0x1000), Some(0x2000));
        assert_eq!(d.next_key(0x2000), Some(0x9000), "the hole 0x3000..0x9000 is skipped");
        assert_eq!(d.next_key(0x9000), None);
        assert_eq!(d.prev_key(0x9000), Some(0x2000));
        assert_eq!(d.prev_key(0x1000), None);
        assert_eq!(d.chunk_range(0x5000), None);
    }

    #[test]
    fn the_global_index_counts_a_pending_chunk_as_one_line() {
        let mut d = doc();
        assert_eq!(d.line_count(), 3, "three chunks, all pending");
        let p = d.line(1).expect("pending line");
        assert_eq!(p.kind, LineKind::Comment);
        assert_eq!(p.address, Some(0x2000), "a pending line carries its chunk start");
        assert_eq!(p.comment.as_ref().map(|c| c.text.as_str()), Some("computing"));

        d.insert_chunk(0x1000, vec![header(0x1000), insn(0x1000, 2), insn(0x1002, 2)], vec![]);
        assert_eq!(d.line_count(), 3 + 2, "Σ over chunks: 3 computed + 1 + 1 pending");
        assert_eq!(d.line(0).unwrap().kind, LineKind::FunctionHeader);
        assert_eq!(d.line(2).unwrap().address, Some(0x1002));
        assert_eq!(d.line(3).unwrap().address, Some(0x2000), "pending after the computed chunk");
        assert_eq!(d.line(4).unwrap().address, Some(0x3000));
        assert!(d.line(5).is_none());

        d.insert_chunk(0x3000, vec![data(0x3000, 16)], vec![]);
        assert_eq!(d.line_count(), 5);
        assert_eq!(d.line(4).unwrap().kind, LineKind::Data);
    }

    #[test]
    fn line_of_addr_resolves_inside_an_instruction_and_none_outside_every_section() {
        let mut d = doc();
        d.insert_chunk(0x1000, vec![header(0x1000), insn(0x1000, 5), insn(0x1005, 2)], vec![]);
        assert_eq!(d.line_of_addr(0x1000), Some(0), "an exact address lands on its first line");
        assert_eq!(d.line_of_addr(0x1003), Some(1), "inside the first instruction");
        assert_eq!(d.line_of_addr(0x1005), Some(2));
        assert_eq!(d.line_of_addr(0x1006), Some(2), "inside the second instruction");
        assert_eq!(d.line_of_addr(0x1fff), Some(2), "past the last line: the line covering it");
        assert_eq!(d.line_of_addr(0x2000), Some(3), "a pending chunk is its single line");
        assert_eq!(d.line_of_addr(0x3fff), Some(4));
        assert_eq!(d.line_of_addr(0x4000), None, "end of the last section is outside");
        assert_eq!(d.line_of_addr(0x0800), None, "before every section");
        assert_eq!(d.line_of_addr(0x5000), None);
    }

    #[test]
    fn the_version_bumps_on_insert_evict_and_clear_and_never_repeats() {
        let mut d = ListingDoc::new(
            vec![sec("big", 0x0, CHUNK * (CHUNK_CACHE as u64 + 4), true)],
            String::new(),
        );
        let mut seen = vec![d.version()];
        for i in 0..(CHUNK_CACHE as u64 + 2) {
            d.insert_chunk(i * CHUNK, vec![insn(i * CHUNK, 1)], vec![]);
            seen.push(d.version());
        }
        assert!(!d.has_chunk(0), "the first chunk was evicted");
        d.clear_chunks();
        seen.push(d.version());
        assert_eq!(d.line_count(), CHUNK_CACHE + 4, "everything pending again");
        for w in seen.windows(2) {
            assert!(w[1] > w[0], "monotonic: {w:?}");
        }
    }

    #[test]
    fn function_header_before_crosses_a_chunk_boundary_but_not_a_section() {
        let mut d = doc();
        d.insert_chunk(0x2000, vec![insn(0x2000, 2), insn(0x2002, 2)], vec![]);
        let at_2002 = d.line_of_addr(0x2002).unwrap();
        assert_eq!(
            d.function_header_before(at_2002),
            None,
            "the previous chunk is not computed: nothing to say"
        );
        d.insert_chunk(0x1000, vec![header(0x1000), insn(0x1000, 2), insn(0x1002, 2)], vec![]);
        let at_2002 = d.line_of_addr(0x2002).unwrap();
        assert_eq!(d.function_header_before(at_2002), Some(0), "found across the chunk border");
        assert_eq!(d.function_header_before(0), Some(0), "a header is its own header");
        d.insert_chunk(0x3000, vec![data(0x3000, 16)], vec![]);
        let in_data = d.line_of_addr(0x3000).unwrap();
        assert_eq!(
            d.function_header_before(in_data),
            None,
            ".data does not inherit .text's header"
        );
    }

    #[test]
    fn arrows_in_maps_addresses_to_lines_and_drops_ends_in_uncomputed_chunks() {
        let mut d = doc();
        d.insert_chunk(
            0x1000,
            vec![header(0x1000), insn(0x1000, 2), insn(0x1002, 2), insn(0x1004, 2)],
            vec![
                ChunkArrow { from: 0x1002, to: 0x1000, kind: ArrowKind::Loop },
                ChunkArrow { from: 0x1004, to: 0x2004, kind: ArrowKind::Conditional },
            ],
        );
        let arrows = d.arrows_in(0..d.line_count());
        assert_eq!(
            arrows,
            vec![JumpArrow { from_line: 2, to_line: 1, kind: ArrowKind::Loop }],
            "the loop points at the instruction, not the header; the cross-chunk one is dropped"
        );
        d.insert_chunk(0x2000, vec![insn(0x2000, 4), insn(0x2004, 2)], vec![]);
        let arrows = d.arrows_in(0..d.line_count());
        assert_eq!(arrows.len(), 2);
        assert!(arrows.contains(&JumpArrow {
            from_line: 3,
            to_line: 5,
            kind: ArrowKind::Conditional
        }));
        assert!(d.arrows_in(6..7).is_empty(), "a range touching neither end sees nothing");
        assert_eq!(d.arrows_in(5..6).len(), 1, "the target row alone still shows the arrow");
    }

    #[test]
    fn a_chunk_that_is_not_computed_reads_as_one_pending_line() {
        let d = doc();
        let pos = d.pos_for_addr(0x1000).unwrap();
        let lines = d.lines_from(pos, 3);
        assert_eq!(lines.len(), 3, "three chunks, three pending lines");
        assert_eq!(lines[0].1.address, Some(0x1000));
        assert_eq!(lines[1].1.address, Some(0x2000));
        assert_eq!(lines[2].1.address, Some(0x3000));
        assert!(lines.iter().all(|(_, l)| l.kind == LineKind::Comment));
    }

    #[test]
    fn walking_crosses_chunk_and_section_borders_both_ways() {
        let mut d = doc();
        d.insert_chunk(0x1000, vec![insn(0x1000, 2), insn(0x1002, 2), insn(0x1004, 2)], vec![]);
        d.insert_chunk(0x2000, vec![insn(0x2000, 2)], vec![]);
        let start = d.pos_for_addr(0x1004).unwrap();
        assert_eq!(start, Pos { chunk: 0x1000, line: 2 });
        let fwd = d.lines_from(start, 4);
        let addrs: Vec<u64> = fwd.iter().map(|(_, l)| l.address.unwrap()).collect();
        assert_eq!(addrs, vec![0x1004, 0x2000, 0x3000], "insn, next chunk, pending .data");
        assert_eq!(d.step_forward(start, 1), Pos { chunk: 0x2000, line: 0 });
        assert_eq!(d.step_forward(start, 10), Pos { chunk: 0x3000, line: 0 }, "stops at the end");
        assert_eq!(d.step_back(Pos { chunk: 0x2000, line: 0 }, 1), Pos { chunk: 0x1000, line: 2 });
        assert_eq!(d.step_back(start, 10), Pos { chunk: 0x1000, line: 0 }, "stops at the start");
    }

    #[test]
    fn pos_for_addr_lands_on_the_first_line_at_or_after_the_address() {
        let mut d = doc();
        d.insert_chunk(0x1000, vec![header(0x1000), insn(0x1000, 5), insn(0x1005, 2)], vec![]);
        assert_eq!(d.pos_for_addr(0x1000).unwrap().line, 0, "function header comes first");
        assert_eq!(d.pos_for_addr(0x1003).unwrap().line, 2, "inside an insn → next line");
        assert_eq!(d.pos_for_addr(0x1fff).unwrap().line, 2, "past the last → last");
        assert_eq!(d.pos_for_addr(0x5000), None, "past every section");
        assert_eq!(d.pos_for_addr(0x0800).unwrap().chunk, 0x1000, "before the first → first chunk");
    }

    #[test]
    fn scrollbar_fraction_ignores_holes_between_sections() {
        let d = ListingDoc::new(
            vec![sec(".text", 0x1000, 0x2000, true), sec(".data", 0x9000, 0xa000, false)],
            String::new(),
        );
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
        d.insert_chunk(0x2000, vec![insn(0x2000, 1)], vec![]);
        let mut want = d.missing_around(pos, 2, 2);
        want.sort_unstable();
        assert_eq!(want, vec![0x1000, 0x3000], "a present chunk is not asked again");
    }

    #[test]
    fn the_cache_evicts_the_oldest_chunk() {
        let mut d = ListingDoc::new(
            vec![sec("big", 0x0, CHUNK * (CHUNK_CACHE as u64 + 4), true)],
            String::new(),
        );
        for i in 0..(CHUNK_CACHE as u64 + 2) {
            d.insert_chunk(i * CHUNK, vec![insn(i * CHUNK, 1)], vec![]);
        }
        assert!(!d.has_chunk(0), "the first chunk was evicted");
        assert!(d.has_chunk(CHUNK * 2));
        assert!(d.has_chunk(CHUNK * (CHUNK_CACHE as u64 + 1)));
    }
}
