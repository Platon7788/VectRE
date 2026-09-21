//! Непрерывный листинг: один документ по всему адресному пространству образа,
//! как Listing в Ghidra / IDA View. Позиция — адрес, не номер строки; строки
//! приходят кусками (чанками) по [`CHUNK`] байт, считаются лениво воркером.
//!
//! Строки — `egui_listing::Line` (виджет владельца рисует их как есть, см.
//! `listing_source.rs`). Документ держит **глобальный индекс строк** по всем
//! чанкам всех секций: несчитанный чанк — одна строка-заглушка
//! («; … считается»), так что номер строки у любого адреса есть всегда, а
//! `version()` растёт на каждое изменение индекса — виджет по ней переносит
//! курсор и прокрутку по адресам. Недостающие чанки под видимый диапазон
//! строк виджета даёт [`ListingDoc::chunks_for_lines`].
//!
//! Здесь только модель и индекс — без egui. Спек:
//! `docs/superpowers/specs/2026-09-18-continuous-listing-design.md`.

use std::borrow::Cow;
use std::collections::{BTreeMap, VecDeque};
use std::ops::Range;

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
    lines: Vec<Line>,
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
        self.chunks.insert(key, Chunk { lines, headers, arrows });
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

    /// Строка по глобальному индексу. У несчитанного (или пустого
    /// посчитанного) чанка — заглушка с адресом начала чанка (она одна на
    /// документ, поэтому `Cow::Owned`).
    pub fn line(&self, global: usize) -> Option<Cow<'_, Line>> {
        let si = self.span_of_line(global)?;
        let span = self.index[si];
        let local = global - span.first_line;
        match self.chunks.get(&span.key) {
            Some(c) if !c.lines.is_empty() => c.lines.get(local).map(Cow::Borrowed),
            // Несчитанный чанк занимает столько строк, сколько в нём
            // ожидается (иначе высота документа скакала бы при подгрузке):
            // все они — одна и та же заглушка, только адрес свой.
            _ => Some(Cow::Owned(self.pending_line_at(span.key, local))),
        }
    }

    /// Ключи несчитанных чанков, чьи строки попадают в `range`, плюс по
    /// одному соседнему чанку с каждой стороны (тоже только несчитанные) —
    /// запас на прокрутку. По возрастанию, без повторов.
    pub fn chunks_for_lines(&self, range: Range<usize>) -> Vec<u64> {
        if range.is_empty() || self.index.is_empty() {
            return Vec::new();
        }
        let Some(first) = self.span_of_line(range.start) else {
            return Vec::new();
        };
        let last = self.span_of_line(range.end - 1).unwrap_or(self.index.len() - 1);
        let lo = first.saturating_sub(1);
        let hi = (last + 1).min(self.index.len() - 1);
        self.index[lo..=hi].iter().map(|s| s.key).filter(|k| !self.chunks.contains_key(k)).collect()
    }

    /// Глобальный индекс строки по адресу: точное совпадение — первая строка
    /// с этим адресом (заголовок функции или метка блока раньше
    /// инструкции — переход на `loc_X` встаёт на строку `loc_X:`, как в
    /// IDA), адрес внутри инструкции — её строка; несчитанный чанк — его
    /// заглушка; адрес вне всех секций — `None`.
    pub fn line_of_addr(&self, addr: u64) -> Option<usize> {
        if !self.sections.iter().any(|s| (s.start..s.end).contains(&addr)) {
            return None;
        }
        let si = self.span_of_key(Self::chunk_key(addr))?;
        let span = self.index[si];
        let Some(chunk) = self.chunks.get(&span.key) else {
            // Чанк ещё не посчитан: строка — оценка по той же средней длине,
            // что дала ему высоту (уточнится, когда он придёт).
            let (start, _) = self.chunk_range(span.key)?;
            let local = addr.saturating_sub(start) / self.bytes_per_line(start);
            let local = (local as usize).min(span.lines.saturating_sub(1) as usize);
            return Some(span.first_line + local);
        };
        Some(span.first_line + Self::local_line_of_addr(&chunk.lines, addr))
    }

    /// Строка адреса только в посчитанном чанке; для стрелок — метка блока
    /// (с неё начинается полоса блока), а без метки — инструкция (или
    /// данные), не заголовок функции или баннер на том же адресе.
    fn computed_line_of_addr(&self, addr: u64) -> Option<usize> {
        let si = self.span_of_key(Self::chunk_key(addr))?;
        let span = self.index[si];
        let chunk = self.chunks.get(&span.key)?;
        let mut i = Self::local_line_of_addr(&chunk.lines, addr);
        while i + 1 < chunk.lines.len()
            && chunk.lines[i].address == Some(addr)
            && !matches!(
                chunk.lines[i].kind,
                LineKind::Instruction | LineKind::Data | LineKind::BlockLabel
            )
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
                None => estimated_lines(&self.sections, span.key),
            };
            span.first_line = acc;
            acc += span.lines as usize;
        }
        self.version += 1;
    }

    /// Заглушка `local`-й строки несчитанного чанка: адрес — оценка по той
    /// же средней длине строки, что дала высоту чанка, так что переход по
    /// адресу попадает примерно в нужное место ещё до подгрузки, а когда
    /// чанк придёт, виджет сам перенесёт курсор по адресу точно.
    fn pending_line_at(&self, key: u64, local: usize) -> Line {
        let mut l = self.pending.clone();
        let (start, end) = self.chunk_range(key).unwrap_or((key, key.saturating_add(CHUNK)));
        let per_line = self.bytes_per_line(start);
        let addr =
            start.saturating_add(local as u64 * per_line).min(end.saturating_sub(1).max(start));
        l.address = Some(addr);
        l
    }

    /// Сколько байт приходится на строку в секции адреса — код и данные
    /// печатаются по-разному.
    fn bytes_per_line(&self, addr: u64) -> u64 {
        let exec = self
            .sections
            .iter()
            .find(|s| (s.start..s.end).contains(&addr))
            .is_some_and(|s| s.executable);
        if exec { AVG_INSN_LEN } else { DATA_BYTES_PER_LINE }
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

    fn span(&self) -> u64 {
        self.sections.iter().map(|s| s.end - s.start).sum()
    }
}

/// Средняя длина инструкции x86/x64 в байтах — по ней оценивается высота
/// несчитанного кодового чанка. Точность здесь не нужна: 3–4 байта на
/// инструкцию держат оценку в пределах четверти от факта, а это разница
/// между «бегунок почти не дрогнул» и «дно уехало».
const AVG_INSN_LEN: u64 = 4;
/// Байт в строке данных — столько кладёт в строку `db` воркер.
const DATA_BYTES_PER_LINE: u64 = 16;

/// Сколько строк займёт ещё не посчитанный чанк `key`.
///
/// Документ обязан знать свою высоту **до** того, как чанк посчитан: иначе
/// `line_count()` растёт скачками по мере подгрузки, бегунок прокрутки врёт,
/// а «дно» листинга уезжает вниз каждый раз, когда пользователь до него
/// доскроллил. Оценка по длине чанка: код — по средней инструкции, данные —
/// по 16 байт в строке.
fn estimated_lines(sections: &[DocSection], key: u64) -> u32 {
    let hi = key.saturating_add(CHUNK);
    let mut lines = 0u64;
    for s in sections {
        let a = s.start.max(key);
        let b = s.end.min(hi);
        if a >= b {
            continue;
        }
        let per_line = if s.executable { AVG_INSN_LEN } else { DATA_BYTES_PER_LINE };
        lines += (b - a).div_ceil(per_line);
    }
    u32::try_from(lines.max(1)).unwrap_or(u32::MAX)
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
        assert_eq!(d.chunk_range(0x5000), None);
    }

    /// Ожидаемое число строк в несчитанном чанке кода и данных.
    const CODE_CHUNK: usize = (CHUNK / AVG_INSN_LEN) as usize;
    const DATA_CHUNK: usize = (CHUNK / DATA_BYTES_PER_LINE) as usize;

    #[test]
    fn the_global_index_estimates_a_pending_chunk_from_its_span() {
        let mut d = doc();
        assert_eq!(
            d.line_count(),
            CODE_CHUNK * 2 + DATA_CHUNK,
            "two code chunks and one data chunk, all pending"
        );
        let p = d.line(CODE_CHUNK).expect("pending line");
        assert_eq!(p.kind, LineKind::Comment);
        assert_eq!(p.address, Some(0x2000), "the first line of a chunk carries its start");
        assert_eq!(p.comment.as_ref().map(|c| c.text.as_str()), Some("computing"));
        assert_eq!(
            d.line(CODE_CHUNK + 4).unwrap().address,
            Some(0x2000 + 4 * AVG_INSN_LEN),
            "inside a pending chunk the address is estimated by the same average"
        );

        d.insert_chunk(0x1000, vec![header(0x1000), insn(0x1000, 2), insn(0x1002, 2)], vec![]);
        assert_eq!(
            d.line_count(),
            3 + CODE_CHUNK + DATA_CHUNK,
            "Σ over chunks: the computed one is exact, the rest estimated"
        );
        assert_eq!(d.line(0).unwrap().kind, LineKind::FunctionHeader);
        assert_eq!(d.line(2).unwrap().address, Some(0x1002));
        assert_eq!(d.line(3).unwrap().address, Some(0x2000), "pending after the computed chunk");
        assert_eq!(d.line(3 + CODE_CHUNK).unwrap().address, Some(0x3000));
        assert!(d.line(3 + CODE_CHUNK + DATA_CHUNK).is_none());

        d.insert_chunk(0x3000, vec![data(0x3000, 16)], vec![]);
        assert_eq!(d.line_count(), 3 + CODE_CHUNK + 1);
        assert_eq!(d.line(3 + CODE_CHUNK).unwrap().kind, LineKind::Data);
    }

    #[test]
    fn the_document_height_barely_moves_when_a_chunk_arrives() {
        // Бегунок прокрутки читает `line_count()`: пока чанки подгружаются,
        // высота должна шевелиться на проценты, а не в разы, иначе «дно»
        // листинга уезжает при каждом приходе чанка.
        let mut d = doc();
        let before = d.line_count();
        // Реальный чанк кода: 4096 байт по 3 байта на инструкцию.
        let lines: Vec<Line> = (0..CHUNK / 3).map(|i| insn(0x1000 + i * 3, 3)).collect();
        d.insert_chunk(0x1000, lines, vec![]);
        let after = d.line_count();
        let drift = (after as f64 - before as f64).abs() / before as f64;
        assert!(drift < 0.2, "height drifted {drift:.2} ({before} -> {after})");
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
        assert_eq!(d.line_of_addr(0x2000), Some(3), "the first line of the pending chunk");
        assert_eq!(
            d.line_of_addr(0x2000 + 8 * AVG_INSN_LEN),
            Some(3 + 8),
            "inside a pending chunk the line is estimated by the same average"
        );
        assert_eq!(d.line_of_addr(0x3fff), Some(3 + CODE_CHUNK + DATA_CHUNK - 1));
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
        assert_eq!(
            d.line_count(),
            (CHUNK_CACHE + 4) * CODE_CHUNK,
            "everything pending again, each chunk back to its estimate"
        );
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
    fn an_empty_computed_chunk_still_reads_as_its_stub_line() {
        // Пустой посчитанный чанк занимает одну строку индекса — и `line()`
        // должна её отдать, а не `None`: виджет спрашивает каждую строку
        // `0..line_count()`.
        let mut d = doc();
        d.insert_chunk(0x2000, vec![], vec![]);
        assert!(d.has_chunk(0x2000));
        assert_eq!(d.line_count(), CODE_CHUNK + 1 + DATA_CHUNK, "the empty chunk is one line");
        let l = d.line(CODE_CHUNK).expect("the stub of an empty computed chunk");
        assert_eq!(l.kind, LineKind::Comment);
        assert_eq!(l.address, Some(0x2000));
        assert_eq!(d.line_of_addr(0x2010), Some(CODE_CHUNK));
    }

    fn block_label(addr: u64) -> Line {
        let mut l = Line::default();
        LineBuilder::new(&mut l)
            .kind(LineKind::BlockLabel)
            .address(addr)
            .segment(".text")
            .block_start()
            .block_label(&format!("loc_{addr:X}"), SymbolId(addr))
            .punct(":");
        l
    }

    #[test]
    fn a_block_label_and_its_instruction_share_an_address_goto_and_arrows_land_on_the_label() {
        // Правило разрешения адреса с несколькими строками: `line_of_addr`
        // (goto / курсор / `find_by_address`) — первая строка адреса, то есть
        // заголовок функции или метка блока перед инструкцией (как в IDA:
        // переход на `loc_X` ставит курсор на строку `loc_X:`). Стрелки —
        // тоже на метку (полоса блока начинается с неё), а при заголовке
        // функции без метки — на инструкцию, не на `proc near`.
        let mut d = doc();
        d.insert_chunk(
            0x1000,
            vec![
                header(0x1000),
                insn(0x1000, 2),
                insn(0x1002, 2),
                block_label(0x1004),
                insn(0x1004, 2),
                insn(0x1006, 2),
            ],
            vec![
                ChunkArrow { from: 0x1002, to: 0x1004, kind: ArrowKind::Conditional },
                ChunkArrow { from: 0x1006, to: 0x1000, kind: ArrowKind::Loop },
            ],
        );
        assert_eq!(d.line_of_addr(0x1000), Some(0), "the header is the first line of 0x1000");
        assert_eq!(d.line_of_addr(0x1004), Some(3), "the label is the first line of 0x1004");
        assert_eq!(d.line_of_addr(0x1005), Some(4), "inside the instruction: its line");
        let mut arrows = d.arrows_in(0..d.line_count());
        arrows.sort_by_key(|a| a.from_line);
        assert_eq!(
            arrows,
            vec![
                JumpArrow { from_line: 2, to_line: 3, kind: ArrowKind::Conditional },
                JumpArrow { from_line: 5, to_line: 1, kind: ArrowKind::Loop },
            ]
        );
    }

    #[test]
    fn chunks_for_lines_asks_for_uncomputed_chunks_in_the_range_plus_one_neighbour_each_side() {
        // Пять чанков: `.text` 0x1000..0x5000 и `.data` 0x9000..0xa000.
        let mut d = ListingDoc::new(
            vec![sec(".text", 0x1000, 0x5000, true), sec(".data", 0x9000, 0xa000, false)],
            "computing".into(),
        );
        // Всё несчитано: каждый кодовый чанк — `CODE_CHUNK` строк. Строки
        // внутри второго чанка → он сам плюс соседи 0x1000 и 0x3000.
        assert_eq!(d.chunks_for_lines(CODE_CHUNK..CODE_CHUNK + 2), vec![0x1000, 0x2000, 0x3000]);
        // Посчитанные не просятся, даже как соседи.
        d.insert_chunk(0x2000, (0..4).map(|i| insn(0x2000 + i * 2, 2)).collect(), vec![]);
        d.insert_chunk(0x1000, vec![insn(0x1000, 2)], vec![]);
        // Строки: 0 → 0x1000; 1..5 → 0x2000; 5.. → 0x3000 (оценка), далее
        // 0x4000 и 0x9000.
        assert_eq!(d.chunks_for_lines(1..3), vec![0x3000], "only the uncomputed neighbour");
        assert_eq!(d.chunks_for_lines(5..6), vec![0x3000, 0x4000], "the chunk and its neighbour");
        assert_eq!(
            d.chunks_for_lines(5 + CODE_CHUNK..6 + CODE_CHUNK),
            vec![0x3000, 0x4000, 0x9000],
            "the next estimated chunk and both neighbours"
        );
        assert_eq!(
            d.chunks_for_lines(5 + 2 * CODE_CHUNK..6 + 2 * CODE_CHUNK),
            vec![0x4000, 0x9000],
            "the hole is not a chunk"
        );
        assert!(d.chunks_for_lines(0..1).is_empty(), "the one neighbour (0x2000) is computed");
        let end = d.line_count();
        assert!(d.chunks_for_lines(end + 10..end + 20).is_empty(), "past the end: nothing");
        assert!(d.chunks_for_lines(3..3).is_empty(), "an empty range asks for nothing");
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
