//! Строки документа: строка по адресу и обратно, заголовки функций, стрелки, пересчёт, скроллбар.

use std::borrow::Cow;
use std::ops::Range;

use egui_listing::{JumpArrow, Line, LineKind};

use super::{CHUNK, LineTree, ListingDoc};

impl ListingDoc {
    /// Общее число строк по всем чанкам (несчитанный — одна).
    pub fn line_count(&self) -> usize {
        self.lines.total
    }

    /// Первая строка чанка индекса `si`.
    fn first_line(&self, si: usize) -> usize {
        self.lines.prefix(si)
    }

    /// Строка по глобальному индексу. У несчитанного (или пустого
    /// посчитанного) чанка — заглушка с адресом начала чанка (она одна на
    /// документ, поэтому `Cow::Owned`).
    pub fn line(&self, global: usize) -> Option<Cow<'_, Line>> {
        let si = self.span_of_line(global)?;
        let span = self.index[si];
        let local = global - self.first_line(si);
        match self.chunks.get(&span.key) {
            Some(c) if !c.lines.is_empty() => c.lines.get(local).map(Cow::Borrowed),
            // Несчитанный чанк занимает столько строк, сколько в нём
            // ожидается (иначе высота документа скакала бы при подгрузке):
            // все они — одна и та же заглушка, только адрес свой.
            _ => Some(Cow::Owned(self.pending_line_at(span.key, local))),
        }
    }

    /// Глобальный индекс строки по адресу: точное совпадение — первая строка
    /// с этим адресом (заголовок функции или метка блока раньше
    /// инструкции — переход на `loc_X` встаёт на строку `loc_X:`, как в
    /// IDA), адрес внутри инструкции — её строка; несчитанный чанк — его
    /// заглушка; адрес вне всех секций — `None`.
    pub fn line_of_addr(&self, addr: u64) -> Option<usize> {
        self.section_index(addr)?;
        let si = self.span_of_key(Self::chunk_key(addr))?;
        let span = self.index[si];
        let Some(chunk) = self.chunks.get(&span.key) else {
            // Чанк ещё не посчитан: строка — оценка по той же средней длине,
            // что дала ему высоту (уточнится, когда он придёт).
            let (start, _) = self.chunk_range(span.key)?;
            let local = addr.saturating_sub(start) / self.bytes_per_line(start);
            let local = (local as usize).min(span.lines.saturating_sub(1) as usize);
            return Some(self.first_line(si) + local);
        };
        if let Some(line) = self.overflow_line(si, addr) {
            return Some(line);
        }
        Some(self.first_line(si) + Self::local_line_of_addr(&chunk.lines, addr))
    }

    /// Адрес раньше первой строки своего (посчитанного) чанка: его покрыл
    /// элемент, начатый в прошлом чанке и нарисованный там целиком (строка
    /// за границей чанка, `chunk_build::lead_in`). Строка — та, что его
    /// покрывает в прошлом чанке, если он посчитан.
    pub(super) fn overflow_line(&self, si: usize, addr: u64) -> Option<usize> {
        let chunk = self.chunks.get(&self.index[si].key)?;
        let first = chunk.lines.iter().find_map(|l| l.address)?;
        if addr >= first {
            return None;
        }
        let prev = self.index[si.checked_sub(1)?];
        let lines = &self.chunks.get(&prev.key)?.lines;
        let i = lines.partition_point(|l| l.address.unwrap_or(0) <= addr).checked_sub(1)?;
        let a = lines[i].address?;
        Some(self.first_line(si - 1) + lines.partition_point(|l| l.address.unwrap_or(0) < a))
    }

    /// Строка адреса только в посчитанном чанке; для стрелок — метка блока
    /// (с неё начинается полоса блока), а без метки — инструкция (или
    /// данные), не заголовок функции или баннер на том же адресе.
    fn computed_line_of_addr(&self, addr: u64) -> Option<usize> {
        let si = self.span_of_key(Self::chunk_key(addr))?;
        let span = self.index[si];
        let chunk = self.chunks.get(&span.key)?;
        if let Some(line) = self.overflow_line(si, addr) {
            return Some(line);
        }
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
        Some(self.first_line(si) + i)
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
            Self::chunk_key(self.section_of(start)?.start)
        };
        let mut local = (global - self.first_line(si)) as u32;
        loop {
            let span = self.index[si];
            let chunk = self.chunks.get(&span.key)?;
            let n = chunk.headers.partition_point(|&h| h <= local);
            if n > 0 {
                return Some(self.first_line(si) + chunk.headers[n - 1] as usize);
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
        let mut out = Vec::new();
        self.extend_arrows_in(range, &mut out);
        out
    }

    /// То же, дописывая в `out`; повторный запрос того же диапазона при той
    /// же версии документа берётся из кэша.
    pub fn extend_arrows_in(&self, range: Range<usize>, out: &mut Vec<JumpArrow>) {
        if let Some((v, r, arrows)) = &*self.arrows_cache.borrow()
            && *v == self.version
            && *r == range
        {
            out.extend_from_slice(arrows);
            return;
        }
        let arrows = self.compute_arrows_in(range.clone());
        out.extend_from_slice(&arrows);
        *self.arrows_cache.borrow_mut() = Some((self.version, range, arrows));
    }

    fn compute_arrows_in(&self, range: Range<usize>) -> Vec<JumpArrow> {
        // Чанки, чьи строки пересекают диапазон, — отрезок индекса.
        let mut out = Vec::new();
        if range.is_empty() || self.index.is_empty() {
            return out;
        }
        let Some(lo) = self.span_of_line(range.start) else { return out };
        let hi = self.span_of_line(range.end - 1).unwrap_or(self.index.len() - 1);
        let touches = |si: usize| (lo..=hi).contains(&si);
        for (key, chunk) in &self.chunks {
            if chunk.arrows.is_empty() {
                continue;
            }
            let Some(si) = self.span_of_key(*key) else { continue };
            let own = touches(si);
            for a in &chunk.arrows {
                if !own {
                    // Чужой чанк: стрелка видна, только если её цель в чанке,
                    // пересекающем диапазон, — проверка дешевле поиска строк.
                    let Some(ti) = self.span_of_key(Self::chunk_key(a.to)) else { continue };
                    if !touches(ti) {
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
    pub(super) fn span_of_key(&self, key: u64) -> Option<usize> {
        self.index.binary_search_by_key(&key, |s| s.key).ok()
    }

    /// Запись индекса по глобальному номеру строки.
    pub(super) fn span_of_line(&self, global: usize) -> Option<usize> {
        self.lines.find(global)
    }

    /// Пересчитать длины и префиксные суммы после изменения набора чанков и
    /// поднять версию. Порядок: если чанк в LRU — берём точную длину; если
    /// когда-то был посчитан и вытеснен — берём запомненную ([`Self::known_lines`]);
    /// иначе — оценка по калиброванной средней. Так соседи уже виденного
    /// чанка не «разъезжаются», когда мы возвращаемся к ним прокруткой.
    pub(super) fn recount(&mut self) {
        #[cfg(test)]
        {
            self.recounts += 1;
        }
        for span in &mut self.index {
            span.lines = if let Some(c) = self.chunks.get(&span.key) {
                c.lines.len().max(1) as u32
            } else if let Some(&known) = self.known_lines.get(&span.key) {
                known
            } else {
                span.estimate(self.avg_insn_len, self.avg_data_len)
            };
        }
        self.lines = LineTree::build(self.index.iter().map(|s| s.lines as usize));
        self.version += 1;
    }

    /// RV-H H4 (15): высота одного чанка изменилась (пришёл, перестроен) —
    /// O(log n) в дереве строк вместо пересчёта хвоста индекса.
    pub(super) fn set_span_lines(&mut self, si: usize, lines: u32) {
        let old = self.index[si].lines;
        self.index[si].lines = lines;
        self.lines.replace(si, old as usize, lines as usize);
        self.version += 1;
    }

    /// Заглушка `local`-й строки несчитанного чанка: адрес — оценка по той
    /// же средней длине строки, что дала высоту чанка, так что переход по
    /// адресу попадает примерно в нужное место ещё до подгрузки, а когда
    /// чанк придёт, виджет сам перенесёт курсор по адресу точно.
    fn pending_line_at(&self, key: u64, local: usize) -> Line {
        let mut l = self.failed.get(&key).unwrap_or(&self.pending).clone();
        let (start, end) = self.chunk_range(key).unwrap_or((key, key.saturating_add(CHUNK)));
        let per_line = self.bytes_per_line(start);
        let addr =
            start.saturating_add(local as u64 * per_line).min(end.saturating_sub(1).max(start));
        l.address = Some(addr);
        l
    }

    /// Сколько байт приходится на строку в секции адреса — код и данные
    /// печатаются по-разному. Для кода используется калиброванная средняя
    /// (обновляется на каждый посчитанный исполняемый чанк) — иначе
    /// `find_by_address` на несчитанном чанке и после его прихода вернёт
    /// разные строки, и виджет прокрутит текст.
    fn bytes_per_line(&self, addr: u64) -> u64 {
        let exec = self.section_of(addr).is_some_and(|s| s.executable);
        if exec { self.avg_insn_len } else { self.avg_data_len }
    }

    /// Доля адреса в адресном пространстве документа (0..=1) для скроллбара:
    /// секции считаются подряд, без дыр между ними.
    pub fn fraction_of(&self, addr: u64) -> f32 {
        let total = self.span();
        if total == 0 {
            return 0.0;
        }
        // Секции до адреса — двоичным поиском (RV-H H4 (15)); дыра между
        // секциями — та же доля, что у начала следующей.
        let i = self.sections.partition_point(|s| s.end <= addr);
        let Some(s) = self.sections.get(i) else { return 1.0 };
        let acc = self.section_offsets[i] + addr.saturating_sub(s.start);
        acc as f32 / total as f32
    }

    /// Адрес по доле — обратное к [`fraction_of`](Self::fraction_of).
    pub fn addr_at_fraction(&self, f: f32) -> Option<u64> {
        let total = self.span();
        if total == 0 {
            return None;
        }
        let want = (f.clamp(0.0, 1.0) as f64 * total as f64) as u64;
        if want >= total {
            return self.sections.last().map(|s| s.end - 1);
        }
        let i = self.section_offsets.partition_point(|&o| o <= want) - 1;
        Some(self.sections[i].start + (want - self.section_offsets[i]))
    }

    fn span(&self) -> u64 {
        self.section_offsets.last().copied().unwrap_or(0)
    }
}
