//! Глобальный индекс строк: дерево Фенвика по чанкам, оценка высоты несчитанного чанка, сборка.

use super::{CHUNK, ChunkSpan, DocSection, LineTree, ListingDoc};

impl LineTree {
    /// Построить за O(n).
    pub(super) fn build(lines: impl Iterator<Item = usize>) -> Self {
        let mut tree = vec![0usize];
        tree.extend(lines);
        let n = tree.len() - 1;
        let total = tree.iter().sum();
        for i in 1..=n {
            let j = i + i.isolate_lowest_one();
            if j <= n {
                tree[j] += tree[i];
            }
        }
        Self { tree, total }
    }

    fn len(&self) -> usize {
        self.tree.len().saturating_sub(1)
    }

    /// `lines[si]` стало `lines[si] + new - old`.
    pub(super) fn replace(&mut self, si: usize, old: usize, new: usize) {
        if old == new {
            return;
        }
        let mut i = si + 1;
        while i < self.tree.len() {
            self.tree[i] = self.tree[i] + new - old;
            i += i.isolate_lowest_one();
        }
        self.total = self.total + new - old;
    }

    /// Сумма строк чанков `0..si` — первая строка чанка `si`.
    pub(super) fn prefix(&self, si: usize) -> usize {
        let mut i = si.min(self.len());
        let mut sum = 0;
        while i > 0 {
            sum += self.tree[i];
            i -= i.isolate_lowest_one();
        }
        sum
    }

    /// Чанк, чьи строки содержат `global` (у каждого чанка ≥ 1 строки).
    pub(super) fn find(&self, global: usize) -> Option<usize> {
        if global >= self.total {
            return None;
        }
        let n = self.len();
        let mut pos = 0;
        let mut rem = global;
        let mut step = n.checked_ilog2().map_or(0, |b| 1usize << b);
        while step > 0 {
            let next = pos + step;
            if next <= n && self.tree[next] <= rem {
                pos = next;
                rem -= self.tree[next];
            }
            step >>= 1;
        }
        (pos < n).then_some(pos)
    }
}

/// Средняя длина инструкции x86/x64 в байтах — по ней оценивается высота
/// несчитанного кодового чанка. Точность здесь не нужна: 3–4 байта на
/// инструкцию держат оценку в пределах четверти от факта, а это разница
/// между «бегунок почти не дрогнул» и «дно уехало».
pub(super) const AVG_INSN_LEN: u64 = 4;

/// Байт в строке данных — столько кладёт в строку `db` воркер; старт
/// калибровки секций данных.
pub(super) const DATA_BYTES_PER_LINE: u64 = 16;

/// Строки длиннее этого калибровку не двигают (см.
/// [`ListingDoc::calibrate_from_chunk`]).
pub(super) const CALIBRATE_MAX_BYTES: u64 = 64;

/// Сколько строк займёт ещё не посчитанный чанк `key` при текущей
/// калиброванной средней длине инструкции `avg_insn_len`.
///
/// Документ обязан знать свою высоту **до** того, как чанк посчитан: иначе
/// `line_count()` растёт скачками по мере подгрузки, бегунок прокрутки врёт,
/// а «дно» листинга уезжает вниз каждый раз, когда пользователь до него
/// доскроллил. `avg_insn_len` стартует с [`AVG_INSN_LEN`] и уточняется на
/// каждый посчитанный исполняемый чанк — с ним оценка сходится к правде
/// образа за пару чанков (x64 обычно ≈ 3.5, x86 ≈ 2.7), и прокрутка на
/// пришедшем чанке двигается на проценты, а не на десятки строк.
#[cfg(test)]
pub(super) fn estimated_lines(
    sections: &[DocSection],
    key: u64,
    avg_insn_len: u64,
    avg_data_len: u64,
) -> u32 {
    let hi = key.saturating_add(CHUNK);
    let mut lines = 0u64;
    for s in sections {
        let a = s.start.max(key);
        let b = s.end.min(hi);
        if a >= b {
            continue;
        }
        let per_line = if s.executable { avg_insn_len.max(1) } else { avg_data_len.max(1) };
        lines += (b - a).div_ceil(per_line);
    }
    u32::try_from(lines.max(1)).unwrap_or(u32::MAX)
}

/// UI-V-5: все чанки всех секций по возрастанию ключа вместе с составом
/// для оценки — за один проход по секциям (секции отсортированы и не
/// пересекаются), без `chunk_range` на каждый чанк.
pub(super) fn build_index(sections: &[DocSection]) -> Vec<ChunkSpan> {
    let mut index: Vec<ChunkSpan> = Vec::new();
    for s in sections {
        let mut key = ListingDoc::chunk_key(s.start);
        while key < s.end {
            let hi = key.saturating_add(CHUNK);
            let a = s.start.max(key);
            let b = s.end.min(hi);
            if index.last().is_none_or(|last| last.key != key) {
                index.push(ChunkSpan { key, lines: 1, exec_bytes: [0, 0], data_bytes: [0, 0] });
            }
            if let Some(span) = index.last_mut() {
                let bytes = u32::try_from(b - a).unwrap_or(u32::MAX);
                let slot = if s.executable { &mut span.exec_bytes } else { &mut span.data_bytes };
                if slot[0] == 0 {
                    slot[0] = bytes;
                } else {
                    slot[1] = slot[1].saturating_add(bytes);
                }
            }
            if hi <= key {
                break;
            }
            key = hi;
        }
    }
    index
}
