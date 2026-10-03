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
use std::collections::BTreeMap;
use std::ops::Range;

use egui_listing::{ArrowKind, JumpArrow, Line, LineBuilder, LineKind};

/// Размер чанка в байтах адресного пространства.
pub const CHUNK: u64 = 4096;
/// Сколько чанков UI держит одновременно — не меньше этого.
pub const CHUNK_CACHE: usize = 64;
/// RV-H H4 (7): сверх [`CHUNK_CACHE`] чанки держатся, пока их строк не больше
/// этого. Кэш по числу чанков не вмещал экран чанков в одну строку
/// (нулевой регион — `db 1000h dup(0)` на чанк, пустые чанки дампа): на
/// экране 60 строк — 60 чанков и запас вокруг, больше 64, — пришедшие
/// вытесняли видимые, те просились снова, и так каждый кадр (1 687 заданий
/// за 100 кадров). Обычный чанк кода — ~1 000 строк: 64 чанка, как раньше.
pub const CACHE_LINES: usize = 64 * 1024;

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

/// Запись глобального индекса: чанк `key` занимает `lines` строк
/// (несчитанный — оценку); первая строка — префиксная сумма в
/// [`LineTree`] (RV-H H4 (15)).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ChunkSpan {
    key: u64,
    lines: u32,
    /// UI-V-5: состав чанка для оценки высоты, посчитанный один раз в
    /// [`ListingDoc::new`] — байты исполняемых кусков и кусков данных (чанк
    /// пересекает не больше двух секций подряд, третий кусок складывается
    /// во второй). Раньше оценка каждого чанка обходила все секции на
    /// каждом пересчёте индекса.
    exec_bytes: [u32; 2],
    data_bytes: [u32; 2],
}

impl ChunkSpan {
    /// Строк несчитанного чанка при средней длине строки кода `avg_insn`
    /// и строки данных `avg_data`.
    fn estimate(&self, avg_insn_len: u64, avg_data_len: u64) -> u32 {
        let mut lines = 0u64;
        for (bytes, avg) in [(self.exec_bytes, avg_insn_len), (self.data_bytes, avg_data_len)] {
            for b in bytes {
                if b > 0 {
                    lines += u64::from(b).div_ceil(avg.max(1));
                }
            }
        }
        u32::try_from(lines.max(1)).unwrap_or(u32::MAX)
    }
}

/// Стрелки диапазона строк при версии документа (UI-V-14).
type ArrowsCache = (u64, Range<usize>, Vec<JumpArrow>);

/// RV-H H4 (15): дерево Фенвика над числом строк чанков индекса — первая
/// строка чанка и чанк строки за O(log n), смена высоты одного чанка — тоже.
/// Прежде вставка чанка пересчитывала префиксные суммы хвоста индекса: у
/// дампа 1,3 ГиБ (324k чанков) — 8 мс на чанк, двадцать чанков за кадр.
#[derive(Debug, Clone, Default)]
struct LineTree {
    /// 1-based: `tree[i]` — сумма `(i - lowbit(i), i]`.
    tree: Vec<usize>,
    total: usize,
}

impl LineTree {
    /// Построить за O(n).
    fn build(lines: impl Iterator<Item = usize>) -> Self {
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
    fn replace(&mut self, si: usize, old: usize, new: usize) {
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
    fn prefix(&self, si: usize) -> usize {
        let mut i = si.min(self.len());
        let mut sum = 0;
        while i > 0 {
            sum += self.tree[i];
            i -= i.isolate_lowest_one();
        }
        sum
    }

    /// Чанк, чьи строки содержат `global` (у каждого чанка ≥ 1 строки).
    fn find(&self, global: usize) -> Option<usize> {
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

/// Посчитанный чанк: строки, индексы заголовков функций (для
/// [`ListingDoc::function_header_before`]) и переходы.
#[derive(Debug, Clone)]
struct Chunk {
    lines: Vec<Line>,
    headers: Vec<u32>,
    arrows: Vec<ChunkArrow>,
    /// Штамп последнего касания (вставка или показ) — ключ в `lru`.
    stamp: u64,
}

#[derive(Debug, Clone)]
pub struct ListingDoc {
    sections: Vec<DocSection>,
    /// RV-H H4 (15): байт адресного пространства документа до начала
    /// секции `i` (секции подряд, без дыр) — доля для скроллбара двоичным
    /// поиском; последний элемент — всё пространство.
    section_offsets: Vec<u64>,
    /// Все чанки всех секций по возрастанию ключа с числом строк.
    index: Vec<ChunkSpan>,
    /// Префиксные суммы строк `index` (первая строка чанка, чанк строки).
    lines: LineTree,
    chunks: BTreeMap<u64, Chunk>,
    /// Штамп касания → ключ чанка: старейший — первый (RV-H H4 (7): касание
    /// за O(log n); `VecDeque::retain` на вставку был O(кэша)).
    lru: BTreeMap<u64, u64>,
    next_stamp: u64,
    /// Строк во всех чанках кэша (бюджет [`CACHE_LINES`]).
    cached_lines: usize,
    /// Число строк уже посчитанного чанка сохраняется даже после вытеснения
    /// из [`Self::chunks`]/[`Self::lru`]: при повторной оценке используется факт, а не
    /// среднее. Иначе прокрутка по чанкам, которые уже видели, а затем
    /// уехали вниз, «разъезжается» — оценка меняет высоту документа.
    known_lines: BTreeMap<u64, u32>,
    /// Скользящая оценка средней длины инструкции по фактам посчитанных
    /// исполняемых чанков: `CHUNK * N / Σ_lines`. Стартует с
    /// [`AVG_INSN_LEN`]; после первого чанка исполняемой секции — сходится к
    /// правде образа (у x64 обычно ≈ 3.5, у x86 ≈ 2.7). `find_by_address` на
    /// несчитанных чанках использует ту же величину — оценка «до» и «после»
    /// прихода чанка расходится минимально, курсор виджета не прыгает.
    avg_insn_len: u64,
    /// Сумма байт всех посчитанных исполняемых чанков и суммарное число
    /// их строк — знаменатель и числитель средней длины.
    exec_bytes: u64,
    exec_lines: u64,
    /// То же для секций данных: средняя длина строки данных (`db` по 16,
    /// указатели по 4/8, строки — сколько в них символов) —
    /// `data_bytes / data_lines`, старт — [`DATA_BYTES_PER_LINE`].
    avg_data_len: u64,
    data_bytes: u64,
    data_lines: u64,
    /// Заглушка несчитанного чанка (без адреса — он подставляется по чанку).
    pending: Line,
    /// RV-H H4 (16): заглушки чанков, которые воркер не построил (отказ,
    /// паника), — с причиной вместо «считается»; уходят с приходом чанка
    /// или сбросом документа.
    failed: BTreeMap<u64, Line>,
    version: u64,
    /// UI-V-3 (аудит 2026-09-23): растёт на каждый [`Self::clear_chunks`].
    /// Чанк, запрошенный до сброса (со старыми именами), приходит после
    /// него — по поколению его отличают и не вставляют.
    generation: u64,
    /// UI-V-14 (аудит 2026-09-23): стрелки последнего запроса виджета —
    /// `(version, диапазон строк)`. Виджет спрашивает их каждый кадр, а
    /// пересчёт идёт по стрелкам всех 64 чанков.
    arrows_cache: std::cell::RefCell<Option<ArrowsCache>>,
    /// RV-H H4 (15): полных пересчётов индекса (тесты сложности).
    #[cfg(test)]
    recounts: u64,
}

impl ListingDoc {
    /// Секции сортируются по адресу; пустые выбрасываются. `pending_text` —
    /// текст комментария строки-заглушки несчитанного чанка (без `; `,
    /// его добавляет виджет), уже на языке интерфейса.
    pub fn new(mut sections: Vec<DocSection>, pending_text: String) -> Self {
        sections.retain(|s| s.end > s.start);
        sections.sort_by_key(|s| s.start);
        // Секции не пересекаются (индекс, `range_of_chunk` и двоичный поиск
        // секции адреса на этом стоят): начало секции, заехавшей на прошлую
        // (битый PE), сдвигается за её конец, пустой остаток выбрасывается.
        let mut end = 0u64;
        sections.retain_mut(|s| {
            s.start = s.start.max(end);
            end = end.max(s.end);
            s.end > s.start
        });
        let mut section_offsets = Vec::with_capacity(sections.len() + 1);
        let mut acc = 0u64;
        section_offsets.push(0);
        for s in &sections {
            acc += s.end - s.start;
            section_offsets.push(acc);
        }
        let mut pending = Line::default();
        LineBuilder::new(&mut pending).kind(LineKind::Comment).comment(&pending_text);
        let mut doc = Self {
            sections,
            section_offsets,
            index: Vec::new(),
            lines: LineTree::default(),
            chunks: BTreeMap::new(),
            lru: BTreeMap::new(),
            next_stamp: 0,
            cached_lines: 0,
            known_lines: BTreeMap::new(),
            avg_insn_len: AVG_INSN_LEN,
            exec_bytes: 0,
            exec_lines: 0,
            avg_data_len: DATA_BYTES_PER_LINE,
            data_bytes: 0,
            data_lines: 0,
            pending,
            failed: BTreeMap::new(),
            version: 1,
            generation: 0,
            arrows_cache: std::cell::RefCell::new(None),
            #[cfg(test)]
            recounts: 0,
        };
        doc.index = build_index(&doc.sections);
        doc.recount();
        doc
    }

    pub fn sections(&self) -> &[DocSection] {
        &self.sections
    }

    pub fn is_empty(&self) -> bool {
        self.sections.is_empty()
    }

    /// RV-H H4 (15): индекс секции, содержащей адрес, — двоичным поиском
    /// (секции отсортированы и не пересекаются; у дампа их 10^4–10^5, а
    /// спрашивают на каждую строку-заглушку и каждый кадр).
    fn section_index(&self, addr: u64) -> Option<usize> {
        let i = self.sections.partition_point(|s| s.start <= addr).checked_sub(1)?;
        (addr < self.sections[i].end).then_some(i)
    }

    /// Секция, содержащая адрес.
    #[must_use]
    pub fn section_of(&self, addr: u64) -> Option<&DocSection> {
        self.section_index(addr).map(|i| &self.sections[i])
    }

    /// Ключ чанка, в который попадает адрес: выравнивание по [`CHUNK`].
    pub fn chunk_key(addr: u64) -> u64 {
        addr & !(CHUNK - 1)
    }

    /// Диапазон адресов чанка `key` внутри секций: `[start, end)` или `None`,
    /// если чанк не пересекает ни одну секцию.
    pub fn chunk_range(&self, key: u64) -> Option<(u64, u64)> {
        Self::range_of_chunk(&self.sections, key)
    }

    /// [`Self::chunk_range`] над секциями, отсортированными по началу и не
    /// пересекающимися, — без документа (воркер собирает чанк, не строя
    /// индекс всех чанков образа). Двоичный поиск: у дампа секций 10^5.
    pub fn range_of_chunk(sections: &[DocSection], key: u64) -> Option<(u64, u64)> {
        let hi = key.saturating_add(CHUNK);
        // Концы отсортированных непересекающихся секций тоже по возрастанию.
        let first = sections.partition_point(|s| s.end <= key);
        let mut lo_hit = None;
        let mut hi_hit = None;
        for s in sections[first..].iter().take_while(|s| s.start < hi) {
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
        let i = self.sections.partition_point(|s| s.start < cand);
        self.sections.get(i).map(|s| Self::chunk_key(s.start))
    }

    pub fn has_chunk(&self, key: u64) -> bool {
        self.chunks.contains_key(&key)
    }

    /// Забыть все чанки — строки несли имена, которые изменились. Сбрасывает
    /// и «память» о числе строк каждого чанка, и калибровку средней длины
    /// инструкции: свежий пересчёт начинается с чистого AVG.
    pub fn clear_chunks(&mut self) {
        self.generation += 1;
        self.chunks.clear();
        self.lru.clear();
        self.cached_lines = 0;
        self.known_lines.clear();
        self.failed.clear();
        self.avg_insn_len = AVG_INSN_LEN;
        self.exec_bytes = 0;
        self.exec_lines = 0;
        self.avg_data_len = DATA_BYTES_PER_LINE;
        self.data_bytes = 0;
        self.data_lines = 0;
        self.recount();
    }

    /// Пропатчить комментарий строки адреса и поднять [`version`](Self::version)
    /// **немедленно**: виджет `egui-listing` кэширует построенные строки между
    /// кадрами и вызывает `build_line` заново только при смене версии, поэтому
    /// без бампа правка комментария не появилась бы на экране до прихода
    /// нового чанка от воркера. Возвращает `true`, если строка адреса нашлась
    /// в посчитанном чанке; иначе только бампит версию.
    pub fn patch_line_comment(&mut self, addr: u64, text: &str) -> bool {
        // Строка элемента, нарисованного целиком прошлым чанком (строка за
        // его концом), живёт там.
        let key = self
            .span_of_key(Self::chunk_key(addr))
            .filter(|&si| self.overflow_line(si, addr).is_some())
            .map_or(Self::chunk_key(addr), |si| self.index[si - 1].key);
        let patched = self.chunks.get_mut(&key).is_some_and(|chunk| {
            let Some(i) = chunk.lines.iter().position(|l| {
                l.address == Some(addr)
                    && matches!(
                        l.kind,
                        LineKind::Instruction | LineKind::Data | LineKind::BlockLabel
                    )
            }) else {
                return false;
            };
            crate::line_build::set_comment(&mut chunk.lines[i], text);
            true
        });
        self.version += 1;
        patched
    }

    /// Положить чанк со стрелками; старейшие сверх [`CHUNK_CACHE`]
    /// выбрасываются, но их число строк остаётся в [`Self::known_lines`]. Чанк
    /// вне секций (не в индексе) игнорируется. Первый исполняемый чанк
    /// обновляет калибровку средней длины инструкции: последующие оценки
    /// «прыгают» на проценты, а не в разы.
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
        let line_count = lines.len().max(1) as u32;
        self.known_lines.insert(key, line_count);
        self.failed.remove(&key);
        let avg_before = (self.avg_insn_len, self.avg_data_len);
        self.calibrate_from_chunk(key, &lines);
        self.next_stamp += 1;
        let stamp = self.next_stamp;
        self.cached_lines += lines.len();
        if let Some(old) = self.chunks.insert(key, Chunk { lines, headers, arrows, stamp }) {
            self.lru.remove(&old.stamp);
            self.cached_lines -= old.lines.len();
        }
        self.lru.insert(stamp, key);
        while self.chunks.len() > CHUNK_CACHE && self.cached_lines > CACHE_LINES {
            let Some((_, old)) = self.lru.pop_first() else { break };
            if let Some(c) = self.chunks.remove(&old) {
                self.cached_lines -= c.lines.len();
            }
            // `known_lines[old]` НЕ трогаем — эта карта переживает
            // вытеснение, чтобы оценка соседей осталась точной.
        }
        // Новая средняя длина меняет оценку всех несчитанных чанков —
        // полный пересчёт; иначе изменилась длина одной записи (вытесненные
        // держат свою длину в `known_lines` — их записи те же).
        match self.span_of_key(key) {
            Some(i) if (self.avg_insn_len, self.avg_data_len) == avg_before => {
                self.set_span_lines(i, line_count);
            }
            _ => self.recount(),
        }
    }

    /// Обновить скользящие средние длины строки по новому чанку: в
    /// исполняемой секции — инструкции и строки данных между функциями
    /// (строки, таблицы, `align`), в секции данных — строки данных.
    /// Заголовки, метки и комментарии высоту дают, но байт не тратят и
    /// оценку не портят. Строки длиннее [`CALIBRATE_MAX_BYTES`] (`db 1000h
    /// dup(0)`, длинная строка) не считаются: одна такая уводила бы среднее
    /// в тысячи байт, и соседние чанки оценивались бы в одну строку.
    fn calibrate_from_chunk(&mut self, key: u64, lines: &[Line]) {
        let executable = self.section_of(key).is_some_and(|s| s.executable);
        let counted = |l: &&Line| {
            let n = l.bytes.len() as u64;
            n > 0
                && n <= CALIBRATE_MAX_BYTES
                && match l.kind {
                    LineKind::Instruction => executable,
                    LineKind::Data => true,
                    _ => false,
                }
        };
        let (bytes, n) = lines
            .iter()
            .filter(counted)
            .fold((0u64, 0u64), |(b, n), l| (b + l.bytes.len() as u64, n + 1));
        if n == 0 {
            return;
        }
        // Скользящие средние всегда ≥ 1 байт на строку.
        if executable {
            self.exec_bytes += bytes;
            self.exec_lines += n;
            self.avg_insn_len = (self.exec_bytes / self.exec_lines).max(1);
        } else {
            self.data_bytes += bytes;
            self.data_lines += n;
            self.avg_data_len = (self.data_bytes / self.data_lines).max(1);
        }
    }

    /// Поколение документа: растёт на каждый сброс чанков. Запрос чанка
    /// несёт его, ответ с другим поколением устарел.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Версия структуры: растёт на каждое изменение набора чанков
    /// (вставка, вытеснение, сброс) и никогда не повторяется.
    pub fn version(&self) -> u64 {
        self.version
    }

    /// Текущая калиброванная средняя длина инструкции — сколько байт на
    /// строку сейчас закладывается оценкой несчитанного исполняемого чанка.
    /// Стартует с [`AVG_INSN_LEN`], после первого пришедшего исполняемого
    /// чанка обновляется скользящим средним.
    pub fn avg_insn_len(&self) -> u64 {
        self.avg_insn_len
    }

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

    /// RV-H H4 (16): чанк не построен — его строки-заглушки говорят почему
    /// (`text` — без `; `, уже на языке интерфейса), пока он не придёт.
    pub fn mark_failed(&mut self, key: u64, text: &str) {
        if self.span_of_key(key).is_none() || self.chunks.contains_key(&key) {
            return;
        }
        let mut line = Line::default();
        LineBuilder::new(&mut line).kind(LineKind::Comment).comment(text);
        self.failed.insert(key, line);
        self.version += 1;
    }

    /// RV-H H4 (7): посчитанные чанки, чьи строки попадают в `range`, —
    /// самые свежие в кэше: вытесняются те, что давно не видны, а не
    /// вставленные раньше, но всё ещё на экране. Версию не трогает.
    pub fn touch_lines(&mut self, range: Range<usize>) {
        if range.is_empty() || self.index.is_empty() {
            return;
        }
        let Some(lo) = self.span_of_line(range.start) else { return };
        let hi = self.span_of_line(range.end - 1).unwrap_or(self.index.len() - 1);
        for si in lo..=hi {
            let key = self.index[si].key;
            let Some(chunk) = self.chunks.get_mut(&key) else { continue };
            if self.lru.last_key_value().is_some_and(|(&s, _)| s == chunk.stamp) {
                continue;
            }
            self.lru.remove(&chunk.stamp);
            self.next_stamp += 1;
            chunk.stamp = self.next_stamp;
            self.lru.insert(chunk.stamp, key);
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
    fn overflow_line(&self, si: usize, addr: u64) -> Option<usize> {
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
    fn span_of_key(&self, key: u64) -> Option<usize> {
        self.index.binary_search_by_key(&key, |s| s.key).ok()
    }

    /// Запись индекса по глобальному номеру строки.
    fn span_of_line(&self, global: usize) -> Option<usize> {
        self.lines.find(global)
    }

    /// Пересчитать длины и префиксные суммы после изменения набора чанков и
    /// поднять версию. Порядок: если чанк в LRU — берём точную длину; если
    /// когда-то был посчитан и вытеснен — берём запомненную ([`Self::known_lines`]);
    /// иначе — оценка по калиброванной средней. Так соседи уже виденного
    /// чанка не «разъезжаются», когда мы возвращаемся к ним прокруткой.
    fn recount(&mut self) {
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
    fn set_span_lines(&mut self, si: usize, lines: u32) {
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

/// Средняя длина инструкции x86/x64 в байтах — по ней оценивается высота
/// несчитанного кодового чанка. Точность здесь не нужна: 3–4 байта на
/// инструкцию держат оценку в пределах четверти от факта, а это разница
/// между «бегунок почти не дрогнул» и «дно уехало».
const AVG_INSN_LEN: u64 = 4;
/// Байт в строке данных — столько кладёт в строку `db` воркер; старт
/// калибровки секций данных.
const DATA_BYTES_PER_LINE: u64 = 16;
/// Строки длиннее этого калибровку не двигают (см.
/// [`ListingDoc::calibrate_from_chunk`]).
const CALIBRATE_MAX_BYTES: u64 = 64;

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
fn estimated_lines(sections: &[DocSection], key: u64, avg_insn_len: u64, avg_data_len: u64) -> u32 {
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
fn build_index(sections: &[DocSection]) -> Vec<ChunkSpan> {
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

#[cfg(test)]
mod tests;
