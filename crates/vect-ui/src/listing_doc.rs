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
mod tests {
    use super::*;
    use egui_listing::{LineBuilder, LineKind, SymbolId};

    /// UI-V-5: индекс, собранный за один проход по секциям, даёт те же
    /// ключи и те же оценки высоты, что и прежний обход секций на чанк.
    /// RV-H H4 (15): дерево строк отвечает как префиксные суммы.
    #[test]
    fn the_line_tree_matches_prefix_sums_under_updates() {
        let mut vals: Vec<usize> = (0..1000).map(|i| 1 + (i * 7919) % 97).collect();
        let mut t = LineTree::build(vals.iter().copied());
        let mut seed = 12345u64;
        let mut rnd = |m: usize| {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (seed >> 33) as usize % m
        };
        for _ in 0..500 {
            let si = rnd(vals.len());
            let new = 1 + rnd(300);
            t.replace(si, vals[si], new);
            vals[si] = new;
            let q = rnd(vals.len() + 1);
            assert_eq!(t.prefix(q), vals[..q].iter().sum::<usize>());
            let total: usize = vals.iter().sum();
            assert_eq!(t.total, total);
            let g = rnd(total);
            let want = vals
                .iter()
                .scan(0, |acc, v| {
                    *acc += v;
                    Some(*acc)
                })
                .position(|end| end > g);
            assert_eq!(t.find(g), want, "line {g}");
            assert_eq!(t.find(total), None);
        }
        assert_eq!(LineTree::build(std::iter::empty()).find(0), None);
    }

    /// RV-H H4 (15): у дампа из 20 000 регионов вставка чанка не
    /// пересчитывает индекс (прежде — хвост индекса, 324k записей, 8 мс на
    /// чанк), а секция адреса, строка-заглушка, доля скроллбара — двоичным
    /// поиском и совпадают с прямым перебором.
    #[test]
    fn a_dump_index_takes_chunks_without_a_recount_and_finds_sections_by_search() {
        let sections: Vec<DocSection> = (0..20_000u64)
            .map(|i| {
                sec(
                    &format!("r{i}"),
                    0x1000_0000 + i * 0x2_0000,
                    0x1000_0000 + i * 0x2_0000 + 0x1_0000,
                    i % 10 == 0,
                )
            })
            .collect();
        let mut d = ListingDoc::new(sections.clone(), "…".into());
        // Калибровка: инструкции по 4 байта — средняя не меняется.
        let before = d.recounts;
        for i in 0..200u64 {
            let key = 0x1000_0000 + (i / 16) * 10 * 0x2_0000 + (i % 16) * CHUNK;
            d.insert_chunk(key, (0..50).map(|k| insn(key + k * 4, 4)).collect(), vec![]);
        }
        assert_eq!(d.recounts, before, "no full recount while the average holds");
        let naive_lines: usize = d.index.iter().map(|s| s.lines as usize).sum();
        assert_eq!(d.line_count(), naive_lines);
        for (n, s) in sections.iter().enumerate().step_by(997) {
            assert_eq!(d.section_of(s.start).map(|x| &x.name), Some(&s.name));
            assert_eq!(d.section_of(s.end - 1).map(|x| &x.name), Some(&s.name));
            assert!(d.section_of(s.end).is_none(), "the hole after region {n}");
            let f = d.fraction_of(s.start + 0x10);
            assert!(
                (f - (n as f32 * 0x1_0000 as f32 + 16.0) / (20_000.0 * 0x1_0000 as f32)).abs()
                    < 1e-4
            );
            assert_eq!(
                d.fraction_of(s.end + 0x10),
                d.fraction_of(s.end),
                "a hole reads as the next start"
            );
            let a = d.addr_at_fraction(d.fraction_of(s.start + 0x8000)).expect("addr");
            assert_eq!(d.section_of(a).map(|x| &x.name), Some(&s.name));
            let line = d.line_of_addr(s.start).expect("line");
            assert_eq!(d.line(line).and_then(|l| l.address), Some(s.start));
        }
        assert_eq!(d.next_key(0x1000_0000 + 0xF000), Some(0x1002_0000), "over the hole");
    }

    /// Битый PE с перекрывающимися секциями: начало второй сдвигается за
    /// конец первой — двоичный поиск секции адреса остаётся верным.
    #[test]
    fn overlapping_sections_are_clipped_to_stay_disjoint() {
        let d = ListingDoc::new(
            vec![
                sec("a", 0x1000, 0x3000, true),
                sec("b", 0x2000, 0x5000, false),
                sec("c", 0x2800, 0x2900, false),
            ],
            "…".into(),
        );
        let names: Vec<_> =
            d.sections().iter().map(|s| (s.name.as_str(), s.start, s.end)).collect();
        assert_eq!(names, [("a", 0x1000, 0x3000), ("b", 0x3000, 0x5000)]);
        assert_eq!(d.section_of(0x2800).map(|s| s.name.as_str()), Some("a"));
        assert_eq!(d.section_of(0x3000).map(|s| s.name.as_str()), Some("b"));
    }

    #[test]
    fn the_one_pass_index_matches_the_per_chunk_estimate() {
        let sections = vec![
            sec(".text", 0x1000, 0x5800, true),
            sec(".rdata", 0x5800, 0x7123, false),
            sec(".data", 0x9000, 0x9010, false),
            sec(".tls", 0x9010, 0x9400, true),
        ];
        let doc = ListingDoc::new(sections.clone(), "…".into());
        let mut keys = Vec::new();
        let mut k = doc.first_key();
        while let Some(key) = k {
            keys.push(key);
            k = doc.next_key(key);
        }
        let got: Vec<u64> = doc.index.iter().map(|s| s.key).collect();
        assert_eq!(got, keys, "same chunks in the same order");
        for (avg, avg_data) in [(1u64, 16u64), (3, 5), (4, 16), (7, 1)] {
            for span in &doc.index {
                assert_eq!(
                    span.estimate(avg, avg_data),
                    estimated_lines(&sections, span.key, avg, avg_data),
                    "chunk {:#x} avg {avg}",
                    span.key
                );
            }
        }
    }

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

    /// Оценка числа строк для несчитанного чанка данных — константна
    /// (16 байт/строка). Для кода — считается динамически по текущему
    /// [`ListingDoc::avg_insn_len`], поэтому в тестах вычисляется рядом.
    const DATA_CHUNK: usize = (CHUNK / DATA_BYTES_PER_LINE) as usize;

    fn code_chunk_at(d: &ListingDoc) -> usize {
        // `estimated_lines` использует `div_ceil` — здесь тоже, иначе оценки
        // соседа и хвоста разъезжаются на единицу при неделимом avg (например,
        // 4096 / 3 = 1365.33 ⇒ 1366).
        CHUNK.div_ceil(d.avg_insn_len().max(1)) as usize
    }

    #[test]
    fn the_global_index_estimates_a_pending_chunk_from_its_span() {
        let mut d = doc();
        // На старте калибровки нет — оценка идёт с базовой `AVG_INSN_LEN`.
        assert_eq!(d.avg_insn_len(), AVG_INSN_LEN);
        let code0 = code_chunk_at(&d);
        assert_eq!(
            d.line_count(),
            code0 * 2 + DATA_CHUNK,
            "two code chunks and one data chunk, all pending",
        );
        let p = d.line(code0).expect("pending line");
        assert_eq!(p.kind, LineKind::Comment);
        assert_eq!(p.address, Some(0x2000), "the first line of a chunk carries its start");
        assert_eq!(p.comment.as_ref().map(|c| c.text.as_str()), Some("computing"));
        let step = d.avg_insn_len();
        assert_eq!(
            d.line(code0 + 4).unwrap().address,
            Some(0x2000 + 4 * step),
            "inside a pending chunk the address is estimated by the same average",
        );

        d.insert_chunk(0x1000, vec![header(0x1000), insn(0x1000, 2), insn(0x1002, 2)], vec![]);
        // Чанк калибрует: 2 инструкции по 2 байта → avg = 2.
        assert_eq!(d.avg_insn_len(), 2, "calibrated to the inserted chunk");
        let code1 = code_chunk_at(&d);
        assert_eq!(
            d.line_count(),
            3 + code1 + DATA_CHUNK,
            "Σ over chunks: the computed one is exact, the rest estimated with the new avg",
        );
        assert_eq!(d.line(0).unwrap().kind, LineKind::FunctionHeader);
        assert_eq!(d.line(2).unwrap().address, Some(0x1002));
        assert_eq!(d.line(3).unwrap().address, Some(0x2000), "pending after the computed chunk");
        assert_eq!(d.line(3 + code1).unwrap().address, Some(0x3000));
        assert!(d.line(3 + code1 + DATA_CHUNK).is_none());

        d.insert_chunk(0x3000, vec![data(0x3000, 16)], vec![]);
        assert_eq!(d.line_count(), 3 + code1 + 1);
        assert_eq!(d.line(3 + code1).unwrap().kind, LineKind::Data);
    }

    #[test]
    fn an_evicted_chunk_keeps_its_known_line_count_so_neighbours_do_not_shift() {
        // Прокрутка в самый низ и обратно: чанк был посчитан, потом уехал
        // из LRU. При возврате его число строк должно совпасть с фактом,
        // иначе индексы соседей уплывут и виджет прыгнет по адресу.
        let mut d = ListingDoc::new(
            vec![sec(".text", 0x0, CHUNK * (CHUNK_CACHE as u64 + 4), true)],
            String::new(),
        );
        // Первый чанк с 800 инструкциями (нетипичный размер, оценка так не
        // считала бы): вставили, замерили `line_of_addr` на его последнем
        // адресе.
        let lines: Vec<Line> = (0..800).map(|i| insn(i * 5, 5)).collect();
        d.insert_chunk(0, lines, vec![]);
        let last_line_before = d.line_of_addr(4090).unwrap();
        // Заставим его вытеснить: наливаем ещё `CHUNK_CACHE + 1` полных чанков.
        for i in 1..=(CHUNK_CACHE as u64 + 1) {
            d.insert_chunk(i * CHUNK, full_chunk(i * CHUNK), vec![]);
        }
        assert!(!d.has_chunk(0), "the first chunk was evicted");
        // После вытеснения `line_of_addr` того же адреса должен вернуть тот
        // же номер строки — оценка живёт в `known_lines`.
        let last_line_after = d.line_of_addr(4090).unwrap();
        assert_eq!(
            last_line_before, last_line_after,
            "an evicted chunk's line count must survive: indices of its lines are stable",
        );
    }

    #[test]
    fn the_first_chunk_calibrates_the_document_and_further_chunks_barely_move_it() {
        // Бегунок прокрутки читает `line_count()`. Пока калибровки нет,
        // первый исполняемый чанк может заметно сдвинуть высоту (базовая
        // оценка не совпала с правдой образа) — это разовое событие. Но
        // **после** калибровки прибытие соседнего чанка того же образа
        // (те же ~3 байта на инструкцию) сдвигает высоту на проценты, а не
        // в разы: в этом и был визуальный «разъезд» листинга при прокрутке.
        let mut d = doc();
        // Один общий образец: 4096 байт по 3 байта на инструкцию.
        let make =
            |base: u64| -> Vec<Line> { (0..CHUNK / 3).map(|i| insn(base + i * 3, 3)).collect() };
        // Первый чанк калибрует средний. Дрейф — как получится: это шаг
        // сходимости, не регресс.
        d.insert_chunk(0x1000, make(0x1000), vec![]);
        assert_eq!(d.avg_insn_len(), 3, "calibrated by the first chunk");
        // Второй чанк того же образа приходит — оценка уже точная, дрейф
        // считаем на нём.
        let before = d.line_count();
        d.insert_chunk(0x2000, make(0x2000), vec![]);
        let after = d.line_count();
        let drift = (after as f64 - before as f64).abs() / before as f64;
        assert!(drift < 0.05, "post-calibration drift {drift:.3} ({before} -> {after})");
    }

    #[test]
    fn line_of_addr_resolves_inside_an_instruction_and_none_outside_every_section() {
        let mut d = doc();
        d.insert_chunk(0x1000, vec![header(0x1000), insn(0x1000, 5), insn(0x1005, 2)], vec![]);
        // 2 инструкции: 5 и 2 байта → калиброванная средняя = 3.
        assert_eq!(d.avg_insn_len(), 3);
        let step = d.avg_insn_len();
        let code = code_chunk_at(&d);
        assert_eq!(d.line_of_addr(0x1000), Some(0), "an exact address lands on its first line");
        assert_eq!(d.line_of_addr(0x1003), Some(1), "inside the first instruction");
        assert_eq!(d.line_of_addr(0x1005), Some(2));
        assert_eq!(d.line_of_addr(0x1006), Some(2), "inside the second instruction");
        assert_eq!(d.line_of_addr(0x1fff), Some(2), "past the last line: the line covering it");
        assert_eq!(d.line_of_addr(0x2000), Some(3), "the first line of the pending chunk");
        assert_eq!(
            d.line_of_addr(0x2000 + 8 * step),
            Some(3 + 8),
            "inside a pending chunk the line is estimated by the same average",
        );
        assert_eq!(d.line_of_addr(0x3fff), Some(3 + code + DATA_CHUNK - 1));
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
            d.insert_chunk(i * CHUNK, full_chunk(i * CHUNK), vec![]);
            seen.push(d.version());
        }
        assert!(!d.has_chunk(0), "the first chunk was evicted");
        d.clear_chunks();
        // `clear_chunks` сбрасывает и `known_lines`, и калибровку — оценка
        // возвращается к базовой `AVG_INSN_LEN`.
        assert_eq!(d.avg_insn_len(), AVG_INSN_LEN);
        seen.push(d.version());
        let code = code_chunk_at(&d);
        assert_eq!(
            d.line_count(),
            (CHUNK_CACHE + 4) * code,
            "everything pending again, each chunk back to its estimate",
        );
        for w in seen.windows(2) {
            assert!(w[1] > w[0], "monotonic: {w:?}");
        }
    }

    #[test]
    fn patch_line_comment_updates_the_line_and_bumps_version_immediately() {
        // Виджет `egui-listing` кэширует построенные строки между кадрами и
        // спрашивает `build_line` заново только на смене `version()`. Правка
        // комментария обязана поднять версию сразу, иначе на экране висит
        // старый текст до прихода нового чанка от воркера.
        let mut d = doc();
        d.insert_chunk(0x1000, vec![header(0x1000), insn(0x1000, 2), insn(0x1002, 2)], vec![]);
        let v0 = d.version();
        // Строка адреса — в чанке: комментарий переписан, версия растёт.
        assert!(d.patch_line_comment(0x1002, "note"));
        assert!(d.version() > v0);
        let line = d.line(2).expect("the instruction line");
        assert_eq!(line.comment.as_ref().map(|c| c.text.as_str()), Some("note"));
        // Строка адреса — в несчитанном чанке: только бамп версии, без паники.
        let v1 = d.version();
        assert!(!d.patch_line_comment(0x2000, "later"));
        assert!(d.version() > v1);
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
        // `0..line_count()`. Соседи оценены по актуальному `avg_insn_len`
        // (пустой чанк калибровку не меняет — в нём нет инструкций).
        let mut d = doc();
        d.insert_chunk(0x2000, vec![], vec![]);
        assert!(d.has_chunk(0x2000));
        let code = code_chunk_at(&d);
        assert_eq!(d.line_count(), code + 1 + DATA_CHUNK, "the empty chunk is one line");
        let l = d.line(code).expect("the stub of an empty computed chunk");
        assert_eq!(l.kind, LineKind::Comment);
        assert_eq!(l.address, Some(0x2000));
        assert_eq!(d.line_of_addr(0x2010), Some(code));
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
        // Всё несчитано: оценка кода — по базовой `AVG_INSN_LEN`. Строки
        // внутри второго чанка → он сам плюс соседи 0x1000 и 0x3000.
        let code0 = code_chunk_at(&d);
        assert_eq!(d.chunks_for_lines(code0..code0 + 2), vec![0x1000, 0x2000, 0x3000]);
        // Посчитанные не просятся, даже как соседи. Оба чанка калибруют
        // avg = 2 → соседние оценки пересчитываются.
        d.insert_chunk(0x2000, (0..4).map(|i| insn(0x2000 + i * 2, 2)).collect(), vec![]);
        d.insert_chunk(0x1000, vec![insn(0x1000, 2)], vec![]);
        let code = code_chunk_at(&d);
        // Строки: 0 → 0x1000; 1..5 → 0x2000; 5.. → 0x3000 (оценка), далее
        // 0x4000 и 0x9000.
        assert_eq!(d.chunks_for_lines(1..3), vec![0x3000], "only the uncomputed neighbour");
        assert_eq!(d.chunks_for_lines(5..6), vec![0x3000, 0x4000], "the chunk and its neighbour");
        assert_eq!(
            d.chunks_for_lines(5 + code..6 + code),
            vec![0x3000, 0x4000, 0x9000],
            "the next estimated chunk and both neighbours",
        );
        assert_eq!(
            d.chunks_for_lines(5 + 2 * code..6 + 2 * code),
            vec![0x4000, 0x9000],
            "the hole is not a chunk",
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
            d.insert_chunk(i * CHUNK, full_chunk(i * CHUNK), vec![]);
        }
        assert!(!d.has_chunk(0), "the first chunk was evicted");
        assert!(d.has_chunk(CHUNK * 2));
        assert!(d.has_chunk(CHUNK * (CHUNK_CACHE as u64 + 1)));
    }

    /// Чанк кода в 4-байтовых инструкциях целиком: `CACHE_LINES /
    /// CHUNK_CACHE` строк — `CHUNK_CACHE` таких чанков заполняют бюджет.
    fn full_chunk(key: u64) -> Vec<Line> {
        (0..CHUNK / 4).map(|i| insn(key + i * 4, 4)).collect()
    }

    /// RV-H H4 (7): чанки в одну строку (нулевой регион) не вытесняют друг
    /// друга, пока строк меньше бюджета; был предел 64 чанка — экран из
    /// 60 строк и запас просили по кругу каждый кадр.
    #[test]
    fn one_line_chunks_fill_a_screen_and_the_requests_stop() {
        assert_eq!(CHUNK / 4 * CHUNK_CACHE as u64, CACHE_LINES as u64);
        let mut d = ListingDoc::new(vec![sec(".bss", 0, 64 << 20, false)], String::new());
        let mut asked = Vec::new();
        for _ in 0..600 {
            let visible = 1000..1060;
            d.touch_lines(940..1120);
            let mut keys = d.chunks_for_lines(visible);
            keys.truncate(16);
            keys.extend(d.chunks_for_lines(940..1120).into_iter().take(4));
            asked.push(keys.len());
            for k in keys {
                d.insert_chunk(k, vec![data(k, 0x1000)], vec![]);
            }
        }
        assert_eq!(asked[500..].iter().sum::<usize>(), 0, "steady: nothing asked again: {asked:?}");
        assert!(asked.iter().sum::<usize>() < 2_000, "asked {}", asked.iter().sum::<usize>());
    }

    /// RV-H H4 (7): видимый чанк, вставленный давно, переживает поток новых
    /// — вытесняется давно не виденный.
    #[test]
    fn a_touched_visible_chunk_outlives_newer_ones() {
        let n = CHUNK_CACHE as u64 + 8;
        let mut d = ListingDoc::new(vec![sec(".text", 0, CHUNK * n, true)], String::new());
        d.insert_chunk(0, full_chunk(0), vec![]);
        d.insert_chunk(CHUNK, full_chunk(CHUNK), vec![]);
        let first = d.line_of_addr(0).unwrap();
        for i in 2..n {
            d.touch_lines(first..first + 10);
            d.insert_chunk(i * CHUNK, full_chunk(i * CHUNK), vec![]);
        }
        assert!(d.has_chunk(0), "on screen all along");
        assert!(!d.has_chunk(CHUNK), "inserted early and never seen again");
        assert!(d.cached_lines <= CACHE_LINES);
    }
}
