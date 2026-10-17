//! Снимок функции (листинг, C, CFG) и его жизнь в виде: загрузка, LRU light-снимков, nav-статус.

use super::{
    LightLru, LoadState, NavStatusBits, NavStatusKind, SNAPSHOTS_FULL_CAP, SNAPSHOTS_LIGHT_CAP,
    ViewState, XrefRow,
};

/// Инструкция листинга: VA, байты и текст NASM. Строка таблицы, не заголовок блока.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ListingInsn {
    pub addr: u64,
    pub bytes: String,
    pub text: String,
    /// Токенизированная строка (как в листинге) для тела узла CFG. Только
    /// у полного снимка текущей функции; `None` — узел рисует `text`.
    pub line: Option<egui_listing::Line>,
}

/// Покрытие строки C из `Decompiled.spans`. `line` — 1-based в теле C
/// (`Decompiled.text`), не в заголовке `decompile_text`. Пустые `addrs` —
/// честный Partial: синхрон не выдумываем.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CSpan {
    pub line: u32,
    pub addrs: Vec<u64>,
}

/// C-SPAN: имя символа в строке C из `Decompiled.symbols` — строка как у
/// [`CSpan`], колонки 1-based в байтах, `[col_start, col_end)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CSymbol {
    pub line: u32,
    pub col_start: u32,
    pub col_end: u32,
    pub target: CSymbolTarget,
}

impl From<&vect_decomp::SymbolSpan> for CSymbol {
    fn from(s: &vect_decomp::SymbolSpan) -> Self {
        let target = match s.symbol {
            vect_decomp::Symbol::Function(a) => CSymbolTarget::Function(a),
            vect_decomp::Symbol::Import(a) => CSymbolTarget::Import(a),
        };
        Self { line: s.line, col_start: s.col_start, col_end: s.col_end, target }
    }
}

/// Чьё имя напечатано.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CSymbolTarget {
    /// Функция по адресу входа — ссылка.
    Function(u64),
    /// Импорт по ячейке IAT: токен импорта, переход — кликом по строке к
    /// экспорту модуля, как прежде.
    Import(u64),
}

/// Блок CFG из запроса `cfg`: `[start, end)` и преемники по id арены.
/// Для CondJump `succs[0]` — взятая ветвь, `succs[1]` — проваливание.
/// Два преемника таблицы переходов не означают CondJump.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CfgBlock {
    pub id: u32,
    pub start: u64,
    pub end: u64,
    pub succs: Vec<u32>,
}

/// Узел слоёной раскладки: Y — слой (RPO), X — слот внутри слоя.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CfgNode {
    pub id: u32,
    pub start: u64,
    pub end: u64,
    pub x: u16,
    pub y: usize,
}

/// Семантика дуги для отрисовки (цвета / подписи).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CfgEdgeKind {
    /// Единственный преемник (jmp / fall без ветвления).
    Uncond,
    /// `succs[0]` — взятая ветвь (true / taken).
    Taken,
    /// `succs[1]` — fall-through (false).
    Fall,
    /// Обратный канал раскладки; сам по себе не доказывает цикл CFG.
    Back,
}

/// Дуга CFG с семантикой ветвления.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CfgEdge {
    pub from: u32,
    pub to: u32,
    pub kind: CfgEdgeKind,
}

/// Слоёная раскладка снимка CFG. Пустой граф — пустые `nodes`/`edges`, не
/// фиктивный узел.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CfgLayout {
    pub nodes: Vec<CfgNode>,
    pub edges: Vec<CfgEdge>,
}

/// Текстовый снимок текущей функции: listing и C из принтеров, hex — строки
/// таблицы байт функции. Спаны B4 остаются в снимке — `decompile_text` их
/// отбрасывает. `cfg` — блоки запроса `cfg`, не листинг. `xrefs_from` /
/// `xrefs_to` — code xrefs из `call_graph`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FunctionSnapshot {
    pub listing: String,
    pub listing_insns: Vec<ListingInsn>,
    /// Disassembly of the previous function by VA (MVP neighbor context).
    pub listing_prev: Vec<ListingInsn>,
    pub listing_prev_name: String,
    /// Disassembly of the next function by VA (MVP neighbor context).
    pub listing_next: Vec<ListingInsn>,
    pub listing_next_name: String,
    /// Autoanalyze / map probe: a status report only — every presentation
    /// field is empty (the worker warmed the function's CFG in the database,
    /// layer L1 of `docs/architecture/2026-09-25-memory-model.md`). Selecting
    /// the function asks for the full snapshot; panels show «computing» until
    /// it arrives.
    pub light: bool,
    pub c: String,
    /// Сколько ведущих строк в `c` не входят в `Decompiled.text` (заголовок CLI).
    pub c_header_lines: u32,
    pub spans: Vec<CSpan>,
    /// C-SPAN: имена символов с адресом, по строкам и колонкам печати.
    pub c_symbols: Vec<CSymbol>,
    /// RV-H H7: печать C обрезана пределом [`crate::c_view::C_PRINT_MAX_BYTES`]
    /// (сколько строк показано и было); `None` — целиком.
    pub c_truncated: Option<crate::c_view::CTruncated>,
    pub cfg: Vec<CfgBlock>,
    pub cfg_entry: Option<u32>,
    /// Block ids whose actual terminator is a conditional direct branch.
    /// Empty metadata is unknown, not proof that a two-target table is binary.
    pub cfg_conditional: std::collections::BTreeSet<u32>,
    pub xrefs_from: Vec<XrefRow>,
    pub xrefs_to: Vec<XrefRow>,
    /// Stage G сигнал: битовая маска [`SuspiciousKind`], которые заявил
    /// `vect_deobf` через мемо-кэшированный `vect_db::high()`. Нулевая
    /// маска — либо deobf ничего не отметил, либо это light snapshot
    /// (autoanalyze) без вызова `high()`. `MapStatus::Suspicious` в
    /// navigator включается когда любой бит != 0; hover-подсказка
    /// расшифровывает биты в человекочитаемые слова
    /// ("opaque, flatten, vm").
    pub suspicious_kinds: u8,
    /// RV-H H3 (17): версия имён образа ([`ViewState::names_version`]), с
    /// которой снимок напечатан: C, листинг соседей, hex-подписи и
    /// перекрёстки несут имена **всех** функций, не только своей. Снимок
    /// со старой версией показывается, пока не придёт перепечатанный
    /// ([`ViewState::needs_snapshot`]); кэши графов ключуются ею.
    pub names_version: u64,
    /// RV-H H7: номер снимка — растёт на каждый [`ViewState::set_snapshot`]
    /// (ставит он сам). Ключ модели панели C: снимок той же функции,
    /// перепечатанный с новыми именами, — новая модель.
    pub seq: u64,
}

/// Битовая позиция диагностики Stage G в
/// [`FunctionSnapshot::suspicious_kinds`]. Один байт хранит до восьми
/// разных kind'ов; сейчас используется шесть — задел на будущие
/// deobf-пассы (напр. константная развёртка crypto-таблиц) занимает
/// оставшиеся биты без ломки формата.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SuspiciousKind {
    OpaquePredicate = 1 << 0,
    Flattening = 1 << 1,
    VmDispatcher = 1 << 2,
    IndirectUnresolved = 1 << 3,
    OverlappingInstructions = 1 << 4,
    SelfModifying = 1 << 5,
}

impl SuspiciousKind {
    /// Все шесть kind'ов в порядке битов — для перебора при формировании
    /// hover-подсказки.
    pub const ALL: [SuspiciousKind; 6] = [
        Self::OpaquePredicate,
        Self::Flattening,
        Self::VmDispatcher,
        Self::IndirectUnresolved,
        Self::OverlappingInstructions,
        Self::SelfModifying,
    ];

    /// Короткое слово для UI-подсказки (одно слово, нижним регистром).
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::OpaquePredicate => "opaque",
            Self::Flattening => "flatten",
            Self::VmDispatcher => "vm",
            Self::IndirectUnresolved => "indirect",
            Self::OverlappingInstructions => "overlap",
            Self::SelfModifying => "self-mod",
        }
    }

    /// Слова, соответствующие битам, установленным в `mask`, в
    /// каноническом порядке [`Self::ALL`]. Пустой вход — пустой выход;
    /// вызывающая сторона решает, показывать подсказку или нет.
    #[must_use]
    pub fn words_of(mask: u8) -> Vec<&'static str> {
        Self::ALL.iter().filter(|k| mask & (**k as u8) != 0).map(|k| k.word()).collect()
    }
}

impl ViewState {
    /// Статус навигатора функции (`None` — снять) и счёт «проанализировано».
    pub(super) fn set_nav(&mut self, image_id: u64, rva: u64, bits: Option<NavStatusBits>) {
        let ready = |b: Option<&NavStatusBits>| b.is_some_and(|b| b.kind == NavStatusKind::Ready);
        let was = ready(self.nav_status.get(&(image_id, rva)));
        let now = ready(bits.as_ref());
        match bits {
            Some(bits) => self.nav_status.insert((image_id, rva), bits),
            None => self.nav_status.remove(&(image_id, rva)),
        };
        if was != now && self.row_index(image_id, rva).is_some() {
            let n = self.analyzed.entry(image_id).or_insert(0);
            *n = if now { *n + 1 } else { n.saturating_sub(1) };
        }
    }

    pub fn set_snapshot_loading(&mut self, image_id: u64, rva: u64) {
        self.snapshots.insert((image_id, rva), LoadState::Loading);
        self.set_nav(
            image_id,
            rva,
            Some(NavStatusBits { kind: NavStatusKind::Loading, suspicious_kinds: 0 }),
        );
        // Loading выбивает предыдущий light Ready из LRU: цвет навигатора
        // временно уходит в Loading, снимок больше не нужен.
        self.snapshots_light_lru.remove((image_id, rva));
        self.snapshots_full_lru.remove((image_id, rva));
        self.touch_image_map(image_id);
    }

    /// Снимок функции: карту снимков трогает, строки Функций — нет (их
    /// версия — только за списком, см. `functions_version`).
    ///
    /// D2-B4 (LRU 2026-09-23): light Ready становится в конец
    /// [`Self::snapshots_light_lru`]; при переполнении
    /// [`SNAPSHOTS_LIGHT_CAP`] передний элемент удаляется из
    /// [`Self::snapshots`]. Full snapshot из LRU выкидывается: у него
    /// приоритет — не эвиктим то, что пользователь только что открыл.
    pub fn set_snapshot(&mut self, image_id: u64, rva: u64, mut snap: FunctionSnapshot) {
        self.snapshot_seq = self.snapshot_seq.wrapping_add(1);
        snap.seq = self.snapshot_seq;
        if !snap.light {
            self.full_upgrade_pending.remove(&(image_id, rva));
        }
        let kinds = snap.suspicious_kinds;
        let is_light = snap.light;
        self.snapshots.insert((image_id, rva), LoadState::Ready(snap));
        self.set_nav(
            image_id,
            rva,
            Some(NavStatusBits { kind: NavStatusKind::Ready, suspicious_kinds: kinds }),
        );
        if is_light {
            // push_back с предварительным remove — LRU-инвариант: одна
            // запись на (image_id, rva).
            self.snapshots_light_lru.touch((image_id, rva));
            while self.snapshots_light_lru.len() > SNAPSHOTS_LIGHT_CAP {
                if let Some(k) = self.snapshots_light_lru.pop_oldest() {
                    // Инвариант ослабляется только для эвиктированной
                    // записи: nav_status остаётся Ready — цвет навигатора
                    // сохраняется, клик по функции честно перезапросит
                    // snapshot (needs_snapshot увидит None).
                    self.snapshots.remove(&k);
                }
            }
        } else {
            // Full snapshot заменил light: из LRU light-снимков — в LRU
            // полных (MEM-2), где текущий снимок вкладки закреплён.
            self.snapshots_light_lru.remove((image_id, rva));
            self.snapshots_full_lru.touch((image_id, rva));
            self.evict_full_snapshots();
        }
        self.touch_image_map(image_id);
    }

    pub fn set_snapshot_failed(&mut self, image_id: u64, rva: u64, err: impl Into<String>) {
        self.full_upgrade_pending.remove(&(image_id, rva));
        self.snapshots.insert((image_id, rva), LoadState::Failed(err.into()));
        self.set_nav(
            image_id,
            rva,
            Some(NavStatusBits { kind: NavStatusKind::Failed, suspicious_kinds: 0 }),
        );
        self.snapshots_light_lru.remove((image_id, rva));
        self.snapshots_full_lru.remove((image_id, rva));
        self.touch_image_map(image_id);
    }

    /// MEM-2: снимок закреплён — текущий снимок своей вкладки.
    fn pinned(&self, key: (u64, u64)) -> bool {
        self.current_rva.get(&key.0) == Some(&key.1)
    }

    /// Вытеснить полные снимки сверх предела ([`SNAPSHOTS_FULL_CAP`], под
    /// давлением памяти — ноль), кроме закреплённых. Статус навигатора
    /// остаётся Ready: клик по функции перезапросит снимок
    /// ([`Self::needs_snapshot`] увидит `None`).
    fn evict_full_snapshots(&mut self) {
        let cap = if self.full_snapshots_shrunk { 0 } else { SNAPSHOTS_FULL_CAP };
        let mut pinned = Vec::new();
        while self.snapshots_full_lru.len() > cap {
            let Some(k) = self.snapshots_full_lru.pop_oldest() else { break };
            if self.pinned(k) {
                pinned.push(k);
                continue;
            }
            if matches!(self.snapshots.get(&k), Some(LoadState::Ready(s)) if !s.light) {
                self.snapshots.remove(&k);
                self.full_upgrade_pending.remove(&k);
                self.touch_image_map(k.0);
            }
        }
        // Закреплённые — назад, свежими: их вытеснит следующий переход.
        for k in pinned {
            self.snapshots_full_lru.touch(k);
        }
    }

    /// MEM-2: давление памяти (`Shrink` и выше) — полные снимки только
    /// текущих функций вкладок; `false` — снова до [`SNAPSHOTS_FULL_CAP`].
    pub fn shrink_full_snapshots(&mut self, shrunk: bool) {
        self.full_snapshots_shrunk = shrunk;
        self.evict_full_snapshots();
    }

    /// Число полных снимков в LRU — для тестов и замеров.
    #[must_use]
    pub fn full_snapshots(&self) -> usize {
        self.snapshots_full_lru.len()
    }

    /// Drop a Loading slot (stale interactive Snapshot after gen bump).
    /// Также убирает nav_status: слот вернулся в Unknown, ни цвета,
    /// ни LRU-строки после этого быть не должно.
    pub fn clear_snapshot_if_loading(&mut self, image_id: u64, rva: u64) {
        if matches!(self.snapshots.get(&(image_id, rva)), Some(LoadState::Loading)) {
            self.snapshots.remove(&(image_id, rva));
            self.set_nav(image_id, rva, None);
            self.touch_image_map(image_id);
        }
    }

    pub fn snapshot_of(&self, image_id: u64, rva: u64) -> Option<&LoadState<FunctionSnapshot>> {
        self.snapshots.get(&(image_id, rva))
    }

    /// D2-B4: nav-статус функции — независимо от того, жив ли snapshot в
    /// [`Self::snapshots`]. Используется навигатором для окрашивания
    /// колонок (Ready / Loading / Failed / Suspicious), чтобы
    /// LRU-эвикция light-снимков не деградировала цветную карту.
    #[must_use]
    pub fn nav_status_of(&self, image_id: u64, rva: u64) -> Option<NavStatusBits> {
        self.nav_status.get(&(image_id, rva)).copied()
    }

    /// Число light snapshot'ов в LRU — для тестов и диагностики.
    #[cfg(test)]
    pub(crate) fn snapshots_light_lru_len(&self) -> usize {
        self.snapshots_light_lru.len()
    }

    pub fn current_snapshot(&self) -> Option<&LoadState<FunctionSnapshot>> {
        let image_id = self.current_tab?;
        let rva = self.current_rva.get(&image_id)?;
        self.snapshot_of(image_id, *rva)
    }

    pub fn needs_snapshot(&self) -> Option<(u64, u64, u64)> {
        let image_id = self.current_tab?;
        if self.functions_partial.contains(&image_id) {
            return None;
        }
        let rva = *self.current_rva.get(&image_id)?;
        let row = self.current_row()?;
        let names = self.names_version(image_id);
        match self.snapshots.get(&(image_id, rva)) {
            None => Some((image_id, row.addr, rva)),
            // Light AA probe: upgrade once; keep showing light until full arrives.
            // RV-H H3 (17): full snapshot printed with older names — the same:
            // ask once, keep it on screen until the reprinted one arrives.
            Some(LoadState::Ready(snap))
                if (snap.light || snap.names_version != names)
                    && !self.full_upgrade_pending.contains(&(image_id, rva)) =>
            {
                Some((image_id, row.addr, rva))
            }
            Some(LoadState::Loading) | Some(LoadState::Ready(_)) | Some(LoadState::Failed(_)) => {
                None
            }
        }
    }

    pub fn mark_full_upgrade_pending(&mut self, image_id: u64, rva: u64) {
        self.full_upgrade_pending.insert((image_id, rva));
    }

    pub fn clear_full_upgrade_pending(&mut self, image_id: u64, rva: u64) {
        self.full_upgrade_pending.remove(&(image_id, rva));
    }

    pub fn has_displayable_snapshot(&self, image_id: u64, rva: u64) -> bool {
        matches!(self.snapshots.get(&(image_id, rva)), Some(LoadState::Ready(_)))
    }

    pub fn snapshot_state(&self, image_id: u64, rva: u64) -> Option<&LoadState<FunctionSnapshot>> {
        self.snapshots.get(&(image_id, rva))
    }
}

impl LightLru {
    fn len(&self) -> usize {
        self.live.len()
    }

    fn remove(&mut self, key: (u64, u64)) {
        self.live.remove(&key);
        self.compact();
    }

    fn touch(&mut self, key: (u64, u64)) {
        self.next = self.next.wrapping_add(1);
        self.live.insert(key, self.next);
        self.order.push_back((key, self.next));
        self.compact();
    }

    /// Самая давняя живая запись — снимается.
    fn pop_oldest(&mut self) -> Option<(u64, u64)> {
        while let Some((key, stamp)) = self.order.pop_front() {
            if self.live.get(&key) == Some(&stamp) {
                self.live.remove(&key);
                return Some(key);
            }
        }
        None
    }

    pub(super) fn forget_image(&mut self, image_id: u64) {
        self.live.retain(|(id, _), _| *id != image_id);
        self.compact();
    }

    /// Очередь не растёт без предела из-за устаревших записей.
    fn compact(&mut self) {
        if self.order.len() > 2 * self.live.len() + 64 {
            let live = &self.live;
            self.order.retain(|(key, stamp)| live.get(key) == Some(stamp));
        }
    }
}
