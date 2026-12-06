use crate::hash::ImageHashMap;
use smallvec::SmallVec;

/// Индекс блока в арене CFG.
///
/// `u32`, а не указатель: граф хранится плоско, обход идёт линейно по кэшу, а
/// клонирование CFG для «а что если» — это `memcpy`, а не обход структуры.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BlockId(u32);

impl BlockId {
    pub fn index(self) -> usize {
        self.0 as usize
    }

    /// Идентификатор по индексу — для арен этого крейта
    /// (`CfgBuilder::add_block`, `SsaFunc::add_synthetic_entry`) и для
    /// дописывания блоков High (деобф: руки таблицы косвенного вызова).
    pub(crate) fn from_index(i: usize) -> Self {
        Self(u32::try_from(i).expect("блоков меньше 2^32"))
    }

    /// Свободный идентификатор после всех `used`. Деобф дописывает блоки
    /// рук таблицы, это не CFG-арена.
    pub fn after(used: impl IntoIterator<Item = BlockId>) -> Self {
        let n = used.into_iter().map(|id| id.index()).max().unwrap_or(0);
        Self::from_index(n.saturating_add(1))
    }

    /// Следующий идентификатор. Пара [`Self::after`].
    pub fn next(self) -> Self {
        Self(self.0.checked_add(1).expect("блоков меньше 2^32"))
    }
}

/// Базовый блок: полуинтервал адресов `[start, end)` и его преемники.
///
/// `SmallVec<[BlockId; 2]>`, потому что у подавляющего большинства блоков
/// ноль, один или два преемника; куча выделяется только под таблицу переходов.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BasicBlock {
    pub start: u64,
    pub end: u64,
    /// Преемники в порядке «взятая ветвь, затем проваливание» — но только
    /// когда они различны. У блока, кончающегося условным переходом,
    /// `succs[0]` — цель перехода (ветвь взята), `succs[1]` — следующая
    /// инструкция (ветвь не взята); этот порядок и позволяет следующей стадии
    /// отличить ветви `if`. Когда обе цели совпадают — условный переход целит
    /// в собственную следующую инструкцию, — [`CfgBuilder::add_edge`] их
    /// схлопывает, и преемник остаётся один.
    pub succs: SmallVec<[BlockId; 2]>,
}

/// A producer proved that `targets` exhaust the indirect jump at `at`. The
/// graph stores certificates by increasing `at` and unique, sorted targets.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CompleteIndirect {
    pub at: u64,
    pub targets: Vec<u64>,
}

impl CompleteIndirect {
    pub(crate) fn matches_successor_starts(&self, mut actual: Vec<u64>) -> bool {
        actual.sort_unstable();
        actual.dedup();
        !self.targets.is_empty() && self.targets == actual
    }
}

/// Граф потока управления одной функции.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cfg {
    blocks: Vec<BasicBlock>,
    entry: Option<BlockId>,
    /// Начало блока → его идентификатор. Заполняется один раз при `build`.
    by_start: ImageHashMap<u64, BlockId>,
    /// Индексы блоков по возрастанию `start` (IR-1) и наибольший `end` среди
    /// первых `i + 1` из них — для [`Cfg::block_at`] по адресу из середины
    /// блока без обхода всех блоков.
    order: Vec<u32>,
    max_end: Vec<u64>,
    complete_indirects: Vec<CompleteIndirect>,
}

impl Cfg {
    /// Входной блок, если он есть.
    ///
    /// `Option`, а не `BlockId`, потому что пустой граф — законное значение:
    /// `recover_cfg` возвращает его для точки входа, которая не является
    /// исполняемым кодом. У такого графа входного блока не существует, и
    /// подпись обязана это признавать. Возврат `BlockId(0)` «за неимением
    /// лучшего» превращал бы `cfg.block(cfg.entry())` в панику при обращении —
    /// то есть переносил бы ошибку с места, где её видно, туда, где не видно.
    pub fn entry(&self) -> Option<BlockId> {
        self.entry
    }

    /// Блок по идентификатору.
    ///
    /// # Panics
    ///
    /// Паникует, если `id` получен от другого графа. Плоская арена — решение
    /// ради скорости обхода, и поколенческих меток у идентификаторов нет; но
    /// `BlockId` не сконструировать снаружи — единственный источник —
    /// [`CfgBuilder::add_block`], — так что перепутать графы можно только
    /// намеренно.
    pub fn block(&self, id: BlockId) -> &BasicBlock {
        &self.blocks[id.index()]
    }

    pub fn len(&self) -> usize {
        self.blocks.len()
    }

    pub fn is_empty(&self) -> bool {
        self.blocks.is_empty()
    }

    pub fn blocks(&self) -> impl Iterator<Item = (BlockId, &BasicBlock)> {
        self.blocks.iter().enumerate().map(|(i, b)| (BlockId(i as u32), b))
    }

    /// Блок, содержащий `addr`, — не только тот, что с него начинается.
    ///
    /// Это то, что нужно для «показать, откуда взялась эта строка»: адрес из
    /// середины блока встречается чаще, чем его начало.
    pub fn block_at(&self, addr: u64) -> Option<BlockId> {
        if let Some(&id) = self.by_start.get(&addr) {
            return Some(id);
        }
        // Кандидаты — блоки, начинающиеся не позже `addr`, пока их общий
        // `end` ещё за `addr`. Блоки обычно не перекрываются, и кандидат один;
        // при перекрытии (переход внутрь инструкции) ответ — блок с меньшим
        // индексом, как у прежнего линейного поиска.
        let mut j = self.order.partition_point(|&i| self.blocks[i as usize].start <= addr);
        let mut best: Option<u32> = None;
        while j > 0 && self.max_end[j - 1] > addr {
            j -= 1;
            let i = self.order[j];
            let b = &self.blocks[i as usize];
            if (b.start..b.end).contains(&addr) && best.is_none_or(|x| i < x) {
                best = Some(i);
            }
        }
        best.map(BlockId)
    }

    /// Validated static target sets, in increasing jump address order.
    pub fn complete_indirects(&self) -> &[CompleteIndirect] {
        &self.complete_indirects
    }

    pub fn indirect_targets_complete(&self, jmp_addr: u64) -> bool {
        self.complete_indirects.binary_search_by_key(&jmp_addr, |cert| cert.at).is_ok()
    }

    fn matches_complete_indirect(&self, cert: &CompleteIndirect) -> bool {
        // Unlike block_at, a certificate must not pick a winner when blocks
        // overlap at the jump address.
        let at = cert.at;
        let mut j = self.order.partition_point(|&i| self.blocks[i as usize].start <= at);
        let mut owner = None;
        while j > 0 && self.max_end[j - 1] > at {
            j -= 1;
            let block = &self.blocks[self.order[j] as usize];
            if (block.start..block.end).contains(&at) && owner.replace(block).is_some() {
                return false;
            }
        }
        let Some(block) = owner else { return false };
        let Some(actual) = block
            .succs
            .iter()
            .map(|succ| self.blocks.get(succ.index()).map(|b| b.start))
            .collect::<Option<_>>()
        else {
            return false;
        };
        cert.matches_successor_starts(actual)
    }

    /// Форма хранения (CAS-1): блоки, вход и доказанные наборы целей — производные таблицы
    /// (`by_start`, порядок, `max_end`) строятся заново в [`Cfg::from_parts`].
    pub fn to_parts(&self) -> CfgParts {
        CfgParts {
            blocks: self
                .blocks
                .iter()
                .map(|b| (b.start, b.end, b.succs.iter().map(|s| s.0).collect()))
                .collect(),
            entry: self.entry.map(|e| e.0),
            complete_indirects: self.complete_indirects.clone(),
        }
    }

    /// Граф из формы хранения — тот же, что дал [`CfgBuilder::build`] (`==`).
    /// Преемник или вход вне блоков, неверный сертификат — `None` (порча, не паника).
    pub fn from_parts(parts: CfgParts) -> Option<Cfg> {
        let n = parts.blocks.len();
        if n > u32::MAX as usize || parts.entry.is_some_and(|e| e as usize >= n) {
            return None;
        }
        let mut blocks = Vec::with_capacity(n);
        for (start, end, succs) in parts.blocks {
            if succs.iter().any(|&s| s as usize >= n) {
                return None;
            }
            blocks.push(BasicBlock { start, end, succs: succs.into_iter().map(BlockId).collect() });
        }
        let mut cfg = finish(blocks, parts.entry.map(BlockId));
        let certs = parts.complete_indirects;
        if certs.windows(2).any(|pair| pair[0].at >= pair[1].at)
            || certs.iter().any(|cert| !cfg.matches_complete_indirect(cert))
        {
            return None;
        }
        cfg.complete_indirects = certs;
        Some(cfg)
    }
}

/// Форма хранения [`Cfg`] (CAS-1): `(start, end, преемники)` по блокам и
/// индекс входного блока и доказанные полные наборы целей.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CfgParts {
    pub blocks: Vec<(u64, u64, Vec<u32>)>,
    pub entry: Option<u32>,
    pub complete_indirects: Vec<CompleteIndirect>,
}

/// Производные таблицы графа по блокам — общее у [`CfgBuilder::build`] и
/// [`Cfg::from_parts`].
fn finish(blocks: Vec<BasicBlock>, entry: Option<BlockId>) -> Cfg {
    let by_start = blocks.iter().enumerate().map(|(i, b)| (b.start, BlockId(i as u32))).collect();
    let mut order: Vec<u32> = (0..blocks.len() as u32).collect();
    order.sort_by_key(|&i| blocks[i as usize].start);
    let mut max_end = Vec::with_capacity(order.len());
    let mut m = 0u64;
    for &i in &order {
        m = m.max(blocks[i as usize].end);
        max_end.push(m);
    }
    Cfg { blocks, entry, by_start, order, max_end, complete_indirects: Vec::new() }
}

/// Накопитель CFG.
///
/// Отдельно от `Cfg`, потому что готовый граф неизменяем: анализы получают
/// снимок, а не структуру, которую кто-то ещё может дописать.
pub struct CfgBuilder {
    blocks: Vec<BasicBlock>,
    entry_addr: u64,
    complete_indirects: Vec<CompleteIndirect>,
}

impl CfgBuilder {
    pub fn new(entry_addr: u64) -> Self {
        Self { blocks: Vec::new(), entry_addr, complete_indirects: Vec::new() }
    }

    pub fn add_block(&mut self, start: u64, end: u64) -> BlockId {
        let id = BlockId(self.blocks.len() as u32);
        self.blocks.push(BasicBlock { start, end, succs: SmallVec::new() });
        id
    }

    /// Добавить дугу. Повторная дуга между теми же блоками игнорируется.
    ///
    /// # Panics
    ///
    /// Паникует, если `from` получен от другого графа. Плоская арена — решение
    /// ради скорости обхода, и поколенческих меток у идентификаторов нет; но
    /// `BlockId` не сконструировать снаружи — единственный источник —
    /// [`CfgBuilder::add_block`], — так что перепутать графы можно только намеренно.
    pub fn add_edge(&mut self, from: BlockId, to: BlockId) {
        let succs = &mut self.blocks[from.index()].succs;
        if !succs.contains(&to) {
            succs.push(to);
        }
    }

    /// Record a proved exhaustive set. `build` keeps it only if there is one
    /// certificate for the jump and its final outgoing edges match the set.
    pub fn mark_complete_indirect(&mut self, jmp_addr: u64, mut targets: Vec<u64>) {
        targets.sort_unstable();
        targets.dedup();
        self.complete_indirects.push(CompleteIndirect { at: jmp_addr, targets });
    }

    pub fn build(mut self) -> Cfg {
        // Блок, начинающийся с точки входа, — если он есть. Его может не быть:
        // у функции, чья точка входа не декодировалась, блоков нет вовсе.
        // Именно поэтому `entry` здесь `Option`, а не «нулевой за неимением
        // лучшего»: индекс, не указывающий ни на что, паникует не здесь, а у
        // того, кто им воспользуется.
        let entry =
            self.blocks.iter().position(|b| b.start == self.entry_addr).map(|i| BlockId(i as u32));
        let mut cfg = finish(self.blocks, entry);
        self.complete_indirects.sort_unstable_by_key(|cert| cert.at);
        let mut certs = Vec::new();
        for group in self.complete_indirects.chunk_by(|a, b| a.at == b.at) {
            if let [cert] = group
                && cfg.matches_complete_indirect(cert)
            {
                certs.push(cert.clone());
            }
        }
        cfg.complete_indirects = certs;
        cfg
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_graph_comes_back_equal_from_its_parts_and_bad_parts_are_refused() {
        let mut b = CfgBuilder::new(0x20);
        let a = b.add_block(0x10, 0x20);
        let e = b.add_block(0x20, 0x30);
        let c = b.add_block(0x30, 0x34);
        b.add_edge(e, c);
        b.add_edge(e, a);
        b.add_edge(a, e);
        let g = b.build();
        let back = Cfg::from_parts(g.to_parts()).expect("valid parts");
        assert_eq!(back, g);
        assert_eq!(back.block_at(0x31), g.block_at(0x31));
        let empty = CfgBuilder::new(0x99).build();
        assert_eq!(Cfg::from_parts(empty.to_parts()).unwrap(), empty);

        let mut bad = g.to_parts();
        bad.blocks[0].2.push(7);
        assert!(Cfg::from_parts(bad).is_none());
        let mut bad = g.to_parts();
        bad.entry = Some(3);
        assert!(Cfg::from_parts(bad).is_none());
    }

    #[test]
    fn exhaustive_indirect_edges_are_canonical_and_roundtrip() {
        let mut b = CfgBuilder::new(0x20);
        let entry = b.add_block(0x20, 0x30);
        let low = b.add_block(0x40, 0x50);
        let high = b.add_block(0x60, 0x70);
        b.add_edge(entry, high);
        b.add_edge(entry, low);
        b.mark_complete_indirect(0x2a, vec![0x60, 0x40, 0x60]);
        let cfg = b.build();
        assert_eq!(
            cfg.complete_indirects(),
            &[CompleteIndirect { at: 0x2a, targets: vec![0x40, 0x60] }]
        );
        assert!(cfg.indirect_targets_complete(0x2a));
        assert!(!cfg.indirect_targets_complete(0x29));
        let parts = cfg.to_parts();
        assert_eq!(Cfg::from_parts(parts.clone()).unwrap(), cfg);

        for targets in [vec![], vec![0x40], vec![0x60, 0x40], vec![0x40, 0x40, 0x60]] {
            let mut bad = parts.clone();
            bad.complete_indirects[0].targets = targets;
            assert!(Cfg::from_parts(bad).is_none());
        }
        let mut bad = parts.clone();
        bad.complete_indirects.push(parts.complete_indirects[0].clone());
        assert!(Cfg::from_parts(bad).is_none());
        let mut bad = parts;
        bad.complete_indirects[0].at = 0x30;
        assert!(Cfg::from_parts(bad).is_none());
    }

    #[test]
    fn overlapping_blocks_and_duplicate_certificates_do_not_prove_targets() {
        let mut b = CfgBuilder::new(0x20);
        let entry = b.add_block(0x20, 0x30);
        let overlap = b.add_block(0x27, 0x29);
        let target = b.add_block(0x40, 0x50);
        b.add_edge(entry, target);
        b.add_edge(overlap, target);
        b.mark_complete_indirect(0x21, vec![0x40]);
        b.mark_complete_indirect(0x21, vec![0x40]);
        b.mark_complete_indirect(0x27, vec![0x40]);
        b.mark_complete_indirect(0x2a, vec![0x41]);
        b.mark_complete_indirect(0x2b, vec![]);
        assert!(b.build().complete_indirects().is_empty());
    }
}
