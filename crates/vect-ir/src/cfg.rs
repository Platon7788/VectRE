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
}

/// Накопитель CFG.
///
/// Отдельно от `Cfg`, потому что готовый граф неизменяем: анализы получают
/// снимок, а не структуру, которую кто-то ещё может дописать.
pub struct CfgBuilder {
    blocks: Vec<BasicBlock>,
    entry_addr: u64,
}

impl CfgBuilder {
    pub fn new(entry_addr: u64) -> Self {
        Self { blocks: Vec::new(), entry_addr }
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

    pub fn build(self) -> Cfg {
        let by_start =
            self.blocks.iter().enumerate().map(|(i, b)| (b.start, BlockId(i as u32))).collect();

        // Блок, начинающийся с точки входа, — если он есть. Его может не быть:
        // у функции, чья точка входа не декодировалась, блоков нет вовсе.
        // Именно поэтому `entry` здесь `Option`, а не «нулевой за неимением
        // лучшего»: индекс, не указывающий ни на что, паникует не здесь, а у
        // того, кто им воспользуется.
        let entry =
            self.blocks.iter().position(|b| b.start == self.entry_addr).map(|i| BlockId(i as u32));

        let mut order: Vec<u32> = (0..self.blocks.len() as u32).collect();
        order.sort_by_key(|&i| self.blocks[i as usize].start);
        let mut max_end = Vec::with_capacity(order.len());
        let mut m = 0u64;
        for &i in &order {
            m = m.max(self.blocks[i as usize].end);
            max_end.push(m);
        }

        Cfg { blocks: self.blocks, entry, by_start, order, max_end }
    }
}
