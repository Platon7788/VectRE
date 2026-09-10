use rustc_hash::FxHashMap;
use smallvec::SmallVec;

/// Индекс блока в арене CFG.
///
/// `u32`, а не указатель: граф хранится плоско, обход идёт линейно по кэшу, а
/// клонирование CFG для «а что если» — это `memcpy`, а не обход структуры.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BlockId(pub u32);

impl BlockId {
    pub fn index(self) -> usize {
        self.0 as usize
    }
}

/// Базовый блок: полуинтервал адресов `[start, end)` и его преемники.
///
/// `SmallVec<[BlockId; 2]>`, потому что у подавляющего большинства блоков
/// ноль, один или два преемника; куча выделяется только под таблицу переходов.
#[derive(Debug, Clone)]
pub struct BasicBlock {
    pub start: u64,
    pub end: u64,
    pub succs: SmallVec<[BlockId; 2]>,
}

/// Граф потока управления одной функции.
#[derive(Debug, Clone)]
pub struct Cfg {
    blocks: Vec<BasicBlock>,
    entry: BlockId,
    /// Начало блока → его идентификатор. Заполняется один раз при `build`.
    by_start: FxHashMap<u64, BlockId>,
}

impl Cfg {
    pub fn entry(&self) -> BlockId {
        self.entry
    }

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
        self.blocks
            .iter()
            .enumerate()
            .map(|(i, b)| (BlockId(i as u32), b))
    }

    /// Блок, содержащий `addr`, — не только тот, что с него начинается.
    ///
    /// Это то, что нужно для «показать, откуда взялась эта строка»: адрес из
    /// середины блока встречается чаще, чем его начало.
    pub fn block_at(&self, addr: u64) -> Option<BlockId> {
        if let Some(&id) = self.by_start.get(&addr) {
            return Some(id);
        }
        self.blocks
            .iter()
            .position(|b| (b.start..b.end).contains(&addr))
            .map(|i| BlockId(i as u32))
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
    pub fn add_edge(&mut self, from: BlockId, to: BlockId) {
        let succs = &mut self.blocks[from.index()].succs;
        if !succs.contains(&to) {
            succs.push(to);
        }
    }

    pub fn build(self) -> Cfg {
        let by_start = self
            .blocks
            .iter()
            .enumerate()
            .map(|(i, b)| (b.start, BlockId(i as u32)))
            .collect();

        // Блок, начинающийся с точки входа. Если такого нет (функция пуста или
        // её первый байт не декодировался), берём нулевой — граф всё равно
        // пустой, и падать здесь не на чем.
        let entry = self
            .blocks
            .iter()
            .position(|b| b.start == self.entry_addr)
            .map_or(BlockId(0), |i| BlockId(i as u32));

        Cfg { blocks: self.blocks, entry, by_start }
    }
}
