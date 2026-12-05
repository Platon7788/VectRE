//! Дерево регионов из VIR-High (B3).
//!
//! Ядро чистое, как `high`: база не видна. Листья — [`BlockId`] блоков High,
//! не копия [`crate::HighFunc`]. Регионы живут в арене
//! [`Structured::regions`] и адресуются [`RegionId`]. Пустой
//! [`Structured::empty`] — ответ при отказе High (спек §5.1: тотальность,
//! [`crate::Partial`] с [`crate::DiagnosticKind::Refusal`]).

use rustc_hash::FxHashMap;
use vect_ir::BlockId;

use crate::diagnostic::DiagnosticKind;
use crate::high::ExprId;

/// Индекс региона в [`Structured::regions`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RegionId(pub(crate) u32);

impl RegionId {
    /// Индекс в арене регионов.
    pub fn index(self) -> usize {
        self.0 as usize
    }
}

/// Метка цели [`Region::Goto`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Label(pub u32);

/// Рука `switch`: одно значение, диапазон или кластер.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SwitchArm {
    Dense(i64),
    Range { lo: i64, hi: i64 },
    Cluster(Vec<i64>),
}

/// Узел дерева регионов. Листья — [`BlockId`] High, не копия функции.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Region {
    Seq(Vec<RegionId>),
    If {
        cond: ExprId,
        then: RegionId,
        els: Option<RegionId>,
    },
    While {
        cond: ExprId,
        body: RegionId,
    },
    DoWhile {
        cond: ExprId,
        body: RegionId,
    },
    For {
        init: Option<ExprId>,
        cond: ExprId,
        step: Option<ExprId>,
        body: RegionId,
    },
    /// `dispatch` — High-блок jump-table (lea ImageBase). Eval исполняет его
    /// Assigns до взятой руки, как High; печать выводит из них только нужное
    /// рукам (`c_print/dispatch.rs`) — иначе C грузит PE-absolute таблицу.
    Switch {
        val: ExprId,
        cases: Vec<(SwitchArm, RegionId)>,
        default: Option<RegionId>,
        dispatch: Option<BlockId>,
    },
    Break,
    Continue,
    Return {
        val: Option<ExprId>,
    },
    /// Переход по адресу без собранного `switch` (`Stmt::JumpInd`, уход
    /// `leave` на адрес вне блоков High): цель — преемник блока, если это
    /// его начало, иначе уход из функции. Не возврат: значения возврата у
    /// него нет. Печать — явная unresolved-transfer граница или хвостовой
    /// вызов с диагностикой о невосстановленных ABI/аргументах.
    JumpInd {
        target: ExprId,
    },
    Goto(Label),
    Leaf(BlockId),
    Opaque {
        blocks: Vec<BlockId>,
        reason: DiagnosticKind,
    },
}

/// Исполняемое дерево регионов: арена, корень и метки `Goto`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Structured {
    pub regions: Vec<Region>,
    pub root: Option<RegionId>,
    pub labels: FxHashMap<Label, RegionId>,
}

impl Structured {
    /// Дерево, о котором ничего не известно: ни регионов, ни корня, ни меток.
    /// Ответ для функций, которые стадия отказалась разбирать.
    pub fn empty() -> Self {
        Structured { regions: Vec::new(), root: None, labels: FxHashMap::default() }
    }

    /// Положить регион в арену и вернуть его идентификатор.
    pub fn intern(&mut self, r: Region) -> RegionId {
        let id = RegionId(self.regions.len() as u32);
        self.regions.push(r);
        id
    }

    /// Регион по идентификатору.
    ///
    /// # Panics
    ///
    /// Паникует, если `id` получен от другого дерева.
    pub fn region(&self, id: RegionId) -> &Region {
        &self.regions[id.index()]
    }
}

/// Сколько операторов High печатает дерево и сколько из них — копии.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CopyStats {
    /// Не-терминальных операторов в листьях дерева, с повторами: лист,
    /// стоящий в дереве дважды, считается дважды.
    pub printed: u64,
    /// Не-терминальных операторов в различных листьях дерева.
    pub distinct: u64,
    /// `goto` в напечатанном дереве, с повторами.
    pub gotos: u64,
}

impl CopyStats {
    /// Операторов, напечатанных повторно: копии хвостов.
    pub fn copied(&self) -> u64 {
        self.printed.saturating_sub(self.distinct)
    }
}

/// [`CopyStats`] дерева `st` над `high`. Регионы — ориентированный
/// ациклический граф (лист и готовый регион могут стоять в дереве не раз):
/// число печатаемых операторов считается снизу вверх с памятью по
/// региону, а не обходом дерева, который при копиях экспоненциален.
pub fn copy_stats(high: &crate::high::HighFunc, st: &Structured) -> CopyStats {
    let Some(root) = st.root else {
        return CopyStats::default();
    };
    let own = |b: BlockId| -> u64 {
        high.block(b).map_or(0, |bl| {
            bl.stmts
                .iter()
                .filter(|s| {
                    !matches!(
                        s,
                        crate::high::Stmt::Branch { .. }
                            | crate::high::Stmt::Return { .. }
                            | crate::high::Stmt::JumpInd { .. }
                    )
                })
                .count() as u64
        })
    };
    // (операторов, `goto`) на регион, с повторами внутри него.
    let mut memo: FxHashMap<RegionId, (u64, u64)> = FxHashMap::default();
    let mut leaves: rustc_hash::FxHashSet<BlockId> = rustc_hash::FxHashSet::default();
    // Постпорядок явным стеком: `(регион, дети уже посчитаны)`.
    let mut stack = vec![(root, false)];
    while let Some((id, ready)) = stack.pop() {
        if memo.contains_key(&id) {
            continue;
        }
        let kids = children(st.region(id));
        if !ready {
            stack.push((id, true));
            stack.extend(kids.iter().filter(|k| !memo.contains_key(k)).map(|&k| (k, false)));
            continue;
        }
        let n = match st.region(id) {
            Region::Leaf(b) => {
                leaves.insert(*b);
                (own(*b), 0)
            }
            Region::Goto(_) => (0, 1),
            _ => kids.iter().fold((0u64, 0u64), |(s, g), k| {
                (s.saturating_add(memo[k].0), g.saturating_add(memo[k].1))
            }),
        };
        memo.insert(id, n);
    }
    let (printed, gotos) = memo[&root];
    CopyStats { printed, distinct: leaves.into_iter().map(own).sum(), gotos }
}

/// Дети региона в порядке печати.
fn children(r: &Region) -> Vec<RegionId> {
    match r {
        Region::Seq(xs) => xs.clone(),
        Region::If { then, els, .. } => std::iter::once(*then).chain(*els).collect(),
        Region::While { body, .. } | Region::DoWhile { body, .. } | Region::For { body, .. } => {
            vec![*body]
        }
        Region::Switch { cases, default, .. } => {
            cases.iter().map(|(_, b)| *b).chain(*default).collect()
        }
        _ => Vec::new(),
    }
}
