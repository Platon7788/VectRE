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
    /// Assigns до взятой руки, как High; печать игнорирует — иначе C грузит
    /// PE-absolute таблицу.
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
    /// него нет. Печать — `goto *(target);` или хвостовой вызов.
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
