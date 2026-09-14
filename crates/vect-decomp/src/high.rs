//! VIR-High: деревья выражений, переменные и операторы функции (B2, задача 1).
//!
//! Ядро чистое, как `frame` и `signature`: база не видна. Построение из SSA
//! (`build_high`) — задача 2; здесь только типы и пустая функция.
//!
//! Выражения живут в арене [`HighFunc::exprs`] и адресуются [`ExprId`];
//! переменные — в [`HighFunc::vars`] и [`VarId`]. Блоки несут те же
//! [`BlockId`], что SSA. Пустой [`HighFunc::empty`] — ответ при отказе
//! лифтера или построителя SSA (спек §5.1: тотальность, `Partial` с
//! `Refusal`).

use smallvec::SmallVec;
use vect_ir::{BlockId, OpCode};

/// Индекс выражения в [`HighFunc::exprs`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ExprId(u32);

impl ExprId {
    /// Индекс в арене выражений.
    pub fn index(self) -> usize {
        self.0 as usize
    }
}

/// Индекс переменной в [`HighFunc::vars`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct VarId(u32);

impl VarId {
    /// Индекс в арене переменных.
    pub fn index(self) -> usize {
        self.0 as usize
    }
}

/// Класс псевдонима адреса: слот кадра, глобал или неизвестная база.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AliasClass {
    Frame { offset: i64 },
    Global { addr: u64 },
    Unknown,
}

/// Намёк на тип: размер и то, что B2 умеет сказать без стадии C.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TypeHint {
    Unsigned { size: u16 },
    Signed { size: u16 },
    Pointer { size: u16 },
    Unknown { size: u16 },
}

/// Переменная High: имя детерминировано (`a0`, `v3`, `slot_-40`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Var {
    pub id: VarId,
    /// `"a0"`, `"v3"`, `"slot_-40"` — детерминированно.
    pub name: String,
    pub hint: TypeHint,
    pub origin: VarOrigin,
}

/// Откуда взялась переменная: параметр, слот кадра, живой выход, временная.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VarOrigin {
    Param { index: usize },
    Frame { offset: i64 },
    LiveOut { slot: u64 },
    Scratch,
}

/// Узел дерева выражений. Листья — константа и переменная; `Op` и `Load`
/// ссылаются на другие узлы арены по [`ExprId`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExprKind {
    Const { value: u64, size: u16 },
    Var(VarId),
    Op { code: OpCode, args: SmallVec<[ExprId; 2]> },
    Load { addr: ExprId, size: u16, class: AliasClass },
}

/// Оператор блока: присваивание, запись в память, вызов, переход, возврат.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Stmt {
    Assign { dst: VarId, src: ExprId, addr: u64 },
    Store { addr: ExprId, val: ExprId, size: u16, class: AliasClass, addr_insn: u64 },
    Call { target: CallTarget, args: Vec<ExprId>, ret: Option<VarId>, addr: u64 },
    Branch { cond: Option<ExprId>, taken: BlockId, fall: Option<BlockId>, addr: u64 },
    Return { val: Option<ExprId>, addr: u64 },
}

/// Цель вызова: прямой адрес или вычисленное выражение.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CallTarget {
    Direct(u64),
    Indirect(ExprId),
}

/// Блок High: те же границы и рёбра, что у SSA, операторы вместо операций.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HighBlock {
    pub id: BlockId,
    pub start: u64,
    pub end: u64,
    pub succs: Vec<BlockId>,
    pub preds: Vec<BlockId>,
    pub stmts: Vec<Stmt>,
}

/// Функция в VIR-High: арена выражений, переменные и блоки.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HighFunc {
    pub exprs: Vec<ExprKind>,
    pub vars: Vec<Var>,
    pub blocks: Vec<HighBlock>,
    pub entry: Option<BlockId>,
}

impl HighFunc {
    /// Функция, о которой ничего не известно: ни выражений, ни переменных,
    /// ни блоков, входа нет. Ответ для функций, которые стадия отказалась
    /// разбирать.
    pub fn empty() -> Self {
        HighFunc { exprs: Vec::new(), vars: Vec::new(), blocks: Vec::new(), entry: None }
    }

    /// Выражение по идентификатору.
    ///
    /// # Panics
    ///
    /// Паникует, если `id` получен от другой функции.
    pub fn expr(&self, id: ExprId) -> &ExprKind {
        &self.exprs[id.index()]
    }
}
