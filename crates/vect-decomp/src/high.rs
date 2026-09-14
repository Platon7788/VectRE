//! VIR-High: деревья выражений, переменные и операторы функции (B2).
//!
//! Ядро чистое, как `frame` и `signature`: база не видна. Построение из SSA —
//! [`build_high`]: однократные значения без разделяющего эффекта становятся
//! поддеревьями, φ остаются [`ExprKind::Var`]. Аргументы вызова по сигнатуре
//! — задача 3; здесь `Call.args` пуст.
//!
//! Выражения живут в арене [`HighFunc::exprs`] и адресуются [`ExprId`];
//! переменные — в [`HighFunc::vars`] и [`VarId`]. Блоки несут те же
//! [`BlockId`], что SSA. Пустой [`HighFunc::empty`] — ответ при отказе
//! лифтера или построителя SSA (спек §5.1: тотальность, `Partial` с
//! `Refusal`).

use smallvec::SmallVec;
use vect_ir::{BlockId, OpCode, Operand, Origin, SsaFunc, SsaOp, ValueId};

use crate::Partial;
use crate::abi::Abi;
use crate::budget::{Budget, Meter};
use crate::diagnostic::{Diagnostic, DiagnosticKind};
use crate::frame::{Frame, Rel};
use crate::signature::Signature;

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

/// Построить VIR-High из SSA: однократные значения без разделяющего
/// эффекта подставляются в дерево; φ, живые выходы и повторные использования
/// остаются переменными. `callees` в этой задаче не читается — аргументы
/// вызова пусты.
pub fn build_high(
    ssa: &SsaFunc,
    frame: &Frame,
    abi: &Abi,
    self_sig: &Signature,
    callees: &[(u64, Signature)],
    budget: Budget,
) -> Partial<HighFunc> {
    let _ = (abi, self_sig, callees);
    let mut b = Builder::new(ssa, frame, budget);
    b.build();
    let high = HighFunc { exprs: b.exprs, vars: b.vars, blocks: b.blocks, entry: Some(ssa.entry) };
    if b.diagnostics.is_empty() {
        Partial::complete(high)
    } else {
        Partial { value: high, done: false, diagnostics: b.diagnostics }
    }
}

// ── Построение ───────────────────────────────────────────────────────────

struct Builder<'a> {
    ssa: &'a SsaFunc,
    frame: &'a Frame,
    meter: Meter,
    exprs: Vec<ExprKind>,
    vars: Vec<Var>,
    blocks: Vec<HighBlock>,
    var_of: Vec<Option<VarId>>,
    value_expr: Vec<Option<ExprId>>,
    can_fold: Vec<bool>,
    diagnostics: Vec<Diagnostic>,
}

#[derive(Clone, Copy)]
enum UseSite {
    None,
    One { block: usize, op: usize, phi: bool },
    Many,
}

impl<'a> Builder<'a> {
    fn new(ssa: &'a SsaFunc, frame: &'a Frame, budget: Budget) -> Self {
        let n = ssa.values.len();
        Builder {
            ssa,
            frame,
            meter: Meter::new(budget),
            exprs: Vec::new(),
            vars: Vec::new(),
            blocks: Vec::new(),
            var_of: vec![None; n],
            value_expr: vec![None; n],
            can_fold: vec![false; n],
            diagnostics: Vec::new(),
        }
    }

    fn intern(&mut self, kind: ExprKind) -> ExprId {
        let id = ExprId(self.exprs.len() as u32);
        self.exprs.push(kind);
        id
    }

    fn intern_var(&mut self, index: usize) -> VarId {
        if let Some(id) = self.var_of[index] {
            return id;
        }
        let def = &self.ssa.values[index];
        let id = VarId(self.vars.len() as u32);
        self.vars.push(Var {
            id,
            name: format!("v{index}"),
            hint: TypeHint::Unknown { size: def.size },
            origin: VarOrigin::Scratch,
        });
        self.var_of[index] = Some(id);
        id
    }

    fn intern_operand(&mut self, op: &Operand) -> ExprId {
        match *op {
            Operand::Const { value, size } => self.intern(ExprKind::Const { value, size }),
            Operand::Value(v) => {
                if let Some(e) = self.value_expr[v.index()] {
                    e
                } else {
                    let var = self.intern_var(v.index());
                    let e = self.intern(ExprKind::Var(var));
                    self.value_expr[v.index()] = Some(e);
                    e
                }
            }
        }
    }

    fn spend(&mut self) -> bool {
        if self.diagnostics.iter().any(|d| d.kind == DiagnosticKind::BudgetExhausted) {
            return false;
        }
        match self.meter.spend_ops(1) {
            Ok(()) => true,
            Err(e) => {
                self.diagnostics.push(Diagnostic {
                    kind: DiagnosticKind::BudgetExhausted,
                    addr: self.ssa.entry_addr,
                    message: e.to_string(),
                });
                false
            }
        }
    }

    fn build(&mut self) {
        let uses = collect_uses(self.ssa);
        let live_out = live_out_values(self.ssa);
        self.can_fold = decide_fold(self.ssa, self.frame, &uses);

        for (i, def) in self.ssa.values.iter().enumerate() {
            let need = match def.origin {
                Origin::Phi => true,
                Origin::Entry => !matches!(uses[i], UseSite::None),
                Origin::Call { .. } => !matches!(uses[i], UseSite::None) || live_out[i],
                Origin::Op => !self.can_fold[i] || live_out[i],
            };
            if !need {
                continue;
            }
            let var = self.intern_var(i);
            if !self.can_fold[i]
                || matches!(def.origin, Origin::Phi | Origin::Entry | Origin::Call { .. })
            {
                self.value_expr[i] = Some(self.intern(ExprKind::Var(var)));
            }
        }

        self.blocks = self
            .ssa
            .blocks
            .iter()
            .map(|b| HighBlock {
                id: b.id,
                start: b.start,
                end: b.end,
                succs: b.succs.clone(),
                preds: b.preds.clone(),
                stmts: Vec::new(),
            })
            .collect();

        for bi in 0..self.ssa.blocks.len() {
            self.emit_block(bi, &live_out);
        }
    }

    fn emit_block(&mut self, bi: usize, live_out: &[bool]) {
        let ops_len = self.ssa.blocks[bi].ops.len();
        for oi in 0..ops_len {
            if !self.spend() {
                return;
            }
            let op = self.ssa.blocks[bi].ops[oi].clone();
            match op.code {
                OpCode::Store => self.emit_store(bi, &op),
                OpCode::Call | OpCode::CallInd => self.emit_call(bi, &op),
                OpCode::Branch | OpCode::CBranch | OpCode::BranchInd => self.emit_branch(bi, &op),
                OpCode::Return => self.emit_return(bi, &op),
                _ => self.emit_value(bi, &op, live_out),
            }
        }
    }

    fn emit_store(&mut self, bi: usize, op: &SsaOp) {
        let addr = op
            .inputs
            .first()
            .map(|o| self.intern_operand(o))
            .unwrap_or_else(|| self.intern(ExprKind::Const { value: 0, size: 0 }));
        let val = op
            .inputs
            .get(1)
            .map(|o| self.intern_operand(o))
            .unwrap_or_else(|| self.intern(ExprKind::Const { value: 0, size: 0 }));
        let size = match op.inputs.get(1) {
            Some(Operand::Value(v)) => self.ssa.values[v.index()].size,
            Some(Operand::Const { size, .. }) => *size,
            None => 0,
        };
        let class = alias_of(self.frame, op.inputs.first());
        self.blocks[bi].stmts.push(Stmt::Store { addr, val, size, class, addr_insn: op.addr });
    }

    fn emit_call(&mut self, bi: usize, op: &SsaOp) {
        let target = if op.code == OpCode::Call {
            match op.inputs.first() {
                Some(Operand::Const { value, .. }) => CallTarget::Direct(*value),
                Some(other) => CallTarget::Indirect(self.intern_operand(other)),
                None => CallTarget::Direct(0),
            }
        } else {
            match op.inputs.first() {
                Some(t) => CallTarget::Indirect(self.intern_operand(t)),
                None => CallTarget::Direct(0),
            }
        };
        self.blocks[bi].stmts.push(Stmt::Call {
            target,
            args: Vec::new(),
            ret: None,
            addr: op.addr,
        });
    }

    fn emit_branch(&mut self, bi: usize, op: &SsaOp) {
        let succs = &self.ssa.blocks[bi].succs;
        let taken = succs.first().copied().unwrap_or(self.ssa.blocks[bi].id);
        let fall = succs.get(1).copied();
        let cond = if op.code == OpCode::CBranch {
            op.inputs.get(1).map(|o| self.intern_operand(o))
        } else {
            None
        };
        self.blocks[bi].stmts.push(Stmt::Branch { cond, taken, fall, addr: op.addr });
    }

    fn emit_return(&mut self, bi: usize, op: &SsaOp) {
        let val = op.inputs.first().map(|o| self.intern_operand(o));
        self.blocks[bi].stmts.push(Stmt::Return { val, addr: op.addr });
    }

    fn emit_value(&mut self, bi: usize, op: &SsaOp, live_out: &[bool]) {
        let expr = self.build_value_expr(op);
        let Some(out) = op.output else {
            // Интринсик без выхода — побочный эффект, прячем в Assign.
            let dst = {
                let id = VarId(self.vars.len() as u32);
                self.vars.push(Var {
                    id,
                    name: format!("fx_{:x}", op.addr),
                    hint: TypeHint::Unknown { size: 1 },
                    origin: VarOrigin::Scratch,
                });
                id
            };
            self.blocks[bi].stmts.push(Stmt::Assign { dst, src: expr, addr: op.addr });
            return;
        };
        if self.can_fold[out.index()] {
            self.value_expr[out.index()] = Some(expr);
            if live_out[out.index()] {
                let dst = self.intern_var(out.index());
                self.blocks[bi].stmts.push(Stmt::Assign { dst, src: expr, addr: op.addr });
            }
        } else {
            let dst = self.intern_var(out.index());
            self.blocks[bi].stmts.push(Stmt::Assign { dst, src: expr, addr: op.addr });
            if self.value_expr[out.index()].is_none() {
                self.value_expr[out.index()] = Some(self.intern(ExprKind::Var(dst)));
            }
        }
    }

    fn build_value_expr(&mut self, op: &SsaOp) -> ExprId {
        match op.code {
            OpCode::Copy => match op.inputs.first() {
                Some(o) => self.intern_operand(o),
                None => self.intern(ExprKind::Const { value: 0, size: 0 }),
            },
            OpCode::Load => {
                let addr = match op.inputs.first() {
                    Some(o) => self.intern_operand(o),
                    None => self.intern(ExprKind::Const { value: 0, size: 0 }),
                };
                let size = op.output.map(|o| self.ssa.values[o.index()].size).unwrap_or(0);
                let class = alias_of(self.frame, op.inputs.first());
                self.intern(ExprKind::Load { addr, size, class })
            }
            code => {
                let args: SmallVec<[ExprId; 2]> =
                    op.inputs.iter().map(|i| self.intern_operand(i)).collect();
                self.intern(ExprKind::Op { code, args })
            }
        }
    }
}

fn collect_uses(ssa: &SsaFunc) -> Vec<UseSite> {
    let mut uses = vec![UseSite::None; ssa.values.len()];
    let add = |uses: &mut [UseSite], v: ValueId, block: usize, op: usize, phi: bool| {
        uses[v.index()] = match uses[v.index()] {
            UseSite::None => UseSite::One { block, op, phi },
            _ => UseSite::Many,
        };
    };
    for (bi, block) in ssa.blocks.iter().enumerate() {
        for phi in &block.phis {
            for (_, v) in &phi.args {
                add(&mut uses, *v, bi, 0, true);
            }
        }
        for (oi, op) in block.ops.iter().enumerate() {
            for inp in &op.inputs {
                if let Operand::Value(v) = inp {
                    add(&mut uses, *v, bi, oi, false);
                }
            }
        }
    }
    uses
}

fn live_out_values(ssa: &SsaFunc) -> Vec<bool> {
    let mut live = vec![false; ssa.values.len()];
    for b in &ssa.blocks {
        for (_, v) in &b.live_out_candidates {
            live[v.index()] = true;
        }
    }
    live
}

fn decide_fold(ssa: &SsaFunc, frame: &Frame, uses: &[UseSite]) -> Vec<bool> {
    let n = ssa.values.len();
    let mut can_fold = vec![false; n];
    let mut folded_mem = vec![None; n];
    for (bi, block) in ssa.blocks.iter().enumerate() {
        for (oi, op) in block.ops.iter().enumerate() {
            let Some(out) = op.output else { continue };
            if !matches!(ssa.values[out.index()].origin, Origin::Op) {
                continue;
            }
            if matches!(op.code, OpCode::Intrinsic(_)) {
                continue;
            }
            let UseSite::One { block: ub, op: uo, phi: false } = uses[out.index()] else {
                continue;
            };
            if ub != bi || uo <= oi {
                continue;
            }
            let mut mc = if op.code == OpCode::Load {
                Some(alias_of(frame, op.inputs.first()))
            } else {
                None
            };
            for inp in &op.inputs {
                if let Operand::Value(v) = inp
                    && can_fold[v.index()]
                {
                    mc = join_class(mc, folded_mem[v.index()]);
                }
            }
            if let Some(class) = mc
                && mem_barrier(&block.ops, frame, oi, uo, class)
            {
                continue;
            }
            can_fold[out.index()] = true;
            folded_mem[out.index()] = mc;
        }
    }
    can_fold
}

fn alias_of(frame: &Frame, addr: Option<&Operand>) -> AliasClass {
    match addr {
        Some(Operand::Value(v)) => match frame.rel.get(v.index()) {
            Some(Rel::Known(k)) => AliasClass::Frame { offset: *k },
            _ => AliasClass::Unknown,
        },
        _ => AliasClass::Unknown,
    }
}

fn aliases(a: AliasClass, b: AliasClass) -> bool {
    a == b || a == AliasClass::Unknown || b == AliasClass::Unknown
}

fn join_class(a: Option<AliasClass>, b: Option<AliasClass>) -> Option<AliasClass> {
    match (a, b) {
        (None, x) | (x, None) => x,
        (Some(x), Some(y)) if x == y => Some(x),
        _ => Some(AliasClass::Unknown),
    }
}

fn mem_barrier(ops: &[SsaOp], frame: &Frame, from: usize, to: usize, class: AliasClass) -> bool {
    for op in &ops[from + 1..to] {
        match op.code {
            OpCode::Call | OpCode::CallInd => return true,
            OpCode::Store | OpCode::Load if aliases(class, alias_of(frame, op.inputs.first())) => {
                return true;
            }
            _ => {}
        }
    }
    false
}
