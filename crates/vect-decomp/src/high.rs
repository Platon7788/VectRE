//! VIR-High: деревья выражений, переменные и операторы функции (B2).
//!
//! Ядро чистое, как `frame` и `signature`: база не видна. Построение из SSA —
//! [`build_high`]: однократные значения без разделяющего эффекта становятся
//! поддеревьями, φ остаются [`ExprKind::Var`]. Параметры сигнатуры на входе —
//! [`VarOrigin::Param`]; слоты кадра — [`VarOrigin::Frame`]. Прямой `Call`
//! берёт аргументы из [`Abi`] и сигнатуры цели, если она есть в `callees`.
//!
//! Выражения живут в арене [`HighFunc::exprs`] и адресуются [`ExprId`];
//! переменные — в [`HighFunc::vars`] и [`VarId`]. Блоки несут те же
//! [`BlockId`], что SSA. Пустой [`HighFunc::empty`] — ответ при отказе
//! лифтера или построителя SSA (спек §5.1: тотальность, `Partial` с
//! `Refusal`).

use std::collections::HashSet;

use smallvec::SmallVec;
use vect_ir::{
    BlockId, Location, OpCode, Operand, Origin, Space, SsaFunc, SsaOp, ValueId, Varnode,
};

use crate::Partial;
use crate::abi::Abi;
use crate::budget::{Budget, Meter};
use crate::diagnostic::{Diagnostic, DiagnosticKind};
use crate::frame::{Frame, Rel, SlotKind};
use crate::signature::{
    Confidence, ParamLoc, Signature, SiteCtx, ValueKind, caller_site_in, reaching_in,
};

/// Индекс выражения в [`HighFunc::exprs`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ExprId(pub(crate) u32);

impl ExprId {
    /// Индекс в арене выражений.
    pub fn index(self) -> usize {
        self.0 as usize
    }
}

/// Индекс переменной в [`HighFunc::vars`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct VarId(pub(crate) u32);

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
    Op { code: OpCode, args: SmallVec<[ExprId; 2]>, size: u16 },
    Load { addr: ExprId, size: u16, class: AliasClass },
}

/// Оператор блока: присваивание, запись в память, вызов, переход, возврат.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Stmt {
    Assign {
        dst: VarId,
        src: ExprId,
        addr: u64,
    },
    Store {
        addr: ExprId,
        val: ExprId,
        size: u16,
        class: AliasClass,
        addr_insn: u64,
    },
    Call {
        target: CallTarget,
        args: Vec<ExprId>,
        ret: Option<VarId>,
        addr: u64,
    },
    /// `leave` — цель вне этой функции: при взятии перехода исполнитель
    /// уходит (`Stop::Left`), как `run_ssa` на цели, которой нет среди
    /// начал блоков. `taken` тогда не читается.
    Branch {
        cond: Option<ExprId>,
        taken: BlockId,
        fall: Option<BlockId>,
        leave: Option<u64>,
        addr: u64,
    },
    Return {
        val: Option<ExprId>,
        addr: u64,
    },
    /// Косвенный переход `jmp target` (`BranchInd` VIR): не возврат. Цель —
    /// начало преемника блока (таблица `switch`, собранная CFG), иначе
    /// управление уходит из функции (`Stop::Left`: хвостовой переход через
    /// указатель). Выход из SSA не ставит здесь значение возврата.
    JumpInd {
        target: ExprId,
        addr: u64,
    },
}

impl Stmt {
    /// Оператор передачи управления в конце блока: `Branch`, `Return`,
    /// `JumpInd`.
    pub fn is_terminator(&self) -> bool {
        matches!(self, Stmt::Branch { .. } | Stmt::Return { .. } | Stmt::JumpInd { .. })
    }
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
    /// `true` у `vars[i]`, если это φ: eval читает слот на входе блока.
    /// Entry/Param снимаются один раз, как в `run_ssa`.
    pub phi: Vec<bool>,
    pub blocks: Vec<HighBlock>,
    pub entry: Option<BlockId>,
    /// Где на входе лежит каждый названный параметр (`VarOrigin::Param {
    /// index }`) — регистр или слот относительно SP на входе, из сигнатуры,
    /// по которой построен High. [`crate::eval_high`] читает `a{i}` отсюда:
    /// cdecl/stdcall x86 — со стека, fastcall/thiscall — из `ecx`/`edx`,
    /// Win64 — из регистра позиции. Пусто у High, собранного руками;
    /// тогда `eval_high` берёт соглашение по умолчанию для разрядности.
    pub params: Vec<(usize, ParamLoc)>,
    /// Блок SSA, в котором стоит φ каждой φ-переменной (`phi[v] == true`).
    /// Смысл φ — значение её слота на входе **этого** блока; выход из SSA
    /// ([`crate::out_of_ssa`]) ставит по нему `P = M` на входе блока. У
    /// High, собранного руками, записи может не быть — такая φ копий не
    /// получает, и её чтение C называет диагностикой выхода из SSA.
    pub phi_blocks: Vec<(VarId, BlockId)>,
    /// Переменные, держащие значение регистрового слота на входе функции
    /// (SSA `Origin::Entry`): пара (переменная, смещение слота). Параметры
    /// сюда тоже входят. Выход из SSA берёт отсюда вход φ, по которому слот
    /// с начала функции не писали.
    pub entry_values: Vec<(VarId, u64)>,
    /// Аргументы φ из SSA: (φ-переменная, блок-предшественник, переменная
    /// аргумента). Точнее модели «последняя запись слота»: копия, которую
    /// протяжка копий убрала (`mov rbx, rax; call f; mov rax, rbx`), слот
    /// в High не пишет, а аргумент φ её помнит. Есть только у φ, все
    /// аргументы которых — переменные High с определением (присваивание,
    /// φ, вход, результат вызова). Выход из SSA ставит по ним копии на
    /// входящих рёбрах. Пусто у High, собранного руками; деобфускатор,
    /// меняющий CFG, очищает ([`Self::drop_ssa_provenance`]).
    pub phi_args: Vec<(VarId, BlockId, VarId)>,
    /// Значение регистра на выходе блока с `Return` из SSA
    /// (`live_out_candidates`): (блок, смещение слота, переменная). Выход из
    /// SSA берёт отсюда значение `return`. Условия и очистка — как у
    /// [`Self::phi_args`].
    pub ret_values: Vec<(BlockId, u64, VarId)>,
}

impl HighFunc {
    /// Функция, о которой ничего не известно: ни выражений, ни переменных,
    /// ни блоков, входа нет. Ответ для функций, которые стадия отказалась
    /// разбирать.
    pub fn empty() -> Self {
        HighFunc {
            exprs: Vec::new(),
            vars: Vec::new(),
            phi: Vec::new(),
            blocks: Vec::new(),
            entry: None,
            params: Vec::new(),
            phi_blocks: Vec::new(),
            entry_values: Vec::new(),
            phi_args: Vec::new(),
            ret_values: Vec::new(),
        }
    }

    /// Забыть связь с SSA (аргументы φ и значения возврата), когда CFG или
    /// определения переписаны не по SSA (деобфускатор): выход из SSA тогда
    /// берёт модель «последняя запись слота».
    pub fn drop_ssa_provenance(&mut self) {
        self.phi_args.clear();
        self.ret_values.clear();
    }

    /// Выражение по идентификатору.
    ///
    /// # Panics
    ///
    /// Паникует, если `id` получен от другой функции.
    pub fn expr(&self, id: ExprId) -> &ExprKind {
        &self.exprs[id.index()]
    }

    /// Блок по идентификатору. Построитель кладёт блоки в порядке их
    /// [`BlockId`], и `blocks[id.index()]` — прямое попадание; иначе (блоки,
    /// добавленные деобфускатором, ручной High) — поиск. Тот же ответ, что
    /// у поиска первого блока с этим `id`, но без прохода по всем блокам на
    /// каждый вопрос (DEC-8/DEC-15).
    pub fn block(&self, id: BlockId) -> Option<&HighBlock> {
        match self.blocks.get(id.index()) {
            Some(b) if b.id == id => Some(b),
            _ => self.blocks.iter().find(|b| b.id == id),
        }
    }

    /// Положить узел в арену и вернуть его идентификатор.
    pub fn intern(&mut self, kind: ExprKind) -> ExprId {
        let id = ExprId(self.exprs.len() as u32);
        self.exprs.push(kind);
        id
    }

    /// Положить переменную в арену и вернуть её идентификатор. Пара [`intern`]:
    /// ручная сборка `HighFunc` (печать, тесты) иначе не из чего взять [`VarId`].
    pub fn intern_var(&mut self, name: String, hint: TypeHint, origin: VarOrigin) -> VarId {
        let id = VarId(self.vars.len() as u32);
        self.vars.push(Var { id, name, hint, origin });
        self.phi.push(false);
        id
    }

    /// После recovered rewrite: оставить переменные, достижимые из оставшихся
    /// операторов (деревья выражений), плюс параметры. SP/FP не трогаем, если
    /// они ещё встречаются в этих деревьях.
    pub fn keep_reachable_vars(&mut self) {
        // Зовётся после переписи (recovered rewrite), а она меняет CFG:
        // аргументы φ по рёбрам SSA ей больше не соответствуют.
        self.drop_ssa_provenance();
        let mut used = HashSet::new();
        let mut walked = HashSet::new();
        for b in &self.blocks {
            for s in &b.stmts {
                mark_stmt_vars(self, s, &mut used, &mut walked);
            }
        }
        for v in &self.vars {
            if matches!(v.origin, VarOrigin::Param { .. }) {
                used.insert(v.id);
            }
        }
        if used.len() == self.vars.len() {
            return;
        }

        let mut map = vec![None; self.vars.len()];
        let mut new_vars = Vec::new();
        let mut new_phi = Vec::new();
        for v in &self.vars {
            if !used.contains(&v.id) {
                continue;
            }
            let nid = VarId(new_vars.len() as u32);
            map[v.id.index()] = Some(nid);
            new_vars.push(Var { id: nid, name: v.name.clone(), hint: v.hint, origin: v.origin });
            new_phi.push(self.phi.get(v.id.index()).copied().unwrap_or(false));
        }

        let mut seen = HashSet::new();
        let roots: Vec<ExprId> =
            self.blocks.iter().flat_map(|b| b.stmts.iter()).flat_map(stmt_exprs).collect();
        for e in roots {
            remap_expr_vars(self, e, &map, &mut seen);
        }
        for b in &mut self.blocks {
            for s in &mut b.stmts {
                remap_stmt_vars(s, &map);
            }
        }
        self.vars = new_vars;
        self.phi = new_phi;
        let remap = |v: VarId| map.get(v.index()).copied().flatten();
        self.phi_blocks =
            self.phi_blocks.iter().filter_map(|&(v, b)| Some((remap(v)?, b))).collect();
        self.entry_values =
            self.entry_values.iter().filter_map(|&(v, s)| Some((remap(v)?, s))).collect();
    }
}

fn mark_stmt_vars(
    high: &HighFunc,
    s: &Stmt,
    used: &mut HashSet<VarId>,
    walked: &mut HashSet<ExprId>,
) {
    match s {
        Stmt::Assign { dst, .. } => {
            used.insert(*dst);
        }
        Stmt::Call { ret: Some(r), .. } => {
            used.insert(*r);
        }
        _ => {}
    }
    for e in stmt_exprs(s) {
        mark_expr_vars(high, e, used, walked);
    }
}

/// Переменные дерева `id` — обход стеком, не рекурсией: глубина дерева —
/// вход, а не константа кода. `walked` — уже обойдённые узлы (деревья
/// делят поддеревья после деобфускации).
fn mark_expr_vars(
    high: &HighFunc,
    id: ExprId,
    used: &mut HashSet<VarId>,
    walked: &mut HashSet<ExprId>,
) {
    let mut stack = vec![id];
    while let Some(e) = stack.pop() {
        if !walked.insert(e) {
            continue;
        }
        match *high.expr(e) {
            ExprKind::Const { .. } => {}
            ExprKind::Var(v) => {
                used.insert(v);
            }
            ExprKind::Op { ref args, .. } => stack.extend(args.iter().copied()),
            ExprKind::Load { addr, .. } => stack.push(addr),
        }
    }
}

fn stmt_exprs(s: &Stmt) -> Vec<ExprId> {
    match s {
        Stmt::Assign { src, .. } => vec![*src],
        Stmt::Store { addr, val, .. } => vec![*addr, *val],
        Stmt::Call { target, args, .. } => {
            let mut v = args.clone();
            if let CallTarget::Indirect(e) = target {
                v.push(*e);
            }
            v
        }
        Stmt::Branch { cond: Some(c), .. } => vec![*c],
        Stmt::Return { val: Some(v), .. } => vec![*v],
        Stmt::JumpInd { target, .. } => vec![*target],
        Stmt::Branch { cond: None, .. } | Stmt::Return { val: None, .. } => Vec::new(),
    }
}

fn remap_expr_vars(
    high: &mut HighFunc,
    id: ExprId,
    map: &[Option<VarId>],
    seen: &mut HashSet<ExprId>,
) {
    let mut stack = vec![id];
    while let Some(e) = stack.pop() {
        if !seen.insert(e) {
            continue;
        }
        match &mut high.exprs[e.index()] {
            ExprKind::Op { args, .. } => stack.extend(args.iter().copied()),
            ExprKind::Load { addr, .. } => stack.push(*addr),
            ExprKind::Var(v) => {
                if let Some(n) = map.get(v.index()).copied().flatten() {
                    *v = n;
                }
            }
            ExprKind::Const { .. } => {}
        }
    }
}

fn remap_stmt_vars(s: &mut Stmt, map: &[Option<VarId>]) {
    let map_var = |v: &mut VarId| {
        if let Some(n) = map.get(v.index()).copied().flatten() {
            *v = n;
        }
    };
    match s {
        Stmt::Assign { dst, .. } => map_var(dst),
        Stmt::Call { ret: Some(dst), .. } => map_var(dst),
        _ => {}
    }
}

/// Построить VIR-High из SSA: однократные значения без разделяющего
/// эффекта подставляются в дерево; φ, живые выходы и повторные использования
/// остаются переменными. Аргументы прямого вызова — по сигнатуре цели, если
/// её адрес есть в `callees`, иначе только то, что положил бы [`caller_site`].
pub fn build_high(
    ssa: &SsaFunc,
    frame: &Frame,
    abi: &Abi,
    self_sig: &Signature,
    callees: &[(u64, Signature)],
    budget: Budget,
) -> Partial<HighFunc> {
    let mut b = Builder::new(ssa, frame, abi, self_sig, callees, budget);
    b.build();
    // Истина для `while (1)`, что строит структурирование: в конце арены,
    // чтобы первая ненулевая константа функции (её и печатают) не сдвинулась
    // (DEC-16: раньше без неё условием цикла становилось чужое `cond`).
    b.intern(ExprKind::Const { value: 1, size: 1 });
    let (phi_blocks, entry_values) = var_provenance(ssa, &b.var_of);
    let (phi_args, ret_values) = ssa_edges(ssa, &b.var_of, &b.blocks);
    let high = HighFunc {
        exprs: b.exprs,
        vars: b.vars,
        phi: b.phi,
        blocks: b.blocks,
        entry: Some(ssa.entry),
        params: self_sig
            .params
            .iter()
            .filter(|p| param_named(p.confidence))
            .map(|p| (p.index, p.loc))
            .collect(),
        phi_blocks,
        entry_values,
        phi_args,
        ret_values,
    };
    if b.diagnostics.is_empty() {
        Partial::complete(high)
    } else {
        Partial { value: high, done: false, diagnostics: b.diagnostics }
    }
}

/// Блоки φ-переменных и переменные значений регистров на входе.
type Provenance = (Vec<(VarId, BlockId)>, Vec<(VarId, u64)>);

/// Блоки φ-переменных и переменные значений регистров на входе — по SSA,
/// для выхода из SSA ([`HighFunc::phi_blocks`], [`HighFunc::entry_values`]).
fn var_provenance(ssa: &SsaFunc, var_of: &[Option<VarId>]) -> Provenance {
    let mut phi_blocks = Vec::new();
    for b in &ssa.blocks {
        for phi in &b.phis {
            if let Some(v) = var_of.get(phi.output.index()).copied().flatten() {
                phi_blocks.push((v, b.id));
            }
        }
    }
    let mut entry_values = Vec::new();
    for (i, def) in ssa.values.iter().enumerate() {
        if def.origin != Origin::Entry {
            continue;
        }
        let Location::Slot(vn) = def.location else { continue };
        if vn.space != Space::Register {
            continue;
        }
        if let Some(v) = var_of.get(i).copied().flatten() {
            entry_values.push((v, vn.offset));
        }
    }
    (phi_blocks, entry_values)
}

/// Аргументы φ и значения регистров у `Return`.
type SsaEdges = (Vec<(VarId, BlockId, VarId)>, Vec<(BlockId, u64, VarId)>);

/// Аргументы φ по рёбрам и значения регистров GPR/xmm на выходе блоков с
/// `Return` — из SSA, переменными High ([`HighFunc::phi_args`],
/// [`HighFunc::ret_values`]). Переменная годится, если у неё есть
/// определение в High: присваивание (оператор или результат вызова), либо
/// она сама — φ, вход или значение после вызова (их определяет машина). φ,
/// у которой хоть один аргумент не годится, не пишется вовсе: выход из SSA
/// переведёт её по модели слота.
fn ssa_edges(ssa: &SsaFunc, var_of: &[Option<VarId>], blocks: &[HighBlock]) -> SsaEdges {
    let mut assigned: HashSet<VarId> = HashSet::new();
    for b in blocks {
        for s in &b.stmts {
            match s {
                Stmt::Assign { dst, .. } => {
                    assigned.insert(*dst);
                }
                Stmt::Call { ret: Some(r), .. } => {
                    assigned.insert(*r);
                }
                _ => {}
            }
        }
    }
    let var = |v: ValueId| -> Option<VarId> {
        let id = var_of.get(v.index()).copied().flatten()?;
        let by_machine = matches!(
            ssa.values[v.index()].origin,
            Origin::Phi | Origin::Entry | Origin::Call { .. }
        );
        (by_machine || assigned.contains(&id)).then_some(id)
    };
    let mut phi_args = Vec::new();
    for b in &ssa.blocks {
        for phi in &b.phis {
            let Some(p) = var_of.get(phi.output.index()).copied().flatten() else { continue };
            let args: Option<Vec<(BlockId, VarId)>> =
                phi.args.iter().map(|&(pred, a)| Some((pred, var(a)?))).collect();
            if let Some(args) = args {
                phi_args.extend(args.into_iter().map(|(pred, a)| (p, pred, a)));
            }
        }
    }
    let mut ret_values = Vec::new();
    for b in &ssa.blocks {
        if !b.ops.iter().any(|op| op.code == OpCode::Return) {
            continue;
        }
        for &(vn, v) in &b.live_out_candidates {
            if vn.space != Space::Register || !is_gp_or_xmm(vn.offset) {
                continue;
            }
            if let Some(x) = var(v) {
                ret_values.push((b.id, vn.offset, x));
            }
        }
    }
    (phi_args, ret_values)
}

// ── Построение ───────────────────────────────────────────────────────────

struct Builder<'a> {
    ssa: &'a SsaFunc,
    frame: &'a Frame,
    abi: &'a Abi,
    self_sig: &'a Signature,
    callees: &'a [(u64, Signature)],
    meter: Meter,
    exprs: Vec<ExprKind>,
    vars: Vec<Var>,
    phi: Vec<bool>,
    blocks: Vec<HighBlock>,
    var_of: Vec<Option<VarId>>,
    value_expr: Vec<Option<ExprId>>,
    can_fold: Vec<bool>,
    /// Аргумент φ регистрового слота (GPR/xmm): live_out этого слота — использование,
    /// запись не снимается даже если значение — временная SSA.
    phi_reg: Vec<Option<u64>>,
    /// Значение в `live_out_candidates` регистрового GPR/xmm: temp от SP и
    /// свёрнутый xmm всё равно пишут слот, даже если `Location` — Scratch.
    live_out_reg: Vec<Option<u64>>,
    diagnostics: Vec<Diagnostic>,
    /// В [`Self::diagnostics`] уже есть `BudgetExhausted`.
    budget_noted: bool,
    /// Карты вызовов функции — один раз (DEC-6).
    sites: SiteCtx,
    /// Определяющая операция каждого значения — `(блок, операция)`, первая
    /// по порядку (DEC-5: раньше поиск по всем операциям на значение).
    defs: Vec<Option<(u32, u32)>>,
}

#[derive(Clone, Copy)]
enum UseSite {
    None,
    One { block: usize, op: usize, phi: bool },
    Many,
}

impl<'a> Builder<'a> {
    fn new(
        ssa: &'a SsaFunc,
        frame: &'a Frame,
        abi: &'a Abi,
        self_sig: &'a Signature,
        callees: &'a [(u64, Signature)],
        budget: Budget,
    ) -> Self {
        let n = ssa.values.len();
        Builder {
            ssa,
            frame,
            abi,
            self_sig,
            callees,
            meter: Meter::new(budget),
            exprs: Vec::new(),
            vars: Vec::new(),
            phi: Vec::new(),
            blocks: Vec::new(),
            var_of: vec![None; n],
            value_expr: vec![None; n],
            can_fold: vec![false; n],
            phi_reg: phi_reg_slots(ssa),
            live_out_reg: live_out_reg_slots(ssa),
            diagnostics: Vec::new(),
            budget_noted: false,
            sites: SiteCtx::new(ssa),
            defs: first_defs(ssa),
        }
    }

    fn def_op(&self, index: usize) -> Option<&'a SsaOp> {
        let (bi, oi) = (*self.defs.get(index)?)?;
        self.ssa.blocks.get(bi as usize)?.ops.get(oi as usize)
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
        let (name, origin, hint) = self.classify_var(index);
        let id = VarId(self.vars.len() as u32);
        self.vars.push(Var { id, name, hint, origin });
        self.phi.push(self.ssa.values[index].origin == Origin::Phi);
        self.var_of[index] = Some(id);
        id
    }

    fn classify_var(&self, index: usize) -> (String, VarOrigin, TypeHint) {
        let def = self.ssa.values[index];
        let hint = TypeHint::Unknown { size: def.size };
        if def.origin == Origin::Entry
            && let Location::Slot(slot) = def.location
            && let Some(i) = self.sig_param_reg(slot).map(|(i, _)| i)
        {
            // Ширина слота машины, не `Param.size`: xmm — 16 байт, иначе
            // eval читает rdx вместо xmm1 (`lua_pushnumber`).
            return (
                format!("a{i}"),
                VarOrigin::Param { index: i },
                TypeHint::Unknown { size: slot.size },
            );
        }
        if let Some(offset) = self.load_frame_offset(index) {
            if let Some((i, size)) = self.sig_param_stack(offset) {
                return (
                    format!("a{i}"),
                    VarOrigin::Param { index: i },
                    TypeHint::Unknown { size },
                );
            }
            if self.is_named_frame_slot(offset) {
                return (frame_var_name(offset), VarOrigin::Frame { offset }, hint);
            }
        }
        if let Location::Slot(vn) = def.location
            && vn.space == Space::Register
        {
            return (format!("v{index}"), VarOrigin::LiveOut { slot: vn.offset }, hint);
        }
        // φ читает слот с машины; SSA пишет аргумент сквозь в этот слот, даже
        // когда он временная. Без LiveOut eval не запишет регистр — счётчик
        // цикла и SP-temp зависают, φ видит старое значение.
        if let Some(slot) = self.phi_reg[index] {
            return (format!("v{index}"), VarOrigin::LiveOut { slot }, hint);
        }
        if let Some(slot) = self.live_out_reg[index] {
            return (format!("v{index}"), VarOrigin::LiveOut { slot }, hint);
        }
        (format!("v{index}"), VarOrigin::Scratch, hint)
    }

    fn sig_param_reg(&self, slot: Varnode) -> Option<(usize, u16)> {
        self.self_sig.params.iter().find_map(|p| {
            if !param_named(p.confidence) {
                return None;
            }
            match p.loc {
                ParamLoc::Reg(r) if r == slot => Some((p.index, p.size)),
                _ => None,
            }
        })
    }

    fn sig_param_stack(&self, offset: i64) -> Option<(usize, u16)> {
        self.self_sig.params.iter().find_map(|p| {
            if !param_named(p.confidence) {
                return None;
            }
            match p.loc {
                ParamLoc::Stack { offset: o } if o == offset => Some((p.index, p.size)),
                _ => None,
            }
        })
    }

    fn load_frame_offset(&self, index: usize) -> Option<i64> {
        // Первая операция, чей выход — это значение, и она `Load`. Выход
        // SSA-значения определяет одна операция, поэтому первое определение
        // — то же, что искал прежний перебор.
        let op = self.def_op(index)?;
        if op.code != OpCode::Load {
            return None;
        }
        match op.inputs.first() {
            Some(Operand::Value(v)) => match self.frame.rel.get(v.index()) {
                Some(Rel::Known(k)) => Some(*k),
                _ => None,
            },
            _ => None,
        }
    }

    fn is_named_frame_slot(&self, offset: i64) -> bool {
        self.frame.slots.iter().any(|s| {
            s.offset == offset
                && s.kind != SlotKind::ReturnAddress
                && s.reads.saturating_add(s.writes) > 0
        })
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
        // Флаг вместо поиска по диагностикам (DEC-21): `BudgetExhausted`
        // пишет только эта функция.
        if self.budget_noted {
            return false;
        }
        match self.meter.spend_ops(1) {
            Ok(()) => true,
            Err(e) => {
                self.budget_noted = true;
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
        let uses = collect_uses(self.ssa, self.frame, self.abi, self.callees, &self.sites);
        let live_out = live_out_values(self.ssa);
        self.can_fold = decide_fold(self.ssa, self.frame, &uses);

        for (i, def) in self.ssa.values.iter().enumerate() {
            let need = match def.origin {
                Origin::Phi => true,
                Origin::Entry => !matches!(uses[i], UseSite::None),
                Origin::Call { .. } => !matches!(uses[i], UseSite::None) || live_out[i],
                Origin::Op => {
                    !self.can_fold[i]
                        || live_out[i]
                        || self.phi_reg[i].is_some()
                        || self.def_op(i).is_some_and(|op| keep_folded_assign(self.ssa, op, i))
                }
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
        let mut edge = false;
        for oi in 0..ops_len {
            if !self.spend() {
                return;
            }
            let op = self.ssa.blocks[bi].ops[oi].clone();
            match op.code {
                OpCode::Store => self.emit_store(bi, &op),
                OpCode::Call | OpCode::CallInd => self.emit_call(bi, oi, &op),
                OpCode::Branch | OpCode::CBranch | OpCode::BranchInd => {
                    if !edge {
                        self.emit_phi_edge_writes(bi);
                        edge = true;
                    }
                    self.emit_branch(bi, &op);
                }
                OpCode::Return => {
                    if !edge {
                        self.emit_phi_edge_writes(bi);
                        edge = true;
                    }
                    self.emit_return(bi, &op);
                }
                _ => self.emit_value(bi, &op, live_out),
            }
        }
        if !edge {
            self.emit_phi_edge_writes(bi);
        }
    }

    /// Запись слота φ на исходящем ребре, если аргумент сам этот слот не пишет
    /// (другой регистр после протяжки копий). До перехода: eval его исполнит.
    fn emit_phi_edge_writes(&mut self, bi: usize) {
        let pred = self.ssa.blocks[bi].id;
        let succs = self.ssa.blocks[bi].succs.clone();
        let addr =
            self.ssa.blocks[bi].ops.last().map(|o| o.addr).unwrap_or(self.ssa.blocks[bi].start);
        for succ in succs {
            let phis = self.ssa.block(succ).phis.clone();
            for phi in phis {
                let Location::Slot(vn) = self.ssa.values[phi.output.index()].location else {
                    continue;
                };
                if vn.space != Space::Register || !is_gp_or_xmm(vn.offset) {
                    continue;
                }
                let Some((_, arg)) = phi.args.iter().find(|(p, _)| *p == pred) else {
                    continue;
                };
                // Только собственный слот аргумента пишет его; `phi_reg` может
                // быть Param/другой регистр (rcx→φ r8 в strcpy) — тогда запись
                // ребра обязана скопировать значение в слот φ.
                if writes_register_slot(self.ssa, arg.index(), vn.offset) {
                    continue;
                }
                let src = self.intern_operand(&Operand::Value(*arg));
                let dst = {
                    let id = VarId(self.vars.len() as u32);
                    self.vars.push(Var {
                        id,
                        name: format!("live_{}_{}", vn.offset, arg.index()),
                        hint: TypeHint::Unknown { size: self.ssa.values[phi.output.index()].size },
                        origin: VarOrigin::LiveOut { slot: vn.offset },
                    });
                    self.phi.push(false);
                    id
                };
                self.blocks[bi].stmts.push(Stmt::Assign { dst, src, addr });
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

    fn emit_call(&mut self, bi: usize, oi: usize, op: &SsaOp) {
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
        let places = arg_places(self.ssa, self.frame, self.abi, self.callees, op, &self.sites);
        let args: Vec<ExprId> = places.iter().map(|p| self.intern_place(bi, oi, *p)).collect();
        // Регистр аргумента жив на вызове: SSA пишет слот, даже если дерево
        // подставили в Call.args. Без Assign rdx = n-1 в ackermann не пишется.
        for (place, &src) in places.iter().zip(args.iter()) {
            let ArgPlace::Reg(slot) = *place else { continue };
            if slot.space != Space::Register || !is_gp_or_xmm(slot.offset) {
                continue;
            }
            let dst = {
                let id = VarId(self.vars.len() as u32);
                self.vars.push(Var {
                    id,
                    name: format!("arg_{}", slot.offset),
                    hint: TypeHint::Unknown { size: slot.size },
                    origin: VarOrigin::LiveOut { slot: slot.offset },
                });
                self.phi.push(false);
                id
            };
            self.blocks[bi].stmts.push(Stmt::Assign { dst, src, addr: op.addr });
        }
        let ret = self.call_ret(op, &target);
        self.blocks[bi].stmts.push(Stmt::Call { target, args, ret, addr: op.addr });
        if let Some(dst) = ret {
            let src = self.intern(ExprKind::Var(dst));
            self.blocks[bi].stmts.push(Stmt::Assign { dst, src, addr: op.addr });
        }
    }

    fn intern_place(&mut self, bi: usize, oi: usize, place: ArgPlace) -> ExprId {
        match operand_at_place(self.ssa, self.frame, bi, oi, place, &self.sites) {
            Some(op) => self.intern_operand(&op),
            None => self.intern(ExprKind::Const { value: 0, size: self.abi.ptr }),
        }
    }

    fn call_ret(&mut self, op: &SsaOp, target: &CallTarget) -> Option<VarId> {
        let CallTarget::Direct(addr) = *target else {
            return None;
        };
        let ret = self.callees.iter().find(|(a, _)| *a == addr)?.1.ret?;
        let slot = match ret.kind {
            ValueKind::Int => self.abi.ret_int,
            ValueKind::Float => self.abi.ret_float?,
        };
        let v = self.sites.calls.get(&op.addr).into_iter().flatten().copied().find(
            |&id| matches!(self.ssa.values[id.index()].location, Location::Slot(s) if s == slot),
        )?;
        Some(self.intern_var(v.index()))
    }

    fn emit_branch(&mut self, bi: usize, op: &SsaOp) {
        // BranchInd — свой оператор, не `Return` (RV-G, ревью 8): выход из
        // SSA иначе считал блок таблицы `switch` возвратом (копии
        // `ret = rax`). eval_high идёт по цели, если это начало преемника в
        // succs; иначе Left. Branch { taken: self } при пустых succs
        // зацикливался.
        if op.code == OpCode::BranchInd {
            let target = match op.inputs.first() {
                Some(o) => self.intern_operand(o),
                None => self.intern(ExprKind::Const { value: 0, size: self.abi.ptr }),
            };
            self.blocks[bi].stmts.push(Stmt::JumpInd { target, addr: op.addr });
            return;
        }
        let target = match op.inputs.first() {
            Some(Operand::Const { value, .. }) => *value,
            _ => self.ssa.blocks[bi].end,
        };
        let taken_id = self.ssa.blocks.iter().find(|b| b.start == target).map(|b| b.id);
        let fall =
            self.ssa.blocks[bi].succs.iter().copied().find(|&s| self.ssa.block(s).start != target);
        let cond = if op.code == OpCode::CBranch {
            op.inputs.get(1).map(|o| self.intern_operand(o))
        } else {
            None
        };
        match taken_id {
            Some(id) => self.blocks[bi].stmts.push(Stmt::Branch {
                cond,
                taken: id,
                fall,
                leave: None,
                addr: op.addr,
            }),
            // Прямой `jmp` на адрес вне блоков — уход `leave`, как у условного
            // перехода, не `Return` (RV-G): выход из SSA ставил в такой блок
            // значение возврата, печать — `return <адрес>;`, а на адрес конца
            // функции исполнитель уходил `Left`, где SSA даёт `Exit`. Константа
            // адреса — в арене: дерево строит по ней `JumpInd`.
            None if cond.is_none() => {
                if let Some(o) = op.inputs.first() {
                    self.intern_operand(o);
                }
                self.blocks[bi].stmts.push(Stmt::Branch {
                    cond: None,
                    taken: self.ssa.blocks[bi].id,
                    fall: None,
                    leave: Some(target),
                    addr: op.addr,
                });
            }
            None => self.blocks[bi].stmts.push(Stmt::Branch {
                cond,
                taken: self.ssa.blocks[bi].id,
                fall,
                leave: Some(target),
                addr: op.addr,
            }),
        }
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
                self.phi.push(false);
                id
            };
            self.blocks[bi].stmts.push(Stmt::Assign { dst, src: expr, addr: op.addr });
            return;
        };
        if self.can_fold[out.index()] {
            self.value_expr[out.index()] = Some(expr);
            if live_out[out.index()]
                || self.phi_reg[out.index()].is_some()
                || keep_folded_assign(self.ssa, op, out.index())
            {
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
                let size = op.output.map(|o| self.ssa.values[o.index()].size).unwrap_or(0);
                self.intern(ExprKind::Op { code, args, size })
            }
        }
    }
}

fn collect_uses(
    ssa: &SsaFunc,
    frame: &Frame,
    abi: &Abi,
    callees: &[(u64, Signature)],
    sites: &SiteCtx,
) -> Vec<UseSite> {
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
            if matches!(op.code, OpCode::Call | OpCode::CallInd) {
                for place in arg_places(ssa, frame, abi, callees, op, sites) {
                    if let Some(Operand::Value(v)) =
                        operand_at_place(ssa, frame, bi, oi, place, sites)
                    {
                        add(&mut uses, v, bi, oi, false);
                    }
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

/// Слот GPR/xmm, чьё `live_out_candidates` указывает на это значение.
/// Temp от SP и xmm, у которых `Location` не регистр, всё равно LiveOut.
fn live_out_reg_slots(ssa: &SsaFunc) -> Vec<Option<u64>> {
    let mut slots = vec![None; ssa.values.len()];
    for b in &ssa.blocks {
        for (vn, v) in &b.live_out_candidates {
            if vn.space == Space::Register && is_gp_or_xmm(vn.offset) && slots[v.index()].is_none()
            {
                slots[v.index()] = Some(vn.offset);
            }
        }
    }
    slots
}

/// GPR (0..128) и xmm (256..): не флаги/RIP/FS/GS. Запись SF-временных
/// ломает leftover_sf; φ флагов оракул 2′ не сравнивает.
fn is_gp_or_xmm(offset: u64) -> bool {
    !(128..256).contains(&offset)
}

fn is_gp_or_xmm_location(ssa: &SsaFunc, index: usize) -> bool {
    matches!(
        ssa.values[index].location,
        Location::Slot(vn) if vn.space == Space::Register && is_gp_or_xmm(vn.offset)
    )
}

/// Свёрнутый Copy / Piece / ZExt / SubPiece в GPR/xmm — слот всё равно
/// пишется: `live_out_candidates` после DCE неполон, без Assign eval не
/// запишет регистр. Флаги не трогаем (`leftover_sf`).
fn keep_folded_assign(ssa: &SsaFunc, op: &SsaOp, index: usize) -> bool {
    match op.code {
        OpCode::Copy | OpCode::Piece | OpCode::IntZExt | OpCode::SubPiece => {
            is_gp_or_xmm_location(ssa, index)
        }
        _ => false,
    }
}

/// Первое определение каждого значения — `(блок, операция)`.
fn first_defs(ssa: &SsaFunc) -> Vec<Option<(u32, u32)>> {
    let mut defs = vec![None; ssa.values.len()];
    for (bi, b) in ssa.blocks.iter().enumerate() {
        for (oi, op) in b.ops.iter().enumerate() {
            if let Some(slot) = op.output.and_then(|o| defs.get_mut(o.index()))
                && slot.is_none()
            {
                *slot = Some((bi as u32, oi as u32));
            }
        }
    }
    defs
}

fn writes_register_slot(ssa: &SsaFunc, index: usize, slot: u64) -> bool {
    matches!(
        ssa.values[index].location,
        Location::Slot(vn) if vn.space == Space::Register && vn.offset == slot
    )
}

/// Аргументы φ, чей выход — регистровый GPR/xmm: слот, который SSA пишет
/// сквозь при определении аргумента. Первое вхождение, если значение кормит
/// две φ — второе закроет [`Builder::emit_phi_edge_writes`].
fn phi_reg_slots(ssa: &SsaFunc) -> Vec<Option<u64>> {
    let mut slots = vec![None; ssa.values.len()];
    for b in &ssa.blocks {
        for phi in &b.phis {
            let Location::Slot(vn) = ssa.values[phi.output.index()].location else {
                continue;
            };
            if vn.space != Space::Register || !is_gp_or_xmm(vn.offset) {
                continue;
            }
            for (_, arg) in &phi.args {
                if slots[arg.index()].is_none() {
                    slots[arg.index()] = Some(vn.offset);
                }
            }
        }
    }
    slots
}

/// Предел глубины дерева, которое [`decide_fold`] соберёт из однократных
/// значений. Цепочка длиннее (обфускатор, развёрнутый хэш) без него дала бы
/// дерево в десятки тысяч уровней, а каждый обход High — печать, `simplify`,
/// `eval_high`, деобфускатор — рекурсивен по глубине: переполнение стека
/// аварийно снимает процесс, не отвечает `Partial`. Значение, чьё дерево
/// вышло бы глубже, остаётся переменной (`Assign`), как многократное — смысл
/// тот же, дерево короче. На корпусе предел 64 не срабатывает ни разу (C по
/// всем 84 бинарям байт-в-байт тот же, что без него) и держит рекурсивную
/// печать далеко от стека рабочего потока.
pub(crate) const MAX_FOLD_DEPTH: u32 = 64;

fn decide_fold(ssa: &SsaFunc, frame: &Frame, uses: &[UseSite]) -> Vec<bool> {
    let n = ssa.values.len();
    let mut can_fold = vec![false; n];
    let mut folded_mem: Vec<Option<MemAccess>> = vec![None; n];
    // Глубина дерева значения, если его свернуть: 1 + глубина самого
    // глубокого свёрнутого входа. Несвёрнутый вход — лист `Var`.
    let mut depth = vec![1u32; n];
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
            let mut mc =
                if op.code == OpCode::Load { Some(access_of(ssa, frame, op)) } else { None };
            for inp in &op.inputs {
                if let Operand::Value(v) = inp
                    && can_fold[v.index()]
                {
                    mc = join_access(mc, folded_mem[v.index()]);
                }
            }
            if let Some(acc) = mc
                && mem_barrier(ssa, &block.ops, frame, oi, uo, acc)
            {
                continue;
            }
            let d = op
                .inputs
                .iter()
                .filter_map(|inp| match inp {
                    Operand::Value(v) if can_fold[v.index()] => Some(depth[v.index()]),
                    _ => None,
                })
                .max()
                .unwrap_or(0)
                .saturating_add(1);
            if d > MAX_FOLD_DEPTH {
                continue;
            }
            depth[out.index()] = d;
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
        Some(Operand::Const { value, .. }) => AliasClass::Global { addr: *value },
        _ => AliasClass::Unknown,
    }
}

fn param_named(c: Confidence) -> bool {
    matches!(c, Confidence::Confirmed | Confidence::Hypothesis)
}

fn frame_var_name(offset: i64) -> String {
    if offset < 0 { format!("s_m{}", offset.unsigned_abs()) } else { format!("s{offset}") }
}

#[derive(Clone, Copy)]
enum ArgPlace {
    Reg(Varnode),
    Frame { offset: i64 },
    Unknown,
}

fn arg_places(
    ssa: &SsaFunc,
    frame: &Frame,
    abi: &Abi,
    callees: &[(u64, Signature)],
    op: &SsaOp,
    sites: &SiteCtx,
) -> Vec<ArgPlace> {
    let target = match (op.code, op.inputs.first()) {
        (OpCode::Call, Some(Operand::Const { value, .. })) => Some(*value),
        _ => None,
    };
    if let Some(addr) = target
        && let Some((_, sig)) = callees.iter().find(|(a, _)| *a == addr)
    {
        return sig.params.iter().map(|p| place_from_loc(frame, abi, op.addr, p.loc)).collect();
    }
    let Some(site) = caller_site_in(sites, ssa, frame, abi, op.addr) else {
        return Vec::new();
    };
    site.placed.iter().map(|&(i, kind)| place_from_placed(frame, abi, op.addr, i, kind)).collect()
}

fn place_from_loc(frame: &Frame, abi: &Abi, at: u64, loc: ParamLoc) -> ArgPlace {
    match loc {
        ParamLoc::Reg(r) => ArgPlace::Reg(r),
        ParamLoc::Stack { offset } => {
            match frame.calls.iter().find(|c| c.at == at).and_then(|c| c.sp) {
                Some(sp) => sp
                    .checked_sub(i64::from(abi.ptr))
                    .and_then(|x| x.checked_add(offset))
                    .map_or(ArgPlace::Unknown, |offset| ArgPlace::Frame { offset }),
                None => ArgPlace::Unknown,
            }
        }
    }
}

fn place_from_placed(frame: &Frame, abi: &Abi, at: u64, index: usize, kind: ValueKind) -> ArgPlace {
    let int = if abi.bits == 64 { abi.int_args } else { abi.fastcall_args };
    let reg = match kind {
        ValueKind::Int => int.get(index),
        ValueKind::Float => abi.float_args.get(index),
    };
    if let Some(&r) = reg {
        return ArgPlace::Reg(r);
    }
    let Some(c) = frame.calls.iter().find(|c| c.at == at) else {
        return ArgPlace::Unknown;
    };
    let Some(sp) = c.sp else {
        return ArgPlace::Unknown;
    };
    let ptr = i64::from(abi.ptr);
    let base = if abi.bits == 64 { 4 } else { 0 };
    // Смещение SP — вход: без переполнения, иначе место неизвестно (DEC-18).
    let Some(offset) = i64::try_from(index)
        .ok()
        .and_then(|i| i.checked_sub(base))
        .and_then(|i| i.checked_mul(ptr))
        .and_then(|d| sp.checked_add(abi.shadow)?.checked_add(d))
    else {
        return ArgPlace::Unknown;
    };
    ArgPlace::Frame { offset }
}

fn operand_at_place(
    ssa: &SsaFunc,
    frame: &Frame,
    bi: usize,
    oi: usize,
    place: ArgPlace,
    sites: &SiteCtx,
) -> Option<Operand> {
    match place {
        ArgPlace::Reg(slot) => reaching_in(sites, ssa, ssa.blocks[bi].id, oi, slot)
            .first()
            .copied()
            .map(Operand::Value),
        ArgPlace::Frame { offset } => stored_at(ssa, frame, bi, oi, offset),
        ArgPlace::Unknown => None,
    }
}

fn stored_at(ssa: &SsaFunc, frame: &Frame, bi: usize, oi: usize, offset: i64) -> Option<Operand> {
    for op in ssa.blocks[bi].ops[..oi].iter().rev() {
        if matches!(op.code, OpCode::Call | OpCode::CallInd) {
            break;
        }
        if op.code != OpCode::Store {
            continue;
        }
        let here = match op.inputs.first() {
            Some(Operand::Value(v)) => {
                matches!(frame.rel.get(v.index()), Some(Rel::Known(k)) if *k == offset)
            }
            _ => false,
        };
        if here {
            return op.inputs.get(1).copied();
        }
    }
    None
}

/// Доступ к памяти для барьера свёртки (DQ-25): класс псевдонима и
/// полуинтервал байт `[lo, hi)`. Ширина `0` (неизвестна) — `hi == lo`,
/// такой доступ пересекается с любым того же класса.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MemAccess {
    Frame { lo: i64, hi: i64 },
    Global { lo: u64, hi: u64 },
    Unknown,
}

/// Доступ операции `Load`/`Store`: база — класс [`alias_of`], ширина —
/// выход `Load` или значение `Store`.
fn access_of(ssa: &SsaFunc, frame: &Frame, op: &SsaOp) -> MemAccess {
    let size = match op.code {
        OpCode::Load => op.output.map_or(0, |o| ssa.values[o.index()].size),
        OpCode::Store => match op.inputs.get(1) {
            Some(Operand::Value(v)) => ssa.values[v.index()].size,
            Some(Operand::Const { size, .. }) => *size,
            None => 0,
        },
        _ => 0,
    };
    match alias_of(frame, op.inputs.first()) {
        AliasClass::Frame { offset } => {
            MemAccess::Frame { lo: offset, hi: offset.saturating_add(i64::from(size)) }
        }
        AliasClass::Global { addr } => {
            MemAccess::Global { lo: addr, hi: addr.saturating_add(u64::from(size)) }
        }
        AliasClass::Unknown => MemAccess::Unknown,
    }
}

/// Пересекаются ли два доступа. Раньше сравнивались только смещения:
/// 8-байтовая запись в `SP-16` и 4-байтовое чтение `SP-12` считались
/// независимыми, и чтение переезжало через запись.
fn aliases(a: MemAccess, b: MemAccess) -> bool {
    fn overlap<T: Ord + Copy>(alo: T, ahi: T, blo: T, bhi: T) -> bool {
        // Неизвестная ширина (пустой интервал) — пересечение.
        alo == ahi || blo == bhi || (alo < bhi && blo < ahi)
    }
    match (a, b) {
        (MemAccess::Unknown, _) | (_, MemAccess::Unknown) => true,
        (MemAccess::Frame { lo: al, hi: ah }, MemAccess::Frame { lo: bl, hi: bh }) => {
            overlap(al, ah, bl, bh)
        }
        (MemAccess::Global { lo: al, hi: ah }, MemAccess::Global { lo: bl, hi: bh }) => {
            overlap(al, ah, bl, bh)
        }
        // Кадр и глобал не пересекаются (как и до DQ-25).
        _ => false,
    }
}

/// Доступы свёрнутого дерева: один класс — оболочка интервалов, разные —
/// `Unknown`.
fn join_access(a: Option<MemAccess>, b: Option<MemAccess>) -> Option<MemAccess> {
    match (a, b) {
        (None, x) | (x, None) => x,
        (Some(MemAccess::Frame { lo: al, hi: ah }), Some(MemAccess::Frame { lo: bl, hi: bh })) => {
            Some(MemAccess::Frame { lo: al.min(bl), hi: ah.max(bh) })
        }
        (
            Some(MemAccess::Global { lo: al, hi: ah }),
            Some(MemAccess::Global { lo: bl, hi: bh }),
        ) => Some(MemAccess::Global { lo: al.min(bl), hi: ah.max(bh) }),
        _ => Some(MemAccess::Unknown),
    }
}

fn mem_barrier(
    ssa: &SsaFunc,
    ops: &[SsaOp],
    frame: &Frame,
    from: usize,
    to: usize,
    acc: MemAccess,
) -> bool {
    for op in &ops[from + 1..to] {
        match op.code {
            OpCode::Call | OpCode::CallInd => return true,
            OpCode::Store | OpCode::Load if aliases(acc, access_of(ssa, frame, op)) => {
                return true;
            }
            _ => {}
        }
    }
    false
}
