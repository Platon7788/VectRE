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
    BlockId, CallKeeps, Location, OpCode, Operand, Origin, Space, SsaFunc, SsaOp, ValueId, Varnode,
};

use crate::Partial;
use crate::abi::Abi;
use crate::budget::{Budget, Meter};
use crate::diagnostic::{Diagnostic, DiagnosticKind};
use crate::frame::{Frame, Rel, SlotKind};
use crate::signature::{
    Confidence, ParamLoc, Signature, SiteCtx, ValueKind, caller_site_in, reaching_in,
};

mod args;
mod branch;
mod facts;
pub use facts::slot_loads;
use facts::*;
mod provenance;
mod remap;
use remap::*;
mod stack;
mod store;

use args::{ArgPlace, arg_places, merged_versions, operand_at_place};

/// Индекс выражения в [`HighFunc::exprs`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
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
    /// A tail jump `jmp f` (a frame tail to a function with a known
    /// signature), placed before the `Branch { leave }` that performs it: the
    /// arguments are `f`'s parameters as the jump hands them over, and C
    /// prints `return f(args);`. Evaluation skips it — the jump that follows
    /// leaves the function, as the machine does.
    Tail(u64),
    /// The same through a pointer: `jmp [slot]` of an import (its target the
    /// loaded slot value). Printed like [`CallTarget::Indirect`], skipped by
    /// evaluation like [`CallTarget::Tail`].
    TailInd(ExprId),
}

impl CallTarget {
    /// A tail call ([`CallTarget::Tail`], [`CallTarget::TailInd`]): printed,
    /// not executed.
    pub fn is_tail(&self) -> bool {
        matches!(self, CallTarget::Tail(_) | CallTarget::TailInd(_))
    }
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
    /// Переменные, значение которых определяет машина на вызове (SSA
    /// `Origin::Call { at }`): (переменная, адрес вызова), по адресу вызова.
    /// [`crate::eval_high`] перечитывает такую переменную с машины только
    /// после её вызова: результат первого вызова, который протяжка копий
    /// оставила в `rax` вместо `rbx` (`lua_newstate`), второй вызов не
    /// портит. Прочие неприсвоенные переменные волатильных слотов (и все —
    /// у High, собранного руками) eval перечитывает после каждого вызова.
    pub call_values: Vec<(VarId, u64)>,
    /// Что вызовы не портят (CS-3) — таблица SSA, по которой построен High
    /// ([`vect_ir::SsaFunc::call_keeps`]): исполнитель и выход из SSA портят
    /// за вызовом только остальные волатильные слоты.
    pub call_keeps: CallKeeps,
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
    /// CS-0 (C-06): переменные, чьё значение по кадру — адрес стека
    /// ([`crate::frame::Rel`] её значений SSA): `Some(k)` — SP на входе + k,
    /// `None` — адрес стека, смещение которого потеряно (`Lost`, `Indexed`).
    /// Переменной нет в списке — к стеку не относится (`ebp` на `-O2` — просто
    /// регистр). Пусто у High, собранного руками: тогда печать судит по
    /// имени регистра ([`Self::is_stack_var`]).
    pub stack: Vec<(VarId, Option<i64>)>,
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
            call_values: Vec::new(),
            call_keeps: CallKeeps::default(),
            phi_args: Vec::new(),
            ret_values: Vec::new(),
            stack: Vec::new(),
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

    /// Положить переменную в арену и вернуть её идентификатор. Пара `intern`:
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
        self.call_values =
            self.call_values.iter().filter_map(|&(v, at)| Some((remap(v)?, at))).collect();
        self.stack = self.stack.iter().filter_map(|&(v, k)| Some((remap(v)?, k))).collect();
        self.stack.sort_by_key(|&(v, _)| v.0);
    }
}

/// Построить VIR-High из SSA: однократные значения без разделяющего
/// эффекта подставляются в дерево; φ, живые выходы и повторные использования
/// остаются переменными. Аргументы прямого вызова — по сигнатуре цели, если
/// её адрес есть в `callees`, иначе только то, что положил бы `caller_site`.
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
    let (phi_blocks, mut entry_values, call_values) = provenance::var_provenance(ssa, &b.var_of);
    args::param_entries(&b.vars, self_sig, &mut entry_values);
    let (phi_args, ret_values) = provenance::ssa_edges(ssa, &b.var_of, &b.blocks);
    let stack = stack::of_frame(frame, &b.var_of, &b.vars, abi);
    let mut high = HighFunc {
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
        call_values,
        call_keeps: ssa.call_keeps.clone(),
        phi_args,
        ret_values,
        stack,
    };
    // Без сведений кадра печать судит по имени регистра — не смешивать.
    if !high.stack.is_empty() {
        stack::close_over_assigns(&mut high, abi);
    }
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
    /// Нижняя граница утёкших адресов кадра ([`crate::frame_dead::escape_floor`]).
    escape_floor: Option<i64>,
    /// Edge writes of merged call arguments ([`Builder::merged_arg`]):
    /// `(predecessor, merge variable, version leaving it)`, placed once every
    /// block is built.
    merge_writes: Vec<(usize, VarId, ValueId)>,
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
            escape_floor: crate::frame_dead::escape_floor(ssa, frame, abi),
            merge_writes: Vec::new(),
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
            // Only a load of the whole parameter is the parameter: a byte of
            // a stack `int` (`mov cl, [ebp+0Ch]`) named `a1` would be read
            // by eval at the parameter's width.
            match self.sig_param_stack(offset) {
                Some((i, size)) if size == def.size => {
                    return (
                        format!("a{i}"),
                        VarOrigin::Param { index: i },
                        TypeHint::Unknown { size },
                    );
                }
                // A part of a parameter is neither it nor a frame variable.
                Some(_) => {}
                None if self.is_named_frame_slot(offset) => {
                    return (frame_var_name(offset), VarOrigin::Frame { offset }, hint);
                }
                None => {}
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
        let uses = collect_uses(
            self.ssa,
            self.frame,
            self.abi,
            self.callees,
            &self.sites,
            &mut self.meter,
        );
        if self.meter.exhausted().is_some() {
            self.spend();
            return;
        }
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
        self.place_merge_writes();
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
                OpCode::Store => self.emit_store(bi, oi, &op),
                OpCode::Call | OpCode::CallInd => self.emit_call(bi, oi, &op),
                OpCode::Branch | OpCode::CBranch | OpCode::BranchInd => {
                    if !edge {
                        self.emit_phi_edge_writes(bi);
                        edge = true;
                    }
                    self.emit_branch(bi, oi, &op);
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
                // Флаг — тоже: `cmp …; jmp L` и `cmp …; L: sete bl` (общий
                // хвост MSVC, `luaV_equalobj`) сливают ZF φ, чьи входы —
                // свёрнутые сравнения без слота; без записи ребра `sete`
                // читал бы флаг машины, который High не писал.
                if vn.space != Space::Register {
                    continue;
                }
                let Some((_, arg)) = phi.args.iter().find(|(p, _)| *p == pred) else {
                    continue;
                };
                // Только собственный слот аргумента пишет его; `phi_reg` может
                // быть Param/другой регистр (rcx→φ r8 в strcpy) — тогда запись
                // ребра обязана скопировать значение в слот φ. И свой слот —
                // только если до конца предшественника его никто не переписал:
                // результат первого вызова в `rax`, который после двух вызовов
                // возвращает `mov rax, rbx` (`luaL_newstate`), — копия на ребре.
                // Вызов после определения портит волатильный слот машины, даже
                // когда по сигнатуре вызываемого SSA его не трогает
                // (`lua_pushfstring`: `luaC_step` без результата в `rax`).
                if writes_register_slot(self.ssa, arg.index(), vn.offset)
                    && reaching_in(&self.sites, self.ssa, pred, self.ssa.blocks[bi].ops.len(), vn)
                        .as_slice()
                        == [*arg]
                    && !self.call_clobbers_after(bi, *arg, vn)
                {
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

    /// В блоке `bi` после определения `arg` (или во всём блоке, если `arg`
    /// определён не операцией этого блока) есть вызов, а `slot` —
    /// волатильный регистр: машина его портит.
    fn call_clobbers_after(&self, bi: usize, arg: ValueId, slot: Varnode) -> bool {
        let abi = self.abi;
        if slot.offset == abi.sp.offset || abi.nonvolatile.iter().any(|n| n.offset == slot.offset) {
            return false;
        }
        let ops = &self.ssa.blocks[bi].ops;
        let from = ops.iter().position(|o| o.output == Some(arg)).map_or(0, |i| i + 1);
        ops[from..].iter().any(|o| {
            matches!(o.code, OpCode::Call | OpCode::CallInd)
                && !self.ssa.call_keeps.at(o.addr).iter().any(|k| k.offset == slot.offset)
        })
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
        let places = self.call_places(bi, oi, op);
        let marked: Vec<_> = places.iter().map(|p| self.intern_place(bi, oi, *p)).collect();
        let args: Vec<ExprId> = places
            .iter()
            .zip(&marked)
            .map(|(&place, &(arg, _))| self.register_word(place, arg))
            .collect();
        // Регистр аргумента жив на вызове: SSA пишет слот, даже если дерево
        // подставили в Call.args. Без Assign rdx = n-1 в ackermann не пишется.
        for (place, &(src, resolved)) in places.iter().zip(marked.iter()) {
            if !resolved {
                continue;
            }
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

    /// x86: регистровый аргумент — слово. Лифтер держит регистр в
    /// восьмибайтном слоте, но старших байт у `ecx`/`edx` нет; аргумент из
    /// слота целиком печатался 64-битной сборкой `Piece` из неопределённой
    /// старшей половины.
    fn register_word(&mut self, place: ArgPlace, arg: ExprId) -> ExprId {
        let ArgPlace::Reg(slot) = place else { return arg };
        if self.abi.bits != 32
            || slot.space != Space::Register
            || !is_gp_or_xmm(slot.offset)
            || slot.offset >= 128
            || slot.size <= self.abi.ptr
        {
            return arg;
        }
        let zero = self.intern(ExprKind::Const { value: 0, size: 1 });
        self.intern(ExprKind::Op {
            code: OpCode::SubPiece,
            args: [arg, zero].into_iter().collect(),
            size: self.abi.ptr,
        })
    }

    fn call_ret(&mut self, op: &SsaOp, _target: &CallTarget) -> Option<VarId> {
        // `call f` by its address, `call [slot]` of an import by its slot.
        let known = self
            .sites
            .callee_key(self.ssa, op)
            .and_then(|key| self.sites.callee(self.callees, key));
        let slot = match known {
            Some(sig) => match sig.ret?.kind {
                ValueKind::Int => self.abi.ret_int,
                ValueKind::Float => self.abi.ret_float?,
            },
            // No signature (an undecorated import, an unresolved indirect
            // call): the integer return register is volatile, so a value of
            // it the caller reads after the call is the call's result.
            None => self.abi.ret_int,
        };
        let v = self.sites.calls.get(&op.addr).into_iter().flatten().copied().find(
            |&id| matches!(self.ssa.values[id.index()].location, Location::Slot(s) if s == slot),
        )?;
        if known.is_none()
            && !crate::signature::value_read(&self.sites, self.ssa, self.abi.ret_int, v)
        {
            return None;
        }
        Some(self.intern_var(v.index()))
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
