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
use crate::frame::{Frame, IndexedObject, Rel, SlotKind};
use crate::signature::{
    CalleeKey, Confidence, ParamLoc, Signature, SiteCtx, ValueKind, caller_site_with_register_gaps,
    reaching_in,
};

mod args;
mod branch;
mod builder;
mod call;
pub(crate) mod division;
mod facts;
mod import_slots;
pub use import_slots::slot_loads;
mod param_slots;
mod passing;
use facts::*;
use param_slots::ParamSlots;
pub use passing::Passing;
mod provenance;
mod remap;
use remap::*;
mod stack;
mod store;

use args::{ArgPlace, ReachingArg, arg_places, reaching_at, reaching_words};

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

/// What the machine hands over at the call at `addr` and C must declare: the
/// callee's result, which arguments are `double`s, and where they go.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CallType {
    pub addr: u64,
    pub ret: CallResult,
    /// Bit `i`: argument `i` is passed as a `double` (a vector register, or
    /// an import's declared parameter). Its High value is the bits.
    pub doubles: u64,
    pub passing: Passing,
}

/// The result of a callee by its signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CallResult {
    /// The callee has no signature.
    Unknown,
    Void,
    /// Kind and bytes.
    Value(ValueKind, u16),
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
    /// Bytes a call writes through a pointer argument before it returns
    /// (the callee's [`crate::OutParam`]): `(call address, argument index,
    /// bytes)`. The printer marks such an argument `/* written by callee */`.
    pub callee_writes: Vec<(u64, usize, u16)>,
    /// What each call hands over, as far as C has to know it ([`CallType`]),
    /// by call address. A High built by hand has none: integers.
    pub call_types: Vec<CallType>,
    /// Instruction addresses of stores the printer is silent about, ascending:
    /// those that only hand a tail call its stack argument
    /// (`crate::frame_dead::tail_arg_stores`) and those that only let x87 load
    /// a value (`crate::frame_dead::unread_spills`). The value prints where it
    /// is used. High keeps the stores: the machine's memory is the same.
    pub silent_stores: Vec<u64>,
    /// Offsets in [`Self::stack`] all count from SP at entry, so a local
    /// object ends at or below the return address (offset 0): false only for
    /// a realigned frame (`and esp, -64`), whose locals count from the
    /// aligned SP ([`Self::aligned_end`]). [`HighFunc::empty`] (High built by
    /// hand, no frame facts) also starts false. The printer bounds an escaped
    /// local's C object by it.
    pub frame_top_known: bool,
    /// The `ret N` bytes of a balanced frame ([`crate::frame::Frame::balanced`]:
    /// every return pops the same, every tail jump leaves SP at entry);
    /// `None` otherwise and for a High built by hand. A foreign body merged
    /// into the CFG may bring its own `ret N`: a disagreement unbalances.
    pub balanced_purge: Option<u32>,
    /// A realigned frame: offsets at or below this (`base - align` of
    /// [`crate::frame::Realign`]) count from the aligned SP — this one is the
    /// aligned SP itself, one past the aligned region's top array — those
    /// above it from SP at entry. The printer bounds an escaped address's C
    /// object within one of the two regions.
    pub aligned_end: Option<i64>,
    /// The frame's object ([`crate::frame::Frame::indexed`]) of each indexed
    /// frame `Load`, by the load expression itself (a leaf the simplifier
    /// keeps by id), ascending: the printer's C array of the access holds
    /// the same bytes. A load without an entry — a High built by hand, an
    /// expression a later pass made — has no object, and the printer
    /// refuses it.
    pub indexed_loads: Vec<(ExprId, IndexedObject)>,
    /// The same for each indexed frame `Store`, by its instruction
    /// ([`Stmt::Store`] `addr_insn`), ascending.
    pub indexed_stores: Vec<(u64, IndexedObject)>,
    /// The machine instruction of each `Load` the builder made from an SSA
    /// load, by the load expression (a leaf the simplifier keeps by id, as
    /// [`Self::indexed_loads`]), ascending. A load without an entry — a High
    /// built by hand, an expression a later pass made — has no instruction:
    /// a check that needs one fails for it (EH-FLOW E4b).
    pub load_insns: Vec<(ExprId, u64)>,
    /// Single-width divisions the printer's narrowing built from x86
    /// double-width ones whose operands it proved extensions (`c_print`'s
    /// `narrow_divisions`), ascending: the C operation of the single width,
    /// whose quotient always fits — by a constant other than 0 (and -1) it
    /// cannot trap ([`Self::may_trap_expr`]). Empty until printing.
    pub narrow_divisions: Vec<ExprId>,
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
            callee_writes: Vec::new(),
            call_types: Vec::new(),
            silent_stores: Vec::new(),
            frame_top_known: false,
            balanced_purge: None,
            aligned_end: None,
            indexed_loads: Vec::new(),
            indexed_stores: Vec::new(),
            load_insns: Vec::new(),
            narrow_divisions: Vec::new(),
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

    /// Операция `code(args)` может отказать как деление
    /// ([`OpCode::division_may_trap`]): делитель (второй аргумент) — не
    /// константа, при которой отказа нет, или делимое (первый) не
    /// доказанное расширение своей младшей половины
    /// (`division::dividend_extended`: мусор в `EDX` переполняет частное).
    /// Одно правило для всех проходов, которые выбрасывают или переносят
    /// выражения как чистые.
    pub fn may_trap(&self, code: OpCode, args: &[ExprId]) -> bool {
        let Some(signed) = code.division_signedness() else { return false };
        let divisor = args.get(1).and_then(|&d| match self.expr(d) {
            ExprKind::Const { value, size } => Some((*value, *size)),
            _ => None,
        });
        let extended = divisor.is_some()
            && args.first().is_some_and(|&x| division::dividend_extended(self, x, signed));
        code.division_may_trap(divisor, extended)
    }

    /// Деление `e` — суженное печатью ([`Self::narrow_divisions`]):
    /// вставка с сохранением порядка.
    pub fn mark_narrow_division(&mut self, e: ExprId) {
        if let Err(at) = self.narrow_divisions.binary_search_by_key(&e.0, |d| d.0) {
            self.narrow_divisions.insert(at, e);
        }
    }

    /// Узел `dst` становится копией узла `src` — с тем, что о нём известно
    /// вне `exprs`: копия суженного деления ([`Self::narrow_divisions`])
    /// тоже суженная, инструкция загрузки ([`Self::load_insns`]) — та же,
    /// что у `src` (или никакой). Единственный способ скопировать узел на
    /// месте.
    pub fn copy_expr(&mut self, dst: ExprId, src: ExprId) {
        self.exprs[dst.index()] = self.exprs[src.index()].clone();
        let insn = self.load_insns.binary_search_by_key(&src.0, |(l, _)| l.0).ok();
        let insn = insn.map(|at| self.load_insns[at].1);
        match (self.load_insns.binary_search_by_key(&dst.0, |(l, _)| l.0), insn) {
            (Ok(at), Some(pc)) => self.load_insns[at].1 = pc,
            (Ok(at), None) => {
                self.load_insns.remove(at);
            }
            (Err(at), Some(pc)) => self.load_insns.insert(at, (dst, pc)),
            (Err(_), None) => {}
        }
        let narrow = self.narrow_divisions.binary_search_by_key(&src.0, |d| d.0).is_ok();
        if narrow {
            self.mark_narrow_division(dst);
        } else if let Ok(at) = self.narrow_divisions.binary_search_by_key(&dst.0, |d| d.0) {
            // `dst` was a narrowed division; it now holds another node.
            self.narrow_divisions.remove(at);
        }
    }

    /// Выражение `e` — операция, которая может отказать как деление
    /// ([`Self::may_trap`]); деление, суженное печатью
    /// ([`Self::narrow_divisions`]), — однословная операция C, и его
    /// делимое расширения не требует.
    pub fn may_trap_expr(&self, e: ExprId) -> bool {
        let ExprKind::Op { code, args, .. } = self.expr(e) else { return false };
        if self.narrow_divisions.binary_search_by_key(&e.0, |d| d.0).is_ok() {
            let divisor = args.get(1).and_then(|&d| match self.expr(d) {
                ExprKind::Const { value, size } => Some((*value, *size)),
                _ => None,
            });
            return code.division_may_trap(divisor, true);
        }
        self.may_trap(*code, args)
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
    build_high_with_callees(
        ssa,
        frame,
        abi,
        self_sig,
        CalleeDeclarations { direct: callees, imports: &[] },
        budget,
    )
}

/// Signatures keyed by route, not a shared address table.
#[derive(Clone, Copy, Default)]
pub struct CalleeDeclarations<'a> {
    /// Direct code targets, keyed by function address.
    pub direct: &'a [(u64, Signature)],
    /// Cells independently identified by the image as named imports (IAT
    /// entries or accepted dump evidence). A name without a declaration
    /// has a row with `None`.
    pub imports: &'a [(u64, Option<Signature>)],
}

impl<'a> CalleeDeclarations<'a> {
    fn declaration(self, sites: &SiteCtx, key: CalleeKey) -> Option<Option<&'a Signature>> {
        sites.declaration(key, self.direct, self.imports)
    }

    fn for_op(self, sites: &SiteCtx, ssa: &SsaFunc, op: &SsaOp) -> Option<&'a Signature> {
        self.declaration(sites, sites.callee_key(ssa, op)?).flatten()
    }
}

/// Build High with direct signatures and verified import declarations.
/// An indirect transfer remains indirect, including when its import is known.
pub fn build_high_with_callees(
    ssa: &SsaFunc,
    frame: &Frame,
    abi: &Abi,
    self_sig: &Signature,
    callees: CalleeDeclarations<'_>,
    budget: Budget,
) -> Partial<HighFunc> {
    build_high_with_prototypes(ssa, frame, abi, self_sig, callees, &[], budget)
}

/// Build High with verified x86 cdecl variadic declarations, keyed by direct
/// target address. A row is the number of fixed, one-word parameters from the
/// declaration. The inferred callee signature still describes body reads.
pub fn build_high_with_prototypes(
    ssa: &SsaFunc,
    frame: &Frame,
    abi: &Abi,
    self_sig: &Signature,
    callees: CalleeDeclarations<'_>,
    x86_variadic: &[(u64, usize)],
    budget: Budget,
) -> Partial<HighFunc> {
    let mut b = Builder::new(ssa, frame, abi, self_sig, callees, x86_variadic, budget);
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
        callee_writes: b.callee_writes,
        call_types: {
            let mut v = b.call_types;
            v.sort_by_key(|t| t.addr);
            v.dedup_by_key(|t| t.addr);
            v
        },
        silent_stores: {
            let mut v = b.silent_stores;
            v.sort_unstable();
            v.dedup();
            v
        },
        frame_top_known: frame.realign.is_none(),
        balanced_purge: frame.purge.filter(|_| frame.balanced),
        aligned_end: frame.realign.as_ref().map(|r| r.base - r.align),
        indexed_loads: b.indexed_loads,
        indexed_stores: {
            let mut v = b.indexed_stores;
            v.sort_unstable_by_key(|&(at, o)| (at, o.base));
            v.dedup();
            v
        },
        load_insns: b.load_insns,
        narrow_divisions: Vec::new(),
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
    callees: CalleeDeclarations<'a>,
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
    /// Edge writes of merged call arguments (queued by `Builder::intern_reaching`):
    /// `(predecessor, merge variable, value leaving it)`, placed once every
    /// block is built.
    merge_writes: Vec<(usize, VarId, Operand)>,
    /// [`HighFunc::callee_writes`].
    callee_writes: Vec<(u64, usize, u16)>,
    /// [`HighFunc::call_types`].
    call_types: Vec<CallType>,
    /// [`HighFunc::silent_stores`].
    silent_stores: Vec<u64>,
    /// [`HighFunc::indexed_loads`], [`HighFunc::indexed_stores`].
    indexed_loads: Vec<(ExprId, IndexedObject)>,
    indexed_stores: Vec<(u64, IndexedObject)>,
    /// [`HighFunc::load_insns`].
    load_insns: Vec<(ExprId, u64)>,
    /// Stack parameter slots and the writes reaching them: which loads are
    /// the parameter ([`ParamSlots`]).
    param_slots: ParamSlots,
}

#[derive(Clone, Copy)]
enum UseSite {
    None,
    One { block: usize, op: usize, phi: bool },
    Many,
}
