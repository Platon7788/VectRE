//! Исполнение VIR-High — тот же `Machine`, что у SSA.
//!
//! [`eval_high`] обходит блоки и операторы, деревья считает рекурсией по
//! [`ExprKind`]. Арифметика не переписывается: [`ExprKind::Op`] и `Load`
//! собираются в [`vect_ir::Op`] над временными варнодами и отдаются
//! [`Machine::step_op`] — та же семантика, что у [`Machine::run_ssa`].
//! Переменная со слотом (`LiveOut` / регистровый `Param`) пишется сквозь в
//! регистровый файл; `Call` портит волатильные слоты [`Machine::clobber`]
//! по адресу инструкции; `JumpInd` (и `Return`) — переход, если цель равна
//! `start` преемника текущего блока (как SSA `BranchInd`); иначе `Stop::Left`.
//! Не взятый `CBranch` в середине блока (`rep`) продолжает операторы:
//! latch пишет счётчик, иначе φ читает старое rcx и `OutOfFuel`.

use rustc_hash::{FxHashMap, FxHashSet};
use vect_ir::{BlockId, ImageHashMap, Op, OpCode, Varnode};
use vect_vir_interp::{InterpError, Machine, Stop, clobber};

use crate::abi::Abi;
use crate::high::{
    CallTarget, ExprId, ExprKind, HighBlock, HighFunc, Stmt, TypeHint, VarId, VarOrigin,
};
use crate::signature::ParamLoc;

/// Смещение временных, через которые значения выражений проходят в `step_op`.
/// Как у `run_ssa`: заведомо выше временных лифтера.
const SCRATCH: u64 = 1 << 40;

/// Передач управления, после которых — [`InterpError::OutOfFuel`].
/// То же число, что у оракула 2: сигнатура [`eval_high`] топлива не несёт.
pub(crate) const FUEL: usize = 5_000;

/// Исполнить High `high` с адреса `entry` до `exit` на той же машине, что SSA.
///
/// # Errors
///
/// Те же, что у `run_ssa`: `Unmapped`, `DivideByZero`, `Unsupported` на
/// интринсике, `OutOfFuel`. Сверх них — `UndefinedValue`, если выражение
/// читает переменную, которой исполнение ещё не произвело и у которой нет
/// слота в регистровом файле.
pub fn eval_high(
    machine: &mut Machine,
    high: &HighFunc,
    entry: u64,
    exit: u64,
) -> Result<Stop, InterpError> {
    Eval::new(machine, high).run(entry, exit)
}

/// Что исполнение сделало помимо регистров и памяти машины: вызовы по
/// порядку — цель (адрес прямого вызова или значение косвенной цели) и то,
/// что вызываемая функция на входе читает ([`CalleeReads`]), — и сколько
/// работы оно стоило (узлы выражений и передачи управления). Сверка
/// переписи деобфускатором сравнивает вызовы (вызов, который перепись
/// потеряла или с другими входами, — расхождение) и платит бюджетом за
/// работу по факту.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EvalTrace {
    pub calls: Vec<(u64, Vec<u128>)>,
    pub work: u64,
}

/// Что вызываемая функция читает до первой записи: регистры (её SSA —
/// значения `Origin::Entry` с использованиями) и слоты стека выше адреса
/// возврата (смещение от SP на её входе и ширина). Это её настоящие входы —
/// в отличие от выведенной сигнатуры, которая бывает шире (DQ-10).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CalleeReads {
    pub regs: Vec<Varnode>,
    pub stack: Vec<(i64, u16)>,
}

/// [`eval_high`] с журналом [`EvalTrace`]; журнал есть и при ошибке.
///
/// `callee(target)` — входы вызываемой функции: для такого вызова журнал
/// пишет значения этих регистров и слотов на машине в момент вызова (SP
/// машины — SP на входе вызываемой: адрес возврата High кладёт сам).
/// `None` — входы неизвестны (функции нет в образе, её SSA не построен), и
/// журнал пишет значения всех аргументов `Call` — осторожно, с лишними.
pub fn eval_high_traced(
    machine: &mut Machine,
    high: &HighFunc,
    entry: u64,
    exit: u64,
    callee: &dyn Fn(u64) -> Option<CalleeReads>,
) -> (Result<Stop, InterpError>, EvalTrace) {
    let mut ev = Eval::new(machine, high);
    ev.calls = Some(Vec::new());
    ev.callee = Some(callee);
    let stop = ev.run(entry, exit);
    let trace = EvalTrace { calls: ev.calls.take().unwrap_or_default(), work: ev.work };
    (stop, trace)
}

pub(crate) struct Eval<'a> {
    machine: &'a mut Machine,
    high: &'a HighFunc,
    vals: Vec<Option<u128>>,
    /// `true`, если переменная — назначение `Assign` или `Call.ret`: её не
    /// освежают с регистра на входе блока (это φ и Entry без определения).
    assigned: Vec<bool>,
    by_id: FxHashMap<BlockId, usize>,
    by_start: ImageHashMap<u64, BlockId>,
    next_temp: u64,
    spent: usize,
    /// Узлы выражений и передачи управления: цена исполнения.
    work: u64,
    /// Журнал вызовов ([`eval_high_traced`]); `None` — не ведётся.
    calls: Option<Vec<(u64, Vec<u128>)>>,
    /// Входы вызываемых функций для журнала.
    callee: Option<&'a dyn Fn(u64) -> Option<CalleeReads>>,
    /// SP на входе (снят [`Eval::seed_slots`]): от него стоят стековые
    /// параметры ([`ParamLoc::Stack`]).
    entry_sp: Option<u64>,
    /// φ-переменные по блоку их φ ([`HighFunc::phi_blocks`]): на входе в
    /// блок слот с машины снимают только его φ. φ без записи там (High,
    /// собранный руками) — в `phi_anywhere`: её снимают на входе в любой.
    phi_at: FxHashMap<BlockId, Vec<usize>>,
    phi_anywhere: Vec<usize>,
    /// Переменная — результат какого-то вызова SSA ([`HighFunc::call_values`]):
    /// её перечитывают только после её вызова.
    of_call: Vec<bool>,
    /// φ с блоком в [`HighFunc::phi_blocks`]: её значение — слот на входе в
    /// этот блок, вызов после него его не меняет.
    phi_placed: Vec<bool>,
}

impl<'a> Eval<'a> {
    pub(crate) fn new(machine: &'a mut Machine, high: &'a HighFunc) -> Self {
        let mut assigned = vec![false; high.vars.len()];
        for b in &high.blocks {
            for s in &b.stmts {
                match s {
                    Stmt::Assign { dst, .. } => assigned[dst.index()] = true,
                    Stmt::Call { ret: Some(dst), .. } => assigned[dst.index()] = true,
                    _ => {}
                }
            }
        }
        let mut phi_at: FxHashMap<BlockId, Vec<usize>> = FxHashMap::default();
        let mut placed = vec![false; high.vars.len()];
        for &(v, b) in &high.phi_blocks {
            if let Some(p) = placed.get_mut(v.index()) {
                *p = true;
                phi_at.entry(b).or_default().push(v.index());
            }
        }
        let phi_anywhere = (0..high.vars.len())
            .filter(|&i| high.phi.get(i) == Some(&true) && !placed[i])
            .collect();
        let mut of_call = vec![false; high.vars.len()];
        for &(v, _) in &high.call_values {
            if let Some(c) = of_call.get_mut(v.index()) {
                *c = true;
            }
        }
        let synthetic = synthetic_entry(high);
        let by_id: FxHashMap<BlockId, usize> =
            high.blocks.iter().enumerate().map(|(i, b)| (b.id, i)).collect();
        let mut by_start: ImageHashMap<u64, BlockId> = ImageHashMap::default();
        for b in high.blocks.iter().filter(|b| Some(b.id) != synthetic) {
            by_start.entry(b.start).or_insert(b.id);
        }
        Eval {
            machine,
            high,
            vals: vec![None; high.vars.len()],
            assigned,
            by_id,
            by_start,
            next_temp: 0,
            spent: 0,
            work: 0,
            calls: None,
            callee: None,
            entry_sp: None,
            phi_at,
            phi_anywhere,
            of_call,
            phi_placed: placed,
        }
    }

    /// Param и прочие не-φ со слотом — как Entry в run_ssa: снять до
    /// первой записи. φ заполняет `refresh_unassigned` с предшественника.
    pub(crate) fn seed_slots(&mut self) -> Result<(), InterpError> {
        let abi = Abi::for_bits(self.machine.bits());
        self.entry_sp = Some(self.machine.read(&abi.sp)? & addr_mask(abi.bits));
        for i in 0..self.high.vars.len() {
            if self.assigned[i] || self.high.phi.get(i) == Some(&true) {
                continue;
            }
            let id = self.high.vars[i].id;
            if let Some(vn) = self.slot(id).or_else(|| self.stack_param(id)) {
                self.vals[i] = Some(self.machine.read_wide(&vn)?);
            }
        }
        Ok(())
    }

    /// Сколько передач уже потрачено — для [`crate::eval_structure`]:
    /// итерация цикла, не потратившая ничего, платит сама.
    pub(crate) fn spent(&self) -> usize {
        self.spent
    }

    pub(crate) fn burn(&mut self) -> Result<(), InterpError> {
        if self.spent == FUEL {
            return Err(InterpError::OutOfFuel { fuel: FUEL, at: None });
        }
        self.spent += 1;
        self.work += 1;
        Ok(())
    }

    /// Операторы блока High кроме терминатора: `Branch`/`Return` уже в дереве.
    pub(crate) fn exec_leaf(&mut self, id: BlockId) -> Result<(), InterpError> {
        self.refresh_unassigned(id)?;
        let stmts = self.block(id).stmts.clone();
        for stmt in &stmts {
            if matches!(stmt, Stmt::Call { target, .. } if !target.is_tail()) {
                self.burn()?;
            }
            match stmt {
                Stmt::Assign { dst, src, .. } => {
                    let (v, _) = self.eval_expr(*src)?;
                    self.define(*dst, v)?;
                }
                Stmt::Store { addr, val, size, .. } => self.eval_store(*addr, *val, *size)?,
                Stmt::Call { target, args, ret, addr } => {
                    self.eval_call(target, args, *ret, *addr)?;
                }
                Stmt::Branch { .. } | Stmt::Return { .. } | Stmt::JumpInd { .. } => break,
            }
        }
        Ok(())
    }

    /// [`crate::eval_high`] на `blocks` до выхода из множества.
    ///
    /// `resume` — первый блок уже исполнен деревом (его лист, затем условие
    /// `Branch`): продолжить с его операторов управления, не входя в него
    /// заново — ни φ из регистров, ни повтора присваиваний и записей.
    /// Так исполняется `Opaque` ухода `leave` без `Const` адреса
    /// (`leave_region`): это блок, чей лист дерево уже прошло (RV-F3, lua
    /// loadFunction: запись `[a1 + 12]` исполнялась дважды).
    pub(crate) fn run_opaque(
        &mut self,
        blocks: &[BlockId],
        exit: u64,
        mut resume: bool,
    ) -> Result<Option<Stop>, InterpError> {
        let allowed: FxHashSet<BlockId> = blocks.iter().copied().collect();
        let Some(mut cur) = blocks.iter().copied().find(|b| self.by_id.contains_key(b)) else {
            return Ok(None);
        };
        loop {
            let skip_body = std::mem::take(&mut resume);
            if !skip_body {
                self.refresh_unassigned(cur)?;
            }
            let bi = self.by_id[&cur];
            let end = self.high.blocks[bi].end;
            let stmts = self.high.blocks[bi].stmts.clone();
            let mut taken: Option<BlockId> = None;
            for (si, stmt) in stmts.iter().enumerate() {
                if skip_body && !stmt.is_terminator() {
                    continue;
                }
                if is_control(stmt) {
                    self.burn()?;
                }
                match stmt {
                    Stmt::Assign { dst, src, .. } => {
                        let (v, _) = self.eval_expr(*src)?;
                        self.define(*dst, v)?;
                    }
                    Stmt::Store { addr, val, size, .. } => self.eval_store(*addr, *val, *size)?,
                    Stmt::Call { target, args, ret, addr } => {
                        self.eval_call(target, args, *ret, *addr)?;
                    }
                    Stmt::Branch { cond, taken: t, fall, leave, .. } => {
                        let go = match cond {
                            None => true,
                            Some(c) => self.eval_expr(*c)?.0 != 0,
                        };
                        if go {
                            if let Some(addr) = *leave {
                                return Ok(Some(if addr == exit {
                                    Stop::Exit
                                } else {
                                    Stop::Left(addr)
                                }));
                            }
                            taken = Some(*t);
                            break;
                        }
                        // Не взятый CBranch в середине блока (`rep`): latch
                        // `rcx -= 1` после него. Иначе φ читает старое rcx.
                        if si + 1 < stmts.len() {
                            continue;
                        }
                        taken = *fall;
                        break;
                    }
                    Stmt::Return { val, .. } => match self.return_dest(cur, *val)? {
                        Dest::Block(b) => {
                            taken = Some(b);
                            break;
                        }
                        Dest::Stop(s) => return Ok(Some(s)),
                    },
                    Stmt::JumpInd { target, .. } => match self.return_dest(cur, Some(*target))? {
                        Dest::Block(b) => {
                            taken = Some(b);
                            break;
                        }
                        Dest::Stop(s) => return Ok(Some(s)),
                    },
                }
            }
            let dest = match taken {
                Some(id) => id,
                None => match self.fall_off(bi, end, exit)? {
                    Dest::Block(b) => b,
                    Dest::Stop(s) => return Ok(Some(s)),
                },
            };
            if !allowed.contains(&dest) {
                return Ok(None);
            }
            let from = self.high.blocks[bi].start;
            cur = match self.resolve_block(dest, exit) {
                Dest::Block(id) => {
                    if !allowed.contains(&id) {
                        return Ok(None);
                    }
                    id
                }
                Dest::Stop(s) => return Ok(Some(s)),
            };
            self.burn_backward_fall(&stmts, from, cur)?;
        }
    }

    fn run(&mut self, entry: u64, exit: u64) -> Result<Stop, InterpError> {
        self.seed_slots()?;
        let synthetic = synthetic_entry(self.high);
        let cur = match synthetic {
            Some(s) if self.block(s).start == entry && entry != exit => s,
            _ => match self.resolve(entry, exit)? {
                Dest::Block(b) => b,
                Dest::Stop(s) => return Ok(s),
            },
        };
        self.loop_from(cur, exit)
    }

    /// Продолжить High с блока `id` (как после `BranchInd` на `start` преемника).
    pub(crate) fn continue_from(&mut self, id: BlockId, exit: u64) -> Result<Stop, InterpError> {
        match self.resolve_block(id, exit) {
            Dest::Block(b) => self.loop_from(b, exit),
            Dest::Stop(s) => Ok(s),
        }
    }

    fn loop_from(&mut self, mut cur: BlockId, exit: u64) -> Result<Stop, InterpError> {
        loop {
            self.refresh_unassigned(cur)?;
            let bi = self.by_id[&cur];
            let end = self.high.blocks[bi].end;
            let stmts = self.high.blocks[bi].stmts.clone();
            let mut taken: Option<BlockId> = None;
            for (si, stmt) in stmts.iter().enumerate() {
                if is_control(stmt) {
                    self.burn()?;
                }
                match stmt {
                    Stmt::Assign { dst, src, .. } => {
                        let (v, _) = self.eval_expr(*src)?;
                        self.define(*dst, v)?;
                    }
                    Stmt::Store { addr, val, size, .. } => self.eval_store(*addr, *val, *size)?,
                    Stmt::Call { target, args, ret, addr } => {
                        self.eval_call(target, args, *ret, *addr)?;
                    }
                    Stmt::Branch { cond, taken: t, fall, leave, .. } => {
                        let go = match cond {
                            None => true,
                            Some(c) => self.eval_expr(*c)?.0 != 0,
                        };
                        if go {
                            if let Some(addr) = *leave {
                                return Ok(if addr == exit {
                                    Stop::Exit
                                } else {
                                    Stop::Left(addr)
                                });
                            }
                            taken = Some(*t);
                            break;
                        }
                        // Не взятый CBranch в середине блока (`rep`): latch
                        // `rcx -= 1` после него. Иначе φ читает старое rcx.
                        if si + 1 < stmts.len() {
                            continue;
                        }
                        taken = *fall;
                        break;
                    }
                    Stmt::Return { val, .. } => match self.return_dest(cur, *val)? {
                        Dest::Block(b) => {
                            taken = Some(b);
                            break;
                        }
                        Dest::Stop(s) => return Ok(s),
                    },
                    Stmt::JumpInd { target, .. } => match self.return_dest(cur, Some(*target))? {
                        Dest::Block(b) => {
                            taken = Some(b);
                            break;
                        }
                        Dest::Stop(s) => return Ok(s),
                    },
                }
            }
            let dest = match taken {
                Some(id) => Dest::Block(id),
                None => self.fall_off(bi, end, exit)?,
            };
            let from = self.high.blocks[bi].start;
            cur = match dest {
                Dest::Block(b) => match self.resolve_block(b, exit) {
                    Dest::Block(id) => id,
                    Dest::Stop(s) => return Ok(s),
                },
                Dest::Stop(s) => return Ok(s),
            };
            self.burn_backward_fall(&stmts, from, cur)?;
        }
    }

    /// Проход в блок без единого управляющего оператора (передачи не было,
    /// топливо не тратилось) — назад или на месте (`start` не больше, чем у
    /// текущего блока) платит одну передачу. Так не зависает High, чей
    /// «проход» замкнут в кольцо (переписанный деобфускатором или собранный
    /// руками), а обычный проход вперёд, как и раньше, бесплатен (DEC-13).
    fn burn_backward_fall(
        &mut self,
        stmts: &[Stmt],
        from: u64,
        to: BlockId,
    ) -> Result<(), InterpError> {
        if !stmts.iter().any(is_control) && self.block(to).start <= from {
            self.burn()?;
        }
        Ok(())
    }

    /// Цель `Return`/`JumpInd` — переход, если это начало преемника
    /// текущего блока (таблица `switch`); иначе `Left`. `Call` сюда не ходит.
    fn return_dest(&mut self, cur: BlockId, val: Option<ExprId>) -> Result<Dest, InterpError> {
        let target = match val {
            Some(e) => self.eval_expr(e)?.0 as u64,
            None => 0,
        };
        let succs = self.block(cur).succs.clone();
        if let Some(succ) = succs.into_iter().find(|&s| self.block(s).start == target) {
            Ok(Dest::Block(succ))
        } else {
            Ok(Dest::Stop(Stop::Left(target)))
        }
    }

    /// Проваливание за конец блока `bi`: блок без преемников (вызов, который
    /// не возвращается) дальше не идёт — уход на `end`, как у
    /// `Machine::run`/`run_ssa`; иначе — блок, начинающийся на `end`.
    fn fall_off(&self, bi: usize, end: u64, exit: u64) -> Result<Dest, InterpError> {
        if self.high.blocks[bi].succs.is_empty() {
            return Ok(Dest::Stop(if end == exit { Stop::Exit } else { Stop::Left(end) }));
        }
        if let Some(&id) =
            self.high.blocks[bi].succs.iter().rev().find(|&&s| self.block(s).start == end)
        {
            return Ok(self.resolve_block(id, exit));
        }
        self.resolve(end, exit)
    }

    /// Block ids already distinguish continuations at the same machine address.
    fn resolve_block(&self, id: BlockId, exit: u64) -> Dest {
        if self.block(id).start == exit { Dest::Stop(Stop::Exit) } else { Dest::Block(id) }
    }

    fn resolve(&self, addr: u64, exit: u64) -> Result<Dest, InterpError> {
        if addr == exit {
            return Ok(Dest::Stop(Stop::Exit));
        }
        match self.by_start.get(&addr) {
            Some(&b) => Ok(Dest::Block(b)),
            None => Ok(Dest::Stop(Stop::Left(addr))),
        }
    }

    fn block(&self, id: BlockId) -> &HighBlock {
        &self.high.blocks[self.by_id[&id]]
    }

    /// φ: значение слота — то, что предшественник записал сквозь. Param и
    /// Entry уже сняты на входе; определённые `Assign`/`Call` не трогаем.
    /// φ блока `block` — значение слота на входе **в него** (смысл
    /// [`HighFunc::phi_blocks`]): φ другого блока на входе сюда не
    /// перечитывается. Иначе φ `rax` из `lua_pushlstring`, прочитанная после
    /// вызова в следующем блоке, бралась бы из испорченного `rax`.
    fn refresh_unassigned(&mut self, block: BlockId) -> Result<(), InterpError> {
        let own = self.phi_at.get(&block).map(Vec::as_slice).unwrap_or_default();
        let phis: Vec<usize> = own.iter().chain(&self.phi_anywhere).copied().collect();
        for i in phis {
            if self.assigned[i] {
                continue;
            }
            let id = self.high.vars[i].id;
            if let Some(vn) = self.slot(id) {
                self.vals[i] = Some(self.machine.read_wide(&vn)?);
            }
        }
        Ok(())
    }

    /// После вызова по `addr`: значения, которые машина определила на нём.
    /// Результат вызова SSA ([`HighFunc::call_values`]) — только после
    /// своего вызова: результат первого вызова, который протяжка копий
    /// оставила в `rax` (`lua_newstate`), второй не портит; φ своего блока
    /// (`lua_pushlstring`) — никогда. Прочая
    /// неприсвоенная переменная волатильного слота — после каждого вызова:
    /// это регистр машины, испорченный вызовом (`undef_*` и `ret` модели C
    /// из [`crate::out_of_ssa`], High, собранный руками). Вызов, которого
    /// SSA не знает (ни одной записи с его адресом), перечитывает и
    /// результаты вызовов.
    fn refresh_clobbered(&mut self, addr: u64) -> Result<(), InterpError> {
        let cv = &self.high.call_values;
        let lo = cv.partition_point(|&(_, at)| at < addr);
        let hi = cv.partition_point(|&(_, at)| at <= addr);
        let known = lo < hi;
        let own: Vec<VarId> = cv[lo..hi].iter().map(|&(v, _)| v).collect();
        let kept = self.high.call_keeps.at(addr);
        let volatile: Vec<Varnode> = clobber::volatile_slots(self.machine.bits())
            .into_iter()
            .filter(|v| !kept.contains(v))
            .collect();
        for i in 0..self.high.vars.len() {
            if self.assigned[i] || self.phi_placed[i] {
                continue;
            }
            if matches!(self.high.vars[i].origin, VarOrigin::Param { .. }) {
                continue;
            }
            let id = self.high.vars[i].id;
            let Some(vn) = self.slot(id) else { continue };
            let refresh = if known && self.of_call[i] {
                own.contains(&id)
            } else {
                volatile.iter().any(|v| v.offset == vn.offset)
            };
            if refresh {
                self.vals[i] = Some(self.machine.read_wide(&vn)?);
            }
        }
        Ok(())
    }

    pub(crate) fn eval_expr(&mut self, id: ExprId) -> Result<(u128, u16), InterpError> {
        self.work += 1;
        match self.high.expr(id) {
            ExprKind::Const { value, size } => Ok((u128::from(*value), *size)),
            ExprKind::Var(v) => {
                let v = *v;
                let size = var_size(&self.high.vars[v.index()].hint);
                Ok((self.read_var(v)?, size))
            }
            ExprKind::Load { addr, size, .. } => {
                let (addr, size) = (*addr, *size);
                let (a, asz) = self.eval_expr(addr)?;
                let addr_vn = self.write_temp(a, asz)?;
                let out = self.alloc(size);
                self.machine.step_op(&Op::with_output(OpCode::Load, out, &[addr_vn]))?;
                Ok((self.machine.read_wide(&out)?, size))
            }
            ExprKind::Op { code, args, size } => {
                let (code, size, args) = (*code, *size, args.clone());
                let mut inputs = Vec::with_capacity(args.len());
                for a in args {
                    let (v, sz) = self.eval_expr(a)?;
                    inputs.push(self.write_temp(v, sz)?);
                }
                let out = self.alloc(size);
                self.machine.step_op(&Op::with_output(code, out, &inputs))?;
                Ok((self.machine.read_wide(&out)?, size))
            }
        }
    }

    fn eval_store(&mut self, addr: ExprId, val: ExprId, size: u16) -> Result<(), InterpError> {
        let (a, asz) = self.eval_expr(addr)?;
        let (v, _) = self.eval_expr(val)?;
        let addr_vn = self.write_temp(a, asz)?;
        let val_vn = self.write_temp(v, size)?;
        self.machine.step_op(&Op::new(OpCode::Store, &[addr_vn, val_vn]))
    }

    fn eval_call(
        &mut self,
        target: &CallTarget,
        args: &[ExprId],
        ret: Option<VarId>,
        addr: u64,
    ) -> Result<(), InterpError> {
        let dest = match target {
            CallTarget::Indirect(e) => self.eval_expr(*e)?.0 as u64,
            CallTarget::Direct(t) => *t,
            // The jump after it (`Branch { leave }` / `JumpInd`) performs it.
            CallTarget::Tail(_) | CallTarget::TailInd(_) => return Ok(()),
        };
        // Reconstructed arguments annotate the call; the machine CALL reads
        // its target, then clobbers registers. Only an annotation-based trace
        // consumes these expressions. Physical callee inputs are read directly.
        if self.calls.is_some() {
            let reads = self.callee.and_then(|f| f(dest));
            let seen = match reads {
                Some(r) => self.callee_inputs(&r),
                None => {
                    let mut vals = Vec::with_capacity(args.len());
                    for &a in args {
                        vals.push(self.eval_expr(a)?.0);
                    }
                    vals
                }
            };
            if let Some(calls) = &mut self.calls {
                calls.push((dest, seen));
            }
        }
        self.machine.clobber_except(addr, self.high.call_keeps.at(addr))?;
        // SSA в этот момент определяет все `Origin::Call`. High держит
        // прочие живые выходы волатильных слотов (edx после `_allmul`) как
        // неassigned LiveOut — их значение с входа блока иначе переживает
        // clobber. Перечитать с машины, как `run_ssa` пишет синтетику.
        self.refresh_clobbered(addr)?;
        if let Some(dst) = ret {
            let abi = Abi::for_bits(self.machine.bits());
            let slot = self.slot(dst);
            let size = self.high.vars.get(dst.index()).map_or(0, |v| var_size(&v.hint));
            // x86 EDX:EAX: the eight-byte result is both registers as the
            // machine left them ([`crate::high`] `emit_wide_call`).
            if let (None, Some(hi), 32) = (slot, abi.ret_hi, abi.bits)
                && size == 2 * abi.ptr
            {
                let word = |v: u64| u128::from(v & 0xFFFF_FFFF);
                let lo = word(self.machine.read(&abi.ret_int)?);
                let hi = word(self.machine.read(&hi)?);
                self.define(dst, hi << 32 | lo)?;
                return Ok(());
            }
            let vn = slot.unwrap_or(abi.ret_int);
            self.define(dst, clobber::synthetic(addr, &vn))?;
        }
        Ok(())
    }

    /// Значения входов вызываемой на машине сейчас. Нечитаемый слот —
    /// `u128::MAX` с обеих сторон одинаково (сравнение не падает).
    fn callee_inputs(&self, r: &CalleeReads) -> Vec<u128> {
        let mut out = Vec::with_capacity(r.regs.len() + r.stack.len());
        for vn in &r.regs {
            out.push(self.machine.read_wide(vn).unwrap_or(u128::MAX));
        }
        let abi = Abi::for_bits(self.machine.bits());
        let sp = self.machine.read(&abi.sp).ok().map(|v| v & addr_mask(abi.bits));
        for &(off, size) in &r.stack {
            let v = sp
                .map(|sp| sp.wrapping_add(off as u64) & addr_mask(abi.bits))
                .and_then(|a| self.machine.read_wide(&Varnode::ram(a, size)).ok());
            out.push(v.unwrap_or(u128::MAX));
        }
        out
    }

    fn read_var(&mut self, id: VarId) -> Result<u128, InterpError> {
        if let Some(v) = self.vals.get(id.index()).copied().flatten() {
            return Ok(v);
        }
        if let Some(vn) = self.slot(id).or_else(|| self.stack_param(id)) {
            let v = self.machine.read_wide(&vn)?;
            if let Some(slot) = self.vals.get_mut(id.index()) {
                *slot = Some(v);
            }
            return Ok(v);
        }
        Err(InterpError::UndefinedValue(id.index() as u32))
    }

    fn define(&mut self, id: VarId, val: u128) -> Result<(), InterpError> {
        if let Some(slot) = self.vals.get_mut(id.index()) {
            *slot = Some(val);
        }
        if let Some(vn) = self.slot(id) {
            self.machine.write_wide(&vn, val)?;
        }
        Ok(())
    }

    fn slot(&self, id: VarId) -> Option<Varnode> {
        let var = self.high.vars.get(id.index())?;
        match var.origin {
            VarOrigin::LiveOut { slot } => Some(Varnode::reg(slot, var_size(&var.hint))),
            VarOrigin::Param { index } => match self.param_loc(index, var_size(&var.hint))? {
                ParamLoc::Reg(vn) => Some(vn),
                ParamLoc::Stack { .. } => None,
            },
            VarOrigin::Frame { .. } | VarOrigin::Scratch => None,
        }
    }

    /// Где лежит параметр `index` на входе: по сигнатуре, по которой
    /// построен High ([`HighFunc::params`]). У High без неё (собран руками,
    /// параметр заведён деобфускатором) — соглашение по умолчанию: Win64 —
    /// регистр позиции (xmm, если слот 16-байтный: иначе a1 читается из
    /// rdx, а SSA — из xmm1); x86 — cdecl, `[esp + 4 * (index + 1)]`.
    /// Раньше x86 читал `a{i}` из `ecx`/`edx` (модель fastcall) при любой
    /// сигнатуре, а `define` писал стековый параметр сквозь в `ecx`.
    fn param_loc(&self, index: usize, size: u16) -> Option<ParamLoc> {
        if let Some(&(_, loc)) = self.high.params.iter().find(|(i, _)| *i == index) {
            return Some(loc);
        }
        let abi = Abi::for_bits(self.machine.bits());
        if abi.bits != 64 {
            let slot = i64::from(abi.ptr) * (i64::try_from(index).ok()? + 1);
            return Some(ParamLoc::Stack { offset: slot });
        }
        let regs = if size >= 16 { abi.float_args } else { abi.int_args };
        regs.get(index).copied().map(ParamLoc::Reg)
    }

    /// Ячейка стекового параметра: `[SP на входе + offset]` шириной
    /// переменной. `None` — не параметр, не стековый или SP ещё не снят.
    fn stack_param(&self, id: VarId) -> Option<Varnode> {
        let var = self.high.vars.get(id.index())?;
        let VarOrigin::Param { index } = var.origin else { return None };
        let size = var_size(&var.hint);
        let ParamLoc::Stack { offset } = self.param_loc(index, size)? else { return None };
        let bits = self.machine.bits();
        let addr = self.entry_sp?.wrapping_add_signed(offset) & addr_mask(bits);
        Some(Varnode::ram(addr, size))
    }

    fn alloc(&mut self, size: u16) -> Varnode {
        let vn = Varnode::temp(SCRATCH + self.next_temp * 16, size);
        self.next_temp += 1;
        vn
    }

    fn write_temp(&mut self, val: u128, size: u16) -> Result<Varnode, InterpError> {
        let vn = self.alloc(size);
        self.machine.write_wide(&vn, val)?;
        Ok(vn)
    }
}

enum Dest {
    Block(BlockId),
    Stop(Stop),
}

fn is_control(stmt: &Stmt) -> bool {
    matches!(stmt, Stmt::Call { target, .. } if !target.is_tail()) || stmt.is_terminator()
}

/// Маска адреса разрядности: на x86 `esp + 4` считается в 32 битах.
fn addr_mask(bits: u32) -> u64 {
    if bits == 64 { u64::MAX } else { 0xFFFF_FFFF }
}

fn var_size(hint: &TypeHint) -> u16 {
    match *hint {
        TypeHint::Unsigned { size }
        | TypeHint::Signed { size }
        | TypeHint::Pointer { size }
        | TypeHint::Unknown { size } => size,
    }
}

/// Синтетический вход SSA: тот же адрес, что у настоящего, пустой, в `entry`.
fn synthetic_entry(high: &HighFunc) -> Option<BlockId> {
    let id = high.entry?;
    let entry = high.block(id)?;
    if !entry.stmts.is_empty() || !entry.preds.is_empty() || entry.start != entry.end {
        return None;
    }
    let start = entry.start;
    high.blocks.iter().any(|b| b.id != id && b.start == start).then_some(id)
}
