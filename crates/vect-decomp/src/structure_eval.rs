//! Исполнение дерева регионов — та же `Machine`, что у High.
//!
//! [`eval_structure`] обходит [`Region`], листья считает теми же операторами
//! High, что [`crate::eval_high`], без терминатора (`Branch`/`Return` уже в
//! дереве). Арифметика не переписывается: [`ExprKind::Op`] и `Load` идут в
//! [`crate::high_eval::Eval`] и [`Machine::step_op`]. φ не пишется на
//! невзятом преемнике: исполняется выбранная ветка, write-through — как High.
//! `Region::JumpInd` (и `Region::Return`): цель = `start` преемника текущего
//! High-блока — переход, как [`crate::eval_high`]; иначе `Stop::Left`.
//! `Switch.dispatch` — Assigns таблицы до руки (не терминатор); в C —
//! только нужные рукам.

use vect_ir::BlockId;
use vect_vir_interp::{InterpError, Machine, Stop};

use crate::high::{ExprId, ExprKind, HighBlock, HighFunc, Stmt, TypeHint};
use crate::high_eval::Eval;
use crate::structure::{Label, Region, RegionId, Structured, SwitchArm};

/// Исполнить дерево `st` с адреса `entry` до `exit` на той же машине, что High.
///
/// Топливо — 5000 передач, как у [`crate::eval_high`]. `leave` — `Stop::Left`
/// (или `Exit`, если адрес совпал с `exit`), как High.
///
/// # Errors
///
/// Те же, что у [`crate::eval_high`].
pub fn eval_structure(
    machine: &mut Machine,
    st: &Structured,
    high: &HighFunc,
    entry: u64,
    exit: u64,
) -> Result<Stop, InterpError> {
    let mut ev = Eval::new(machine, high);
    ev.seed_slots()?;
    let Some(root) = st.root else {
        return Ok(if entry == exit { Stop::Exit } else { Stop::Left(entry) });
    };
    let mut w = Walker { ev: &mut ev, st, high, exit, cur: None, loops: 0, entered: None };
    match w.region(root)? {
        Flow::Stop(s) => Ok(s),
        Flow::Goto(id) => match w.resume_goto(id)? {
            Flow::Stop(s) => Ok(s),
            _ => Ok(Stop::Exit),
        },
        _ => Ok(Stop::Exit),
    }
}

enum Flow {
    Fall,
    Break,
    Continue,
    /// Цель [`Region::Goto`]: метка может указывать внутрь `Seq`.
    Goto(RegionId),
    Stop(Stop),
}

struct Walker<'e, 'a> {
    ev: &'e mut Eval<'a>,
    st: &'e Structured,
    high: &'e HighFunc,
    exit: u64,
    /// Последний High-блок: `Leaf` или `Opaque`. `Return` смотрит его `succs`.
    cur: Option<BlockId>,
    /// Вложенность While/DoWhile/For: Break из Switch внутри цикла — latch.
    loops: usize,
    /// Блок High, чей лист (или непрозрачный регион) дерево исполнило
    /// последним: `Opaque` ухода из него же не входит в него заново.
    entered: Option<BlockId>,
}

impl Walker<'_, '_> {
    fn region(&mut self, id: RegionId) -> Result<Flow, InterpError> {
        match self.st.region(id).clone() {
            Region::Seq(ids) => self.seq(&ids),
            Region::If { cond, then, els } => self.eval_if(cond, then, els),
            Region::While { cond, body } => self.eval_while(cond, body),
            Region::DoWhile { cond, body } => self.eval_do_while(cond, body),
            Region::For { init, cond, step, body } => self.eval_for(init, cond, step, body),
            Region::Switch { val, cases, default, dispatch } => {
                self.eval_switch(val, cases, default, dispatch)
            }
            Region::Break => {
                self.ev.burn()?;
                Ok(Flow::Break)
            }
            // Continue is the latch of the enclosing loop; the loop itself
            // already burned the back-edge. Burning here triples fuel on
            // While(true)+If+Continue vs High's cbranch+jmp.
            Region::Continue => Ok(Flow::Continue),
            Region::Return { val } => self.eval_return(val),
            Region::JumpInd { target } => self.eval_return(Some(target)),
            Region::Goto(label) => self.eval_goto(label),
            Region::Leaf(block) => self.eval_leaf(block),
            Region::Opaque { blocks, reason: _ } => self.eval_opaque(&blocks),
        }
    }

    /// Goto внутрь Seq продолжает с этого элемента (спек §5). Метка может
    /// указывать на вложенный регион: тогда путь от корня доигрывает соседей
    /// каждого объемлющего Seq.
    fn seq(&mut self, ids: &[RegionId]) -> Result<Flow, InterpError> {
        self.seq_loop(ids, 0, None)
    }

    fn seq_from(&mut self, ids: &[RegionId], target: RegionId) -> Result<Flow, InterpError> {
        let Some(j) = ids.iter().position(|&r| self.contains(r, target)) else {
            return Ok(Flow::Goto(target));
        };
        self.seq_loop(ids, j, Some(target))
    }

    /// Исполнить `ids` с `i`. Последний ребёнок-`Seq` (цепочка блоков —
    /// `Seq[leaf, Seq[leaf, …]]`) идёт кадром на явном стеке, а не
    /// рекурсией: глубина рекурсии не равна длине цепочки (DEC-3). Поток,
    /// которым кончился вложенный кадр, разбирается объемлющим так же, как
    /// ответ `region` его последнего ребёнка.
    fn seq_loop(
        &mut self,
        ids: &[RegionId],
        i: usize,
        enter: Option<RegionId>,
    ) -> Result<Flow, InterpError> {
        struct Frame {
            ids: Vec<RegionId>,
            i: usize,
            enter: Option<RegionId>,
        }
        let st = self.st;
        let mut stack = vec![Frame { ids: ids.to_vec(), i, enter }];
        let mut ret: Option<Flow> = None;
        loop {
            let Some(top) = stack.last_mut() else {
                return Ok(ret.unwrap_or(Flow::Fall));
            };
            let flow = match ret.take() {
                Some(f) => f,
                None => {
                    if top.i >= top.ids.len() {
                        stack.pop();
                        ret = Some(Flow::Fall);
                        continue;
                    }
                    let cur = top.ids[top.i];
                    let last = top.i + 1 == top.ids.len();
                    match top.enter.take() {
                        Some(target) if cur != target => match st.region(cur) {
                            Region::Seq(child) if last => {
                                match child.iter().position(|&r| self.contains(r, target)) {
                                    Some(j) => {
                                        let ids = child.clone();
                                        stack.push(Frame { ids, i: j, enter: Some(target) });
                                        continue;
                                    }
                                    None => Flow::Goto(target),
                                }
                            }
                            _ => self.region_from(cur, target)?,
                        },
                        _ => match st.region(cur) {
                            Region::Seq(child) if last => {
                                let ids = child.clone();
                                stack.push(Frame { ids, i: 0, enter: None });
                                continue;
                            }
                            _ => self.region(cur)?,
                        },
                    }
                }
            };
            let Some(top) = stack.last_mut() else {
                return Ok(flow);
            };
            match flow {
                Flow::Fall => top.i += 1,
                Flow::Goto(target) => match self.seq_index(&top.ids, target) {
                    Some((j, nested)) => {
                        let top = stack.last_mut().expect("frame");
                        top.i = j;
                        top.enter = nested.then_some(target);
                    }
                    None => {
                        stack.pop();
                        ret = Some(Flow::Goto(target));
                    }
                },
                other => {
                    stack.pop();
                    ret = Some(other);
                }
            }
        }
    }

    fn seq_index(&self, ids: &[RegionId], target: RegionId) -> Option<(usize, bool)> {
        if let Some(j) = ids.iter().position(|&r| r == target) {
            return Some((j, false));
        }
        ids.iter().position(|&r| self.contains(r, target)).map(|j| (j, true))
    }

    /// Лежит ли `target` в поддереве `id`. Стеком, не рекурсией: глубина
    /// дерева — длина цепочки блоков.
    fn contains(&self, id: RegionId, target: RegionId) -> bool {
        let mut stack = vec![id];
        while let Some(r) = stack.pop() {
            if r == target {
                return true;
            }
            match self.st.region(r) {
                Region::Seq(ids) => stack.extend(ids.iter().copied()),
                Region::If { then, els, .. } => {
                    stack.push(*then);
                    stack.extend(*els);
                }
                Region::While { body, .. }
                | Region::DoWhile { body, .. }
                | Region::For { body, .. } => stack.push(*body),
                Region::Switch { cases, default, .. } => {
                    stack.extend(cases.iter().map(|(_, b)| *b));
                    stack.extend(*default);
                }
                _ => {}
            }
        }
        false
    }

    /// Продолжить с метки: каждый объемлющий Seq — после ребёнка, в котором она.
    fn region_from(&mut self, id: RegionId, target: RegionId) -> Result<Flow, InterpError> {
        if id == target {
            return self.region(id);
        }
        match self.st.region(id).clone() {
            Region::Seq(ids) => self.seq_from(&ids, target),
            Region::If { then, els, .. } => {
                if self.contains(then, target) {
                    self.region_from(then, target)
                } else if let Some(e) = els.filter(|&e| self.contains(e, target)) {
                    self.region_from(e, target)
                } else {
                    Ok(Flow::Goto(target))
                }
            }
            // `goto` в тело цикла — как в C: тело доигрывается с метки, дальше
            // цикл идёт обычным порядком (условие, шаг, следующая итерация);
            // `break` тела — выход из этого цикла. Прежде тело исполнялось с
            // метки один раз, и цикл обрывался (RV-H H2: `goto` на первую
            // копию хвоста ведёт внутрь циклов и `switch`).
            Region::While { cond, body } => {
                if !self.contains(body, target) {
                    return Ok(Flow::Goto(target));
                }
                match self.body_from(body, target)? {
                    Flow::Fall | Flow::Continue => self.eval_while(cond, body),
                    Flow::Break => Ok(Flow::Fall),
                    other => Ok(other),
                }
            }
            Region::DoWhile { cond, body } => {
                if !self.contains(body, target) {
                    return Ok(Flow::Goto(target));
                }
                match self.body_from(body, target)? {
                    Flow::Fall | Flow::Continue => {
                        if self.ev.eval_expr(cond)?.0 == 0 {
                            Ok(Flow::Fall)
                        } else {
                            self.eval_do_while(cond, body)
                        }
                    }
                    Flow::Break => Ok(Flow::Fall),
                    other => Ok(other),
                }
            }
            Region::For { cond, step, body, .. } => {
                if !self.contains(body, target) {
                    return Ok(Flow::Goto(target));
                }
                match self.body_from(body, target)? {
                    Flow::Fall | Flow::Continue => {
                        if let Some(e) = step {
                            let _ = self.ev.eval_expr(e)?;
                        }
                        self.eval_for(None, cond, step, body)
                    }
                    Flow::Break => Ok(Flow::Fall),
                    other => Ok(other),
                }
            }
            // `goto` в руку `switch`: рука доигрывается с метки, её `break` —
            // выход из этого `switch`, как у руки, выбранной значением.
            Region::Switch { cases, default, .. } => {
                let arm = cases
                    .iter()
                    .map(|(_, b)| *b)
                    .chain(default)
                    .find(|&b| self.contains(b, target));
                match arm {
                    Some(b) => {
                        let flow = self.region_from(b, target)?;
                        self.after_switch_arm(flow)
                    }
                    None => Ok(Flow::Goto(target)),
                }
            }
            _ => Ok(Flow::Goto(target)),
        }
    }

    /// Тело цикла с метки `target` — внутри этого цикла (`loops` для
    /// `break` из `switch` в теле).
    fn body_from(&mut self, body: RegionId, target: RegionId) -> Result<Flow, InterpError> {
        self.loops += 1;
        let flow = self.region_from(body, target);
        self.loops -= 1;
        flow
    }

    fn resume_goto(&mut self, target: RegionId) -> Result<Flow, InterpError> {
        let Some(root) = self.st.root else {
            return self.region(target);
        };
        if self.contains(root, target) {
            self.region_from(root, target)
        } else {
            self.region(target)
        }
    }

    fn eval_if(
        &mut self,
        cond: ExprId,
        then: RegionId,
        els: Option<RegionId>,
    ) -> Result<Flow, InterpError> {
        self.ev.burn()?;
        if self.ev.eval_expr(cond)?.0 != 0 {
            self.region(then)
        } else if let Some(e) = els {
            self.region(e)
        } else {
            Ok(Flow::Fall)
        }
    }

    fn eval_while(&mut self, cond: ExprId, body: RegionId) -> Result<Flow, InterpError> {
        self.loops += 1;
        let flow = loop {
            let before = self.ev.spent();
            self.burn_loop(cond)?;
            if self.ev.eval_expr(cond)?.0 == 0 {
                break Ok(Flow::Fall);
            }
            match self.region(body)? {
                Flow::Fall | Flow::Continue => self.burn_if_idle(before)?,
                Flow::Break => break Ok(Flow::Fall),
                other => break Ok(other),
            }
        };
        self.loops -= 1;
        flow
    }

    fn eval_do_while(&mut self, cond: ExprId, body: RegionId) -> Result<Flow, InterpError> {
        self.loops += 1;
        let flow = loop {
            let before = self.ev.spent();
            self.burn_loop(cond)?;
            match self.region(body)? {
                Flow::Fall | Flow::Continue => {}
                Flow::Break => break Ok(Flow::Fall),
                other => break Ok(other),
            }
            if self.ev.eval_expr(cond)?.0 == 0 {
                break Ok(Flow::Fall);
            }
            self.burn_if_idle(before)?;
        };
        self.loops -= 1;
        flow
    }

    fn eval_for(
        &mut self,
        init: Option<ExprId>,
        cond: ExprId,
        step: Option<ExprId>,
        body: RegionId,
    ) -> Result<Flow, InterpError> {
        if let Some(e) = init {
            let _ = self.ev.eval_expr(e)?;
        }
        self.loops += 1;
        let flow = loop {
            let before = self.ev.spent();
            self.burn_loop(cond)?;
            if self.ev.eval_expr(cond)?.0 == 0 {
                break Ok(Flow::Fall);
            }
            match self.region(body)? {
                Flow::Fall | Flow::Continue => {}
                Flow::Break => break Ok(Flow::Fall),
                other => break Ok(other),
            }
            if let Some(e) = step {
                let _ = self.ev.eval_expr(e)?;
            }
            self.burn_if_idle(before)?;
        };
        self.loops -= 1;
        flow
    }

    /// Итерация цикла, которая не потратила топлива (`while (1) { leaf;
    /// continue; }`: условие — константа, в теле нет ни `If`, ни вызова), всё
    /// равно тратит одну передачу. Иначе такой цикл крутится вечно, а оракул
    /// ждёт `OutOfFuel` (DEC-13). Итерация, что уже жгла топливо, не платит
    /// дважды — счёт топлива на обычных циклах прежний.
    fn burn_if_idle(&mut self, before: usize) -> Result<(), InterpError> {
        if self.ev.spent() == before { self.ev.burn() } else { Ok(()) }
    }

    /// `While(true)` / inverted `DoWhile(true)` is an encoding wrapper around
    /// the real `If`; High burned the header `cbranch` once, not twice.
    fn burn_loop(&mut self, cond: ExprId) -> Result<(), InterpError> {
        if is_nonzero_const(self.high, cond) {
            return Ok(());
        }
        self.ev.burn()
    }

    fn eval_switch(
        &mut self,
        val: ExprId,
        cases: Vec<(SwitchArm, RegionId)>,
        default: Option<RegionId>,
        dispatch: Option<BlockId>,
    ) -> Result<Flow, InterpError> {
        self.ev.burn()?;
        let (v, size) = self.ev.eval_expr(val)?;
        // Keys are sign_ext i64 (`Dense(-1)` from 4-byte 0xffffffff). Load/EAX
        // is unsigned in TypeHint; still match on width, and force signed if
        // any key is negative (pushmode oldmode == -1).
        let signed = expr_signed(self.high, val) || cases.iter().any(|(arm, _)| arm_negative(arm));
        // One arm only: C-style fall-through of later arms would re-run their
        // dispatch prefixes (`sub`/`cmp` chain). Builder bakes successor
        // *bodies* into the matched arm.
        if let Some((_, body)) = cases.iter().find(|(arm, _)| arm_hit(arm, v, size, signed)) {
            // High: table-block Assigns (lea rcx=ImageBase) then BranchInd
            // dest. Print keeps only what arms read, so C loads no PE table;
            // eval runs those Assigns, then the structured arm — the arm C
            // prints (RV-H H1c: before, eval followed the table's own jump
            // as High and never ran table arms). An arm the builder could
            // not structure (target outside the found blocks) is the table
            // jump itself (`Region::JumpInd`) and continues as High. A table
            // whose computed destination is not a CFG successor of its block
            // (the CFG did not follow it) leaves the function for High: the
            // tree follows the table jump too, whatever arm C prints.
            if let Some(d) = dispatch {
                self.eval_leaf(d)?;
                if let Some(Stmt::JumpInd { target, .. }) =
                    self.high_block(d).and_then(|b| b.stmts.last())
                {
                    let target = *target;
                    let dest = self.ev.eval_expr(target)?.0 as u64;
                    if self.succ_at(d, dest).is_none() {
                        let flow = self.eval_return(Some(target))?;
                        return self.after_switch_arm(flow);
                    }
                }
            }
            let flow = self.region(*body)?;
            self.after_switch_arm(flow)
        } else if let Some(d) = default {
            let flow = self.region(d)?;
            self.after_switch_arm(flow)
        } else {
            Ok(Flow::Fall)
        }
    }

    /// Break/Fall из руки Switch внутри цикла: единственный преемник Leaf —
    /// latch, доигрываем как High (иначе DoWhile без счётчика жжёт топливо).
    fn after_switch_arm(&mut self, flow: Flow) -> Result<Flow, InterpError> {
        match flow {
            Flow::Fall | Flow::Break if self.loops > 0 => {
                if let Some(succ) = self.unique_succ() {
                    return Ok(Flow::Stop(self.ev.continue_from(succ, self.exit)?));
                }
                Ok(Flow::Fall)
            }
            Flow::Fall | Flow::Break => Ok(Flow::Fall),
            other => Ok(other),
        }
    }

    fn unique_succ(&self) -> Option<BlockId> {
        let cur = self.cur?;
        let succs = &self.high_block(cur)?.succs;
        match succs.as_slice() {
            &[s] => Some(s),
            _ => None,
        }
    }

    fn eval_leaf(&mut self, block: BlockId) -> Result<Flow, InterpError> {
        self.cur = Some(block);
        self.entered = Some(block);
        self.ev.exec_leaf(block)?;
        // Блок без преемников и без управляющего оператора кончается
        // вызовом, который не возвращается: дальше поток не идёт — уход на
        // его `end`, как у High (`fall_off`).
        if let Some(b) = self.high_block(block)
            && b.succs.is_empty()
            && !b.stmts.iter().any(Stmt::is_terminator)
        {
            let end = b.end;
            return Ok(Flow::Stop(if end == self.exit { Stop::Exit } else { Stop::Left(end) }));
        }
        Ok(Flow::Fall)
    }

    /// Dest = `start` преемника блока с этим `Return`/`JumpInd` — доигрываем
    /// как High. Голый переход (таблица без Leaf) не берёт `succs`
    /// последнего Leaf (диспетчер / latch цикла).
    fn eval_return(&mut self, val: Option<ExprId>) -> Result<Flow, InterpError> {
        self.ev.burn()?;
        let target = match val {
            Some(e) => self.ev.eval_expr(e)?.0 as u64,
            None => 0,
        };
        if let Some(succ) = self.dest_succ(target) {
            return Ok(Flow::Stop(self.ev.continue_from(succ, self.exit)?));
        }
        Ok(Flow::Stop(Stop::Left(target)))
    }

    fn dest_succ(&self, target: u64) -> Option<BlockId> {
        if let Some(cur) = self.cur
            && self.high_block(cur).is_some_and(block_returns)
            && let Some(s) = self.succ_at(cur, target)
        {
            return Some(s);
        }
        let mut hit = None;
        for b in &self.high.blocks {
            if !block_returns(b) {
                continue;
            }
            let Some(s) = self.succ_at(b.id, target) else {
                continue;
            };
            if hit.is_some_and(|h| h != s) {
                return None;
            }
            hit = Some(s);
        }
        hit
    }

    fn succ_at(&self, cur: BlockId, target: u64) -> Option<BlockId> {
        self.high_block(cur)?
            .succs
            .iter()
            .copied()
            .find(|&s| self.high_block(s).is_some_and(|b| b.start == target))
    }

    fn high_block(&self, id: BlockId) -> Option<&HighBlock> {
        self.high.block(id)
    }

    fn eval_goto(&mut self, label: Label) -> Result<Flow, InterpError> {
        self.ev.burn()?;
        Ok(self.st.labels.get(&label).copied().map(Flow::Goto).unwrap_or(Flow::Fall))
    }

    fn eval_opaque(&mut self, blocks: &[BlockId]) -> Result<Flow, InterpError> {
        self.ev.burn()?;
        let resume = blocks.first().is_some_and(|&b| self.entered == Some(b));
        if let Some(&b) = blocks.last() {
            self.cur = Some(b);
            self.entered = Some(b);
        }
        match self.ev.run_opaque(blocks, self.exit, resume)? {
            Some(s) => Ok(Flow::Stop(s)),
            None => Ok(Flow::Fall),
        }
    }
}

/// Блок уходит по адресу (`Return` или `JumpInd`), а не условным переходом.
fn block_returns(b: &HighBlock) -> bool {
    b.stmts.iter().any(|s| matches!(s, Stmt::Return { .. } | Stmt::JumpInd { .. }))
}

fn is_nonzero_const(high: &HighFunc, id: ExprId) -> bool {
    matches!(high.expr(id), ExprKind::Const { value, .. } if *value != 0)
}

pub(crate) fn expr_signed(high: &HighFunc, id: ExprId) -> bool {
    match high.expr(id) {
        ExprKind::Var(v) => {
            matches!(high.vars.get(v.index()).map(|x| x.hint), Some(TypeHint::Signed { .. }))
        }
        ExprKind::Op { args, .. } => args.first().is_some_and(|&a| expr_signed(high, a)),
        _ => false,
    }
}

fn arm_negative(arm: &SwitchArm) -> bool {
    match arm {
        SwitchArm::Dense(k) => *k < 0,
        SwitchArm::Range { lo, hi } => *lo < 0 || *hi < 0,
        SwitchArm::Cluster(ks) => ks.iter().any(|k| *k < 0),
    }
}

fn arm_hit(arm: &SwitchArm, val: u128, size: u16, signed: bool) -> bool {
    match arm {
        SwitchArm::Dense(k) => switch_eq(val, size, signed, *k),
        SwitchArm::Range { lo, hi } => {
            if signed {
                let v = as_signed(val, size);
                v >= *lo && v <= *hi
            } else {
                let v = as_unsigned(val, size);
                v >= as_unsigned(*lo as u128, size) && v <= as_unsigned(*hi as u128, size)
            }
        }
        SwitchArm::Cluster(ks) => ks.iter().any(|k| switch_eq(val, size, signed, *k)),
    }
}

fn switch_eq(val: u128, size: u16, signed: bool, k: i64) -> bool {
    if signed {
        as_signed(val, size) == k
    } else {
        as_unsigned(val, size) == as_unsigned(k as u128, size)
    }
}

fn as_signed(val: u128, size: u16) -> i64 {
    let bits = u32::from(size).saturating_mul(8).min(64);
    let raw = val as u64;
    if bits == 0 {
        0
    } else if bits == 64 {
        raw as i64
    } else {
        let shift = 64 - bits;
        ((raw << shift) as i64) >> shift
    }
}

fn as_unsigned(val: u128, size: u16) -> u64 {
    let bits = u32::from(size).saturating_mul(8).min(64);
    if bits == 0 {
        0
    } else if bits == 64 {
        val as u64
    } else {
        (val as u64) & ((1u64 << bits) - 1)
    }
}
