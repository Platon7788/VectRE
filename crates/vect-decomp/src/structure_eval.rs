//! Исполнение дерева регионов — та же `Machine`, что у High.
//!
//! [`eval_structure`] обходит [`Region`], листья считает теми же операторами
//! High, что [`crate::eval_high`], без терминатора (`Branch`/`Return` уже в
//! дереве). Арифметика не переписывается: [`ExprKind::Op`] и `Load` идут в
//! [`crate::high_eval::Eval`] и [`Machine::step_op`]. φ не пишется на
//! невзятом преемнике: исполняется выбранная ветка, write-through — как High.

use vect_ir::BlockId;
use vect_vir_interp::{InterpError, Machine, Stop};

use crate::high::{ExprId, ExprKind, HighFunc, TypeHint};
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
    let mut w = Walker { ev: &mut ev, st, high, exit };
    match w.region(root)? {
        Flow::Stop(s) => Ok(s),
        Flow::Goto(id) => match w.region(id)? {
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
}

impl Walker<'_, '_> {
    fn region(&mut self, id: RegionId) -> Result<Flow, InterpError> {
        match self.st.region(id).clone() {
            Region::Seq(ids) => self.seq(&ids),
            Region::If { cond, then, els } => self.eval_if(cond, then, els),
            Region::While { cond, body } => self.eval_while(cond, body),
            Region::DoWhile { cond, body } => self.eval_do_while(cond, body),
            Region::For { init, cond, step, body } => self.eval_for(init, cond, step, body),
            Region::Switch { val, cases, default } => self.eval_switch(val, cases, default),
            Region::Break => {
                self.ev.burn()?;
                Ok(Flow::Break)
            }
            Region::Continue => {
                self.ev.burn()?;
                Ok(Flow::Continue)
            }
            Region::Return { val } => self.eval_return(val),
            Region::Goto(label) => self.eval_goto(label),
            Region::Leaf(block) => {
                self.ev.exec_leaf(block)?;
                Ok(Flow::Fall)
            }
            Region::Opaque { blocks, reason: _ } => self.eval_opaque(&blocks),
        }
    }

    /// Goto внутрь Seq продолжает с этого элемента (спек §5). Синтетические
    /// тесты задачи 2 меток не содержат.
    fn seq(&mut self, ids: &[RegionId]) -> Result<Flow, InterpError> {
        let mut i = 0;
        while i < ids.len() {
            match self.region(ids[i])? {
                Flow::Fall => i += 1,
                Flow::Goto(target) => match ids.iter().position(|&r| r == target) {
                    Some(j) => i = j,
                    None => return Ok(Flow::Goto(target)),
                },
                other => return Ok(other),
            }
        }
        Ok(Flow::Fall)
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
        loop {
            self.ev.burn()?;
            if self.ev.eval_expr(cond)?.0 == 0 {
                return Ok(Flow::Fall);
            }
            match self.region(body)? {
                Flow::Fall | Flow::Continue => {}
                Flow::Break => return Ok(Flow::Fall),
                other => return Ok(other),
            }
        }
    }

    fn eval_do_while(&mut self, cond: ExprId, body: RegionId) -> Result<Flow, InterpError> {
        loop {
            self.ev.burn()?;
            match self.region(body)? {
                Flow::Fall | Flow::Continue => {}
                Flow::Break => return Ok(Flow::Fall),
                other => return Ok(other),
            }
            if self.ev.eval_expr(cond)?.0 == 0 {
                return Ok(Flow::Fall);
            }
        }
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
        loop {
            self.ev.burn()?;
            if self.ev.eval_expr(cond)?.0 == 0 {
                return Ok(Flow::Fall);
            }
            match self.region(body)? {
                Flow::Fall | Flow::Continue => {}
                Flow::Break => return Ok(Flow::Fall),
                other => return Ok(other),
            }
            if let Some(e) = step {
                let _ = self.ev.eval_expr(e)?;
            }
        }
    }

    fn eval_switch(
        &mut self,
        val: ExprId,
        cases: Vec<(SwitchArm, RegionId)>,
        default: Option<RegionId>,
    ) -> Result<Flow, InterpError> {
        self.ev.burn()?;
        let (v, size) = self.ev.eval_expr(val)?;
        let signed = expr_signed(self.high, val);
        if let Some(start) = cases.iter().position(|(arm, _)| arm_hit(arm, v, size, signed)) {
            for (_, body) in cases.iter().skip(start) {
                match self.region(*body)? {
                    Flow::Fall => {}
                    Flow::Break => return Ok(Flow::Fall),
                    other => return Ok(other),
                }
            }
            Ok(Flow::Fall)
        } else if let Some(d) = default {
            self.region(d)
        } else {
            Ok(Flow::Fall)
        }
    }

    fn eval_return(&mut self, val: Option<ExprId>) -> Result<Flow, InterpError> {
        self.ev.burn()?;
        let target = match val {
            Some(e) => self.ev.eval_expr(e)?.0 as u64,
            None => 0,
        };
        Ok(Flow::Stop(Stop::Left(target)))
    }

    fn eval_goto(&mut self, label: Label) -> Result<Flow, InterpError> {
        self.ev.burn()?;
        Ok(self.st.labels.get(&label).copied().map(Flow::Goto).unwrap_or(Flow::Fall))
    }

    fn eval_opaque(&mut self, blocks: &[BlockId]) -> Result<Flow, InterpError> {
        self.ev.burn()?;
        match self.ev.run_opaque(blocks, self.exit)? {
            Some(s) => Ok(Flow::Stop(s)),
            None => Ok(Flow::Fall),
        }
    }
}

fn expr_signed(high: &HighFunc, id: ExprId) -> bool {
    match high.expr(id) {
        ExprKind::Var(v) => {
            matches!(high.vars.get(v.index()).map(|x| x.hint), Some(TypeHint::Signed { .. }))
        }
        ExprKind::Op { args, .. } => args.first().is_some_and(|&a| expr_signed(high, a)),
        _ => false,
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
                v >= *lo as u64 && v <= *hi as u64
            }
        }
        SwitchArm::Cluster(ks) => ks.iter().any(|k| switch_eq(val, size, signed, *k)),
    }
}

fn switch_eq(val: u128, size: u16, signed: bool, k: i64) -> bool {
    if signed { as_signed(val, size) == k } else { as_unsigned(val, size) == k as u64 }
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
