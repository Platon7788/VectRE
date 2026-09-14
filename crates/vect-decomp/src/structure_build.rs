//! Наивный построитель дерева регионов из VIR-High (B3, задача 3).
//!
//! Без Havlak, без таблиц `switch`, без `petgraph`. Блок без [`Stmt::Branch`] —
//! [`Region::Leaf`] и [`Region::Return`], если возврат есть; условный
//! `Branch` — `Leaf` тела плюс [`Region::If`]; безусловный без `leave` —
//! схлоп в [`Region::Seq`] по единственному преемнику, иначе [`Region::Goto`].
//! `leave: Some(addr)` — не молчаливый `Return { val: None }`: существующий
//! [`ExprKind::Const`] адреса даёт `Return { val: Some }`, иначе
//! [`Region::Opaque`] с [`DiagnosticKind::IndirectUnresolved`].
//! `spend_ops(1)` на блок; [`Meter::tick`] один раз на наивный обход.
//! `ssa` и `code` здесь не читаются: их возьмут задачи 4–5.

use rustc_hash::{FxHashMap, FxHashSet};
use vect_ir::{BlockId, SsaFunc};

use crate::Partial;
use crate::budget::{Budget, Meter};
use crate::diagnostic::{Diagnostic, DiagnosticKind};
use crate::high::{ExprId, ExprKind, HighBlock, HighFunc, Stmt};
use crate::structure::{Label, Region, RegionId, Structured};

/// Построить дерево регионов из High. Пустой High — пустое дерево, `done`.
pub fn build_structure(
    high: &HighFunc,
    ssa: Option<&SsaFunc>,
    code: Option<&dyn vect_analysis::CodeSource>,
    budget: Budget,
) -> Partial<Structured> {
    let _ = (ssa, code);
    if high.blocks.is_empty() {
        return Partial::complete(Structured::empty());
    }
    let mut b = Builder::new(high, budget);
    b.tick_walk();
    let entry = high.entry.unwrap_or(high.blocks[0].id);
    let root = b.block_region(entry);
    let leftover: Vec<BlockId> =
        high.blocks.iter().map(|bl| bl.id).filter(|id| !b.done.contains_key(id)).collect();
    for id in leftover {
        let _ = b.block_region(id);
    }
    b.st.root = Some(root);
    if b.diagnostics.is_empty() {
        Partial::complete(b.st)
    } else {
        Partial { value: b.st, done: false, diagnostics: b.diagnostics }
    }
}

/// Каждый не-терминальный [`Stmt`] High ровно один раз в дереве: в [`Region::Leaf`]
/// или в `cond`/`val`/`init`/`step`, если листа нет.
pub fn stmt_coverage(high: &HighFunc, st: &Structured) -> Result<(), String> {
    let mut counts: FxHashMap<(u32, usize), u32> = FxHashMap::default();
    let mut need: Vec<(BlockId, usize, Stmt)> = Vec::new();
    for b in &high.blocks {
        for (si, s) in b.stmts.iter().enumerate() {
            if is_terminator(s) {
                continue;
            }
            need.push((b.id, si, s.clone()));
            counts.insert(key(b.id, si), 0);
        }
    }

    let mut extras: Vec<ExprId> = Vec::new();
    for r in &st.regions {
        match r {
            Region::Leaf(id) => {
                if let Some(b) = high.blocks.iter().find(|b| b.id == *id) {
                    for (si, s) in b.stmts.iter().enumerate() {
                        if is_terminator(s) {
                            continue;
                        }
                        *counts.entry(key(*id, si)).or_insert(0) += 1;
                    }
                }
            }
            Region::If { cond, .. } | Region::While { cond, .. } | Region::DoWhile { cond, .. } => {
                extras.push(*cond)
            }
            Region::For { init, cond, step, .. } => {
                extras.push(*cond);
                extras.extend(*init);
                extras.extend(*step);
            }
            Region::Switch { val, .. } => extras.push(*val),
            _ => {}
        }
    }

    for e in extras {
        for b in &high.blocks {
            for (si, s) in b.stmts.iter().enumerate() {
                if is_terminator(s) {
                    continue;
                }
                let k = key(b.id, si);
                if counts.get(&k) == Some(&0) && stmt_expr(s) == Some(e) {
                    counts.insert(k, 1);
                }
            }
        }
    }

    for (id, si, s) in need {
        match counts.get(&key(id, si)).copied().unwrap_or(0) {
            1 => {}
            0 => {
                return Err(format!("нет в дереве: блок {} stmt {si}: {s:?}", id.index()));
            }
            n => {
                return Err(format!("stmt блока {} #{si} встречается {n} раз: {s:?}", id.index()));
            }
        }
    }
    Ok(())
}

fn key(id: BlockId, si: usize) -> (u32, usize) {
    (id.index() as u32, si)
}

fn is_terminator(s: &Stmt) -> bool {
    matches!(s, Stmt::Branch { .. } | Stmt::Return { .. })
}

fn stmt_expr(s: &Stmt) -> Option<ExprId> {
    match s {
        Stmt::Assign { src, .. } => Some(*src),
        Stmt::Store { val, .. } => Some(*val),
        _ => None,
    }
}

struct Builder<'a> {
    high: &'a HighFunc,
    meter: Meter,
    st: Structured,
    by_id: FxHashMap<BlockId, usize>,
    done: FxHashMap<BlockId, RegionId>,
    in_progress: FxHashSet<BlockId>,
    diagnostics: Vec<Diagnostic>,
}

impl<'a> Builder<'a> {
    fn new(high: &'a HighFunc, budget: Budget) -> Self {
        let by_id = high.blocks.iter().enumerate().map(|(i, b)| (b.id, i)).collect();
        Builder {
            high,
            meter: Meter::new(budget),
            st: Structured::empty(),
            by_id,
            done: FxHashMap::default(),
            in_progress: FxHashSet::default(),
            diagnostics: Vec::new(),
        }
    }

    fn block(&self, id: BlockId) -> &HighBlock {
        &self.high.blocks[self.by_id[&id]]
    }

    fn label(id: BlockId) -> Label {
        Label(id.index() as u32)
    }

    fn finish(&mut self, id: BlockId, rid: RegionId) {
        self.st.labels.insert(Self::label(id), rid);
        self.done.insert(id, rid);
        self.in_progress.remove(&id);
    }

    /// Одна итерация на весь наивный обход (спек §4.4), не на каждый блок.
    fn tick_walk(&mut self) {
        if let Err(e) = self.meter.tick() {
            let addr = self
                .high
                .entry
                .and_then(|id| self.by_id.get(&id).copied())
                .map(|i| self.high.blocks[i].start)
                .unwrap_or(self.high.blocks[0].start);
            self.diagnostics.push(Diagnostic {
                kind: DiagnosticKind::BudgetExhausted,
                addr,
                message: e.to_string(),
            });
        }
    }

    fn spend(&mut self, addr: u64) -> bool {
        if self.diagnostics.iter().any(|d| d.kind == DiagnosticKind::BudgetExhausted) {
            return false;
        }
        match self.meter.spend_ops(1) {
            Ok(()) => true,
            Err(e) => {
                self.diagnostics.push(Diagnostic {
                    kind: DiagnosticKind::BudgetExhausted,
                    addr,
                    message: e.to_string(),
                });
                false
            }
        }
    }

    fn seq(&mut self, parts: impl IntoIterator<Item = RegionId>) -> RegionId {
        let parts: Vec<RegionId> = parts.into_iter().collect();
        match parts.len() {
            0 => self.st.intern(Region::Seq(Vec::new())),
            1 => parts[0],
            _ => self.st.intern(Region::Seq(parts)),
        }
    }

    fn block_region(&mut self, id: BlockId) -> RegionId {
        if let Some(&rid) = self.done.get(&id) {
            return rid;
        }
        if self.in_progress.contains(&id) {
            return self.st.intern(Region::Goto(Self::label(id)));
        }
        self.in_progress.insert(id);

        let start = self.block(id).start;
        if !self.spend(start) {
            let rid = self.st.intern(Region::Opaque {
                blocks: vec![id],
                reason: DiagnosticKind::BudgetExhausted,
            });
            self.finish(id, rid);
            return rid;
        }

        let succs = self.block(id).succs.clone();
        let term = self.block(id).stmts.iter().rev().find(|s| is_terminator(s)).cloned();
        let leaf = self.st.intern(Region::Leaf(id));
        let rid = match term {
            Some(Stmt::Return { val, .. }) => {
                let ret = self.st.intern(Region::Return { val });
                self.seq([leaf, ret])
            }
            Some(Stmt::Branch { cond, taken, fall, leave, .. }) => {
                self.branch_region(id, leaf, cond, taken, fall, leave)
            }
            _ if succs.len() == 1 => {
                let next = self.block_region(succs[0]);
                self.seq([leaf, next])
            }
            _ => leaf,
        };
        self.finish(id, rid);
        rid
    }

    fn const_of(&self, addr: u64) -> Option<ExprId> {
        self.high.exprs.iter().enumerate().find_map(|(i, k)| match k {
            ExprKind::Const { value, .. } if *value == addr => Some(ExprId(i as u32)),
            _ => None,
        })
    }

    fn leave_region(&mut self, id: BlockId, addr: u64) -> RegionId {
        if let Some(val) = self.const_of(addr) {
            return self.st.intern(Region::Return { val: Some(val) });
        }
        if !self
            .diagnostics
            .iter()
            .any(|d| d.kind == DiagnosticKind::IndirectUnresolved && d.addr == addr)
        {
            self.diagnostics.push(Diagnostic {
                kind: DiagnosticKind::IndirectUnresolved,
                addr,
                message: format!("leave {addr:#x}: в High нет Const адреса"),
            });
        }
        self.st
            .intern(Region::Opaque { blocks: vec![id], reason: DiagnosticKind::IndirectUnresolved })
    }

    fn branch_region(
        &mut self,
        id: BlockId,
        leaf: RegionId,
        cond: Option<ExprId>,
        taken: BlockId,
        fall: Option<BlockId>,
        leave: Option<u64>,
    ) -> RegionId {
        if let Some(addr) = leave {
            let leave_r = self.leave_region(id, addr);
            return match (cond, fall) {
                (Some(c), Some(f)) => {
                    let els = self.block_region(f);
                    let iff = self.st.intern(Region::If { cond: c, then: leave_r, els: Some(els) });
                    self.seq([leaf, iff])
                }
                (Some(c), None) => {
                    let iff = self.st.intern(Region::If { cond: c, then: leave_r, els: None });
                    self.seq([leaf, iff])
                }
                _ => self.seq([leaf, leave_r]),
            };
        }
        match (cond, fall) {
            (Some(c), Some(f)) => {
                let then_r = self.block_region(taken);
                let els_r = self.block_region(f);
                let iff = self.st.intern(Region::If { cond: c, then: then_r, els: Some(els_r) });
                self.seq([leaf, iff])
            }
            (Some(c), None) => {
                let then_r = self.block_region(taken);
                let iff = self.st.intern(Region::If { cond: c, then: then_r, els: None });
                self.seq([leaf, iff])
            }
            (None, _) => {
                let next = self.block_region(taken);
                self.seq([leaf, next])
            }
        }
    }
}
