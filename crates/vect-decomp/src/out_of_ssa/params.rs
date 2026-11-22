//! A parameter's C name means its entry value: a class that also holds other
//! values is a local.
//!
//! Coalescing merges a parameter with the copies of a loop φ it feeds
//! (`i = n; while (…) i += g(i);`): the class would print under the
//! parameter's name and the printer reads `aN` elsewhere as the entry value —
//! a bound argument slot ([`crate::c_print`] `bind_params`), a copy aliased
//! to the parameter. `int f(int n){int i=n; while(i<100) i+=g(i); return
//! i+n;}` printed `while (a0 < 100) a0 = a0 + g(a0); return a0 + a0;`.
//! Such a class becomes a local under its own name, initialised from the
//! parameter where the entry value flows in; the parameter itself is never
//! assigned.
use std::collections::BTreeMap;

use super::*;

impl<'a> Cx<'a> {
    /// Demote every class that holds a parameter and a definition other than
    /// a parameter's own load (`aN = <its argument slot>`, which High names
    /// `aN` only when it reads the slot unchanged). `liveness` — whether the
    /// class liveness may be computed (within the budget); without it the
    /// entry copy is always placed.
    pub(super) fn demote_reassigned_params(&mut self, liveness: bool) {
        let n = self.vars.len();
        if !(0..n).any(|i| self.param[i]) {
            return;
        }
        let mut defined = vec![false; n];
        let mut demote: BTreeSet<u32> = BTreeSet::new();
        for b in 0..=self.nb {
            for k in 0..self.code[b].len() {
                let ins = self.code[b][k];
                let Some(d) = self.ins_def(b, ins) else { continue };
                if let Some(x) = defined.get_mut(d.index()) {
                    *x = true;
                }
                if !self.own_param_load(b, ins, d) {
                    demote.insert(self.find(d).0);
                }
            }
        }
        let mut members: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
        for i in 0..n {
            let r = self.find(VarId(i as u32)).0;
            if demote.contains(&r) {
                members.entry(r).or_default().push(i as u32);
            }
        }
        members.retain(|_, ms| ms.iter().any(|&m| self.param[m as usize]));
        if members.is_empty() {
            return;
        }
        let live_start = liveness.then(|| self.liveness().0.swap_remove(self.nb));
        for (root, ms) in members {
            let live = live_start.as_ref().is_none_or(|l| l.contains(root as usize));
            let mut entry: Option<VarId> = None;
            let mut index = None;
            let mut hint = None;
            let mut rest = Vec::with_capacity(ms.len());
            for &m in &ms {
                let mi = m as usize;
                if !self.param[mi] {
                    rest.push(m);
                    continue;
                }
                if let VarOrigin::Param { index: i } = self.vars[mi].origin {
                    index.get_or_insert(i);
                }
                hint.get_or_insert(self.vars[mi].hint);
                if defined[mi] {
                    // Its own load stays: the class's C variable takes it.
                    self.param[mi] = false;
                    self.vars[mi].origin = VarOrigin::Scratch;
                    self.vars[mi].name = self.unused_name(&format!("v{mi}"));
                    self.vars[mi].hint = integer_hint(self.vars[mi].hint);
                    rest.push(m);
                } else {
                    // The entry value itself: its own class, never assigned.
                    entry.get_or_insert(VarId(m));
                }
            }
            let Some(&first) = rest.first() else { continue };
            for &m in &ms {
                let keep = rest.contains(&m);
                self.parent[m as usize] = if keep { first } else { m };
            }
            if !live {
                continue;
            }
            let src = match (entry, index) {
                (Some(p), _) => p,
                (None, Some(i)) => {
                    let hint = hint.unwrap_or(TypeHint::Unknown { size: self.abi.ptr });
                    let x = self.new_var(format!("a{i}"), hint);
                    self.vars[x.index()].origin = VarOrigin::Param { index: i };
                    self.fixed[x.index()] = true;
                    self.param[x.index()] = true;
                    x
                }
                (None, None) => continue,
            };
            self.code[self.nb].insert(0, Ins::Copy { dst: VarId(first), src });
        }
    }

    /// `ins` of block `b` is parameter `d`'s own load: `aN = load(…)`.
    fn own_param_load(&self, b: usize, ins: Ins, d: VarId) -> bool {
        let Ins::Stmt(si) = ins else { return false };
        self.param.get(d.index()).copied().unwrap_or(false)
            && matches!(
                &self.high.blocks[b].stmts[si as usize],
                Stmt::Assign { src, .. } if matches!(self.high.expr(*src), ExprKind::Load { .. })
            )
    }

    /// `base`, or `base_2`, `base_3`, … — the first no variable carries.
    fn unused_name(&self, base: &str) -> String {
        let taken = |s: &str| self.vars.iter().any(|v| v.name == s);
        if !taken(base) {
            return base.to_owned();
        }
        (2..).map(|j| format!("{base}_{j}")).find(|c| !taken(c)).expect("unbounded")
    }
}

/// A local holding what was a parameter is an integer of its width: the
/// parameter's pointer hint names the C parameter's type, and a `void *`
/// local would take arithmetic C does not define.
pub(crate) fn integer_hint(hint: TypeHint) -> TypeHint {
    match hint {
        TypeHint::Pointer { size } => TypeHint::Unknown { size },
        h => h,
    }
}
