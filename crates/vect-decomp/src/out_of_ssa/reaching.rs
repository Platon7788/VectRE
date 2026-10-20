//! Reaching definitions by register slot (the last-write model).
use super::*;

// ── Достигающие определения по слотам ──────────────────────────────────────

pub(super) struct ReachingDefs {
    /// По слоту: определения на выходе каждого блока (и пролога).
    out: ImageHashMap<u64, Vec<Vec<Def>>>,
}

impl ReachingDefs {
    /// `None` — записей «блок → определение» больше `limit` (по всем
    /// слотам): у каждого прозрачного блока после слияния многих
    /// определений — все они, и память растёт как блоки × определения.
    pub(super) fn compute(
        cx: &Cx<'_>,
        slots: &[u64],
        phi_at: &ImageHashMap<(u32, u64), Vec<VarId>>,
        limit: usize,
    ) -> Option<Self> {
        let volatile: ImageHashSet<u64> =
            clobber::volatile_slots(cx.abi.bits).iter().map(|v| v.offset).collect();
        let mut entry_var: ImageHashMap<u64, VarId> = ImageHashMap::default();
        for &(v, slot) in &cx.high.entry_values {
            entry_var.entry(slot).or_insert(v);
        }
        for (i, var) in cx.high.vars.iter().enumerate() {
            if let VarOrigin::Param { index } = var.origin
                && let Some(slot) = cx.param_slot(index, var_size(var))
            {
                entry_var.insert(slot, VarId(i as u32));
            }
        }
        let order = {
            let mut o = cx.postorder();
            o.reverse();
            o
        };
        let mut out = ImageHashMap::default();
        let mut total = 0usize;
        let mut seen: FxHashSet<Def> = FxHashSet::default();
        for &slot in slots {
            // Последнее определение в блоке (или None — прозрачен).
            let mut last: Vec<Option<Def>> = vec![None; cx.nb + 1];
            for (bi, b) in cx.high.blocks.iter().enumerate() {
                if let Some(ps) = phi_at.get(&(bi as u32, slot)) {
                    last[bi] = Some(Def::Phi { block: bi as u32, var: ps[0] });
                }
                for (si, s) in b.stmts.iter().enumerate() {
                    if let Stmt::Call { addr, .. } = s
                        && volatile.contains(&slot)
                        && !cx.high.call_keeps.at(*addr).iter().any(|k| k.offset == slot)
                    {
                        last[bi] = Some(Def::Clobber { block: bi as u32, stmt: si as u32 });
                    }
                    if is_self_assign(cx.high, s) {
                        continue;
                    }
                    if let Some(v) = stmt_def(cx.high, s)
                        && cx.slot_of_def(v) == Some(slot)
                    {
                        last[bi] = Some(Def::Stmt { block: bi as u32, stmt: si as u32, var: v });
                    }
                }
            }
            last[cx.nb] = Some(entry_var.get(&slot).map_or(Def::Undef, |&v| Def::Entry(v)));
            let mut outs: Vec<Vec<Def>> = vec![Vec::new(); cx.nb + 1];
            let mut changed = true;
            while changed {
                changed = false;
                for &b in &order {
                    let new = match last[b] {
                        Some(d) => vec![d],
                        None => union_of_preds(&cx.pred[b], &outs, &mut seen),
                    };
                    if new != outs[b] {
                        total = total - outs[b].len() + new.len();
                        if total > limit {
                            return None;
                        }
                        outs[b] = new;
                        changed = true;
                    }
                }
            }
            out.insert(slot, outs);
        }
        Some(ReachingDefs { out })
    }

    pub(super) fn at_entry(&self, cx: &Cx<'_>, b: usize, slot: u64) -> Vec<Def> {
        let Some(outs) = self.out.get(&slot) else { return Vec::new() };
        union_of_preds(&cx.pred[b], outs, &mut FxHashSet::default())
    }

    pub(super) fn at_exit(&self, b: usize, slot: u64) -> Vec<Def> {
        self.out.get(&slot).map(|o| o[b].clone()).unwrap_or_default()
    }
}

/// Объединение определений на выходе предшественников в порядке первого
/// появления (как прежний поиск повтора по списку, но без квадрата).
pub(super) fn union_of_preds(
    preds: &[usize],
    outs: &[Vec<Def>],
    seen: &mut FxHashSet<Def>,
) -> Vec<Def> {
    seen.clear();
    let mut acc: Vec<Def> = Vec::new();
    for &p in preds {
        for d in &outs[p] {
            if seen.insert(*d) {
                acc.push(*d);
            }
        }
    }
    acc
}

impl Cx<'_> {
    /// Слот, который пишет определение переменной `v` (только `LiveOut`).
    pub(super) fn slot_of_def(&self, v: VarId) -> Option<u64> {
        let var = self.vars.get(v.index())?;
        match var.origin {
            VarOrigin::LiveOut { slot } if !self.is_sp_fp(var) => Some(slot),
            _ => None,
        }
    }
}
