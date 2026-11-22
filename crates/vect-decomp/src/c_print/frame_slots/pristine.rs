//! Loads of a stack parameter's slot that read its entry value: the printed
//! statement `aN = <slot>` says nothing and is dropped.
//!
//! High names a load of a stack argument slot `aN` only when no write can
//! reach the slot before it (`high::param_slots`). The printer does not take
//! that on trust: it asks the same question again over the statements it
//! prints — a store into the slot's bytes, a store through an address that
//! may point into the frame, an escaped frame address reaching the slot —
//! and drops `aN = <slot>` only when the answer agrees. Otherwise the
//! load is a local ([`localize_unproven_param_loads`]): the printer's frame
//! escape set is wider than High's (a mask-selected local address may reach
//! any slot), and the value is then the slot's at the load, under a name of
//! its own.
use super::super::frame_use::{may_point_into_frame, single_defs};
use super::*;
use crate::signature::ParamLoc;
use crate::write_reach::WriteReach;

impl FrameUse {
    /// Variables of stack parameters whose only definition is a load of the
    /// parameter's own slot (at the parameter's width) that no write can
    /// reach first.
    pub(super) fn pristine_param_loads(
        &self,
        high: &HighFunc,
        abi: &Abi,
        sig: &Signature,
        prologue: &[Stmt],
    ) -> HashSet<VarId> {
        let mut out = HashSet::new();
        // Each parameter variable's definitions: `(block, position, source)`;
        // a call result has no source.
        let mut defs: HashMap<VarId, Vec<(usize, usize, Option<ExprId>)>> = HashMap::new();
        let is_param = |v: VarId| matches!(high.vars[v.index()].origin, VarOrigin::Param { .. });
        for (bi, b) in high.blocks.iter().enumerate() {
            for (si, s) in b.stmts.iter().enumerate() {
                match *s {
                    Stmt::Assign { dst, src, .. } if is_param(dst) => {
                        defs.entry(dst).or_default().push((bi, si, Some(src)));
                    }
                    Stmt::Call { ret: Some(r), .. } if is_param(r) => {
                        defs.entry(r).or_default().push((bi, si, None));
                    }
                    _ => {}
                }
            }
        }
        // A prologue copy into a parameter is a second definition.
        for s in prologue {
            if let Stmt::Assign { dst, .. } = *s
                && let Some(d) = defs.get_mut(&dst)
            {
                d.push((usize::MAX, 0, None));
            }
        }
        if defs.is_empty() {
            return out;
        }
        let idx: HashMap<BlockId, usize> =
            high.blocks.iter().enumerate().map(|(i, b)| (b.id, i)).collect();
        let succs: Vec<Vec<usize>> = high
            .blocks
            .iter()
            .map(|b| b.succs.iter().filter_map(|s| idx.get(s).copied()).collect())
            .collect();
        let single = single_defs(high, prologue);
        let overlaps = |a: i64, asz: i64, b: i64, bsz: i64| a < b + bsz && b < a + asz;
        for (v, sites) in defs {
            let [(bi, si, Some(src))] = sites[..] else { continue };
            let VarOrigin::Param { index } = high.vars[v.index()].origin else { continue };
            let Some((k, width)) = sig.params.iter().find_map(|p| match p.loc {
                ParamLoc::Stack { offset } if p.index == index => Some((offset, p.size)),
                _ => None,
            }) else {
                continue;
            };
            let ExprKind::Load { addr, size, class } = *high.expr(src) else { continue };
            if size != width || frame_slot(high, addr, class, abi) != Some(k) {
                continue;
            }
            let bytes = i64::from(width.max(1));
            if self.escaped.reaches(k, bytes) {
                continue;
            }
            let mut writes = Vec::new();
            for (wb, b) in high.blocks.iter().enumerate() {
                for (ws, s) in b.stmts.iter().enumerate() {
                    let Stmt::Store { addr, size, class, .. } = *s else { continue };
                    let hit = match frame_slot(high, addr, class, abi) {
                        Some(o) => overlaps(o, i64::from(size.max(1)), k, bytes),
                        None => may_point_into_frame(high, abi, &single, addr),
                    };
                    if hit {
                        writes.push((wb, ws));
                    }
                }
            }
            if !WriteReach::new(&succs, writes).reaches(bi, si) {
                out.insert(v);
            }
        }
        out
    }
}

/// Stack parameter variables High named `aN` whose every definition is a
/// load of the parameter's own slot, but whose load the printer does not see
/// reading the slot unchanged ([`FrameUse::pristine`]): each becomes a local
/// under a name of its own. Its value is the slot's at the load, which is
/// what `vK = sN;` prints; under `aN` it would read as the entry value. A
/// parameter variable with any other definition stays, and the
/// parameter-write check refuses the text ([`crate::parameter_writes`]).
pub(in crate::c_print) fn localize_unproven_param_loads(
    high: &mut HighFunc,
    frame: &FrameUse,
    abi: &Abi,
    sig: &Signature,
    prologue: &[Stmt],
) {
    let own_slot = |high: &HighFunc, v: VarId, src: ExprId| {
        let VarOrigin::Param { index } = high.vars[v.index()].origin else { return false };
        let ExprKind::Load { addr, class, .. } = *high.expr(src) else { return false };
        let k = frame_slot(high, addr, class, abi);
        sig.params
            .iter()
            .any(|p| p.index == index && Some(p.loc) == k.map(|offset| ParamLoc::Stack { offset }))
    };
    // Per parameter variable: every definition is an own-slot load.
    let mut only_loads: HashMap<VarId, bool> = HashMap::new();
    for s in high.blocks.iter().flat_map(|b| &b.stmts).chain(prologue) {
        let (dst, load) = match *s {
            Stmt::Assign { dst, src, .. } => (dst, own_slot(high, dst, src)),
            Stmt::Call { ret: Some(dst), .. } => (dst, false),
            _ => continue,
        };
        if matches!(high.vars[dst.index()].origin, VarOrigin::Param { .. }) {
            *only_loads.entry(dst).or_insert(true) &= load;
        }
    }
    let mut demote: Vec<VarId> = only_loads
        .into_iter()
        .filter(|&(v, loads)| loads && !frame.pristine.contains(&v))
        .map(|(v, _)| v)
        .collect();
    demote.sort_by_key(|v| v.index());
    for v in demote {
        let base = format!("v{}", v.index());
        let taken = |name: &str| high.vars.iter().any(|x| x.name == name);
        let name = if taken(&base) {
            (2..).map(|j| format!("{base}_{j}")).find(|c| !taken(c)).expect("unbounded")
        } else {
            base
        };
        let var = &mut high.vars[v.index()];
        var.origin = VarOrigin::Scratch;
        var.name = name;
        var.hint = crate::out_of_ssa::integer_hint(var.hint);
    }
}
