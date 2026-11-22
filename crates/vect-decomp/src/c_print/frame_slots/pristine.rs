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

/// Work limit of [`FrameUse::pristine_param_loads`]: statements times the
/// stack parameter slots it answers for. Past it no load is pristine — every
/// own-slot load becomes a local ([`localize_unproven_param_loads`]) and no
/// slot binds to `aN`, the direction that never names a wrong value.
pub(in crate::c_print) const MAX_PRISTINE_WORK: usize = 1 << 24;

/// A candidate load of a stack parameter's slot: `(variable, block,
/// position)` of its one definition.
type SlotLoad = (VarId, usize, usize);

/// What a High `Store` may write, classified once per function.
#[derive(Clone, Copy)]
enum StoreHit {
    /// The frame bytes `[offset, offset + size)`.
    Slot(i64, i64),
    /// An address that may point anywhere into the frame
    /// ([`may_point_into_frame`]).
    Frame,
}

impl FrameUse {
    /// Variables of stack parameters whose only definition is a load of the
    /// parameter's own slot (at the parameter's width) that no write can
    /// reach first.
    ///
    /// The candidates are grouped by slot: each `Store` is classified once
    /// (a slot it names, or an address that may point into the frame), and
    /// one write set and one [`WriteReach`] per slot answer every variable
    /// loading it — as `high::param_slots` does once per slot. Above
    /// [`MAX_PRISTINE_WORK`] the answer is empty.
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
        let mut stmts = 0usize;
        for (bi, b) in high.blocks.iter().enumerate() {
            stmts += b.stmts.len();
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
            if let Stmt::Assign { dst, .. } | Stmt::Call { ret: Some(dst), .. } = *s
                && let Some(d) = defs.get_mut(&dst)
            {
                d.push((usize::MAX, 0, None));
            }
        }
        // Candidates by slot `(offset, width)`: `(variable, block, position)`
        // of the one own-slot load defining each.
        let mut by_slot: HashMap<(i64, u16), Vec<SlotLoad>> = HashMap::new();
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
            if self.escaped.reaches(k, i64::from(width.max(1))) {
                continue;
            }
            by_slot.entry((k, width)).or_default().push((v, bi, si));
        }
        if by_slot.is_empty()
            || stmts.saturating_add(high.blocks.len()).saturating_mul(by_slot.len())
                > MAX_PRISTINE_WORK
        {
            return out;
        }
        let single = single_defs(high, prologue);
        let mut stores: Vec<(usize, usize, StoreHit)> = Vec::new();
        for (wb, b) in high.blocks.iter().enumerate() {
            for (ws, s) in b.stmts.iter().enumerate() {
                let Stmt::Store { addr, size, class, .. } = *s else { continue };
                let hit = match frame_slot(high, addr, class, abi) {
                    Some(o) => StoreHit::Slot(o, i64::from(size.max(1))),
                    None if may_point_into_frame(high, abi, &single, addr) => StoreHit::Frame,
                    None => continue,
                };
                stores.push((wb, ws, hit));
            }
        }
        let idx: HashMap<BlockId, usize> =
            high.blocks.iter().enumerate().map(|(i, b)| (b.id, i)).collect();
        let succs: Vec<Vec<usize>> = high
            .blocks
            .iter()
            .map(|b| b.succs.iter().filter_map(|s| idx.get(s).copied()).collect())
            .collect();
        for ((k, width), loads) in by_slot {
            let bytes = i64::from(width.max(1));
            let writes = stores.iter().filter_map(|&(wb, ws, hit)| {
                let reaches = match hit {
                    StoreHit::Slot(o, size) => o < k + bytes && k < o + size,
                    StoreHit::Frame => true,
                };
                reaches.then_some((wb, ws))
            });
            let reach = WriteReach::new(&succs, writes);
            out.extend(
                loads.into_iter().filter(|&(_, bi, si)| !reach.reaches(bi, si)).map(|l| l.0),
            );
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
