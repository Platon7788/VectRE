//! Места аргументов прямого вызова при построении VIR-High: по сигнатуре
//! цели или по точке вызова, и операнд, который лежит в месте.

use super::*;

#[derive(Clone, Copy)]
pub(super) enum ArgPlace {
    Reg(Varnode),
    Frame { offset: i64, size: u16 },
    Unknown,
}

pub(super) fn arg_places(
    ssa: &SsaFunc,
    frame: &Frame,
    abi: &Abi,
    callees: &[(u64, Signature)],
    op: &SsaOp,
    sites: &SiteCtx,
) -> Vec<ArgPlace> {
    let target = match (op.code, op.inputs.first()) {
        (OpCode::Call, Some(Operand::Const { value, .. })) => Some(*value),
        _ => None,
    };
    if let Some(addr) = target
        && let Some(sig) = sites.callee(callees, addr)
    {
        return sig
            .params
            .iter()
            .map(|p| place_from_loc(frame, abi, sites, op.addr, p.loc, p.size))
            .collect();
    }
    let Some(site) = caller_site_in(sites, ssa, frame, abi, op.addr) else {
        return Vec::new();
    };
    site.placed
        .iter()
        .map(|&(i, kind)| place_from_placed(frame, abi, sites, op.addr, i, kind))
        .collect()
}

/// MEM-1b: место вызова в кадре — по индексу `sites` (у входа h3 150 000
/// вызовов: поиск по `Frame::calls` на каждый был квадратом).
fn place_from_loc(
    frame: &Frame,
    abi: &Abi,
    sites: &SiteCtx,
    at: u64,
    loc: ParamLoc,
    size: u16,
) -> ArgPlace {
    match loc {
        ParamLoc::Reg(r) => ArgPlace::Reg(r),
        ParamLoc::Stack { offset } => match sites.frame_call(frame, at).and_then(|c| c.sp) {
            Some(sp) => sp
                .checked_sub(i64::from(abi.ptr))
                .and_then(|x| x.checked_add(offset))
                .map_or(ArgPlace::Unknown, |offset| ArgPlace::Frame { offset, size }),
            None => ArgPlace::Unknown,
        },
    }
}

fn place_from_placed(
    frame: &Frame,
    abi: &Abi,
    sites: &SiteCtx,
    at: u64,
    index: usize,
    kind: ValueKind,
) -> ArgPlace {
    let int = if abi.bits == 64 { abi.int_args } else { abi.fastcall_args };
    let reg = match kind {
        ValueKind::Int => int.get(index),
        ValueKind::Float => abi.float_args.get(index),
    };
    if let Some(&r) = reg {
        return ArgPlace::Reg(r);
    }
    let Some(c) = sites.frame_call(frame, at) else {
        return ArgPlace::Unknown;
    };
    let Some(sp) = c.sp else {
        return ArgPlace::Unknown;
    };
    let ptr = i64::from(abi.ptr);
    let base = if abi.bits == 64 { 4 } else { 0 };
    // Смещение SP — вход: без переполнения, иначе место неизвестно (DEC-18).
    let Some(offset) = i64::try_from(index)
        .ok()
        .and_then(|i| i.checked_sub(base))
        .and_then(|i| i.checked_mul(ptr))
        .and_then(|d| sp.checked_add(abi.shadow)?.checked_add(d))
    else {
        return ArgPlace::Unknown;
    };
    let size = c.stack_args.iter().find(|a| a.index == index).map_or(abi.ptr, |a| a.size);
    ArgPlace::Frame { offset, size }
}

pub(super) fn operand_at_place(
    ssa: &SsaFunc,
    frame: &Frame,
    bi: usize,
    oi: usize,
    place: ArgPlace,
    sites: &SiteCtx,
    meter: &mut Meter,
) -> Option<Operand> {
    match place {
        ArgPlace::Reg(slot) => reaching_in(sites, ssa, ssa.blocks[bi].id, oi, slot)
            .first()
            .copied()
            .map(Operand::Value),
        ArgPlace::Frame { offset, size } => stored_at(ssa, frame, bi, oi, offset, size, meter),
        ArgPlace::Unknown => None,
    }
}

/// Every predecessor must provide the same full-width store. Unknown aliases,
/// calls and loops remain unresolved; the bounded walk never assumes a zero.
fn stored_at(
    ssa: &SsaFunc,
    frame: &Frame,
    bi: usize,
    oi: usize,
    offset: i64,
    size: u16,
    meter: &mut Meter,
) -> Option<Operand> {
    if size == 0 {
        return None;
    }
    let end = offset.checked_add(i64::from(size))?;
    let mut pending = vec![(bi, oi, false)];
    let mut active = HashSet::new();
    let mut proven = HashSet::new();
    let mut result = None;
    while let Some((bi, oi, finish)) = pending.pop() {
        meter.spend_ops(1).ok()?;
        if finish {
            active.remove(&(bi, oi));
            proven.insert((bi, oi));
            continue;
        }
        if proven.contains(&(bi, oi)) {
            continue;
        }
        if !active.insert((bi, oi)) {
            return None;
        }
        let block = ssa.blocks.get(bi)?;
        let mut found = None;
        for op in block.ops.get(..oi)?.iter().rev() {
            meter.spend_ops(1).ok()?;
            if matches!(op.code, OpCode::Call | OpCode::CallInd | OpCode::Intrinsic(_)) {
                return None;
            }
            if op.code != OpCode::Store {
                continue;
            }
            let address = match op.inputs.first()? {
                Operand::Value(v) => match frame.rel.get(v.index())? {
                    Rel::Known(k) => *k,
                    _ => return None,
                },
                // Absolute stores cannot be proven disjoint from the stack.
                Operand::Const { .. } => return None,
            };
            let value = *op.inputs.get(1)?;
            let width = match value {
                Operand::Value(v) => ssa.values.get(v.index())?.size,
                Operand::Const { size, .. } => size,
            };
            let stored_end = address.checked_add(i64::from(width))?;
            if address < end && offset < stored_end {
                if address != offset || width != size {
                    return None;
                }
                found = Some(value);
                break;
            }
        }
        if let Some(value) = found {
            if result.is_some_and(|old| old != value) {
                return None;
            }
            result = Some(value);
            active.remove(&(bi, oi));
            proven.insert((bi, oi));
        } else {
            if block.id == ssa.entry || block.preds.is_empty() {
                return None;
            }
            pending.push((bi, oi, true));
            for pred in &block.preds {
                let mut index = None;
                for (candidate, block) in ssa.blocks.iter().enumerate() {
                    meter.spend_ops(1).ok()?;
                    if block.id == *pred {
                        index = Some(candidate);
                        break;
                    }
                }
                let index = index?;
                pending.push((index, ssa.blocks[index].ops.len(), false));
            }
        }
    }
    result
}

impl Builder<'_> {
    pub(super) fn intern_place(&mut self, bi: usize, oi: usize, place: ArgPlace) -> (ExprId, bool) {
        if let Some(op) =
            operand_at_place(self.ssa, self.frame, bi, oi, place, &self.sites, &mut self.meter)
        {
            return (self.intern_operand(&op), true);
        }
        if self.meter.exhausted().is_some() {
            self.spend();
        }
        let addr = self.ssa.blocks[bi].ops[oi].addr;
        let id = VarId(self.vars.len() as u32);
        let size = match place {
            ArgPlace::Reg(r) => r.size,
            ArgPlace::Frame { size, .. } => size,
            ArgPlace::Unknown => self.abi.ptr,
        };
        self.vars.push(Var {
            id,
            name: format!("unresolved_arg_{}_{}", addr, id.0),
            hint: TypeHint::Unknown { size },
            origin: VarOrigin::Scratch,
        });
        self.phi.push(false);
        self.diagnostics.push(Diagnostic {
            kind: DiagnosticKind::UndefinedRead,
            addr,
            message: "call argument has no unique reaching definition on every CFG path".into(),
        });
        (self.intern(ExprKind::Var(id)), false)
    }
}
