//! Места аргументов прямого вызова при построении VIR-High: по сигнатуре
//! цели или по точке вызова, и операнд, который лежит в месте.

use super::*;

#[derive(Clone, Copy)]
pub(super) enum ArgPlace {
    Reg(Varnode),
    Frame { offset: i64 },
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
            .map(|p| place_from_loc(frame, abi, sites, op.addr, p.loc))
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
fn place_from_loc(frame: &Frame, abi: &Abi, sites: &SiteCtx, at: u64, loc: ParamLoc) -> ArgPlace {
    match loc {
        ParamLoc::Reg(r) => ArgPlace::Reg(r),
        ParamLoc::Stack { offset } => match sites.frame_call(frame, at).and_then(|c| c.sp) {
            Some(sp) => sp
                .checked_sub(i64::from(abi.ptr))
                .and_then(|x| x.checked_add(offset))
                .map_or(ArgPlace::Unknown, |offset| ArgPlace::Frame { offset }),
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
    ArgPlace::Frame { offset }
}

pub(super) fn operand_at_place(
    ssa: &SsaFunc,
    frame: &Frame,
    bi: usize,
    oi: usize,
    place: ArgPlace,
    sites: &SiteCtx,
) -> Option<Operand> {
    match place {
        ArgPlace::Reg(slot) => reaching_in(sites, ssa, ssa.blocks[bi].id, oi, slot)
            .first()
            .copied()
            .map(Operand::Value),
        ArgPlace::Frame { offset } => stored_at(ssa, frame, bi, oi, offset),
        ArgPlace::Unknown => None,
    }
}

fn stored_at(ssa: &SsaFunc, frame: &Frame, bi: usize, oi: usize, offset: i64) -> Option<Operand> {
    for op in ssa.blocks[bi].ops[..oi].iter().rev() {
        if matches!(op.code, OpCode::Call | OpCode::CallInd) {
            break;
        }
        if op.code != OpCode::Store {
            continue;
        }
        let here = match op.inputs.first() {
            Some(Operand::Value(v)) => {
                matches!(frame.rel.get(v.index()), Some(Rel::Known(k)) if *k == offset)
            }
            _ => false,
        };
        if here {
            return op.inputs.get(1).copied();
        }
    }
    None
}
