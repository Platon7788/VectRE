//! Вывод типов по Load/Store High без PDB.
//!
//! Каждый доступ `base+const` размера n даёт поле `f{offset}` на структуре
//! `T_N` параметра-указателя. Целый параметр без памяти не становится `char *`.

use std::collections::BTreeMap;

use vect_ir::OpCode;
use vect_types::{Field, Type, TypeStore};

use crate::high::{ExprId, ExprKind, HighFunc, Stmt, TypeHint, VarId, VarOrigin};

/// Типы агрегатов по Load/Store High. PDB сюда не входит.
pub fn infer(high: &HighFunc) -> TypeStore {
    let mut fields: BTreeMap<usize, BTreeMap<u32, u16>> = BTreeMap::new();
    let mut ptr_size: BTreeMap<usize, u16> = BTreeMap::new();

    for e in &high.exprs {
        if let ExprKind::Load { addr, size, .. } = e
            && *size > 0
        {
            record(high, *addr, *size, &mut fields, &mut ptr_size);
        }
    }
    for b in &high.blocks {
        for s in &b.stmts {
            if let Stmt::Store { addr, size, .. } = s
                && *size > 0
            {
                record(high, *addr, *size, &mut fields, &mut ptr_size);
            }
        }
    }

    let mut store = TypeStore::new();
    for (idx, by_off) in fields {
        if by_off.is_empty() {
            continue;
        }
        let mut layout = Vec::new();
        let mut end = 0u32;
        for (offset, size) in by_off {
            let ty = store.intern(Type::Int { signed: true, size });
            layout.push(Field { name: format!("f{offset}"), offset, ty });
            end = end.max(offset.saturating_add(u32::from(size)));
        }
        let sid =
            store.intern(Type::Struct { name: format!("T_{idx}"), size: end, fields: layout });
        let psz = ptr_size.get(&idx).copied().filter(|&s| s == 4 || s == 8).unwrap_or(8);
        store.intern(Type::Ptr { pointee: sid, size: psz });
    }
    store
}

fn record(
    high: &HighFunc,
    addr: ExprId,
    size: u16,
    fields: &mut BTreeMap<usize, BTreeMap<u32, u16>>,
    ptr_size: &mut BTreeMap<usize, u16>,
) {
    let Some((idx, offset, psz)) = param_base_offset(high, addr) else {
        return;
    };
    fields
        .entry(idx)
        .or_default()
        .entry(offset)
        .and_modify(|old| *old = (*old).max(size))
        .or_insert(size);
    ptr_size.entry(idx).or_insert(psz);
}

fn param_base_offset(high: &HighFunc, addr: ExprId) -> Option<(usize, u32, u16)> {
    let (var, offset) = peel(high, addr, 0)?;
    let v = high.vars.get(var.index())?;
    let VarOrigin::Param { index } = v.origin else {
        return None;
    };
    Some((index, offset, hint_size(v.hint)))
}

fn hint_size(hint: TypeHint) -> u16 {
    match hint {
        TypeHint::Unsigned { size }
        | TypeHint::Signed { size }
        | TypeHint::Pointer { size }
        | TypeHint::Unknown { size } => size,
    }
}

fn peel(high: &HighFunc, e: ExprId, acc: u64) -> Option<(VarId, u32)> {
    match high.expr(e) {
        ExprKind::Var(v) => Some((*v, u32::try_from(acc).ok()?)),
        ExprKind::Op { code: OpCode::IntAdd, args, .. } if args.len() == 2 => {
            match (const_value(high, args[0]), const_value(high, args[1])) {
                (Some(c), None) => peel(high, args[1], acc.saturating_add(c)),
                (None, Some(c)) => peel(high, args[0], acc.saturating_add(c)),
                _ => None,
            }
        }
        ExprKind::Op { code: OpCode::IntSub, args, .. } if args.len() == 2 => {
            let c = const_value(high, args[1])?;
            peel(high, args[0], acc.saturating_sub(c))
        }
        ExprKind::Op {
            code: OpCode::Copy | OpCode::SubPiece | OpCode::IntZExt | OpCode::IntSExt,
            args,
            ..
        } if !args.is_empty() => peel(high, args[0], acc),
        _ => None,
    }
}

fn const_value(high: &HighFunc, e: ExprId) -> Option<u64> {
    match high.expr(e) {
        ExprKind::Const { value, .. } => Some(*value),
        _ => None,
    }
}
