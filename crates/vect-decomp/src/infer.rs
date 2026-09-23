//! Вывод типов по Load/Store High без PDB.
//!
//! Каждый доступ `base+const` размера n даёт поле `f{offset}` на структуре
//! `T_N` параметра-указателя. Копия параметра через Assign (`s8 = a0`) —
//! тот же параметр. Целый параметр без памяти не становится `char *`.

use std::collections::{BTreeMap, HashMap, HashSet};

use vect_ir::OpCode;
use vect_types::{Field, Type, TypeStore};

use crate::high::{AliasClass, ExprId, ExprKind, HighFunc, Stmt, TypeHint, VarId, VarOrigin};

/// Типы агрегатов по Load/Store High. PDB сюда не входит.
pub fn infer(high: &HighFunc) -> TypeStore {
    let aliases = param_aliases(high);
    let mut fields: BTreeMap<usize, BTreeMap<u32, u16>> = BTreeMap::new();
    let mut ptr_size: BTreeMap<usize, u16> = BTreeMap::new();

    for e in &high.exprs {
        if let ExprKind::Load { addr, size, class } = e
            && *size > 0
            && !matches!(class, AliasClass::Frame { .. })
        {
            record(high, *addr, *size, &aliases, &mut fields, &mut ptr_size);
        }
    }
    for b in &high.blocks {
        for s in &b.stmts {
            if let Stmt::Store { addr, size, class, .. } = s
                && *size > 0
                && !matches!(class, AliasClass::Frame { .. })
            {
                record(high, *addr, *size, &aliases, &mut fields, &mut ptr_size);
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
    aliases: &ParamAliases,
    fields: &mut BTreeMap<usize, BTreeMap<u32, u16>>,
    ptr_size: &mut BTreeMap<usize, u16>,
) {
    let Some((idx, offset, psz)) = param_base_offset(high, addr, aliases) else {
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

/// Копии параметра-указателя: `Param` и слот кадра, куда его записали.
#[derive(Clone, Debug, Default)]
pub(crate) struct ParamAliases {
    by_var: HashMap<VarId, usize>,
    by_frame: HashMap<i64, usize>,
}

impl ParamAliases {
    pub(crate) fn of(&self, high: &HighFunc, var: VarId) -> Option<usize> {
        if let Some(&i) = self.by_var.get(&var) {
            return Some(i);
        }
        match high.vars.get(var.index()).map(|v| v.origin) {
            Some(VarOrigin::Param { index }) => Some(index),
            Some(VarOrigin::Frame { offset }) => self.of_frame(offset),
            _ => None,
        }
    }

    pub(crate) fn of_frame(&self, offset: i64) -> Option<usize> {
        self.by_frame.get(&offset).copied()
    }
}

/// Копии параметра-указателя: сам `Param` и `Assign` dst ← этот параметр.
pub(crate) fn param_aliases(high: &HighFunc) -> ParamAliases {
    let mut m = HashMap::new();
    for v in &high.vars {
        if let VarOrigin::Param { index } = v.origin {
            m.insert(v.id, index);
        }
    }
    // Сквозь `Copy`/сужения/расширения источник `Assign` снимается до `Var`
    // одинаково на каждом проходе — снятие не зависит от `m`. Поэтому
    // проходы идут по заранее собранным парам `(dst, src-var)` в порядке
    // операторов (DEC-12: раньше — все операторы и снятие выражения на каждом
    // проходе). В список идут только пары, чей источник может оказаться в
    // `m`: параметр или `dst` другой пары. Остальные на любом проходе
    // пропускались бы, так что результат тот же.
    let mut assigns: Vec<(VarId, VarId)> = Vec::new();
    for b in &high.blocks {
        for s in &b.stmts {
            let Stmt::Assign { dst, src, .. } = s else { continue };
            if let Some(v) = expr_param_var(high, *src) {
                assigns.push((*dst, v));
            }
        }
    }
    let can_alias: HashSet<VarId> = m.keys().copied().chain(assigns.iter().map(|a| a.0)).collect();
    assigns.retain(|(_, v)| can_alias.contains(v));
    let mut poison = HashSet::new();
    let mut changed = true;
    while changed {
        changed = false;
        for (dst, src) in &assigns {
            if poison.contains(dst) {
                continue;
            }
            let Some(&idx) = m.get(src) else { continue };
            match m.get(dst) {
                Some(&old) if old == idx => {}
                Some(_) => {
                    m.remove(dst);
                    poison.insert(*dst);
                    changed = true;
                }
                None => {
                    m.insert(*dst, idx);
                    changed = true;
                }
            }
        }
    }
    let mut by_frame = HashMap::new();
    let mut frame_poison = HashSet::new();
    for v in &high.vars {
        let VarOrigin::Frame { offset } = v.origin else { continue };
        let Some(&idx) = m.get(&v.id) else { continue };
        if frame_poison.contains(&offset) {
            continue;
        }
        match by_frame.get(&offset) {
            Some(&old) if old != idx => {
                by_frame.remove(&offset);
                frame_poison.insert(offset);
            }
            None => {
                by_frame.insert(offset, idx);
            }
            _ => {}
        }
    }
    let params: HashSet<usize> = high
        .vars
        .iter()
        .filter_map(|v| match v.origin {
            VarOrigin::Param { index } => Some(index),
            _ => None,
        })
        .collect();
    let ptr = high
        .vars
        .iter()
        .find_map(|v| match v.origin {
            VarOrigin::Param { .. } => Some(hint_size(v.hint)),
            _ => None,
        })
        .filter(|&s| s == 4 || s == 8)
        .unwrap_or(8);
    for v in &high.vars {
        let VarOrigin::Frame { offset } = v.origin else { continue };
        let Some(idx) = home_index(offset, ptr) else { continue };
        if !params.contains(&idx) {
            continue;
        }
        m.entry(v.id).or_insert(idx);
        by_frame.entry(offset).or_insert(idx);
    }
    let mut seed_frame = |offset: i64| {
        let Some(idx) = home_index(offset, ptr) else { return };
        if params.contains(&idx) {
            by_frame.entry(offset).or_insert(idx);
        }
    };
    for e in &high.exprs {
        if let ExprKind::Load { class: AliasClass::Frame { offset }, .. } = e {
            seed_frame(*offset);
        }
    }
    for b in &high.blocks {
        for s in &b.stmts {
            if let Stmt::Store { class: AliasClass::Frame { offset }, .. } = s {
                seed_frame(*offset);
            }
        }
    }
    ParamAliases { by_var: m, by_frame }
}

fn home_index(offset: i64, ptr: u16) -> Option<usize> {
    let ptr = i64::from(ptr);
    if offset <= 0 || ptr == 0 || offset % ptr != 0 {
        return None;
    }
    usize::try_from(offset / ptr - 1).ok()
}

/// Шагов по цепочке копий/расширений и `± const`: цепочку задаёт вход.
const MAX_CHAIN: usize = 4096;

/// `Var` под `Copy`/`SubPiece`/`IntZExt`/`IntSExt` — не глубже `MAX_CHAIN`.
fn expr_param_var(high: &HighFunc, e: ExprId) -> Option<VarId> {
    let mut e = e;
    for _ in 0..MAX_CHAIN {
        e = match high.expr(e) {
            ExprKind::Var(v) => return Some(*v),
            ExprKind::Op {
                code: OpCode::Copy | OpCode::SubPiece | OpCode::IntZExt | OpCode::IntSExt,
                args,
                ..
            } if !args.is_empty() => args[0],
            _ => return None,
        };
    }
    None
}

fn param_base_offset(
    high: &HighFunc,
    addr: ExprId,
    aliases: &ParamAliases,
) -> Option<(usize, u32, u16)> {
    let (idx, offset) = peel_param(high, addr, aliases)?;
    let psz = high
        .vars
        .iter()
        .find_map(|v| match v.origin {
            VarOrigin::Param { index } if index == idx => Some(hint_size(v.hint)),
            _ => None,
        })
        .unwrap_or(8);
    Some((idx, offset, psz))
}

/// База `param+const`: переменная параметра, слот дома или Load этого слота.
///
/// Смещение копится знаковым `i64`: константа читается со знаком своей
/// ширины (`p + 0xFFFFFFF8` на x86 — это `p - 8`), переполнение — `None`.
/// Отрицательное итоговое смещение (`CONTAINING_RECORD`, `p - 8`) — не поле
/// структуры по `p`: `None`, а не насыщение в ноль, которое выдавало
/// `p - 8` за доступ к полю `f0`.
pub(crate) fn peel_param(
    high: &HighFunc,
    e: ExprId,
    aliases: &ParamAliases,
) -> Option<(usize, u32)> {
    let mut e = e;
    let mut acc = 0i64;
    for _ in 0..MAX_CHAIN {
        e = match high.expr(e) {
            ExprKind::Var(v) => return Some((aliases.of(high, *v)?, u32::try_from(acc).ok()?)),
            ExprKind::Load { class: AliasClass::Frame { offset }, .. } => {
                return Some((aliases.of_frame(*offset)?, u32::try_from(acc).ok()?));
            }
            ExprKind::Op { code: OpCode::IntAdd, args, .. } if args.len() == 2 => {
                match (signed_const(high, args[0]), signed_const(high, args[1])) {
                    (Some(c), None) => {
                        acc = acc.checked_add(c)?;
                        args[1]
                    }
                    (None, Some(c)) => {
                        acc = acc.checked_add(c)?;
                        args[0]
                    }
                    _ => return None,
                }
            }
            ExprKind::Op { code: OpCode::IntSub, args, .. } if args.len() == 2 => {
                acc = acc.checked_sub(signed_const(high, args[1])?)?;
                args[0]
            }
            ExprKind::Op {
                code: OpCode::Copy | OpCode::SubPiece | OpCode::IntZExt | OpCode::IntSExt,
                args,
                ..
            } if !args.is_empty() => args[0],
            _ => return None,
        };
    }
    None
}

/// Константа со знаком своей ширины.
fn signed_const(high: &HighFunc, e: ExprId) -> Option<i64> {
    match high.expr(e) {
        ExprKind::Const { value, size } => Some(match size {
            1 => i64::from(*value as u8 as i8),
            2 => i64::from(*value as u16 as i16),
            4 => i64::from(*value as u32 as i32),
            _ => *value as i64,
        }),
        _ => None,
    }
}

fn hint_size(hint: TypeHint) -> u16 {
    match hint {
        TypeHint::Unsigned { size }
        | TypeHint::Signed { size }
        | TypeHint::Pointer { size }
        | TypeHint::Unknown { size } => size,
    }
}
