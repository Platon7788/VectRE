//! Вывод типов по Load/Store High без PDB.
//!
//! Каждый доступ `base+const` размера n даёт поле `f{offset}` на структуре
//! `T_N` параметра-указателя. Копия параметра через Assign (`s8 = a0`) —
//! тот же параметр. Целый параметр без памяти не становится `char *`.

use std::collections::{BTreeMap, HashMap, HashSet};

use vect_ir::OpCode;
use vect_types::{Field, Type, TypeStore};

use crate::high::{AliasClass, ExprId, ExprKind, HighFunc, Stmt, TypeHint, VarId, VarOrigin};

mod copy_identity;
mod frame_identity;

/// Типы агрегатов по Load/Store High. PDB сюда не входит.
pub fn infer(high: &HighFunc) -> TypeStore {
    let aliases = param_hints(high);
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
    frame_width: HashMap<i64, u16>,
    /// Weak shape evidence may choose a checked cast of the current base,
    /// but is never consulted by identity queries.
    hints: Option<Box<ParamAliases>>,
    /// Frame slot of each frame variable in `by_var`, as built: printing
    /// later renames a snapshot of backed frame memory into a local.
    frame_vars: HashMap<VarId, i64>,
}

impl ParamAliases {
    pub(crate) fn of(&self, _high: &HighFunc, var: VarId) -> Option<usize> {
        self.by_var.get(&var).copied()
    }

    /// `var` is parameter `index` everywhere it is read (proven by the caller).
    pub(crate) fn insert_var(&mut self, var: VarId, index: usize) {
        self.by_var.entry(var).or_insert(index);
    }

    /// The frame slot `[offset, offset + width)` no longer holds the
    /// parameter it was hinted to: no shape hint reads through it.
    pub(crate) fn forget_frame_hint(&mut self, offset: i64, width: i64) {
        let Some(hints) = self.hints.as_deref_mut() else { return };
        let inside = |o: i64| (offset..offset + width).contains(&o);
        hints.by_frame.retain(|&o, _| !inside(o));
        let frames = &hints.frame_vars;
        hints.by_var.retain(|v, _| !frames.get(v).is_some_and(|&o| inside(o)));
    }

    pub(crate) fn of_frame(&self, offset: i64) -> Option<usize> {
        self.by_frame.get(&offset).copied()
    }

    fn frame_at(&self, offset: i64, size: u16) -> Option<usize> {
        if self.frame_width.get(&offset).is_some_and(|&width| width != size) {
            return None;
        }
        self.of_frame(offset)
    }
}

/// Address identity for C rewrites. Only immutable, width-preserving copies
/// qualify. A stack home additionally requires entry initialization before
/// every read and exclusion of overlapping or unknown writes.
pub(crate) fn param_aliases(high: &HighFunc) -> ParamAliases {
    let initialized = copy_identity::entry_definitions(high);
    let mut defs: HashMap<VarId, Vec<Option<VarId>>> = HashMap::new();
    for b in &high.blocks {
        for stmt in &b.stmts {
            match stmt {
                Stmt::Assign { dst, src, .. } => {
                    let src = expr_param_var(high, *src).filter(|&v| {
                        hint_size(high.vars[v.index()].hint)
                            == hint_size(high.vars[dst.index()].hint)
                    });
                    defs.entry(*dst).or_default().push(src);
                }
                Stmt::Call { ret: Some(dst), .. } => {
                    defs.entry(*dst).or_default().push(None);
                }
                _ => {}
            }
        }
    }
    let mut by_var: HashMap<VarId, usize> = high
        .vars
        .iter()
        .filter_map(|v| {
            let VarOrigin::Param { index } = v.origin else { return None };
            let unchanged = defs.get(&v.id).is_none_or(|ds| ds.iter().all(|&s| s == Some(v.id)));
            unchanged.then_some((v.id, index))
        })
        .collect();
    let mut copies: Vec<(VarId, VarId)> = defs
        .iter()
        .filter_map(|(&dst, sources)| {
            if sources.len() != 1
                || !initialized.contains(&dst)
                || high.phi.get(dst.index()).copied().unwrap_or(false)
                || matches!(high.vars[dst.index()].origin, VarOrigin::Param { .. })
            {
                return None;
            }
            Some((dst, sources[0]?))
        })
        .collect();
    copies.sort_by_key(|(dst, _)| dst.index());
    // A worklist over copy dependencies avoids quadratic rescanning of chains.
    let mut users: HashMap<VarId, Vec<VarId>> = HashMap::new();
    for (dst, src) in copies {
        if !by_var.contains_key(&dst) {
            users.entry(src).or_default().push(dst);
        }
    }
    let mut work: Vec<VarId> = by_var.keys().copied().collect();
    propagate(&mut by_var, &mut users, &mut work);
    let mut aliases = ParamAliases { by_var, ..ParamAliases::default() };
    let frames = frame_identity::prove(high, &aliases);
    for (&offset, &(index, width)) in &frames {
        aliases.by_frame.insert(offset, index);
        aliases.frame_width.insert(offset, width);
    }
    for v in &high.vars {
        if let VarOrigin::Frame { offset } = v.origin
            && let Some(index) = aliases.frame_at(offset, hint_size(v.hint))
            && aliases.by_var.insert(v.id, index).is_none()
        {
            work.push(v.id);
        }
    }
    for b in &high.blocks {
        for stmt in &b.stmts {
            if let Stmt::Assign { dst, src, .. } = stmt
                && defs.get(dst).is_some_and(|ds| ds.len() == 1)
                && initialized.contains(dst)
                && !high.phi.get(dst.index()).copied().unwrap_or(false)
                && !matches!(high.vars[dst.index()].origin, VarOrigin::Param { .. })
                && let Some((offset, width)) = frame_identity::load(high, *src)
                && width == hint_size(high.vars[dst.index()].hint)
                && let Some(index) = aliases.frame_at(offset, width)
                && aliases.by_var.insert(*dst, index).is_none()
            {
                work.push(*dst);
            }
        }
    }
    propagate(&mut aliases.by_var, &mut users, &mut work);
    aliases.hints = Some(Box::new(param_hints(high)));
    aliases
}

fn propagate(
    by_var: &mut HashMap<VarId, usize>,
    users: &mut HashMap<VarId, Vec<VarId>>,
    work: &mut Vec<VarId>,
) {
    while let Some(src) = work.pop() {
        let index = by_var[&src];
        if let Some(dsts) = users.remove(&src) {
            for dst in dsts {
                if by_var.insert(dst, index).is_none() {
                    work.push(dst);
                }
            }
        }
    }
}

/// Structural hints for aggregate discovery, never proof for address rewrites.
/// Home-slot and field-shape evidence may improve names while addresses in C
/// continue to use the current value through `param_aliases`.
pub(crate) fn param_hints(high: &HighFunc) -> ParamAliases {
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
    // Every definition of every variable: `Some(src)` for a copy of `src`,
    // `None` for anything else (computed value, call result). After out of
    // SSA a local may have several (`p = a0; loop { …; p = p + 8; }`,
    // `v = a0; if (!v) v = g;`); its reads are then not all the parameter.
    let mut defs: HashMap<VarId, Vec<Option<VarId>>> = HashMap::new();
    for b in &high.blocks {
        for s in &b.stmts {
            match s {
                Stmt::Assign { dst, src, .. } => {
                    let v = expr_param_var(high, *src);
                    if let Some(v) = v {
                        assigns.push((*dst, v));
                    }
                    defs.entry(*dst).or_default().push(v);
                }
                Stmt::Call { ret: Some(dst), .. } => defs.entry(*dst).or_default().push(None),
                _ => {}
            }
        }
    }
    let can_alias: HashSet<VarId> = m.keys().copied().chain(assigns.iter().map(|a| a.0)).collect();
    assigns.retain(|(_, v)| can_alias.contains(v));
    let mut poison = HashSet::new();
    let mut changed = true;
    // Shape evidence is optional. Reverse chains must not turn naming into
    // quadratic unbounded work; exhausted hints leave current/raw addresses.
    let mut remaining = 200_000usize;
    while changed {
        changed = false;
        for (dst, src) in &assigns {
            if remaining == 0 {
                return ParamAliases::default();
            }
            remaining -= 1;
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
    // A copy names the parameter only if every definition of it copies the
    // same parameter. Removal cascades to copies of the removed variable.
    // Parameters themselves are left to the reassignment checks of binding.
    let mut changed = true;
    while changed {
        changed = false;
        for (dst, sources) in &defs {
            if matches!(high.vars[dst.index()].origin, VarOrigin::Param { .. }) {
                continue;
            }
            let Some(&idx) = m.get(dst) else { continue };
            if remaining < sources.len() {
                return ParamAliases::default();
            }
            remaining -= sources.len();
            let phi = high.phi.get(dst.index()).copied().unwrap_or(false);
            if phi || sources.iter().any(|s| s.and_then(|s| m.get(&s)) != Some(&idx)) {
                m.remove(dst);
                poison.insert(*dst);
                changed = true;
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
    // A frame offset names the parameter whose stack location it is (x86:
    // after a `double` the index runs behind the word); otherwise a Win64
    // home slot, by position.
    let param_at = |offset: i64| {
        high.params
            .iter()
            .find(|(_, loc)| matches!(loc, crate::signature::ParamLoc::Stack { offset: o } if *o == offset))
            .map(|&(index, _)| index)
            .or_else(|| (ptr == 8).then(|| home_index(offset, ptr)).flatten())
    };
    for v in &high.vars {
        let VarOrigin::Frame { offset } = v.origin else { continue };
        let Some(idx) = param_at(offset) else { continue };
        if !params.contains(&idx) || poison.contains(&v.id) {
            continue;
        }
        m.entry(v.id).or_insert(idx);
        by_frame.entry(offset).or_insert(idx);
    }
    let mut seed_frame = |offset: i64| {
        let Some(idx) = param_at(offset) else { return };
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
    let frame_vars = m
        .keys()
        .filter_map(|&v| match high.vars[v.index()].origin {
            VarOrigin::Frame { offset } => Some((v, offset)),
            _ => None,
        })
        .collect();
    ParamAliases { by_var: m, by_frame, frame_vars, ..ParamAliases::default() }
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
            } if preserves_width(high, e, args) => args[0],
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
    peel_base(high, e, aliases).map(|(index, offset, _)| (index, offset))
}

/// A proven identity may use the parameter name. Shape evidence can only cast
/// the current base expression, retaining every address bit and mutable read.
pub(crate) fn typed_base(
    high: &HighFunc,
    e: ExprId,
    aliases: &ParamAliases,
) -> Option<(usize, u32, Option<ExprId>)> {
    if let Some((index, offset)) = peel_param(high, e, aliases) {
        return Some((index, offset, None));
    }
    let (index, offset, base) = peel_base(high, e, aliases.hints.as_deref()?)?;
    Some((index, offset, Some(base)))
}

fn peel_base(high: &HighFunc, e: ExprId, aliases: &ParamAliases) -> Option<(usize, u32, ExprId)> {
    let mut e = e;
    let mut acc = 0i64;
    for _ in 0..MAX_CHAIN {
        e = match high.expr(e) {
            ExprKind::Var(v) => return Some((aliases.of(high, *v)?, u32::try_from(acc).ok()?, e)),
            ExprKind::Load { class: AliasClass::Frame { offset }, size, .. } => {
                return Some((aliases.frame_at(*offset, *size)?, u32::try_from(acc).ok()?, e));
            }
            ExprKind::Op { code: OpCode::IntAdd, args, size } if args.len() == 2 => {
                match (signed_const(high, args[0]), signed_const(high, args[1])) {
                    (Some(c), None) => {
                        acc = acc.checked_add(c)?;
                        if expr_width(high, args[1]) != *size {
                            return None;
                        }
                        args[1]
                    }
                    (None, Some(c)) => {
                        acc = acc.checked_add(c)?;
                        if expr_width(high, args[0]) != *size {
                            return None;
                        }
                        args[0]
                    }
                    _ => return None,
                }
            }
            ExprKind::Op { code: OpCode::IntSub, args, size } if args.len() == 2 => {
                if expr_width(high, args[0]) != *size {
                    return None;
                }
                acc = acc.checked_sub(signed_const(high, args[1])?)?;
                args[0]
            }
            ExprKind::Op {
                code: OpCode::Copy | OpCode::SubPiece | OpCode::IntZExt | OpCode::IntSExt,
                args,
                ..
            } if preserves_width(high, e, args) => args[0],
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

fn expr_width(high: &HighFunc, e: ExprId) -> u16 {
    match high.expr(e) {
        ExprKind::Var(v) => hint_size(high.vars[v.index()].hint),
        ExprKind::Const { size, .. } | ExprKind::Load { size, .. } | ExprKind::Op { size, .. } => {
            *size
        }
    }
}

fn preserves_width(high: &HighFunc, e: ExprId, args: &[ExprId]) -> bool {
    let Some(&src) = args.first() else { return false };
    if expr_width(high, e) != expr_width(high, src) {
        return false;
    }
    !matches!(high.expr(e), ExprKind::Op { code: OpCode::SubPiece, .. })
        || args
            .get(1)
            .is_some_and(|&offset| matches!(high.expr(offset), ExprKind::Const { value: 0, .. }))
}

#[cfg(test)]
mod tests;
