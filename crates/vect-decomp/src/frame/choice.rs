//! Выбор между адресами: значение с `Lost`, которое на деле — одно из
//! нескольких известных мест кадра или указатель не в кадр.
//!
//! `obj = l_strton(obj, &v) ? &v : obj` (`luaV_tointeger`, MSVC x86 `lea
//! edx, [esp+8]; cmove edx, esi`): φ или выборка по маске сливает
//! `Known(k)` с `Top`, решётка даёт `Lost`, и каждый доступ через `obj`
//! был «смещение потеряно» — функция неполна, хотя ничего не потеряно:
//! адрес — либо `SP + k`, либо чужая память.
//!
//! [`choices`] — побочный анализ поверх готового `rel`: для каждого `Lost`
//! — множество кандидатов `SP + k` (`Known`; `Indexed` — база с неизвестной
//! протяжённостью) и флаг «или не в кадр» (`Top`). `rel` не меняется: для
//! всех его потребителей значение по-прежнему `Lost`, и они остаются
//! консервативными. Кандидатов используют двое:
//! - доступ по такому адресу записывается как возможный доступ в каждый
//!   слот-кандидат, без диагностики (слот читается или пишется — может
//!   быть, и этого достаточно, чтобы он не стал «только записанным»);
//! - утечка такого значения ([`super::frame_escapes`]) — его кандидаты, а
//!   не `Lost`, и смещения возможных доступов тоже: нижняя граница утёкших
//!   адресов не выше ни одного из них.
//!
//! Правила (значение — `Lost`; вход `Known`/`Indexed`/`Top` — сам себе
//! кандидат, `Bottom` — нейтрален в φ):
//! - φ — объединение аргументов;
//! - `Copy`, `SubPiece(v, 0)`, `Piece(_, lo)`, расширения ширины указателя
//!   — как у входа; `IntAdd`/`IntSub` с константой — сдвиг кандидатов;
//!   `IntAdd` с не-кадровым слагаемым (`Top`) — кандидаты становятся
//!   индексированными;
//! - выборка `cmov`: `IntOr(IntAnd(x, m), IntAnd(y, IntNot(m)))` при `m =
//!   IntNegate(IntZExt(p))`, `p` — предикат: `m` равно `0` или `-1`, и
//!   результат — ровно `x` или `y`; объединение `x` и `y`;
//! - всё остальное (маска `and esp, -16`, сложение двух адресов кадра…) —
//!   смещение действительно потеряно, кандидатов нет.
//!
//! Больше [`MAX_CANDIDATES`] кандидатов (указатель, шагающий по кадру
//! через φ) — тоже потеря. Выровненный кадр ([`super::Realign`]) анализ
//! не ведёт: кандидаты из двух систем отсчёта он не различает.

use super::*;

/// Больше кандидатов — смещение потеряно.
const MAX_CANDIDATES: usize = 8;

/// Значение `value` (индекс `ValueId`) с `Rel::Lost` — одно из `offsets`
/// (`SP на входе + k`; `true` — база с неизвестной протяжённостью, как у
/// `Rel::Indexed`) или, при `foreign`, адрес не в кадр.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Choice {
    pub value: usize,
    /// По возрастанию, без повторов; не пусто.
    pub offsets: Vec<(i64, bool)>,
    pub foreign: bool,
}

impl Choice {
    /// Кандидаты как `Rel`: `Known(k)` или `Indexed(k)`.
    pub fn rels(&self) -> impl Iterator<Item = Rel> + '_ {
        self.offsets.iter().map(|&(k, i)| if i { Rel::Indexed(k) } else { Rel::Known(k) })
    }
}

/// Кандидаты значения в ходе неподвижной точки: `Bottom < Set ⊆ … < Gone`.
#[derive(Clone, Debug, PartialEq, Eq)]
enum St {
    Bottom,
    Set { offsets: Vec<(i64, bool)>, foreign: bool },
    Gone,
}

impl St {
    fn join(self, other: &St) -> St {
        match (self, other) {
            (St::Gone, _) | (_, St::Gone) => St::Gone,
            (St::Bottom, s) => s.clone(),
            (s, St::Bottom) => s,
            (St::Set { mut offsets, foreign }, St::Set { offsets: o, foreign: f }) => {
                offsets.extend_from_slice(o);
                St::set(offsets, foreign || *f)
            }
        }
    }

    fn set(mut offsets: Vec<(i64, bool)>, foreign: bool) -> St {
        offsets.sort_unstable();
        offsets.dedup();
        if offsets.len() > MAX_CANDIDATES { St::Gone } else { St::Set { offsets, foreign } }
    }

    fn map(self, f: impl Fn((i64, bool)) -> Option<(i64, bool)>) -> St {
        match self {
            St::Set { offsets, foreign } => {
                match offsets.into_iter().map(f).collect::<Option<Vec<_>>>() {
                    Some(o) => St::set(o, foreign),
                    None => St::Gone,
                }
            }
            s => s,
        }
    }

    fn shift(self, d: i64) -> St {
        self.map(|(k, i)| Some((k.checked_add(d)?, i)))
    }

    /// Только «не в кадр» — значение `Top`.
    fn is_foreign_only(&self) -> bool {
        matches!(self, St::Set { offsets, foreign: true } if offsets.is_empty())
    }
}

/// Кандидаты каждого `Lost`-значения, у которого они есть, по возрастанию
/// `value`. Пусто без `Lost`.
pub(super) fn choices(
    ssa: &SsaFunc,
    abi: &Abi,
    rel: &[Rel],
    meter: &mut Meter,
) -> Result<Vec<Choice>, Exhausted> {
    if !rel.contains(&Rel::Lost) {
        return Ok(Vec::new());
    }
    let consts = consts::values(ssa);
    let defs = definitions(ssa);
    let mut st = vec![St::Bottom; ssa.values.len()];
    loop {
        meter.tick()?;
        let mut changed = false;
        for b in &ssa.blocks {
            for phi in &b.phis {
                meter.spend_ops(1)?;
                if rel_of(rel, phi.output) != Rel::Lost {
                    continue;
                }
                let new =
                    phi.args.iter().fold(St::Bottom, |acc, (_, a)| acc.join(&of(rel, &st, *a)));
                changed |= raise(&mut st, phi.output, new);
            }
            for op in &b.ops {
                meter.spend_ops(1)?;
                let Some(out) = op.output else { continue };
                if rel_of(rel, out) != Rel::Lost {
                    continue;
                }
                let new = transfer_choice(ssa, abi, rel, &consts, &defs, &st, op, out);
                changed |= raise(&mut st, out, new);
            }
        }
        if !changed {
            break;
        }
    }
    Ok(st
        .into_iter()
        .enumerate()
        .filter_map(|(value, s)| match s {
            St::Set { offsets, foreign } if !offsets.is_empty() => {
                Some(Choice { value, offsets, foreign })
            }
            _ => None,
        })
        .collect())
}

/// Поднять состояние значения до `old ⊔ new` — так оно только растёт, и
/// неподвижная точка достигается (потолок кандидатов конечен).
fn raise(st: &mut [St], v: ValueId, new: St) -> bool {
    let Some(slot) = st.get_mut(v.index()) else { return false };
    let joined = slot.clone().join(&new);
    if *slot == joined {
        return false;
    }
    *slot = joined;
    true
}

/// Кандидаты входа: по `rel`, а для `Lost` — посчитанные.
fn of(rel: &[Rel], st: &[St], v: ValueId) -> St {
    match rel_of(rel, v) {
        Rel::Known(k) => St::Set { offsets: vec![(k, false)], foreign: false },
        Rel::Indexed(k) => St::Set { offsets: vec![(k, true)], foreign: false },
        Rel::Top => St::Set { offsets: Vec::new(), foreign: true },
        Rel::Bottom => St::Bottom,
        Rel::Lost => st.get(v.index()).cloned().unwrap_or(St::Gone),
    }
}

#[allow(clippy::too_many_arguments)]
fn transfer_choice(
    ssa: &SsaFunc,
    abi: &Abi,
    rel: &[Rel],
    consts: &[Option<u64>],
    defs: &[Option<(usize, usize)>],
    st: &[St],
    op: &SsaOp,
    out: ValueId,
) -> St {
    let ptr = abi.ptr;
    let input = |i: usize| value_in(op, i).map_or(St::Gone, |v| of(rel, st, v));
    let addend = |i: usize| induction::addend(ssa, consts, op, i);
    let ptr_sized = |i: usize| value_in(op, i).and_then(|v| size_of(ssa, v)) == Some(ptr);
    match op.code {
        OpCode::Copy => input(0),
        OpCode::IntAdd => match (addend(1), addend(0)) {
            (Some(c), _) if value_in(op, 0).is_some() => input(0).shift(c),
            (_, Some(c)) if value_in(op, 1).is_some() => input(1).shift(c),
            (None, None) => {
                let (a, b) = (input(0), input(1));
                match (a.is_foreign_only(), b.is_foreign_only()) {
                    (false, true) => a.map(|(k, _)| Some((k, true))),
                    (true, false) => b.map(|(k, _)| Some((k, true))),
                    _ => St::Gone,
                }
            }
            _ => St::Gone,
        },
        OpCode::IntSub => match addend(1) {
            Some(c) if value_in(op, 0).is_some() => match c.checked_neg() {
                Some(d) => input(0).shift(d),
                None => St::Gone,
            },
            _ => St::Gone,
        },
        OpCode::SubPiece if const_in(op, 1) == Some(0) && size_of(ssa, out) == Some(ptr) => {
            input(0)
        }
        OpCode::Piece if ptr_sized(1) => input(1),
        OpCode::IntZExt | OpCode::IntSExt if ptr_sized(0) => input(0),
        OpCode::IntOr => match select(ssa, defs, op) {
            Some((x, y)) => of(rel, st, x).join(&of(rel, st, y)),
            None => St::Gone,
        },
        _ => St::Gone,
    }
}

/// `IntOr(IntAnd(x, m), IntAnd(y, IntNot(m)))` в любом порядке операндов,
/// где `m` — маска предиката ([`predicate_mask`]): `(x, y)`.
fn select(
    ssa: &SsaFunc,
    defs: &[Option<(usize, usize)>],
    op: &SsaOp,
) -> Option<(ValueId, ValueId)> {
    let and_pair = |v: ValueId| {
        let d = def_op(ssa, defs, v)?;
        (d.code == OpCode::IntAnd).then_some((value_in(d, 0)?, value_in(d, 1)?))
    };
    let (a, b) = (and_pair(value_in(op, 0)?)?, and_pair(value_in(op, 1)?)?);
    let not_of = |v: ValueId| {
        let d = def_op(ssa, defs, v)?;
        (d.code == OpCode::IntNot).then(|| value_in(d, 0)).flatten()
    };
    for (p, q) in [(a, b), (b, a)] {
        for (x, m) in [(p.0, p.1), (p.1, p.0)] {
            if !predicate_mask(ssa, defs, m) {
                continue;
            }
            for (y, n) in [(q.0, q.1), (q.1, q.0)] {
                if not_of(n) == Some(m) {
                    return Some((x, y));
                }
            }
        }
    }
    None
}

/// `m = IntNegate(IntZExt(p))`, `p` — однобайтовый предикат: `m` равно `0`
/// или `-1` во всю ширину.
fn predicate_mask(ssa: &SsaFunc, defs: &[Option<(usize, usize)>], m: ValueId) -> bool {
    let Some(neg) = def_op(ssa, defs, m).filter(|d| d.code == OpCode::IntNegate) else {
        return false;
    };
    let Some(z) = value_in(neg, 0) else { return false };
    let Some(ext) = def_op(ssa, defs, z).filter(|d| d.code == OpCode::IntZExt) else {
        return false;
    };
    let Some(p) = value_in(ext, 0) else { return false };
    size_of(ssa, p) == Some(1) && def_op(ssa, defs, p).is_some_and(|d| d.code.is_predicate())
}
