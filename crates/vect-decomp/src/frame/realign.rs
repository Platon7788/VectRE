//! Выровненный кадр: `and esp, -64` (MSVC x86 под `double`/SSE: `push ebp;
//! mov ebp, esp; and esp, -64; sub esp, N`).
//!
//! После маски SP — `A = (SP входа + base) & -align`: точное значение
//! зависит от SP на входе, но лежит в `(base - align, base]`. Раньше `and`
//! давал `Lost`, и каждый доступ к локальным под выравниванием был
//! «смещение потеряно» (`luaO_pushvfstring` — 148 доступов), а вместе с
//! ними неполной становилась функция и все её вызывающие.
//!
//! Модель: результат маски — `Known(base - align)`, нижняя граница `A`.
//! Значения, выведенные из него, — смещения относительно выровненной базы,
//! сдвинутые на одну и ту же неизвестную поправку `A - (base - align)`:
//! взаимное расположение локальных под выравниванием точное, и они
//! называются слотами, как все. Числа этих значений — не «SP входа + k»,
//! поэтому [`Realign::aligned`] помечает каждое такое значение, и оракул
//! кадра ([`super::check_frame`]) сверяет их по точной формуле
//! `((SP входа + base) & -align) + (k - (base - align))`.
//!
//! Модель принимается, только если ничто не связывает две системы
//! отсчёта — иначе кадр остаётся прежним (`Lost`):
//! - маска одна (одно место выравнивания);
//! - доступ по выровненному адресу — строго ниже `A`: смещение меньше
//!   `base - align` (локальные лежат под выровненным SP; область между `A`
//!   и `base` — набивка, её размер неизвестен);
//! - доступ по адресу от SP входа — не ниже `base` (аргументы, сохранённый
//!   `ebp`, адрес возврата): ниже `base` он мог бы попасть в выровненную
//!   область со сдвигом, которого модель не знает;
//! - φ не сливает выровненное значение с невыровненным.

use super::*;

/// Выровненный кадр функции (`and esp, -N`): результат маски —
/// `Known(base - align)`, нижняя граница выровненного SP; значения,
/// выведенные из него ([`Realign::aligned`]), отсчитаны от неё, а не от SP
/// входа. Модель принята, только если ни один доступ и ни одна φ не
/// связывают две системы отсчёта.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Realign {
    /// Смещение SP (от входа) у маски.
    pub base: i64,
    /// Выравнивание: маска `-align`, `align` — степень двойки.
    pub align: i64,
    /// По индексу `ValueId`: значение выведено из выровненного SP — его
    /// `Known(k)` отсчитан от `base - align`, а не от SP входа.
    pub aligned: Vec<bool>,
}

impl Realign {
    /// Значение `index` — `Known(k)` выровненного кадра: настоящее значение
    /// при SP входа `entry_sp` (по модулю разрядности снаружи).
    pub fn value_of(&self, index: usize, k: i64, entry_sp: u64) -> Option<u64> {
        if !self.aligned.get(index).copied().unwrap_or(false) {
            return None;
        }
        let a = entry_sp.wrapping_add(self.base as u64) & !((self.align as u64).wrapping_sub(1));
        Some(a.wrapping_add(k.wrapping_sub(self.base - self.align) as u64))
    }
}

/// Маска выравнивания: `IntAnd(v, c)` с `v = Known(base)` и `c = -align`,
/// `align` — степень двойки от 8 до 4096. `(выход, base, align)`.
fn mask_of(ssa: &SsaFunc, rel: &[Rel], op: &SsaOp) -> Option<(ValueId, i64, i64)> {
    if op.code != OpCode::IntAnd {
        return None;
    }
    let out = op.output?;
    let (v, c) = match (value_in(op, 0), const_in(op, 1), value_in(op, 1), const_in(op, 0)) {
        (Some(v), Some(c), _, _) | (_, _, Some(v), Some(c)) => (v, c),
        _ => return None,
    };
    let Rel::Known(base) = rel_of(rel, v) else { return None };
    let align = c.checked_neg()?;
    let ok = (8..=4096).contains(&align) && (align as u64).is_power_of_two();
    // Маска во всю ширину указателя: `and esp, -64`, не `and al, …`.
    (ok && size_of(ssa, out) == size_of(ssa, v)).then_some((out, base, align))
}

/// Единственная маска выравнивания функции по первому `rel`.
pub(super) fn find(ssa: &SsaFunc, rel: &[Rel]) -> Option<(ValueId, i64, i64)> {
    let mut found = None;
    for op in ssa.blocks.iter().flat_map(|b| &b.ops) {
        if let Some(m) = mask_of(ssa, rel, op) {
            if found.is_some() {
                return None;
            }
            found = Some(m);
        }
    }
    found
}

/// Какие значения выведены из выровненного SP `start`: вход операции или
/// φ — выровненный, а выход ведёт род от SP. Проходы до неподвижной точки
/// (определения доминируют над использованиями, кроме φ — их и ждём).
fn provenance(
    ssa: &SsaFunc,
    rel: &[Rel],
    start: ValueId,
    meter: &mut Meter,
) -> Result<Vec<bool>, Exhausted> {
    let mut aligned = vec![false; ssa.values.len()];
    if let Some(s) = aligned.get_mut(start.index()) {
        *s = true;
    }
    let from_sp =
        |v: ValueId| matches!(rel_of(rel, v), Rel::Known(_) | Rel::Indexed(_) | Rel::Lost);
    loop {
        meter.tick()?;
        let mut changed = false;
        for b in &ssa.blocks {
            for phi in &b.phis {
                meter.spend_ops(1)?;
                let o = phi.output.index();
                if !aligned[o]
                    && from_sp(phi.output)
                    && phi.args.iter().any(|(_, a)| aligned[a.index()])
                {
                    aligned[o] = true;
                    changed = true;
                }
            }
            for op in &b.ops {
                meter.spend_ops(1)?;
                let Some(out) = op.output else { continue };
                if aligned[out.index()] || !from_sp(out) || op.code == OpCode::Load {
                    continue;
                }
                if carriers(op).any(|v| aligned[v.index()]) {
                    aligned[out.index()] = true;
                    changed = true;
                }
            }
        }
        if !changed {
            return Ok(aligned);
        }
    }
}

/// Входы, от которых операция берёт отношение к SP — те же, что у
/// правил переноса (`transfer`): `Piece` — младшая часть (`mov esp, ebp`
/// собирает слот SP из старшей половины прежнего SP и `ebp`: значение — от
/// `ebp`), `SubPiece`, `Copy`, расширения и `IntSub` — первый вход; прочие —
/// все входы-значения.
fn carriers(op: &SsaOp) -> impl Iterator<Item = ValueId> + '_ {
    let only = match op.code {
        OpCode::Piece => Some(1),
        OpCode::Copy | OpCode::SubPiece | OpCode::IntSub | OpCode::IntZExt | OpCode::IntSExt => {
            Some(0)
        }
        _ => None,
    };
    op.inputs.iter().enumerate().filter_map(move |(i, inp)| match inp {
        Operand::Value(v) if only.is_none_or(|k| k == i) => Some(*v),
        _ => None,
    })
}

/// Условия модели ([модуль](self)) на `rel` с выровненным SP.
fn sound(ssa: &SsaFunc, rel: &[Rel], aligned: &[bool], base: i64, align: i64) -> bool {
    let top = base - align;
    let from_sp =
        |v: ValueId| matches!(rel_of(rel, v), Rel::Known(_) | Rel::Indexed(_) | Rel::Lost);
    for b in &ssa.blocks {
        for phi in &b.phis {
            let mut kinds =
                phi.args.iter().filter(|(_, a)| from_sp(*a)).map(|(_, a)| aligned[a.index()]);
            if let Some(first) = kinds.next()
                && kinds.any(|k| k != first)
            {
                return false;
            }
        }
        for (i, op) in b.ops.iter().enumerate() {
            let write = match op.code {
                OpCode::Load => false,
                OpCode::Store => true,
                _ => continue,
            };
            // Адрес возврата кладёт сам вызов — не доступ функции.
            if write
                && b.ops.get(i + 1).is_some_and(|n| {
                    matches!(n.code, OpCode::Call | OpCode::CallInd) && n.addr == op.addr
                })
            {
                continue;
            }
            let Some(addr) = value_in(op, 0) else { continue };
            let size = if write {
                match op.inputs.get(1) {
                    Some(Operand::Value(v)) => size_of(ssa, *v),
                    Some(Operand::Const { size, .. }) => Some(*size),
                    None => None,
                }
            } else {
                op.output.and_then(|o| size_of(ssa, o))
            };
            let end = |k: i64| k.saturating_add(i64::from(size.unwrap_or(1)));
            let ok = match (rel_of(rel, addr), aligned[addr.index()]) {
                (Rel::Known(k), true) => end(k) <= top,
                (Rel::Indexed(k), true) => k < top,
                (Rel::Known(k) | Rel::Indexed(k), false) => k >= base,
                _ => true,
            };
            if !ok {
                return false;
            }
        }
    }
    true
}

/// `rel` с выровненным кадром и его описание — или `None`, если маски нет,
/// их несколько или модель не проходит условия (кадр остаётся прежним).
pub(super) fn apply(
    ssa: &SsaFunc,
    abi: &Abi,
    rel: &[Rel],
    meter: &mut Meter,
) -> Result<Option<(Vec<Rel>, Realign)>, Exhausted> {
    let Some((out, base, align)) = find(ssa, rel) else { return Ok(None) };
    let mut next = initial(ssa, abi);
    fixpoint_with(ssa, abi, &mut next, Some((out, Rel::Known(base - align))), meter)?;
    let aligned = provenance(ssa, &next, out, meter)?;
    if !sound(ssa, &next, &aligned, base, align) {
        return Ok(None);
    }
    Ok(Some((next, Realign { base, align, aligned })))
}
