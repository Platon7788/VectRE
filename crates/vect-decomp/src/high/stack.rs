//! Адреса стека среди переменных High (CS-0, C-06): что из них кадр доказал
//! относительно SP на входе, а что — стек с потерянным смещением.
use super::*;
use crate::frame::Rel;

/// [`HighFunc::stack`] по отношению к SP значений SSA, которые кадр
/// посчитал: переменная — адрес стека, только если **все** её значения
/// такие; `Some(k)` — если у всех одно и то же `Known(k)`.
///
/// `Known` и `Indexed` — адрес стека (`Indexed` — массив в кадре, смещение
/// не одно); без одного смещения в список попадает только SP/FP. `Lost` — «вело род от SP, стало неизвестно что»: у самого SP/FP
/// это выровненный стек (`and esp, -8`) — адрес; у другой переменной — данные,
/// посчитанные из адреса (`cookie ^ ebp` в `eax` для `__security_cookie`), и
/// печать обязана их вывести, а не спрятать как SP.
pub(super) fn of_frame(
    frame: &Frame,
    var_of: &[Option<VarId>],
    vars: &[Var],
    abi: &Abi,
) -> Vec<(VarId, Option<i64>)> {
    let sp_named = |v: VarId| {
        vars.get(v.index()).is_some_and(|x| {
            matches!(x.origin, VarOrigin::LiveOut { slot } if slot == abi.sp.offset || slot == abi.fp.offset)
        })
    };
    let sp_reg = |v: VarId| {
        vars.get(v.index()).is_some_and(
            |x| matches!(x.origin, VarOrigin::LiveOut { slot } if slot == abi.sp.offset),
        )
    };
    // Переменная → (все значения — стек, общее смещение).
    let mut by_var: std::collections::BTreeMap<u32, (bool, Option<Option<i64>>)> =
        std::collections::BTreeMap::new();
    // Переменные, у которых есть значение с потерянным смещением (`Lost`).
    let mut lost: std::collections::BTreeSet<u32> = std::collections::BTreeSet::new();
    for (i, v) in var_of.iter().enumerate() {
        let Some(v) = *v else { continue };
        let rel = match frame.rel.get(i).copied().unwrap_or(Rel::Top) {
            Rel::Known(k) if !in_own_region(frame, i, k) => Rel::Lost,
            rel => rel,
        };
        if rel == Rel::Lost {
            lost.insert(v.0);
        }
        let here = match rel {
            Rel::Known(k) => Some(Some(k)),
            Rel::Indexed(_) => Some(None),
            Rel::Lost if sp_named(v) => Some(None),
            Rel::Lost | Rel::Top | Rel::Bottom => None,
        };
        let e = by_var.entry(v.0).or_insert((true, None));
        match here {
            None => e.0 = false,
            Some(k) => {
                e.1 = Some(match e.1 {
                    None => k,
                    Some(prev) if prev == k => k,
                    Some(_) => None,
                });
            }
        }
    }
    // Адрес без одного смещения (массив в кадре `Indexed`, разные смещения
    // по путям) — обычное значение: его присваивание печатается
    // (`v146 = &s_m88 + i * 16`), иначе чтение остаётся без определения
    // (arrays-x64-O1 `0x14000103C`; `ebp` строки массива на x86 `-O1`). В
    // списке без смещения остаются сам SP и потерянный адрес (`Lost`).
    by_var
        .into_iter()
        .filter_map(|(v, (all, k))| {
            let k = k?;
            let keep = k.is_some() || sp_reg(VarId(v)) || lost.contains(&v);
            (all && keep).then_some((VarId(v), k))
        })
        .collect()
}

/// A realigned frame ([`crate::frame::Realign`]) counts values derived from
/// the aligned SP from its lower bound `top = base - align`, the others from
/// SP at entry; the frame proves only the aligned ones' accesses below `top`
/// and the others' at or above `base`. A value never dereferenced may still
/// leave its region: an aligned `lea` past the aligned locals (`k > top`), an
/// entry-counted one below the aligned SP (`k <= top`). Its address is then
/// in the other region, at a distance the frame does not know: a stack
/// address whose offset is lost, never a slot of the other region. `k ==
/// top` is the aligned region's own end (one past its top array).
fn in_own_region(frame: &Frame, value: usize, k: i64) -> bool {
    let Some(r) = &frame.realign else { return true };
    let top = r.base - r.align;
    let aligned = r.aligned.get(value).copied().unwrap_or(false);
    aligned == (k <= top)
}

impl HighFunc {
    /// Отношение переменной к стеку: `Some(Some(k))` — SP на входе + k,
    /// `Some(None)` — стек с потерянным смещением, `None` — не стек (или
    /// High без сведений кадра).
    pub fn stack_rel(&self, v: VarId) -> Option<Option<i64>> {
        self.stack.binary_search_by_key(&v.0, |&(x, _)| x.0).ok().map(|i| self.stack[i].1)
    }

    /// Держит ли переменная адрес стека — печать не выводит её присваивания
    /// и записи её значения. По кадру ([`Self::stack`]); у High без сведений
    /// кадра (собранного руками) — по имени регистра: SP или FP.
    pub fn is_stack_var(&self, v: VarId, abi: &crate::abi::Abi) -> bool {
        if !self.stack.is_empty() {
            return self.stack_rel(v).is_some();
        }
        self.vars.get(v.index()).is_some_and(|x| {
            matches!(x.origin, VarOrigin::LiveOut { slot } if slot == abi.sp.offset || slot == abi.fp.offset)
        })
    }
}

/// Переменные, которых кадр не посчитал (временные High: `v5 = rsp - 120`
/// на x64 — значение SSA без регистра), но **каждое** определение которых —
/// `Assign` адреса стека с одним и тем же доказанным смещением: тоже адрес
/// `SP входа + k`. Иначе присваивание такой переменной печать пропускала как
/// «из SP», а чтение оставалось без определения (lu4 `0x18001CD10`:
/// `sub_180001492(…, v5 + 64, 48)`). Переменная с результатом вызова, φ,
/// параметр или значение на входе — не сюда. До неподвижной точки: цепочки
/// `v6 = v5 + 8`.
pub(super) fn close_over_assigns(high: &mut HighFunc, abi: &Abi) {
    let n = high.vars.len();
    let mut other_def = vec![false; n];
    let mut defs: Vec<Vec<ExprId>> = vec![Vec::new(); n];
    for b in &high.blocks {
        for s in &b.stmts {
            match s {
                Stmt::Assign { dst, src, .. } if dst.index() < n => defs[dst.index()].push(*src),
                Stmt::Call { ret: Some(r), .. } if r.index() < n => other_def[r.index()] = true,
                _ => {}
            }
        }
    }
    for &(v, _) in &high.entry_values {
        if v.index() < n {
            other_def[v.index()] = true;
        }
    }
    for (i, v) in high.vars.iter().enumerate() {
        if matches!(v.origin, VarOrigin::Param { .. } | VarOrigin::Frame { .. })
            || high.phi.get(i).copied().unwrap_or(false)
        {
            other_def[i] = true;
        }
    }
    loop {
        let mut added = Vec::new();
        for i in 0..n {
            let v = VarId(i as u32);
            if other_def[i] || defs[i].is_empty() || high.stack_rel(v).is_some() {
                continue;
            }
            let mut k = None;
            let all =
                defs[i].iter().all(|&src| match crate::c_print::stack_offset(high, src, abi) {
                    Some(o) if k.is_none_or(|x| x == o) => {
                        k = Some(o);
                        true
                    }
                    _ => false,
                });
            if all && let Some(k) = k {
                added.push((v, Some(k)));
            }
        }
        if added.is_empty() {
            break;
        }
        high.stack.extend(added);
        high.stack.sort_by_key(|&(v, _)| v.0);
    }
}
