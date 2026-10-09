//! Адреса стека среди переменных High (CS-0, C-06): что из них кадр доказал
//! относительно SP на входе, а что — стек с потерянным смещением.
use super::*;
use crate::frame::Rel;

/// [`HighFunc::stack`] по отношению к SP значений SSA, которые кадр
/// посчитал: переменная — адрес стека, только если **все** её значения
/// такие; `Some(k)` — если у всех одно и то же `Known(k)`.
///
/// `Known` и `Indexed` — адрес стека (`Indexed` — массив в кадре, смещение
/// не одно). `Lost` — «вело род от SP, стало неизвестно что»: у самого SP/FP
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
    // Переменная → (все значения — стек, общее смещение).
    let mut by_var: std::collections::BTreeMap<u32, (bool, Option<Option<i64>>)> =
        std::collections::BTreeMap::new();
    for (i, v) in var_of.iter().enumerate() {
        let Some(v) = *v else { continue };
        let rel = frame.rel.get(i).copied().unwrap_or(Rel::Top);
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
    by_var
        .into_iter()
        .filter_map(|(v, (all, k))| if all { Some((VarId(v), k?)) } else { None })
        .collect()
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
