//! Тип C напечатанного выражения — чтобы не печатать приведения, которые C
//! и так делает сам.
//!
//! Каждое выражение печать раньше заворачивала в `(T)(…)`, а каждую
//! константу — в `(T)c`: `*(uint32_t *)((uint32_t)(v24 + (uint32_t)12))`.
//! Теперь печать знает тип C того, что написала ([`CTy`]: как C видит текст,
//! а не как его видит High), и внешнее приведение двуместной операции
//! ставит, только если обычные арифметические преобразования C
//! ([`usual`]) дали бы другой тип: `*(uint32_t *)(v24 + 12)`. Тип узнаётся
//! после печати операндов, поэтому приведение вставляется назад
//! ([`Printer::insert_at`] по метке [`Printer::mark`]).
//!
//! Модель — ABI цели печати: `int` 32 бита, `long long` 64 (MSVC и
//! LP64/LLP64 одинаково для `int`/`long long`; `long` печать не использует).
use super::*;

/// Тип C напечатанного текста: беззнаковое или знаковое целое шириной
/// 1/2/4/8 байт, или неизвестный (указатель, структура, вызов помощника) —
/// при нём приведения остаются.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CTy {
    U(u16),
    I(u16),
    Unknown,
}

/// Синтаксическая форма напечатанного текста: имя или литерал, текст в
/// скобках целиком (двуместная операция без приведения) или прочее
/// (приведение, разыменование, `!x`). Разыменованию и приведению операнд
/// формы «прочее» нужен в скобках.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Shape {
    Atom,
    Paren,
    Other,
}

/// Ничего не известно о напечатанном.
pub(super) const UNKNOWN: (CTy, Shape) = (CTy::Unknown, Shape::Other);

/// Точка в тексте печати, куда можно вставить приведение.
#[derive(Clone, Copy, Debug)]
pub(super) struct Mark {
    at: usize,
    line: u32,
    col: u32,
    spans: usize,
    symbols: usize,
}

impl Printer<'_> {
    /// Метка текущей позиции текста.
    pub(super) fn mark(&self) -> Mark {
        Mark {
            at: self.text.len(),
            line: self.line,
            col: self.col,
            spans: self.spans.len(),
            symbols: self.symbols.len(),
        }
    }

    /// Вставить `s` (без перевода строки) в метку `m`: спаны и имена,
    /// записанные после метки на её строке, сдвигаются вправо.
    pub(super) fn insert_at(&mut self, m: Mark, s: &str) {
        debug_assert!(!s.contains('\n'));
        if self.truncated || s.is_empty() {
            return;
        }
        if self.text.len().saturating_add(s.len()) > self.cap {
            self.truncated = true;
            return;
        }
        self.text.insert_str(m.at, s);
        let n = s.len() as u32;
        for sp in &mut self.spans[m.spans..] {
            if sp.line == m.line && sp.col_start >= m.col {
                sp.col_start += n;
                sp.col_end += n;
            }
        }
        for sy in &mut self.symbols[m.symbols..] {
            if sy.line == m.line && sy.col_start >= m.col {
                sy.col_start += n;
                sy.col_end += n;
            }
        }
        if self.line == m.line {
            self.col += n;
        }
    }

    /// Replace `old`, which stands at `m` on the last line, with `new`.
    pub(super) fn replace_at(&mut self, m: Mark, old: &str, new: &str) -> bool {
        if self.truncated || !self.text[m.at..].starts_with(old) {
            return false;
        }
        self.text.replace_range(m.at..m.at + old.len(), new);
        let after = m.col + old.len() as u32;
        let moved =
            |col: u32| if col < after { col } else { col - after + m.col + new.len() as u32 };
        for s in self.spans[m.spans..].iter_mut().filter(|s| s.line == m.line) {
            (s.col_start, s.col_end) = (moved(s.col_start), moved(s.col_end));
        }
        for s in self.symbols[m.symbols..].iter_mut().filter(|s| s.line == m.line) {
            (s.col_start, s.col_end) = (moved(s.col_start), moved(s.col_end));
        }
        true
    }

    /// Тип и форма текста, который напечатал текущий уровень
    /// [`emit_expr`].
    pub(super) fn set_out(&mut self, ty: CTy, shape: Shape) {
        self.last_out = (ty, shape);
        self.last_depth = self.expr_depth;
    }

    /// Тип C переменной так, как её объявила печать: все переменные с тем же
    /// именем C объявлены одним объявлением, поэтому тип известен, только
    /// если он у всех них один; параметр со структурным типом — неизвестен.
    pub(super) fn var_ty(&mut self, high: &HighFunc, vid: VarId) -> CTy {
        if self.var_tys.is_none() {
            let mut map: HashMap<String, Option<CTy>> = HashMap::new();
            for v in &high.vars {
                let ty = match v.origin {
                    VarOrigin::Param { index } if self.param_ty.contains_key(&index) => None,
                    _ => hint_ty(&self.abi, v.hint),
                };
                map.entry(var_c_name(v))
                    .and_modify(|t| *t = (*t == ty).then_some(ty).flatten())
                    .or_insert(ty);
            }
            self.var_tys = Some(map);
        }
        let Some(v) = high.vars.get(vid.index()) else { return CTy::Unknown };
        let name = var_c_name(v);
        self.var_tys.as_ref().and_then(|m| m.get(&name).copied().flatten()).unwrap_or(CTy::Unknown)
    }
}

/// Ширина типа, которым печать называет целое ширины `size` ([`tname`]:
/// ширины кроме 1/2/4/8 — 64-битные).
pub(super) fn tw(_abi: &Abi, size: u16) -> u16 {
    norm(size)
}

/// Ширина [`int_name`] для `size`.
pub(super) fn norm(size: u16) -> u16 {
    if matches!(size, 1 | 2 | 4 | 8) { size } else { 8 }
}

/// Тип объявления переменной с подсказкой `hint` ([`c_type`]); указатель —
/// неизвестен (арифметика над `void *` — не целая).
fn hint_ty(abi: &Abi, hint: TypeHint) -> Option<CTy> {
    match hint {
        TypeHint::Pointer { .. } => None,
        TypeHint::Signed { size } => Some(CTy::I(tw(abi, size))),
        TypeHint::Unsigned { size } | TypeHint::Unknown { size } => Some(CTy::U(tw(abi, size))),
    }
}

/// Целочисленное повышение: всё уже `int` — `int`.
pub(super) fn promote(t: CTy) -> CTy {
    match t {
        CTy::U(1 | 2) | CTy::I(1 | 2) => CTy::I(4),
        t => t,
    }
}

/// Обычные арифметические преобразования двух операндов (C11 6.3.1.8) при
/// 32-битном `int` и 64-битном `long long`.
pub(super) fn usual(a: CTy, b: CTy) -> CTy {
    let (a, b) = (promote(a), promote(b));
    match (a, b) {
        (CTy::Unknown, _) | (_, CTy::Unknown) => CTy::Unknown,
        _ if a == b => a,
        (CTy::U(x), CTy::U(y)) => CTy::U(x.max(y)),
        (CTy::I(x), CTy::I(y)) => CTy::I(x.max(y)),
        (CTy::U(u), CTy::I(s)) | (CTy::I(s), CTy::U(u)) => {
            // Знаковый шире — представляет все значения беззнакового.
            if s > u { CTy::I(s) } else { CTy::U(u) }
        }
    }
}

/// Целый литерал C для значения `v` и его тип: до `0xFFFF` — десятичный
/// (если не `hex`), дальше — шестнадцатеричный, без суффикса. Тип —
/// настоящий тип такого литерала C: десятичный — первый из `int`,
/// `long long`, куда помещается; шестнадцатеричный — первый из `int`,
/// `unsigned int`, `long long`, `unsigned long long` (C11 6.4.4.1).
pub(super) fn literal(v: u64, hex: bool) -> (String, CTy) {
    let hex = hex || v > 0xFFFF;
    let text = if hex && v >= 10 { format!("0x{v:X}") } else { v.to_string() };
    let ty = if v <= 0x7FFF_FFFF {
        CTy::I(4)
    } else if hex && v <= u64::from(u32::MAX) {
        CTy::U(4)
    } else if v <= i64::MAX as u64 {
        CTy::I(8)
    } else {
        CTy::U(8)
    };
    (text, ty)
}

/// Литерал константы — операнда двуместной операции рядом с операндом типа
/// `other`, ширина операции `w`: литерал, который обычные преобразования с
/// `other` приводят к `other`. `None` — такого нет (тогда константа
/// печатается с приведением).
pub(super) fn literal_beside(v: u64, other: CTy, w: u16, hex: bool) -> Option<(String, CTy)> {
    let CTy::U(ow) = other else { return None };
    if ow != w || ow < 4 || (ow == 4 && v > u64::from(u32::MAX)) {
        return None;
    }
    let (text, ty) = literal(v, hex);
    (usual(other, ty) == other).then_some((text, ty))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usual_conversions_follow_c11_with_a_32_bit_int() {
        assert_eq!(usual(CTy::U(4), CTy::I(4)), CTy::U(4));
        assert_eq!(usual(CTy::U(1), CTy::U(1)), CTy::I(4), "both promote to int");
        assert_eq!(usual(CTy::U(4), CTy::I(8)), CTy::I(8), "the wider signed holds every u32");
        assert_eq!(usual(CTy::U(8), CTy::I(8)), CTy::U(8));
        assert_eq!(usual(CTy::U(2), CTy::U(4)), CTy::U(4));
        assert_eq!(usual(CTy::Unknown, CTy::U(4)), CTy::Unknown);
    }

    #[test]
    fn a_literal_keeps_the_type_its_decimal_spelling_had() {
        assert_eq!(literal(12, false), ("12".into(), CTy::I(4)));
        assert_eq!(literal(255, true), ("0xFF".into(), CTy::I(4)));
        assert_eq!(literal(0x42D2E8, false), ("0x42D2E8".into(), CTy::I(4)));
        assert_eq!(literal(0xFFFF_FFFF, false), ("0xFFFFFFFF".into(), CTy::U(4)));
        assert_eq!(literal(0x1_4000_2000, false), ("0x140002000".into(), CTy::I(8)));
        assert_eq!(literal(u64::MAX, false), ("0xFFFFFFFFFFFFFFFF".into(), CTy::U(8)));
    }

    #[test]
    fn a_literal_beside_an_unsigned_operand_converts_to_it() {
        assert_eq!(literal_beside(12, CTy::U(4), 4, false), Some(("12".into(), CTy::I(4))));
        assert_eq!(
            literal_beside(0xFFFF_FFF0, CTy::U(4), 4, false),
            Some(("0xFFFFFFF0".into(), CTy::U(4)))
        );
        assert_eq!(literal_beside(12, CTy::U(2), 2, false), None, "u16 promotes to int");
        assert_eq!(literal_beside(12, CTy::I(4), 4, false), None);
        assert_eq!(literal_beside(12, CTy::U(8), 4, false), None, "width mismatch");
        for (v, w) in [(12u64, 4u16), (0xFFFF_FFF0, 4), (0x1_0000_0000, 8), (5, 8)] {
            let (_, t) = literal_beside(v, CTy::U(w), w, false).unwrap();
            assert_eq!(usual(CTy::U(w), t), CTy::U(w), "{v:#x} beside u{}", w * 8);
        }
    }
}
