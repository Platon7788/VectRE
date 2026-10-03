//! Строки таблицы Функций: имя в режиме показа (LST-1), старт; фильтр — по
//! любой форме имени, подсказка — остальные формы.

use std::cmp::Ordering;
use std::fmt::Write as _;

use egui_vtable::{CellStyle, TableRowCtx};
use vect_db::{NameDisplay, NameForms};

use super::{
    FN_COL_NAME, FN_COL_START, cmp_ignore_ascii_case, dim_cell, filter_matches, hex_matches,
};
use crate::i18n::{Key, Locale};
use crate::view::FunctionRow;

/// Контекст таблицы Функций: режим имён и язык подсказки.
#[derive(Debug, Clone, Copy)]
pub struct FunctionsCtx {
    pub mode: NameDisplay,
    pub loc: Locale,
}

impl TableRowCtx<FunctionsCtx> for FunctionRow {
    fn cell(&self, ctx: &FunctionsCtx, col: usize, out: &mut String) {
        out.clear();
        match col {
            FN_COL_NAME => out.push_str(self.shown(ctx.mode)),
            FN_COL_START => {
                let _ = write!(out, "{:0w$X}", self.addr, w = crate::shell::va_digits(self.bits));
            }
            _ => {}
        }
    }

    fn cell_style(&self, _ctx: &FunctionsCtx, col: usize) -> Option<CellStyle> {
        if col == FN_COL_NAME { None } else { dim_cell() }
    }

    /// По показанному имени без регистра; ничьи — по адресу, чтобы порядок
    /// не зависел от того, как пришёл список.
    fn compare(&self, ctx: &FunctionsCtx, other: &Self, col: usize) -> Ordering {
        let by_addr = self.addr.cmp(&other.addr);
        match col {
            FN_COL_NAME => {
                cmp_ignore_ascii_case(self.shown(ctx.mode), other.shown(ctx.mode)).then(by_addr)
            }
            _ => by_addr,
        }
    }

    /// `needle` — уже [`super::normalize_filter`]. Имя по любой форме
    /// (сырое, короткое, полное — LST-1), hex VA или hex RVA.
    fn matches(&self, _ctx: &FunctionsCtx, needle: &str) -> bool {
        self.any_form(|n| filter_matches(n, needle))
            || hex_matches(self.addr, needle)
            || hex_matches(self.rva, needle)
    }

    /// Устойчивый ключ строки — адрес функции: крейт переносит по нему
    /// выделение и курсор при смене версии строк (discovery, смена режима
    /// имён).
    fn key(&self, _ctx: &FunctionsCtx) -> Option<u64> {
        Some(self.addr)
    }

    fn hover_text(&self, ctx: &FunctionsCtx, col: usize) -> Option<String> {
        (col == FN_COL_NAME)
            .then(|| name_tip(&self.name, self.forms.as_deref(), ctx.mode, ctx.loc))?
    }
}

/// Подсказка к показанному имени: формы, которых не видно в режиме `mode`
/// (LST-1). `None` — имя не искажённое, других форм нет.
#[must_use]
pub fn name_tip(
    raw: &str,
    forms: Option<&NameForms>,
    mode: NameDisplay,
    loc: Locale,
) -> Option<String> {
    let forms = forms?;
    let mut lines = Vec::with_capacity(2);
    let mut add = |key: Key, text: &str| lines.push(loc.t(key).replace("{name}", text));
    if mode != NameDisplay::Short {
        add(Key::NameTipShort, &forms.short);
    }
    if mode != NameDisplay::Full {
        add(Key::NameTipFull, &forms.full);
    }
    if mode != NameDisplay::Mangled {
        add(Key::NameTipMangled, raw);
    }
    Some(lines.join("\n"))
}

#[cfg(test)]
mod tests {
    use egui_vtable::TableRow;

    use super::*;
    use crate::vtable::Bound;

    /// Строка с искажённым именем (из `Engine.dll` владельца) под overlay —
    /// как приходит экспорт.
    fn mangled_row(rva: u64) -> FunctionRow {
        let raw = "?GetBytesPerPixel@@YAHW4ETextureFormat@@H@Z";
        FunctionRow::folded(0x6322_0000 + rva, 0x6322_0000, None, Some(raw)).with_bits(32)
    }

    /// LST-1: ячейка, сортировка, фильтр и подсказка Функций в каждом режиме.
    #[test]
    fn a_mangled_row_shows_sorts_and_filters_by_the_mode() {
        let raw = "?GetBytesPerPixel@@YAHW4ETextureFormat@@H@Z";
        let short = "GetBytesPerPixel(ETextureFormat,int)";
        let full = "int __cdecl GetBytesPerPixel(enum ETextureFormat,int)";
        let row = mangled_row(0x1000);
        let other = FunctionRow::folded(0x6322_2000, 0x6322_0000, None, Some("Zeta")).with_bits(32);
        let mut out = String::new();
        for (mode, text) in
            [(NameDisplay::Short, short), (NameDisplay::Full, full), (NameDisplay::Mangled, raw)]
        {
            let ctx = FunctionsCtx { mode, loc: Locale::En };
            let (r, o) = (Bound(&row, ctx), Bound(&other, ctx));
            TableRow::cell(&r, FN_COL_NAME, &mut out);
            assert_eq!(out, text, "{mode:?}");
            // Каждая форма находится в каждом режиме (нижний регистр — как
            // после `normalize_filter`).
            for needle in ["yahw4", "pixel(etextureformat,int)", "int __cdecl"] {
                assert!(TableRow::matches(&r, needle), "{mode:?}: {needle}");
            }
            assert!(!TableRow::matches(&r, "zeta"));
            let tip = TableRow::hover_text(&r, FN_COL_NAME).expect("other forms");
            assert!(!tip.contains(&format!(": {text}\n")) && !tip.ends_with(&format!(": {text}")));
            assert_eq!(tip.lines().count(), 2, "{tip}");
            assert!(TableRow::hover_text(&r, FN_COL_START).is_none());
            // Сортировка — по показанному: `?…` < `Zeta`, `G…`/`i…` < `Zeta`.
            assert_eq!(TableRow::compare(&r, &o, FN_COL_NAME), Ordering::Less, "{mode:?}");
        }
        let plain = Bound(&other, FunctionsCtx { mode: NameDisplay::Short, loc: Locale::En });
        assert!(
            TableRow::hover_text(&plain, FN_COL_NAME).is_none(),
            "a plain name has no other forms"
        );
    }
}
