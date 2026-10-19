//! Таблица строк: строка-индекс, контекст ячеек, колонки.

use std::cmp::Ordering;
use std::fmt::Write as _;

use egui_vtable::{CellStyle, CellTextLayout, ColumnDef, TableRowCtx};

use super::filter::{escape_text, kind_label, xref_at};
use super::{
    COL_ADDR, COL_KIND, COL_LEN, COL_SEG, COL_SOURCE, COL_TEXT, COL_XREFS, TEXT_CELL_MAX,
    TEXT_TIP_FROM, TEXT_TIP_MAX,
};
use crate::i18n::{Key, Locale};
use crate::shell::va_digits;
use crate::view::StrRow;
use crate::vtable::{dim_cell, hex_column};

// Только для ссылок в доках (`cargo doc --document-private-items`).
#[cfg(doc)]
use super::filter::compute_order;

/// Строка таблицы — индекс строки образа.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct StrIx(pub u32);

/// Контекст таблицы: строки образа, их счёт ссылок, разрядность, язык.
pub(crate) struct StrCtx<'a> {
    pub rows: &'a [StrRow],
    pub xrefs: Option<&'a [u32]>,
    pub bits: u32,
    pub loc: Locale,
}

impl StrCtx<'_> {
    pub(super) fn row(&self, ix: StrIx) -> Option<&StrRow> {
        self.rows.get(ix.0 as usize)
    }
}

impl<'a> TableRowCtx<StrCtx<'a>> for StrIx {
    fn cell(&self, cx: &StrCtx<'a>, col: usize, out: &mut String) {
        out.clear();
        let Some(r) = cx.row(*self) else {
            return;
        };
        match col {
            COL_ADDR => {
                let _ = write!(out, "{:0w$X}", r.addr, w = va_digits(cx.bits));
            }
            COL_SEG => out.push_str(&r.segment),
            COL_KIND => out.push_str(kind_label(r.kind, cx.loc)),
            COL_LEN => {
                let _ = write!(out, "{:X}", r.len);
            }
            // UI-4: `cell` — канонический текст (копирование крейта, «вся
            // строка»): целиком, управляющие экранированы; обрезка — только
            // в `cell_display`.
            COL_TEXT => out.push_str(&escape_text(&r.text, usize::MAX)),
            COL_XREFS => {
                if let Some(n) = xref_at(cx.xrefs, self.0) {
                    let _ = write!(out, "{n}");
                }
            }
            COL_SOURCE => out.push_str(cx.loc.t(if r.by_ref {
                Key::StringsFoundByRef
            } else {
                Key::StringsFoundByScan
            })),
            _ => {}
        }
    }

    /// Показ текста: не больше символов, чем влезет в ширину ячейки (и не
    /// больше [`TEXT_CELL_MAX`]) — галея длинной строки не строится целиком
    /// на каждый кадр; копирование берёт `cell`.
    fn cell_display(
        &self,
        cx: &StrCtx<'a>,
        col: usize,
        layout: &CellTextLayout<'_>,
        out: &mut String,
    ) {
        if col != COL_TEXT {
            return self.cell(cx, col, out);
        }
        out.clear();
        let Some(r) = cx.row(*self) else {
            return;
        };
        out.push_str(&escape_text(&r.text, display_chars(layout)));
    }

    fn cell_style(&self, _cx: &StrCtx<'a>, col: usize) -> Option<CellStyle> {
        if col == COL_TEXT { None } else { dim_cell() }
    }

    /// Сортировка внешняя ([`compute_order`]); виджет порядок не строит.
    fn compare(&self, _cx: &StrCtx<'a>, other: &Self, _col: usize) -> Ordering {
        self.0.cmp(&other.0)
    }

    /// Фильтр внешний ([`compute_order`]).
    fn matches(&self, _cx: &StrCtx<'a>, _needle: &str) -> bool {
        true
    }

    /// Адрес строки: выделение переживает новый порядок показа и замену
    /// строк скана строками после анализа (STR-2) — адрес у строки окна
    /// один.
    fn key(&self, cx: &StrCtx<'a>) -> Option<u64> {
        cx.row(*self).map(|r| r.addr)
    }

    fn hover_text(&self, cx: &StrCtx<'a>, col: usize) -> Option<String> {
        let r = cx.row(*self)?;
        (col == COL_TEXT && (r.text.len() >= TEXT_TIP_FROM || r.text.chars().any(char::is_control)))
            .then(|| escape_text(&r.text, TEXT_TIP_MAX))
    }
}

/// Сколько символов текста может войти в ячейку: ширина на самый узкий
/// знак (точка или `i`), с запасом в два, не больше [`TEXT_CELL_MAX`].
fn display_chars(layout: &CellTextLayout<'_>) -> usize {
    let narrow = layout.glyph_width('.').min(layout.glyph_width('i')).max(1.0);
    let fit = (layout.available_width / narrow).ceil();
    if fit.is_finite() {
        (fit as usize).saturating_add(2).min(TEXT_CELL_MAX)
    } else {
        TEXT_CELL_MAX
    }
}

/// Колонки окна. Сортировка у всех — внешняя: клик по заголовку меняет
/// ключ в `TableState`, порядок пересчитывает [`compute_order`].
pub(crate) fn columns(loc: Locale, bits: u32) -> [ColumnDef; 7] {
    [
        hex_column(loc.t(Key::ColAddr), va_digits(bits)).sort_external(true),
        ColumnDef::new(loc.t(Key::ColSegment)).min(70.0).sort_external(true),
        ColumnDef::new(loc.t(Key::ColKind)).min(60.0).sort_external(true),
        hex_column(loc.t(Key::ColLength), 6).sort_external(true),
        ColumnDef::new(loc.t(Key::ColText))
            .stretch(1.0)
            .min(160.0)
            .hideable(false)
            .sort_external(true),
        ColumnDef::new(loc.t(Key::ColXrefs))
            .min(52.0)
            .align(egui_vtable::Align::Right)
            .mono(true)
            .sort_external(true),
        ColumnDef::new(loc.t(Key::ColFoundBy)).min(60.0).sort_external(true),
    ]
}
