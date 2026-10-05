//! Таблица диагностик: строка — группа или строка группы, колонки.

use std::cmp::Ordering;
use std::fmt::Write as _;

use egui_vtable::{CellStyle, ColumnDef, TableRowCtx};
use vect_db::{DiagGroup, DiagLevel};

use super::{COL_CODE, COL_COUNT, COL_LEVEL, COL_TEXT, COL_WHERE};
use crate::i18n::{Key, Locale};
use crate::theme::{danger, muted, warn};

/// Строка таблицы: группа (`line: None`) или её строка.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DiagRow {
    pub group: u32,
    pub line: Option<u32>,
}

/// Контекст таблицы: группы образа и язык.
pub(crate) struct DiagCtx<'a> {
    pub groups: &'a [DiagGroup],
    pub loc: Locale,
}

impl DiagCtx<'_> {
    pub(super) fn group(&self, row: DiagRow) -> Option<&DiagGroup> {
        self.groups.get(row.group as usize)
    }

    /// Текст строки для копирования: группа — все её строки, строка — она.
    pub(super) fn copy_text(&self, row: DiagRow, out: &mut String) {
        let Some(g) = self.group(row) else { return };
        match row.line {
            Some(li) => {
                if let Some(l) = g.lines.get(li as usize) {
                    let _ = writeln!(out, "{l}");
                }
            }
            None => {
                for l in &g.lines {
                    let _ = writeln!(out, "{l}");
                }
            }
        }
    }
}

/// Подпись уровня.
pub(crate) fn level_label(level: DiagLevel, loc: Locale) -> &'static str {
    loc.t(match level {
        DiagLevel::Info => Key::DiagLevelInfo,
        DiagLevel::Warn => Key::DiagLevelWarn,
        DiagLevel::Error => Key::DiagLevelError,
    })
}

fn level_color(level: DiagLevel) -> egui::Color32 {
    match level {
        DiagLevel::Info => muted(),
        DiagLevel::Warn => warn(),
        DiagLevel::Error => danger(),
    }
}

impl<'a> TableRowCtx<DiagCtx<'a>> for DiagRow {
    fn cell(&self, cx: &DiagCtx<'a>, col: usize, out: &mut String) {
        out.clear();
        let Some(g) = cx.group(*self) else { return };
        match (self.line, col) {
            (None, COL_LEVEL) => out.push_str(level_label(g.level, cx.loc)),
            (None, COL_CODE) => out.push_str(g.code.as_deref().unwrap_or("—")),
            (None, COL_COUNT) => {
                let _ = write!(out, "{}", g.count());
            }
            (None, COL_WHERE) => out.push_str(&g.context),
            (None, COL_TEXT) => {
                // Свёрнутая группа из нескольких строк — со стрелкой.
                if g.count() > 1 {
                    out.push_str("▸ ");
                }
                out.push_str(&g.detail());
            }
            (Some(li), COL_TEXT) => {
                out.push_str("    ");
                out.push_str(g.lines.get(li as usize).map_or("", String::as_str));
            }
            _ => {}
        }
    }

    fn cell_style(&self, cx: &DiagCtx<'a>, col: usize) -> Option<CellStyle> {
        let g = cx.group(*self)?;
        match (self.line, col) {
            (None, COL_LEVEL) => Some(CellStyle { bg: None, fg: Some(level_color(g.level)) }),
            (Some(_), _) | (None, COL_COUNT | COL_WHERE) => crate::vtable::dim_cell(),
            _ => None,
        }
    }

    /// Сортировка внешняя (`compute_rows`).
    fn compare(&self, _cx: &DiagCtx<'a>, _other: &Self, _col: usize) -> Ordering {
        Ordering::Equal
    }

    /// Фильтр внешний (`compute_rows`).
    fn matches(&self, _cx: &DiagCtx<'a>, _needle: &str) -> bool {
        true
    }

    /// Группа и строка: выделение переживает раскрытие и сортировку.
    fn key(&self, _cx: &DiagCtx<'a>) -> Option<u64> {
        Some((u64::from(self.group) << 32) | self.line.map_or(0, |l| u64::from(l) + 1))
    }

    fn hover_text(&self, cx: &DiagCtx<'a>, col: usize) -> Option<String> {
        let g = cx.group(*self)?;
        if col != COL_TEXT {
            return None;
        }
        Some(match self.line {
            Some(li) => g.lines.get(li as usize)?.clone(),
            // Группа: полная строка и все имена (в ячейке — первые шесть).
            None => {
                let mut tip = g.summary();
                if g.subjects.len() > 6 {
                    let _ = write!(tip, "\n\n{}", g.subjects.join(", "));
                }
                tip
            }
        })
    }
}

/// Колонки окна. Сортировка у всех — внешняя.
pub(crate) fn columns(loc: Locale) -> [ColumnDef; 5] {
    [
        ColumnDef::new(loc.t(Key::DiagColLevel)).min(56.0).sort_external(true),
        ColumnDef::new(loc.t(Key::DiagColCode)).min(60.0).mono(true).sort_external(true),
        ColumnDef::new(loc.t(Key::DiagColCount))
            .min(44.0)
            .align(egui_vtable::Align::Right)
            .mono(true)
            .sort_external(true),
        ColumnDef::new(loc.t(Key::DiagColWhere)).min(120.0).sort_external(true),
        ColumnDef::new(loc.t(Key::ColText))
            .stretch(1.0)
            .min(200.0)
            .hideable(false)
            .sort_external(true),
    ]
}
