//! Дерево диагностик (`egui-vtree`): корень — группа, дети — её строки
//! (у группы из одной строки детей нет: её строка и есть текст). Узел
//! хранит только индексы; текст — из групп образа.

use std::cmp::Ordering;
use std::fmt::Write as _;

use egui_vtable::{CellKind, CellStyle, ColumnDef};
use egui_vtree::TreeNodeCtx;
use vect_db::{DiagGroup, DiagLevel};

use super::{COL_CODE, COL_COUNT, COL_LEVEL, COL_TEXT, COL_WHERE};
use crate::i18n::{Key, Locale};
use crate::vtable::filter_matches;

/// Узел дерева: группа (`line: None`) или её строка.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DiagRow {
    pub group: u32,
    pub line: Option<u32>,
}

impl DiagRow {
    /// Ключ узла: группа в старших 32 битах, строка + 1 — в младших (0 —
    /// сама группа). Им же переносится выделение и раскрытие при пересборке
    /// дерева и кодируется строка плана экспорта.
    pub(super) fn key(self) -> u64 {
        (u64::from(self.group) << 32) | self.line.map_or(0, |l| u64::from(l) + 1)
    }

    pub(super) fn from_key(key: u64) -> Self {
        let low = (key & 0xFFFF_FFFF) as u32;
        Self { group: (key >> 32) as u32, line: low.checked_sub(1) }
    }
}

/// Контекст дерева: группы образа и язык.
pub(crate) struct DiagCtx<'a> {
    pub groups: &'a [DiagGroup],
    pub loc: Locale,
}

impl DiagCtx<'_> {
    pub(super) fn group(&self, row: DiagRow) -> Option<&DiagGroup> {
        self.groups.get(row.group as usize)
    }

    /// Строки для копирования: группа — все её строки, строка — она.
    pub(super) fn copy_lines(&self, row: DiagRow) -> &[String] {
        let Some(g) = self.group(row) else { return &[] };
        match row.line {
            Some(li) => g.lines.get(li as usize..=li as usize).unwrap_or(&[]),
            None => &g.lines,
        }
    }

    /// Совпала ли строка группы `g` (код, место, смысл) с фильтром.
    fn head_matches(g: &DiagGroup, needle: &str) -> bool {
        filter_matches(g.code.as_deref().unwrap_or(""), needle)
            || filter_matches(&g.context, needle)
            || filter_matches(&g.detail(), needle)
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

/// Цвета пилюли уровня — те же, что у уровней Консоли.
fn level_badge(level: DiagLevel) -> (egui::Color32, egui::Color32) {
    let l = &crate::theme::sem().levels[match level {
        DiagLevel::Info => 2,
        DiagLevel::Warn => 3,
        DiagLevel::Error => 4,
    }];
    (l.badge_fg, l.badge_bg)
}

impl<'a> TreeNodeCtx<DiagCtx<'a>> for DiagRow {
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
            (None, COL_TEXT) => out.push_str(&g.detail()),
            (Some(li), COL_TEXT) => {
                out.push_str(g.lines.get(li as usize).map_or("", String::as_str));
            }
            _ => {}
        }
    }

    fn cell_kind(&self, cx: &DiagCtx<'a>, col: usize) -> CellKind {
        match (self.line, col, cx.group(*self)) {
            (None, COL_LEVEL, Some(g)) => {
                let (fg, bg) = level_badge(g.level);
                CellKind::Badge { fg, bg, corner_radius: None }
            }
            _ => CellKind::Text,
        }
    }

    fn cell_style(&self, _cx: &DiagCtx<'a>, col: usize) -> Option<CellStyle> {
        match (self.line, col) {
            (Some(_), _) | (None, COL_COUNT | COL_WHERE) => crate::vtable::dim_cell(),
            _ => None,
        }
    }

    /// Группы — по колонке; строки группы остаются в своём порядке.
    fn compare(&self, cx: &DiagCtx<'a>, other: &Self, col: usize) -> Ordering {
        if self.line.is_some() || other.line.is_some() {
            return Ordering::Equal;
        }
        let (Some(a), Some(b)) = (cx.group(*self), cx.group(*other)) else {
            return Ordering::Equal;
        };
        match col {
            COL_LEVEL => a.level.cmp(&b.level),
            COL_CODE => a.code.cmp(&b.code),
            COL_COUNT => a.count().cmp(&b.count()),
            COL_WHERE => a.context.cmp(&b.context),
            _ => a.detail().cmp(&b.detail()),
        }
    }

    /// Группа — по своей строке; строка — по себе или по своей группе
    /// (совпавшая группа видна со всеми строками).
    fn matches(&self, cx: &DiagCtx<'a>, needle: &str) -> bool {
        let Some(g) = cx.group(*self) else { return false };
        let head = DiagCtx::head_matches(g, needle);
        match self.line {
            None => head,
            Some(li) => head || g.lines.get(li as usize).is_some_and(|l| filter_matches(l, needle)),
        }
    }

    /// Выделение и раскрытие переживают пересборку дерева (флажки уровней).
    fn key(&self, _cx: &DiagCtx<'a>) -> Option<u64> {
        Some(DiagRow::key(*self))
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

/// Колонки окна: текст — колонка дерева (отступ и треугольник), затем
/// уровень пилюлей, код, число, место.
pub(crate) fn columns(loc: Locale) -> [ColumnDef; 5] {
    [
        ColumnDef::new(loc.t(Key::ColText)).stretch(1.0).min(200.0).hideable(false),
        ColumnDef::new(loc.t(Key::DiagColLevel)).min(64.0),
        ColumnDef::new(loc.t(Key::DiagColCode)).min(60.0).mono(true),
        ColumnDef::new(loc.t(Key::DiagColCount))
            .min(44.0)
            .align(egui_vtable::Align::Right)
            .mono(true),
        ColumnDef::new(loc.t(Key::DiagColWhere)).min(120.0),
    ]
}
