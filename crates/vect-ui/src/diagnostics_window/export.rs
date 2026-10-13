//! UI-6: экспорт диагностик в файл — каждая строка каждой группы под
//! фильтром, а не только раскрытые: в таблице свёрнутая группа прячет свои
//! строки за стрелкой, в файле их место — следом за группой. Строка группы
//! несёт уровень, код, число, место и текст; строка внутри группы —
//! уровень, код и место своей группы (файл фильтруется по колонкам) и свой
//! текст без отступа.

use std::fmt::Write as _;
use std::sync::Arc;

use vect_db::DiagGroup;

use super::table::{DiagRow, columns, level_label};
use super::{
    COL_CODE, COL_COUNT, COL_LEVEL, COL_TEXT, COL_WHERE, DiagFilter, DiagnosticsWindow,
    compute_rows,
};
use crate::export::{Plan, RowSource};
use crate::i18n::Locale;

/// Строка таблицы в индекс плана: группа в старших 32 битах, строка + 1 —
/// в младших (0 — сама группа).
fn encode(r: DiagRow) -> usize {
    ((r.group as usize) << 32) | r.line.map_or(0, |l| l as usize + 1)
}

fn decode(ix: usize) -> DiagRow {
    let low = (ix & 0xFFFF_FFFF) as u32;
    DiagRow { group: (ix >> 32) as u32, line: low.checked_sub(1) }
}

struct Source<'a> {
    groups: &'a [DiagGroup],
    loc: Locale,
}

impl RowSource for Source<'_> {
    fn cell(&self, src: usize, col: usize, out: &mut String) {
        out.clear();
        let row = decode(src);
        let Some(g) = self.groups.get(row.group as usize) else { return };
        match (col, row.line) {
            (COL_LEVEL, _) => out.push_str(level_label(g.level, self.loc)),
            (COL_CODE, _) => out.push_str(g.code.as_deref().unwrap_or("—")),
            (COL_COUNT, None) => {
                let _ = write!(out, "{}", g.count());
            }
            (COL_WHERE, _) => out.push_str(&g.context),
            (COL_TEXT, None) => out.push_str(&g.detail()),
            (COL_TEXT, Some(li)) => {
                out.push_str(g.lines.get(li as usize).map_or("", String::as_str));
            }
            _ => {}
        }
    }
}

/// Кадр экспорта диагностик вкладки (`groups` — её группы). Отметка —
/// указатель групп: пришли новые — экспорт прерывается.
pub(crate) fn export_frame(
    win: &DiagnosticsWindow,
    groups: &Arc<[DiagGroup]>,
    loc: Locale,
    what: &str,
    plan: bool,
    f: &mut dyn FnMut(&dyn RowSource, crate::export::Frame<'_>),
) -> Option<Plan> {
    let stamp = crate::export::stamp(&[groups.as_ptr() as *const u8 as u64]);
    let p = plan.then(|| {
        let filter = DiagFilter { expand_all: true, ..win.filter.clone() };
        let rows = compute_rows(groups, &filter, win.table.sort(), &win.expanded);
        let cols = columns(loc);
        Plan {
            order: rows.into_iter().map(encode).collect(),
            columns: cols
                .iter()
                .enumerate()
                .filter(|(i, _)| !win.table.is_column_hidden(*i))
                .map(|(i, c)| (i, c.name.clone()))
                .collect(),
            stamp,
            what: what.to_owned(),
            view: None,
        }
    });
    f(&Source { groups, loc }, crate::export::Frame::stamp(stamp));
    p
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rows_round_trip_through_plan_indices() {
        for r in [
            DiagRow { group: 0, line: None },
            DiagRow { group: 7, line: Some(0) },
            DiagRow { group: u32::MAX, line: Some(u32::MAX - 1) },
        ] {
            assert_eq!(decode(encode(r)), r);
        }
    }
}
