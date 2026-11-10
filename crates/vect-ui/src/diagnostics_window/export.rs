//! UI-6: экспорт диагностик в файл — каждая строка каждой группы под
//! фильтром, а не только раскрытые: в дереве свёрнутая группа прячет свои
//! строки, в файле их место — следом за группой (`filtered_preorder`). Строка группы
//! несёт уровень, код, число, место и текст; строка внутри группы —
//! уровень, код и место своей группы (файл фильтруется по колонкам) и свой
//! текст без отступа.

use std::fmt::Write as _;
use std::sync::Arc;

use vect_db::DiagGroup;

use super::tree::{DiagCtx, DiagRow, columns, level_label};
use super::{COL_CODE, COL_COUNT, COL_LEVEL, COL_TEXT, COL_WHERE, DiagnosticsWindow};
use crate::export::{Plan, RowSource};
use crate::i18n::Locale;

/// Узел в индекс плана — его ключ ([`DiagRow::key`]).
fn encode(r: DiagRow) -> usize {
    usize::try_from(r.key()).expect("64-bit usize")
}

fn decode(ix: usize) -> DiagRow {
    DiagRow::from_key(ix as u64)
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
    win: &mut DiagnosticsWindow,
    groups: &Arc<[DiagGroup]>,
    loc: Locale,
    what: &str,
    plan: bool,
    f: &mut dyn FnMut(&dyn RowSource, crate::export::Frame<'_>),
) -> Option<Plan> {
    let stamp = crate::export::stamp(&[groups.as_ptr() as *const u8 as u64]);
    let p = plan.then(|| {
        win.ensure(groups, loc);
        let cols = columns(loc);
        let cx = DiagCtx { groups, loc };
        let order = win
            .tree
            .filtered_preorder_with(&win.arena, &cx, &cols)
            .filter_map(|id| win.arena.get(id).map(|n| encode(*n.data())))
            .collect();
        Plan {
            order,
            columns: cols
                .iter()
                .enumerate()
                .filter(|(i, _)| !win.tree.is_column_hidden(*i))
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
