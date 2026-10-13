//! UI-6: экспорт Импортов — плоская таблица из дерева «библиотека →
//! импорт»: строка на импорт (свёрнутые библиотеки тоже), первой колонкой
//! — библиотека, дальше видимые колонки дерева. Порядок — порядок дерева
//! (сортировка и фильтр те же, что на экране).

use egui_vtree::TreeNode;

use super::{Plan, RowSource};
use crate::catalog_rows::{ImportNode, ImportsTree, import_columns};
use crate::i18n::{Key, Locale};

/// Колонка «Библиотека» в плане (у дерева такой нет — она его уровень).
const COL_LIBRARY: usize = usize::MAX;

/// Позиция импорта в арене: корень в старших 32 битах, ребёнок — в младших.
fn encode(root: usize, child: usize) -> usize {
    (root << 32) | child
}

struct Source<'a> {
    tree: &'a ImportsTree,
}

impl RowSource for Source<'_> {
    fn cell(&self, src: usize, col: usize, out: &mut String) {
        out.clear();
        let arena = &self.tree.arena;
        let Some(node) = arena
            .roots()
            .get(src >> 32)
            .and_then(|&r| arena.get(r))
            .and_then(|lib| lib.children().get(src & 0xFFFF_FFFF).copied())
            .and_then(|id| arena.get(id))
        else {
            return;
        };
        match (col, node.data()) {
            (COL_LIBRARY, ImportNode::Import { library, .. }) => out.push_str(library),
            (COL_LIBRARY, ImportNode::Library { .. }) => {}
            (c, data) => data.cell(c, out),
        }
    }
}

/// Кадр экспорта Импортов вкладки. Отметка — номер пересборки арены.
pub(crate) fn imports_frame(
    tree: &ImportsTree,
    loc: Locale,
    bits: u32,
    what: &str,
    plan: bool,
    f: &mut dyn FnMut(&dyn RowSource, super::Frame<'_>),
) -> Option<Plan> {
    let stamp = tree.rebuilt_gen();
    let p = plan.then(|| {
        let arena = &tree.arena;
        let mut order = Vec::new();
        for (ri, &root) in arena.roots().iter().enumerate() {
            let Some(lib) = arena.get(root) else { continue };
            order.extend((0..lib.children().len()).map(|ci| encode(ri, ci)));
        }
        let mut columns = vec![(COL_LIBRARY, loc.t(Key::ColLibrary).to_owned())];
        columns.extend(
            import_columns(loc, bits)
                .iter()
                .enumerate()
                .filter(|(i, _)| !tree.state.is_column_hidden(*i))
                .map(|(i, c)| (i, c.name.clone())),
        );
        Plan { order, columns, stamp, what: what.to_owned(), view: None }
    });
    f(&Source { tree }, super::Frame::stamp(stamp));
    p
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog_rows::IMP_COL_NAME;

    fn row(addr: u64, name: &str, lib: &str) -> crate::view::ImportRow {
        crate::view::ImportRow {
            iat_addr: addr,
            name: name.into(),
            library: lib.into(),
            ordinal: None,
            delay: false,
            importer: None,
        }
    }

    /// Строка на импорт — и у свёрнутой библиотеки; первой колонкой
    /// библиотека; порядок — порядок дерева (имя ↑).
    #[test]
    fn imports_export_flat_rows_in_tree_order_with_the_library() {
        let rows = vec![
            row(0x30, "C", "ntdll.dll"),
            row(0x20, "B", "KERNEL32.dll"),
            row(0x10, "A", "ntdll.dll"),
        ];
        let mut tree = ImportsTree::default();
        tree.ensure(&rows, 1, "", Some((IMP_COL_NAME, true)), 64, Locale::En);
        let first = tree.arena.roots()[0];
        let _ = tree.arena.toggle_expand(first);
        let mut table = Vec::new();
        let plan = imports_frame(&tree, Locale::En, 64, "Imports", true, &mut |src, _| {
            let mut out = String::new();
            for ix in [0usize, 1 << 32, (1 << 32) | 1] {
                let mut line = Vec::new();
                for col in [COL_LIBRARY, 0, 1] {
                    src.cell(ix, col, &mut out);
                    line.push(out.clone());
                }
                table.push(line.join("|"));
            }
        })
        .expect("plan");
        assert_eq!(plan.order, [0, 1 << 32, (1 << 32) | 1], "the collapsed library's row is there");
        assert_eq!(plan.columns[0], (COL_LIBRARY, "Library".to_owned()));
        assert_eq!(
            table,
            [
                "KERNEL32.dll|B|0000000000000020",
                "ntdll.dll|A|0000000000000010",
                "ntdll.dll|C|0000000000000030"
            ]
        );
        assert_eq!(plan.stamp, tree.rebuilt_gen());
    }
}
