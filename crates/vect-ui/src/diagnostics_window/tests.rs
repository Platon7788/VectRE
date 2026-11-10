use super::*;
use egui_vtree::TreeNodeCtx as _;

fn groups() -> Arc<[DiagGroup]> {
    let mut lines: Vec<String> = [".text", ".rdata", ".data"]
        .iter()
        .map(|s| format!("image load: PE1011: section `{s}` declares SizeOfRawData 0x10"))
        .collect();
    lines.push("export directory: PE0016: read from a truncated tail".to_owned());
    lines.push("rdex discarded the exception table VectRE read: x".to_owned());
    vect_db::group_diagnostics(&lines).into()
}

fn cols() -> [egui_vtable::ColumnDef; 5] {
    tree::columns(Locale::En)
}

/// Узлы под фильтром в порядке показа (со строками свёрнутых групп).
fn preorder(win: &DiagnosticsWindow, g: &[DiagGroup]) -> Vec<(u32, Option<u32>)> {
    let cx = DiagCtx { groups: g, loc: Locale::En };
    win.tree
        .filtered_preorder_with(&win.arena, &cx, &cols())
        .map(|id| *win.arena.get(id).unwrap().data())
        .map(|r| (r.group, r.line))
        .collect()
}

fn node(win: &DiagnosticsWindow, row: DiagRow) -> egui_vtree::NodeId {
    win.arena.preorder().find(|&id| *win.arena.get(id).unwrap().data() == row).unwrap()
}

/// Группа — узел, её строки — дети; одиночная группа детей не имеет.
#[test]
fn groups_are_nodes_and_lines_their_children() {
    let g = groups();
    assert_eq!(g.iter().map(|g| g.count()).collect::<Vec<_>>(), [1, 1, 3]);
    let mut win = DiagnosticsWindow::default();
    win.ensure(&g, Locale::En);
    assert_eq!(win.arena.roots().len(), 3);
    assert_eq!(
        preorder(&win, &g),
        [(0, None), (1, None), (2, None), (2, Some(0)), (2, Some(1)), (2, Some(2))]
    );
    assert_eq!(win.arena.expand_all(), 1, "only the group with lines expands");
}

/// Уровень убирает группу из дерева, раскрытие и выделение остальных
/// переносятся; текст строки совпадает сам, текст группы — за все строки.
#[test]
fn level_and_text_filters() {
    let g = groups();
    let mut win = DiagnosticsWindow::default();
    win.ensure(&g, Locale::En);
    let pe = node(&win, DiagRow { group: 2, line: None });
    let _ = win.arena.set_expanded(pe, true);
    win.tree.select(node(&win, DiagRow { group: 2, line: Some(1) }));
    let other = g.iter().position(|x| x.level != g[2].level).unwrap() as u32;
    win.filter.hidden.push(g[other as usize].level);
    win.ensure(&g, Locale::En);
    assert!(preorder(&win, &g).iter().all(|(gi, _)| *gi != other), "the level is hidden");
    let pe = node(&win, DiagRow { group: 2, line: None });
    assert!(win.arena.get(pe).unwrap().expanded(), "expansion carried over");
    let line = node(&win, DiagRow { group: 2, line: Some(1) });
    assert!(win.tree.is_selected(line), "selection carried over");

    let cx = DiagCtx { groups: &g, loc: Locale::En };
    let row = |r| *win.arena.get(node(&win, r)).unwrap().data();
    let data_line = row(DiagRow { group: 2, line: Some(2) });
    let text_line = row(DiagRow { group: 2, line: Some(0) });
    assert!(data_line.matches(&cx, "`.data`"));
    assert!(!text_line.matches(&cx, "`.data`"), "a line matches by itself");
    // `.rdata` — среди имён группы: совпала группа, а с ней все строки.
    assert!(text_line.matches(&cx, "RDATA"));
    win.filter.text = "`.data`".into();
    win.tree.set_filter("`.data`");
    assert_eq!(preorder(&win, &g), [(2, None), (2, Some(2))]);
    assert_eq!(win.shown_groups(&cx), 1);
    win.filter.text = "zzz".into();
    win.tree.set_filter("zzz");
    assert!(preorder(&win, &g).is_empty());
    assert_eq!(win.shown_groups(&cx), 0);
}

/// Сортировка — по группам, строки остаются под своей.
#[test]
fn sort_keeps_lines_under_their_group() {
    let g = groups();
    let mut win = DiagnosticsWindow::default();
    win.ensure(&g, Locale::En);
    win.tree.set_sort(Some((COL_COUNT, false)));
    let by_count = preorder(&win, &g);
    assert_eq!(by_count[0], (2, None));
    assert_eq!(&by_count[1..4], [(2, Some(0)), (2, Some(1)), (2, Some(2))]);
    win.tree.set_sort(Some((COL_LEVEL, true)));
    assert_eq!(preorder(&win, &g)[0], (2, None), "info first ascending");
}

/// Новые группы образа — дерево с нуля, прежнее раскрытие ни о чём.
#[test]
fn new_groups_rebuild_from_scratch() {
    let g = groups();
    let mut win = DiagnosticsWindow::default();
    win.ensure(&g, Locale::En);
    let _ = win.arena.expand_all();
    let fresh = groups();
    win.ensure(&fresh, Locale::En);
    let pe = node(&win, DiagRow { group: 2, line: None });
    assert!(!win.arena.get(pe).unwrap().expanded(), "new groups: nothing expanded");
}

/// Копирование: группа — все её строки, строка — она; ключ узла обратим.
#[test]
fn copy_text_of_group_and_line_and_keys() {
    let g = groups();
    let cx = DiagCtx { groups: &g, loc: Locale::En };
    assert_eq!(cx.copy_lines(DiagRow { group: 2, line: None }).len(), 3);
    let one = cx.copy_lines(DiagRow { group: 2, line: Some(1) });
    assert!(one.len() == 1 && one[0].contains("`.rdata`"), "{one:?}");
    assert!(cx.copy_lines(DiagRow { group: 2, line: Some(99) }).is_empty());
    for r in [
        DiagRow { group: 0, line: None },
        DiagRow { group: 7, line: Some(0) },
        DiagRow { group: u32::MAX, line: Some(u32::MAX - 1) },
    ] {
        assert_eq!(DiagRow::from_key(r.key()), r);
    }
}
