use super::*;

fn groups() -> Arc<[DiagGroup]> {
    let mut lines: Vec<String> = [".text", ".rdata", ".data"]
        .iter()
        .map(|s| format!("image load: PE1011: section `{s}` declares SizeOfRawData 0x10"))
        .collect();
    lines.push("export directory: PE0016: read from a truncated tail".to_owned());
    lines.push("rdex discarded the exception table VectRE read: x".to_owned());
    vect_db::group_diagnostics(&lines).into()
}

fn shown(rows: &[DiagRow]) -> Vec<(u32, Option<u32>)> {
    rows.iter().map(|r| (r.group, r.line)).collect()
}

/// Группы свёрнуты: строка на группу, warn выше info; раскрытая — со
/// строками под ней; одиночная не раскрывается.
#[test]
fn rows_are_groups_and_expanded_lines() {
    let g = groups();
    assert_eq!(g.iter().map(|g| g.count()).collect::<Vec<_>>(), [1, 1, 3]);
    let f = DiagFilter::default();
    let none = BTreeSet::new();
    assert_eq!(shown(&compute_rows(&g, &f, None, &none)), [(0, None), (1, None), (2, None)]);
    let open: BTreeSet<u32> = [2, 0].into();
    assert_eq!(
        shown(&compute_rows(&g, &f, None, &open)),
        [(0, None), (1, None), (2, None), (2, Some(0)), (2, Some(1)), (2, Some(2))]
    );
    let all = DiagFilter { expand_all: true, ..DiagFilter::default() };
    assert_eq!(compute_rows(&g, &all, None, &none).len(), 6);
}

/// Фильтр: уровень скрывает группу; текст строки показывает группу только с
/// совпавшими строками; текст группы — со всеми.
#[test]
fn filter_by_level_and_text() {
    let g = groups();
    let none = BTreeSet::new();
    let info_only = DiagFilter {
        hidden: vec![DiagLevel::Warn, DiagLevel::Error],
        expand_all: true,
        ..DiagFilter::default()
    };
    assert_eq!(compute_rows(&g, &info_only, None, &none).len(), 4);
    let rdata = DiagFilter { text: "RDATA".into(), expand_all: true, ..DiagFilter::default() };
    // `.rdata` — среди имён группы, так что совпала сама группа.
    assert_eq!(shown(&compute_rows(&g, &rdata, None, &none))[0], (2, None));
    let line = DiagFilter { text: "`.data`".into(), expand_all: true, ..DiagFilter::default() };
    assert_eq!(shown(&compute_rows(&g, &line, None, &none)), [(2, None), (2, Some(2))]);
    let nothing = DiagFilter { text: "zzz".into(), ..DiagFilter::default() };
    assert!(compute_rows(&g, &nothing, None, &none).is_empty());
}

/// Сортировка — по группам, строки остаются под своей.
#[test]
fn sort_keeps_lines_under_their_group() {
    let g = groups();
    let open: BTreeSet<u32> = [2].into();
    let f = DiagFilter::default();
    let by_count = shown(&compute_rows(&g, &f, Some((COL_COUNT, false)), &open));
    assert_eq!(by_count[0], (2, None));
    assert_eq!(&by_count[1..4], [(2, Some(0)), (2, Some(1)), (2, Some(2))]);
    let by_level = shown(&compute_rows(&g, &f, Some((COL_LEVEL, true)), &open));
    assert_eq!(by_level[0], (2, None), "info first ascending");
}

/// Состояние окна: раскрытие по группе, порядок пересчитывается только при
/// смене ключа, новые группы сбрасывают раскрытые.
#[test]
fn window_state_recomputes_on_key_change_only() {
    let g = groups();
    let mut win = DiagnosticsWindow::default();
    let (rows, gen1) = win.rows(&g);
    assert_eq!(rows.len(), 3);
    let (_, again) = win.rows(&g);
    assert_eq!(gen1, again);
    win.toggle(2);
    let (rows, gen2) = win.rows(&g);
    assert_eq!((rows.len(), gen2 > gen1), (6, true));
    let fresh = groups();
    let (rows, _) = win.rows(&fresh);
    assert_eq!(rows.len(), 3, "new groups: nothing expanded");
}

/// Копирование: группа — все её строки, строка — она.
#[test]
fn copy_text_of_group_and_line() {
    let g = groups();
    let cx = table::DiagCtx { groups: &g, loc: Locale::En };
    let mut out = String::new();
    cx.copy_text(DiagRow { group: 2, line: None }, &mut out);
    assert_eq!(out.lines().count(), 3);
    out.clear();
    cx.copy_text(DiagRow { group: 2, line: Some(1) }, &mut out);
    assert!(out.contains("`.rdata`") && out.lines().count() == 1, "{out}");
}
