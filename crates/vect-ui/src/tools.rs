//! Тела каталожных окон — Импорты / Экспорты / Локальные типы — на
//! [`egui_vtable::virtual_table`]: поле фильтра над таблицей, таблица до низа
//! окна, клик / Enter / двойной клик — переход или выбор. Строки, колонки и
//! группировка Импортов — в [`crate::catalog_rows`], состояние таблиц — в
//! [`ImageTables`] образа.

use std::collections::HashMap;

use egui::{Align, Layout, RichText, Ui};
use egui_vtable::{ColumnDef, TableEvents, TableRow, TableState, virtual_table};

use crate::catalog_rows::{
    ImportFlatRow, ImportsList, export_columns, export_rows, import_columns, type_columns,
};
use crate::i18n::{Key, Locale};
use crate::theme::{danger, ink_dim, muted};
use crate::view::{ExportRow, LoadState, TypeRow, ViewState};
use crate::vtable::{ImageTables, ShownCount, filter_bar, normalize_filter, table_config};

/// Что общее у трёх каталожных окон за кадр.
#[derive(Clone, Copy, Debug)]
pub(crate) struct CatalogCtx {
    pub locale: Locale,
    /// Разрядность образа — ширина VA в колонках и ячейках.
    pub bits: u32,
    /// Анализ образца разрешён (иначе — подсказка «заблокировано»).
    pub analysis_open: bool,
}

/// Строка состояния вместо таблицы.
fn state_line(ui: &mut Ui, text: &str, color: egui::Color32) {
    ui.label(RichText::new(text).color(color));
}

/// Каталог текущего образа: `(id, версия, строки)`, если вкладка есть и
/// каталог запрашивали; иначе — строка состояния уже нарисована.
fn catalog<'a, T>(
    ui: &mut Ui,
    cx: &CatalogCtx,
    view: &'a ViewState,
    of: impl FnOnce(&'a ViewState, u64) -> Option<&'a LoadState<Vec<T>>>,
    loading: Key,
) -> Option<(u64, u64, &'a [T])> {
    let loc = cx.locale;
    let state = view.current_tab().map(|id| (id, of(view, id)));
    match state {
        None | Some((_, None)) if !cx.analysis_open => {
            state_line(ui, loc.t(Key::SampleLockedHint), muted());
            None
        }
        None | Some((_, None | Some(LoadState::Loading))) => {
            state_line(ui, loc.t(loading), muted());
            None
        }
        Some((_, Some(LoadState::Failed(err)))) => {
            state_line(ui, err, danger());
            None
        }
        Some((id, Some(LoadState::Ready(rows)))) => Some((id, view.catalog_version(id), rows)),
    }
}

/// Поле фильтра над таблицей; `shown / total` — подсказкой поля при
/// активном фильтре (как у Функций).
fn catalog_filter(ui: &mut Ui, loc: Locale, filter: &mut String, shown: usize, total: usize) {
    let field = filter_bar(ui, loc.t(Key::TableFilterHint), filter);
    if !filter.trim().is_empty() {
        field.on_hover_text(format!("{shown} / {total}"));
    }
}

/// Строка, по которой кликнули, нажали Enter или дважды кликнули.
fn activated_row(events: &TableEvents) -> Option<usize> {
    events.double_clicked.or(events.clicked).or(events.activated)
}

/// Тело окна Импортов: группы по DLL, клик по группе сворачивает её, по
/// импорту — переход к его ячейке IAT (возвращается VA; переход делает
/// `app.rs`). Фильтр идёт в плоский список, не в виджет: совпавший импорт
/// остаётся под заголовком своей DLL.
pub(crate) fn imports_pane(
    ui: &mut Ui,
    cx: &CatalogCtx,
    view: &ViewState,
    filter: &mut String,
    tables: &mut HashMap<u64, ImageTables>,
) -> Option<u64> {
    let loc = cx.locale;
    let (id, version, rows) = catalog(ui, cx, view, ViewState::imports_of, Key::ImportsLoading)?;
    if rows.is_empty() {
        state_line(ui, loc.t(Key::ImportsEmpty), muted());
        return None;
    }
    let tables = tables.entry(id).or_default();
    let needle = normalize_filter(filter);
    tables.imports_list.ensure(
        rows,
        version,
        &needle,
        tables.imports.sort(),
        cx.bits,
        &mut tables.imports,
    );
    catalog_filter(ui, loc, filter, tables.imports_list.shown(), rows.len());
    if tables.imports_list.rows().is_empty() {
        state_line(ui, loc.t(Key::StateEmpty), muted());
        return None;
    }
    let theme = crate::theme::table_theme();
    let cols = import_columns(ui, &theme, loc, cx.bits);
    let events = virtual_table(
        ui,
        egui::Id::new(("imports", id)),
        tables.imports_list.rows(),
        tables.imports_list.version(),
        &cols,
        &table_config(),
        &theme,
        &mut tables.imports,
    );
    import_row_activated(&mut tables.imports_list, &events)
}

/// Клик, Enter или двойной клик по строке Импортов: группа — свернуть или
/// развернуть, импорт — VA его ячейки IAT для перехода.
fn import_row_activated(list: &mut ImportsList, events: &TableEvents) -> Option<u64> {
    match list.rows().get(activated_row(events)?)? {
        ImportFlatRow::Group { library, .. } => {
            let library = library.clone();
            list.toggle(&library);
            None
        }
        ImportFlatRow::Item { iat_addr, .. } => Some(*iat_addr),
    }
}

/// Таблица каталога, которую фильтрует сам виджет (Экспорты, Типы).
struct FilteredTable<'a, R> {
    id: egui::Id,
    rows: &'a [R],
    version: u64,
    cols: &'a [ColumnDef],
    shown: &'a mut ShownCount,
    state: &'a mut TableState,
}

impl<R: TableRow> FilteredTable<'_, R> {
    /// Поле фильтра (нормализованный текст — виджету, `shown / total` —
    /// подсказкой) и таблица; без строк под фильтром — «пусто» и `None`.
    fn show(self, ui: &mut Ui, loc: Locale, filter: &mut String) -> Option<TableEvents> {
        let needle = normalize_filter(filter);
        self.state.set_filter(&needle);
        let shown = self.shown.get(self.rows, self.version, &needle);
        catalog_filter(ui, loc, filter, shown, self.rows.len());
        if shown == 0 {
            state_line(ui, loc.t(Key::StateEmpty), muted());
            return None;
        }
        let theme = crate::theme::table_theme();
        let cfg = table_config();
        Some(virtual_table(
            ui,
            self.id,
            self.rows,
            self.version,
            self.cols,
            &cfg,
            &theme,
            self.state,
        ))
    }
}

/// Тело окна Экспортов: Имя | Адрес | Ординал, клик — VA экспорта для
/// перехода (переход делает `app.rs`).
pub(crate) fn exports_pane(
    ui: &mut Ui,
    cx: &CatalogCtx,
    view: &ViewState,
    filter: &mut String,
    tables: &mut HashMap<u64, ImageTables>,
) -> Option<u64> {
    let loc = cx.locale;
    let (id, version, rows) = catalog(ui, cx, view, ViewState::exports_of, Key::ExportsLoading)?;
    if rows.is_empty() {
        state_line(ui, loc.t(Key::ExportsEmpty), muted());
        return None;
    }
    let tables = tables.entry(id).or_default();
    let cols = export_columns(ui, &crate::theme::table_theme(), loc, cx.bits);
    let table_rows = export_rows(rows, cx.bits, loc);
    let events = FilteredTable {
        id: egui::Id::new(("exports", id)),
        rows: &table_rows,
        version,
        cols: &cols,
        shown: &mut tables.exports_shown,
        state: &mut tables.exports,
    }
    .show(ui, loc, filter)?;
    export_row_activated(rows, &events)
}

/// Клик, Enter или двойной клик по строке Экспортов — VA экспорта.
fn export_row_activated(rows: &[ExportRow], events: &TableEvents) -> Option<u64> {
    rows.get(activated_row(events)?).map(|r| r.addr)
}

/// Тело окна Локальных типов: слева таблица Имя | Размер, справа определение
/// выбранного типа (`ImageTables::selected_type` — свой у вкладки). Без
/// выбора выбрана верхняя строка таблицы; выделение таблицы следует за
/// выбором (подводится при смене, не каждый кадр), а выбор — за курсором
/// клавиатуры, кликом и Enter.
pub(crate) fn types_pane(
    ui: &mut Ui,
    cx: &CatalogCtx,
    view: &ViewState,
    filter: &mut String,
    tables: &mut HashMap<u64, ImageTables>,
) {
    let loc = cx.locale;
    let Some((id, version, rows)) = catalog(ui, cx, view, ViewState::types_of, Key::TypesLoading)
    else {
        return;
    };
    if rows.is_empty() {
        state_line(ui, loc.t(Key::TypesEmpty), muted());
        return;
    }
    let tables = tables.entry(id).or_default();
    if tables.selected_type.is_none() {
        // Верхняя строка таблицы, как она нарисована — не первая в арене.
        let needle = normalize_filter(filter);
        tables.selected_type = first_displayed(rows, &needle, tables.types.sort()).map(|r| r.id);
    }
    let selected = tables.selected_type;
    if tables.synced_type != selected {
        match selected.and_then(|id| rows.iter().position(|r| r.id == id)) {
            Some(idx) => {
                tables.types.replace_selection([idx]);
                tables.types.scroll_to_row(idx);
            }
            None => tables.types.clear_selection(),
        }
        tables.synced_type = selected;
    }
    let def =
        selected.and_then(|id| rows.iter().find(|r| r.id == id)).map(|r| r.definition.as_str());
    let avail = ui.available_size();
    let left_w = (avail.x * 0.38).clamp(160.0, avail.x * 0.55);
    let mut events = None;
    ui.horizontal(|ui| {
        ui.set_min_height(avail.y);
        ui.allocate_ui_with_layout(
            egui::vec2(left_w, avail.y),
            Layout::top_down(Align::Min),
            |ui| {
                let cols = type_columns(ui, &crate::theme::table_theme(), loc);
                events = FilteredTable {
                    id: egui::Id::new(("types", id)),
                    rows,
                    version,
                    cols: &cols,
                    shown: &mut tables.types_shown,
                    state: &mut tables.types,
                }
                .show(ui, loc, filter);
            },
        );
        ui.separator();
        ui.allocate_ui_with_layout(
            egui::vec2((avail.x - left_w - 8.0).max(120.0), avail.y),
            Layout::top_down(Align::Min),
            |ui| match def {
                Some(text) if !text.is_empty() => {
                    egui::ScrollArea::both().auto_shrink([false, false]).id_salt("types_def").show(
                        ui,
                        |ui| {
                            for line in text.lines() {
                                ui.label(
                                    RichText::new(line).monospace().size(12.0).color(ink_dim()),
                                );
                            }
                        },
                    );
                }
                _ => state_line(ui, loc.t(Key::TypesDefEmpty), muted()),
            },
        );
    });
    if let Some(id) =
        events.as_ref().and_then(|events| type_row_chosen(rows, events, &tables.types))
    {
        tables.selected_type = Some(id);
        tables.synced_type = Some(id);
    }
}

/// Строка Типов, чьё определение показывать: клик, Enter или двойной клик —
/// как у остальных таблиц; иначе — курсор клавиатуры: стрелки / PgUp / PgDn /
/// Home / End меняют выделение без Enter (`selection_changed`), и
/// определение идёт за ним. Без выделения (строк стало меньше) — ничего.
fn type_row_chosen(rows: &[TypeRow], events: &TableEvents, state: &TableState) -> Option<u32> {
    let row = activated_row(events)
        .or_else(|| events.selection_changed.then(|| state.selected().next()).flatten())?;
    rows.get(row).map(|r| r.id)
}

/// Верхняя строка таблицы под фильтром `needle` и ключом `sort` — тем же
/// порядком, что строит `egui-vtable`: `compare` в направлении сортировки,
/// ничьи — по исходному номеру. Свой индекс виджет наружу не отдаёт.
fn first_displayed<'a, R: TableRow>(
    rows: &'a [R],
    needle: &str,
    sort: Option<(usize, bool)>,
) -> Option<&'a R> {
    let mut shown = rows.iter().enumerate().filter(|(_, r)| r.matches(needle));
    let Some((col, asc)) = sort else {
        return shown.next().map(|(_, r)| r);
    };
    shown
        .min_by(|(ia, a), (ib, b)| {
            let ord = a.compare(b, col);
            let ord = if asc { ord } else { ord.reverse() };
            ord.then(ia.cmp(ib))
        })
        .map(|(_, r)| r)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use egui_vtable::TableEvents;

    use super::*;
    use crate::catalog_rows::ImportFlatRow;
    use crate::view::{ExportRow, ImageTab, ImportRow, LocalTypeKind, TypeRow};

    const IMG: u64 = crate::SCRATCH_IMAGE_ID;

    fn cx() -> CatalogCtx {
        CatalogCtx { locale: Locale::En, bits: 64, analysis_open: true }
    }

    /// Контекст с иконками Material: лупа поля фильтра рисуется их шрифтом.
    fn ctx() -> egui::Context {
        let ctx = egui::Context::default();
        egui_material_icons::initialize(&ctx);
        ctx
    }

    fn imp(addr: u64, name: &str, lib: &str) -> ImportRow {
        ImportRow { iat_addr: addr, ordinal: None, name: name.into(), library: lib.into() }
    }

    /// Вид с одной scratch-вкладкой и каталогом: два импорта KERNEL32 и
    /// один ntdll, два экспорта (первый — точка входа), два типа.
    fn view() -> ViewState {
        let mut view = ViewState::new();
        view.add_scratch(ImageTab {
            image_id: IMG,
            name: "foo.exe".into(),
            path: PathBuf::from("foo.exe"),
            kind: vect_project::ImageKind::Pe,
            bits: 64,
            base: 0x1400_0000,
            sha256: [0u8; 32],
        });
        view.set_catalog(
            IMG,
            vec![
                imp(0x1400_3000, "GetProcAddress", "KERNEL32.dll"),
                imp(0x1400_3100, "NtClose", "ntdll.dll"),
                imp(0x1400_3008, "CreateFileW", "KERNEL32.dll"),
            ],
            vec![
                ExportRow {
                    name: "DriverEntry".into(),
                    addr: 0x1400_1000,
                    ordinal: 1,
                    is_entry: true,
                },
                ExportRow { name: "zzz".into(), addr: 0x1400_2000, ordinal: 2, is_entry: false },
            ],
            // `rect` идёт в арене первым: по имени ↑ верхней строкой будет `point`.
            Ok(vec![
                TypeRow {
                    id: 9,
                    name: "rect".into(),
                    size: 0x10,
                    kind: LocalTypeKind::Struct,
                    definition: "struct rect".into(),
                },
                TypeRow {
                    id: 7,
                    name: "point".into(),
                    size: 8,
                    kind: LocalTypeKind::Struct,
                    definition: "struct point\n{\n  int32_t x;\n};\n".into(),
                },
            ]),
        );
        view
    }

    /// Один кадр тела окна 640×700; тексты кадра и результат тела.
    fn paint<R>(ctx: &egui::Context, body: impl FnOnce(&mut Ui) -> R) -> (Vec<String>, R) {
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(640.0, 700.0),
            )),
            ..Default::default()
        };
        let mut body = Some(body);
        let mut result = None;
        let mut out = ctx.run_ui(input, |ui| {
            if let Some(body) = body.take() {
                result = Some(body(ui));
            }
        });
        let texts = std::mem::take(&mut out.shapes)
            .into_iter()
            .filter_map(|s| match s.shape {
                egui::Shape::Text(t) => Some(t.galley.text().to_owned()),
                _ => None,
            })
            .collect();
        out.drop_without_applying_deltas();
        (texts, result.expect("the body ran"))
    }

    fn has(texts: &[String], t: &str) -> bool {
        texts.iter().any(|s| s == t)
    }

    #[test]
    fn imports_pane_paints_dll_groups_with_counts_and_members_and_a_click_jumps_to_the_iat_slot() {
        let ctx = ctx();
        let view = view();
        let mut tables = HashMap::new();
        let mut filter = String::new();
        let (texts, jump) =
            paint(&ctx, |ui| imports_pane(ui, &cx(), &view, &mut filter, &mut tables));
        assert_eq!(jump, None);
        for t in ["IAT", "ORDINAL", "NAME", "KERNEL32.dll  (2)", "ntdll.dll  (1)"] {
            assert!(has(&texts, t), "{t:?} painted: {texts:?}");
        }
        assert!(has(&texts, "  GetProcAddress"), "members indented: {texts:?}");
        assert!(has(&texts, "0000000014003000"), "16-digit IAT: {texts:?}");
        let t = tables.get_mut(&IMG).expect("per-image table state");
        assert_eq!(t.imports.filter(), "", "the widget never filters the flat list");
        let row_of = |list: &crate::catalog_rows::ImportsList, name: &str| {
            list.rows()
                .iter()
                .position(|r| matches!(r, ImportFlatRow::Item { name: n, .. } if n == name))
                .unwrap_or_else(|| panic!("{name} in the flat list"))
        };

        // Клик по импорту — переход к его ячейке IAT; Enter — то же.
        let row = row_of(&t.imports_list, "GetProcAddress");
        let click = TableEvents { clicked: Some(row), ..Default::default() };
        assert_eq!(import_row_activated(&mut t.imports_list, &click), Some(0x1400_3000));
        let enter = TableEvents { activated: Some(row), ..Default::default() };
        assert_eq!(import_row_activated(&mut t.imports_list, &enter), Some(0x1400_3000));
        let (texts, _) = paint(&ctx, |ui| imports_pane(ui, &cx(), &view, &mut filter, &mut tables));
        assert!(has(&texts, "  GetProcAddress"), "an import click does not fold: {texts:?}");

        // Клик по группе — свернуть: на следующем кадре её членов нет.
        let t = tables.get_mut(&IMG).expect("per-image table state");
        let group = TableEvents { clicked: Some(0), ..Default::default() };
        assert_eq!(import_row_activated(&mut t.imports_list, &group), None);
        let (texts, _) = paint(&ctx, |ui| imports_pane(ui, &cx(), &view, &mut filter, &mut tables));
        assert!(has(&texts, "KERNEL32.dll  (2)"), "{texts:?}");
        assert!(!has(&texts, "  GetProcAddress"), "collapsed: {texts:?}");
        assert!(has(&texts, "  NtClose"), "{texts:?}");

        // Фильтр идёт в плоский список (группа раскрыта под ним), не в виджет.
        filter = " PROC ".into();
        let (texts, _) = paint(&ctx, |ui| imports_pane(ui, &cx(), &view, &mut filter, &mut tables));
        assert!(has(&texts, "  GetProcAddress"), "expanded by the filter: {texts:?}");
        assert!(!has(&texts, "ntdll.dll  (1)"), "{texts:?}");
        assert_eq!(tables[&IMG].imports.filter(), "");
        assert_eq!(tables[&IMG].imports_list.shown(), 1);
    }

    #[test]
    fn exports_pane_paints_rows_and_a_click_jumps_to_the_export() {
        let ctx = ctx();
        let view = view();
        let mut tables = HashMap::new();
        let mut filter = String::new();
        let (texts, jump) =
            paint(&ctx, |ui| exports_pane(ui, &cx(), &view, &mut filter, &mut tables));
        assert_eq!(jump, None);
        for t in [
            "NAME",
            "ADDR",
            "ORDINAL",
            "DriverEntry",
            "0000000014001000",
            "[main entry]",
            "zzz",
            "2",
        ] {
            assert!(has(&texts, t), "{t:?} painted: {texts:?}");
        }
        let rows = match view.current_exports() {
            Some(crate::view::LoadState::Ready(rows)) => rows,
            other => panic!("{other:?}"),
        };
        let click = TableEvents { clicked: Some(1), ..Default::default() };
        assert_eq!(export_row_activated(rows, &click), Some(0x1400_2000));
        let enter = TableEvents { activated: Some(0), ..Default::default() };
        assert_eq!(export_row_activated(rows, &enter), Some(0x1400_1000));

        // Фильтр — виджету (нормализованный), строки вне его не рисуются.
        filter = " ZZZ".into();
        let (texts, _) = paint(&ctx, |ui| exports_pane(ui, &cx(), &view, &mut filter, &mut tables));
        assert_eq!(tables[&IMG].exports.filter(), "zzz");
        assert!(has(&texts, "zzz"), "{texts:?}");
        assert!(!has(&texts, "DriverEntry"), "{texts:?}");
    }

    #[test]
    fn types_pane_paints_rows_selects_the_first_type_and_a_click_selects_another() {
        let ctx = ctx();
        let view = view();
        let mut tables = HashMap::new();
        let mut filter = String::new();
        let (texts, ()) = paint(&ctx, |ui| types_pane(ui, &cx(), &view, &mut filter, &mut tables));
        for t in ["NAME", "SIZE", "point", "00000008", "rect", "00000010", "struct point"] {
            assert!(has(&texts, t), "{t:?} painted: {texts:?}");
        }
        let t = &tables[&IMG];
        assert_eq!(t.selected_type, Some(7), "the top row as displayed (by name), not the arena's");
        assert_eq!(t.types.selected().collect::<Vec<_>>(), vec![1]);

        let rows = match view.current_types() {
            Some(crate::view::LoadState::Ready(rows)) => rows,
            other => panic!("{other:?}"),
        };
        let click = TableEvents { clicked: Some(0), ..Default::default() };
        assert_eq!(type_row_chosen(rows, &click, &t.types), Some(9));
        tables.get_mut(&IMG).expect("per-image table state").selected_type = Some(9);
        let (texts, ()) = paint(&ctx, |ui| types_pane(ui, &cx(), &view, &mut filter, &mut tables));
        assert!(has(&texts, "struct rect"), "the definition follows the selection: {texts:?}");
        assert!(!has(&texts, "struct point"), "{texts:?}");
        assert_eq!(tables[&IMG].types.selected().collect::<Vec<_>>(), vec![0], "synced");
    }

    fn ty(id: u32, name: &str, definition: &str) -> TypeRow {
        TypeRow {
            id,
            name: name.into(),
            size: 4,
            kind: LocalTypeKind::Struct,
            definition: definition.into(),
        }
    }

    #[test]
    fn the_selected_type_lives_with_its_image_and_does_not_leak_into_another_tab() {
        // A8b review: `selected_type` was App-global while its sync mark had
        // moved into the per-image tables — switching tabs showed the other
        // image's type id (no row selected, or a coincidental one). Two
        // images: a type chosen in A; B shows its own top row, not A's id;
        // back in A the choice is still there.
        let ctx = ctx();
        let mut view = view();
        let b = crate::SCRATCH_ID_BASE | 2;
        view.add_scratch(ImageTab {
            image_id: b,
            name: "b.exe".into(),
            path: PathBuf::from("b.exe"),
            kind: vect_project::ImageKind::Pe,
            bits: 64,
            base: 0x1400_0000,
            sha256: [1u8; 32],
        });
        view.set_catalog(b, vec![], vec![], Ok(vec![ty(3, "zeta", "struct zeta")]));
        let mut tables = HashMap::new();
        let mut filter = String::new();

        assert!(view.select_tab(IMG));
        let (_, ()) = paint(&ctx, |ui| types_pane(ui, &cx(), &view, &mut filter, &mut tables));
        tables.get_mut(&IMG).expect("A's tables").selected_type = Some(9);
        let (texts, ()) = paint(&ctx, |ui| types_pane(ui, &cx(), &view, &mut filter, &mut tables));
        assert!(has(&texts, "struct rect"), "{texts:?}");

        assert!(view.select_tab(b));
        let (texts, ()) = paint(&ctx, |ui| types_pane(ui, &cx(), &view, &mut filter, &mut tables));
        assert_eq!(tables[&b].selected_type, Some(3), "B selects its own top row, not A's 9");
        assert_eq!(tables[&b].types.selected().collect::<Vec<_>>(), vec![0]);
        assert!(has(&texts, "struct zeta"), "{texts:?}");
        assert!(!has(&texts, "struct rect"), "A's definition does not leak: {texts:?}");
        assert_eq!(tables[&IMG].selected_type, Some(9), "A's choice is untouched");

        assert!(view.select_tab(IMG));
        let (texts, ()) = paint(&ctx, |ui| types_pane(ui, &cx(), &view, &mut filter, &mut tables));
        assert!(has(&texts, "struct rect"), "back in A: {texts:?}");
        assert_eq!(tables[&IMG].types.selected().collect::<Vec<_>>(), vec![0]);
    }

    #[test]
    fn a_keyboard_selection_change_chooses_the_type_under_the_cursor() {
        // A8b review: Up/Down move the Types selection, but the definition
        // followed only Enter or a click. `selection_changed` plus the
        // table's own selection now choose the row too.
        let rows = [ty(9, "rect", ""), ty(7, "point", ""), ty(3, "zeta", "")];
        let mut state = TableState::new();
        state.replace_selection([2]);
        let moved = TableEvents { selection_changed: true, ..Default::default() };
        assert_eq!(type_row_chosen(&rows, &moved, &state), Some(3));
        // No event — nothing chosen; a click wins over the cursor.
        assert_eq!(type_row_chosen(&rows, &TableEvents::default(), &state), None);
        let click = TableEvents { clicked: Some(0), selection_changed: true, ..Default::default() };
        assert_eq!(type_row_chosen(&rows, &click, &state), Some(9));
        let enter = TableEvents { activated: Some(1), ..Default::default() };
        assert_eq!(type_row_chosen(&rows, &enter, &state), Some(7));
        // The rows shrank under the selection (`retain_below`): no row, no choice.
        state.clear_selection();
        assert_eq!(type_row_chosen(&rows, &moved, &state), None);
    }

    #[test]
    fn catalog_panes_show_a_state_line_without_rows() {
        let ctx = ctx();
        let mut view = ViewState::new();
        let mut tables = HashMap::new();
        let mut filter = String::new();
        let locked = CatalogCtx { analysis_open: false, ..cx() };
        let (texts, _) =
            paint(&ctx, |ui| imports_pane(ui, &locked, &view, &mut filter, &mut tables));
        assert!(has(&texts, Locale::En.t(Key::SampleLockedHint)), "{texts:?}");
        assert!(tables.is_empty(), "no tab — no table state");

        view.add_scratch(ImageTab {
            image_id: IMG,
            name: "foo.exe".into(),
            path: PathBuf::from("foo.exe"),
            kind: vect_project::ImageKind::Pe,
            bits: 64,
            base: 0x1400_0000,
            sha256: [0u8; 32],
        });
        view.set_catalog_loading(IMG);
        let (texts, _) = paint(&ctx, |ui| exports_pane(ui, &cx(), &view, &mut filter, &mut tables));
        assert!(has(&texts, Locale::En.t(Key::ExportsLoading)), "{texts:?}");
        view.set_catalog(IMG, vec![], vec![], Err("pdb: truncated".into()));
        let (texts, _) = paint(&ctx, |ui| imports_pane(ui, &cx(), &view, &mut filter, &mut tables));
        assert!(has(&texts, Locale::En.t(Key::ImportsEmpty)), "{texts:?}");
        let (texts, ()) = paint(&ctx, |ui| types_pane(ui, &cx(), &view, &mut filter, &mut tables));
        assert!(has(&texts, "pdb: truncated"), "{texts:?}");
    }
}
