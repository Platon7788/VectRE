//! LST-1: режим имён — таблица Функций, версия имён, поиск, `Ctrl+G`,
//! меню имени, контекст агента.

use super::*;
use vect_db::NameDisplay;

const RAW: &str = "?GetBytesPerPixel@@YAHW4ETextureFormat@@H@Z";
const SHORT: &str = "GetBytesPerPixel(ETextureFormat,int)";
const FULL: &str = "int __cdecl GetBytesPerPixel(enum ETextureFormat,int)";

/// Каркас со строкой `main` и строкой с искажённым именем (как экспорт).
fn names_app() -> App {
    let mut app = shell_app();
    let base = 0x1400_0000;
    let mangled = crate::view::FunctionRow::folded(base + 0x2000, base, None, Some(RAW));
    app.view.set_functions(crate::SCRATCH_IMAGE_ID, vec![main_row(), mangled], None);
    app
}

/// Кадр показал имя — целиком или обрезанным ячейкой (`…`).
fn shows(texts: &[String], name: &str) -> bool {
    texts.iter().any(|t| {
        t == name || t.strip_suffix('…').is_some_and(|p| p.len() > 8 && name.starts_with(p))
    })
}
fn set_mode(app: &mut App, mode: NameDisplay) {
    app.settings.application.name_display = mode;
    app.sync_name_display();
}

#[test]
fn the_functions_table_shows_each_mode_without_reanalysis() {
    let mut app = names_app();
    let ctx = shell_ctx();
    let id = crate::SCRATCH_IMAGE_ID;
    let texts = painted_texts(&frame(&mut app, &ctx));
    assert!(shows(&texts, SHORT), "short by default: {texts:?}");
    assert!(!shows(&texts, RAW));

    let (functions, names) = (app.view.functions_version(id), app.view.names_version(id));
    set_mode(&mut app, NameDisplay::Mangled);
    let texts = painted_texts(&frame(&mut app, &ctx));
    assert!(shows(&texts, RAW), "mangled: {texts:?}");
    assert_eq!(app.view.functions_version(id), functions, "the rows are the same rows");
    assert_ne!(app.view.names_version(id), names, "listing, C, graph and xrefs re-render");

    set_mode(&mut app, NameDisplay::Full);
    let texts = painted_texts(&frame(&mut app, &ctx));
    assert!(shows(&texts, FULL), "full: {texts:?}");
    // Ключи и карта имён заданий (поиск, MCP) — сырые в любом режиме.
    assert_eq!(app.names_arc(id)[&0x1400_2000], RAW);
}

#[test]
fn the_filter_finds_a_mangled_name_by_every_form_in_every_mode() {
    let mut app = names_app();
    let ctx = shell_ctx();
    for mode in NameDisplay::ALL {
        set_mode(&mut app, mode);
        for needle in ["YAHW4", "pixel(etextureformat", "int __cdecl getbytes"] {
            app.function_filter = needle.into();
            let texts = painted_texts(&frame(&mut app, &ctx));
            let shown = vect_db::shown_name(RAW, mode);
            assert!(shows(&texts, &shown), "{mode:?}: {needle}: {texts:?}");
            assert!(!texts.iter().any(|t| t == "main"), "{mode:?}: {needle}: {texts:?}");
        }
    }
}

#[test]
fn search_hits_show_the_mode_and_keep_the_raw_name() {
    let mut app = names_app();
    let id = crate::SCRATCH_IMAGE_ID;
    // Находка поиска по имени — текст в режиме, сырое имя остаётся в ней.
    app.search_state.query = "GetBytes".into();
    app.request_search();
    let seq = search_seq_of(&app, id);
    let hit = crate::view::SearchHit {
        addr: 0x1400_2000,
        rva: 0x2000,
        kind: vect_db::HitKind::Function,
        section: std::sync::Arc::from(".text"),
        text: RAW.into(),
        func_rva: Some(0x2000),
    };
    app.handle_msg(Msg::Search { image_id: id, seq, hits: vec![hit.clone()] });
    let cx = |mode| crate::search_window::HitsCtx { bits: 64, mode, loc: app.locale() };
    let mut out = String::new();
    use egui_vtable::TableRowCtx;
    hit.cell(&cx(NameDisplay::Short), crate::search_window::COL_TEXT, &mut out);
    assert_eq!(out, SHORT);
    hit.cell(&cx(NameDisplay::Mangled), crate::search_window::COL_TEXT, &mut out);
    assert_eq!(out, RAW);
    assert!(hit.matches(&cx(NameDisplay::Mangled), "etextureformat,int"));
    let tip = hit.hover_text(&cx(NameDisplay::Short), crate::search_window::COL_TEXT).unwrap();
    assert!(tip.contains(RAW) && tip.contains(FULL), "{tip}");
}

#[test]
fn the_name_menu_copies_the_forms_of_the_clicked_row() {
    let mut app = names_app();
    let ctx = shell_ctx();
    let _ = frame(&mut app, &ctx);
    let mut ev = TableEvents::default();
    ev.context = Some((1, egui::pos2(10.0, 10.0)));
    app.handle_function_events(crate::SCRATCH_IMAGE_ID, &ev);
    let menu = app.tables[&crate::SCRATCH_IMAGE_ID].functions_menu.expect("menu opens");
    assert_eq!(menu.addr, 0x1400_2000);
    let _ = frame(&mut app, &ctx);
    let texts = painted_texts(&frame(&mut app, &ctx));
    assert!(app.tables[&crate::SCRATCH_IMAGE_ID].functions_menu.is_some(), "stays open");
    for label in [Key::NameCopyShown, Key::NameCopyMangled, Key::NameCopyDemangled] {
        assert!(texts.iter().any(|t| t == app.locale().t(label)), "{label:?}: {texts:?}");
    }
}
