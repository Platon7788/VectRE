//! FIX-RN: переименование и «Сохранить» человека никогда не молчат — каждый
//! отказ с причиной и путём, успех — что и куда записано.

use egui_listing::{SymbolId, SymbolRename};

use super::*;

const BASE: u64 = 0x1400_0000;

/// Текст ключа до первой подстановки — общий префикс тоста.
fn head(app: &App, key: Key) -> String {
    let t = app.locale().t(key);
    t.split('{').next().unwrap_or(t).to_owned()
}

fn toasted(app: &mut App, key: Key) -> bool {
    let want = head(app, key);
    app.toasts.texts().iter().any(|t| t.starts_with(&want))
}

fn last_toast(app: &mut App) -> String {
    app.toasts.texts().pop().unwrap_or_default()
}

fn n_rename(app: &mut App, addr: u64, new: &str) {
    let r = SymbolRename {
        symbol: SymbolId(addr),
        address: Some(addr),
        old: "old".into(),
        new: new.into(),
    };
    app.rename_from_listing(1, r);
}

#[test]
fn f2_without_a_function_says_why() {
    let mut app = App::new(|| {});
    app.phase = Phase::Main;
    app.begin_rename();
    assert!(app.rename.is_none());
    assert!(toasted(&mut app, Key::RenameNoFunction), "{:?}", app.toasts.texts());

    // Список функций ещё строится — так и сказано.
    let path = std::env::temp_dir().join(format!("vect-ui-fixrn-{}.vectre", std::process::id()));
    app.handle_msg(opened_project(&path, BTreeMap::new()));
    app.view.push_image_ex(project_tab(1, "a.exe"), true);
    app.view.set_functions_loading(1);
    app.begin_rename();
    assert!(app.rename.is_none());
    assert!(toasted(&mut app, Key::RenameWaitFunctions), "{:?}", app.toasts.texts());
}

#[test]
fn applying_a_name_to_a_function_that_left_the_list_says_why() {
    let mut app = app_with_project_image();
    app.apply_rename(1, 0x9000, "ghost".into());
    assert!(app.unacked_renames.is_empty());
    assert!(toasted(&mut app, Key::RenameFunctionGone), "{:?}", app.toasts.texts());
    assert!(last_toast(&mut app).contains("14009000"), "{}", last_toast(&mut app));
}

#[test]
fn n_in_the_listing_renames_a_function_and_explains_a_label_or_a_non_function() {
    let mut app = app_with_project_image();
    // Начало функции — имя уходит писателю проекта.
    n_rename(&mut app, BASE + 0x1000, "first");
    assert_eq!(app.view.row_at_addr(1, BASE + 0x1000).map(|r| r.name.as_str()), Some("first"));
    assert_eq!(app.unacked_renames.len(), 1, "to the project writer");

    // Метка внутри функции — названа функция и путь.
    n_rename(&mut app, BASE + 0x2010, "label");
    assert!(toasted(&mut app, Key::RenameInsideFunction), "{:?}", app.toasts.texts());
    let t = last_toast(&mut app);
    assert!(t.contains("14002010") && t.contains("sub_14002000"), "{t}");
    assert_eq!(app.unacked_renames.len(), 1, "nothing written");

    // До первой функции — не функция: «Сделать функцией», затем N.
    n_rename(&mut app, BASE + 0x10, "hdr");
    assert!(toasted(&mut app, Key::RenameNotFunctionStart), "{:?}", app.toasts.texts());
}

#[test]
fn an_empty_name_clears_the_own_name_or_says_nothing_changed() {
    let mut app = app_with_project_image();
    app.view.select_function(0x1000);
    app.begin_rename();
    app.rename.as_mut().unwrap().text = "  ".into();
    app.commit_rename();
    assert!(toasted(&mut app, Key::RenameEmptyNoop), "{:?}", app.toasts.texts());
    assert!(app.unacked_renames.is_empty());

    app.apply_rename(1, 0x1000, "mine".into());
    app.begin_rename();
    app.rename.as_mut().unwrap().text = String::new();
    app.commit_rename();
    assert_eq!(app.view.overlay_name(1, 0x1000).filter(|n| !n.is_empty()), None, "cleared");
    assert_eq!(app.view.current_row().unwrap().name, "sub_14001000", "the image name is back");
    assert_eq!(app.unacked_renames.len(), 2, "the clearing goes to the project too");
}

#[test]
fn save_says_what_it_did_or_why_not() {
    // Без вкладки.
    let mut app = App::new(|| {});
    app.phase = Phase::Main;
    app.save_now();
    assert!(toasted(&mut app, Key::SaveNoTab), "{:?}", app.toasts.texts());

    // Успех: что и куда.
    let mut app = app_with_project_image();
    app.save_now();
    app.handle_msg(Msg::FunctionIndexSaved { image_id: 1, result: Ok(()) });
    assert!(toasted(&mut app, Key::SaveDoneIndex), "{:?}", app.toasts.texts());
    let t = last_toast(&mut app);
    assert!(t.contains("a.exe") && t.contains("6"), "{t}");

    // Без отпечатка анализа этой сессии.
    let mut app = app_with_project_image();
    app.index_sources.remove(&1);
    app.save_now();
    assert!(toasted(&mut app, Key::SaveNoAnalysis), "{:?}", app.toasts.texts());
    assert!(app.save_now_pending.is_empty());

    // Вкладка без проекта рядом с проектом.
    let mut app = app_with_project_image();
    let s = crate::SCRATCH_IMAGE_ID;
    app.view.add_scratch(scratch_tab_id("solo.exe", s));
    app.view.set_image_meta(s, 64, BASE);
    app.view.set_functions(s, six_rows(), None);
    app.view.select_tab(s);
    assert_eq!(app.view.current_tab(), Some(s));
    app.save_now();
    assert!(toasted(&mut app, Key::SaveScratchTab), "{:?}", app.toasts.texts());
    assert!(last_toast(&mut app).contains("solo.exe"), "{}", last_toast(&mut app));
    assert!(app.save_now_pending.is_empty());
}
