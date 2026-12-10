//! W1: окно «Файл» у App — сводка просится один раз на вкладку, ответ
//! пула ложится в её окно, повторное открытие не считает заново.

use super::*;
use crate::file_window::FileData;

#[test]
fn the_file_window_asks_once_and_keeps_the_answer() {
    let mut app = shell_app();
    let id = crate::SCRATCH_IMAGE_ID;
    assert!(app.open_file_window());
    assert!(app.file_window_open(id));
    assert!(matches!(app.tables[&id].file.data, FileData::Computing));
    // Поднять открытое окно — не новое задание.
    assert!(app.open_file_window());
    assert!(app.tables[&id].file.raise);
    assert!(matches!(app.tables[&id].file.data, FileData::Computing));

    let why = "no PE file behind this image (dump, region or snapshot)".to_owned();
    app.handle_msg(Msg::Triage { image_id: id, rows: Err(why.clone()) });
    assert!(matches!(&app.tables[&id].file.data, FileData::Done(Err(w)) if *w == why));
    app.tables.get_mut(&id).unwrap().file.open = false;
    assert!(app.open_file_window());
    assert!(
        matches!(&app.tables[&id].file.data, FileData::Done(Err(w)) if *w == why),
        "reopening shows the cached answer"
    );
}

/// Окно рисуется со строками сводки и забывается с закрытием вкладки.
#[test]
fn the_file_window_is_drawn_and_forgotten_with_its_tab() {
    use egui_window::WindowPanel;
    let mut app = shell_app();
    let ctx = shell_ctx();
    let id = crate::SCRATCH_IMAGE_ID;
    let row = vect_image::triage::rows::Row {
        section: vect_image::triage::rows::Section::Identity,
        key: "identity.file_len",
        value: vect_image::triage::rows::Value::Count(1024),
    };
    let win = &mut app.tables.entry(id).or_default().file;
    win.open = true;
    win.data = FileData::Done(Ok(vec![row]));
    let _ = frame(&mut app, &ctx);
    let _ = frame(&mut app, &ctx);
    let window = crate::file_window::window_id(id);
    assert!(WindowPanel::state(&ctx, window).is_some(), "the file window was shown");
    app.close_sample_tab(id);
    let _ = frame(&mut app, &ctx);
    assert_eq!(WindowPanel::state(&ctx, window), None);
}
