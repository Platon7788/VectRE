//! The menu belongs to the row right-clicked, not the previously selected one.

use super::*;

const ID: u64 = crate::SCRATCH_IMAGE_ID;
const BASE: u64 = crate::pe_fixture::PREFERRED_BASE_64;
const ENTRY: u64 = BASE + crate::pe_fixture::TEXT_RVA as u64;

fn app_with_image() -> App {
    let mut app = shell_app();
    let bytes = crate::pe_fixture::x64()
        // First byte: ret. Second function: Win64 add of its two arguments.
        .with_text(vec![0xc3, 0x8b, 0xc1, 0x03, 0xc2, 0xc3])
        .build();
    let image = vect_image::Image::open_bytes(&bytes).unwrap();
    app.slot_images.insert(ID, Arc::new(image));
    app.view.set_functions(
        ID,
        vec![
            crate::view::FunctionRow::folded(ENTRY, BASE, Some("previous"), None),
            crate::view::FunctionRow::folded(ENTRY + 1, BASE, Some("add"), None),
        ],
        None,
    );
    assert!(app.view.select_function(ENTRY - BASE));
    app
}

#[test]
fn loaded_pe_function_menu_offers_execution_without_changing_the_selection() {
    let mut app = app_with_image();
    let ctx = shell_ctx();
    let _ = frame(&mut app, &ctx);
    let mut event = TableEvents::default();
    event.context = Some((1, egui::pos2(45.0, 130.0)));
    app.handle_function_events(ID, &event);
    let _ = frame(&mut app, &ctx);
    let texts = painted_texts(&frame(&mut app, &ctx));
    assert_eq!(app.view.current_rva(), Some(ENTRY - BASE));
    assert!(texts.iter().any(|text| text == "Выполнить функцию…"), "{texts:?}");
}

#[test]
fn a_function_row_without_a_loaded_pe_cannot_start_execution() {
    let mut app = app_with_image();
    app.slot_images.remove(&ID);
    let ctx = shell_ctx();
    let _ = frame(&mut app, &ctx);
    let mut event = TableEvents::default();
    event.context = Some((1, egui::pos2(45.0, 130.0)));
    app.handle_function_events(ID, &event);
    let _ = frame(&mut app, &ctx);
    let texts = painted_texts(&frame(&mut app, &ctx));
    assert!(!texts.iter().any(|text| text == "Выполнить функцию…"), "{texts:?}");
}
