//! `Image::open` на произвольных байтах и обход всего, что разбор отдаёт
//! наружу: заголовки, секции, экспорты, импорты, `.pdata`, семена.
//!
//! Семена — `corpus/build/*.exe` (их кладёт в `corpus/image_open`
//! `cargo xtask fuzz`); мутации валидного PE доходят до разборщиков глубже
//! сигнатуры `MZ`.

#![no_main]

use libfuzzer_sys::fuzz_target;
use vect_image::Image;

fuzz_target!(|data: &[u8]| {
    let Ok(image) = Image::open(data) else { return };
    exercise(&image);
});

fn exercise(image: &Image) {
    let _ = (image.base(), image.bits(), image.end(), image.is_dll(), image.entry_point());
    for s in image.sections() {
        let _ = image.bytes_at(s.start, 16);
        let _ = image.is_executable(s.start);
    }
    let _ = image.exports_slice().len();
    let _ = image.imports_slice().len();
    let _ = image.function_bounds_slice().len();
    let _ = image.seed_entries().len();
    let _ = image.diagnostics().len();
    let _ = image.modules().len();
    if let Some(entry) = image.entry_point() {
        let _ = image.bytes_at(entry, 64);
    }
    // Край адресного пространства: чтение у потолка не должно паниковать.
    let _ = image.bytes_at(u64::MAX - 8, 16);
}
