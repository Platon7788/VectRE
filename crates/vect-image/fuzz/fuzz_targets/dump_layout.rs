//! Minidump с тысячами регионов (BD-9) до листинга: `listing_sections`
//! (регион модуля режется по его таблице секций), `pointer_relocations`
//! (модуль за модулем из захваченных страниц), `module_at` против
//! линейного поиска, карта типов модуля.
//!
//! Вход — не байты дампа, а решения генератора `many_regions_dump`:
//! перекрытые и нулевые регионы, регионы у потолка, модули с обрезанными
//! заголовками, объявленные счётчики больше записей. Дамп пишется во
//! временный файл процесса: rdex отображает файл, а не читает байты.

#![no_main]

use std::path::PathBuf;
use std::sync::OnceLock;

use libfuzzer_sys::arbitrary::Unstructured;
use libfuzzer_sys::fuzz_target;
use vect_image::{Cancel, Image};
use vect_image_fuzz::{exercise_layout, many_regions_dump};

fn scratch() -> &'static PathBuf {
    static PATH: OnceLock<PathBuf> = OnceLock::new();
    PATH.get_or_init(|| {
        std::env::temp_dir().join(format!("vect-image-fuzz-layout-{}.dmp", std::process::id()))
    })
}

fuzz_target!(|data: &[u8]| {
    let Ok(dump) = many_regions_dump(&mut Unstructured::new(data)) else { return };
    if std::fs::write(scratch(), &dump).is_err() {
        return;
    }
    let Ok(image) = Image::open_path(scratch()) else { return };
    exercise_layout(&image);
    if let Some(m) = image.modules().first() {
        let types = image.module_types(m.base, &Cancel::none()).ok().flatten();
        let _ = image.dump_module_map(m.base, types.as_ref(), &Cancel::none());
    }
    // Отображение файла держит `image`: отпустить до следующей записи.
    drop(image);
});
