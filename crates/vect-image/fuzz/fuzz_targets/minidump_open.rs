//! Minidump через `Image::open_path`: rdex отображает файл, открытия из
//! байтов у дампа нет (`Image::open` отказывает по имени), поэтому вход
//! пишется во временный файл процесса и открывается по пути.
//!
//! Сигнатура `MDMP` дописывается спереди, если её нет: иначе почти каждый
//! вход ушёл бы в разбор PE, который покрывает `image_open`.

#![no_main]

use std::io::Write as _;
use std::path::PathBuf;
use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use vect_image::Image;

fn scratch() -> &'static PathBuf {
    static PATH: OnceLock<PathBuf> = OnceLock::new();
    PATH.get_or_init(|| {
        std::env::temp_dir().join(format!("vect-image-fuzz-{}.dmp", std::process::id()))
    })
}

fuzz_target!(|data: &[u8]| {
    let path = scratch();
    {
        let Ok(mut f) = std::fs::File::create(path) else { return };
        if !data.starts_with(b"MDMP") && f.write_all(b"MDMP").is_err() {
            return;
        }
        if f.write_all(data).is_err() {
            return;
        }
    }
    if let Ok(image) = Image::open_path(path) {
        let _ = (image.base(), image.bits(), image.end(), image.entry_point());
        for s in image.sections() {
            let _ = image.bytes_at(s.start, 16);
        }
        let _ = image.exports_slice().len();
        let _ = image.modules().len();
        let _ = image.dump_meta().is_some();
        // Отображение файла держит `image`: отпустить до следующей записи.
        drop(image);
    }
});
