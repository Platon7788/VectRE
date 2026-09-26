//! PE-образ до листинга: `listing_sections`, `pointer_relocations` (цепочка
//! релокаций через rdex и выбор слотов), `module_at`, карта функций rdex.
//!
//! Вход — байты файла (семена — `corpus/build/*.exe`) или, по первому
//! байту, модуль из структурного генератора (`mapped_module`: заголовки и
//! цепочка релокаций, до которых байтовая мутация доходит редко).

#![no_main]

use libfuzzer_sys::arbitrary::Unstructured;
use libfuzzer_sys::fuzz_target;
use vect_image::{Cancel, Image};
use vect_image_fuzz::{exercise_layout, mapped_module};

fuzz_target!(|data: &[u8]| {
    let generated;
    let file = match data.split_first() {
        Some((&0xA5, rest)) => {
            let mut u = Unstructured::new(rest);
            let Ok(base) = vect_image_fuzz::address(&mut u) else { return };
            let Ok(module) = mapped_module(&mut u, base) else { return };
            generated = module;
            &generated[..]
        }
        _ => data,
    };
    let Ok(image) = Image::open(file) else { return };
    exercise_layout(&image);
    let _ = image.function_map(&Cancel::none()).map(|m| m.map(|m| m.functions().len()));
});
