//! Текст ошибки на не-PE файле — тот же, что печатал `vectre` до базы:
//! контекст `parsing <path>` и под ним ошибка образа, без второго префикса.
//! Бинарь запускается по-настоящему: цепочка `anyhow` собирается в `main`, и
//! проверить её иначе нельзя.

use std::process::Command;

#[test]
fn a_file_that_is_not_a_pe_is_reported_once_with_the_image_error_text() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml");
    let file = std::fs::read(path).unwrap();
    let image_error = match vect_image::Image::open(&file) {
        Ok(_) => panic!("Cargo.toml is not a PE"),
        Err(e) => e,
    };

    let out =
        Command::new(env!("CARGO_BIN_EXE_vectre")).args(["functions", path]).output().unwrap();
    assert!(!out.status.success());
    assert!(out.stdout.is_empty(), "{}", String::from_utf8_lossy(&out.stdout));
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert_eq!(stderr, format!("Error: parsing {path}\n\nCaused by:\n    {image_error}\n"));
    // Префикс — один: не `not a PE image: not a usable PE image: …`.
    assert_eq!(stderr.matches("not a usable PE image").count(), 1, "{stderr}");
    assert!(!stderr.contains("not a PE image: not a usable"), "{stderr}");
}
