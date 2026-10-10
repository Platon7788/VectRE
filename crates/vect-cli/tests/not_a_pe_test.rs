//! Текст ошибки на не-PE файле — тот же, что печатал `vectre` до базы:
//! контекст `parsing <path>` и под ним ошибка образа, без второго префикса.
//! Бинарь запускается по-настоящему: цепочка `anyhow` собирается в `main`, и
//! проверить её иначе нельзя.

const NOTEPAD: &str = r"C:\Windows\System32\notepad.exe";

#[test]
fn a_file_that_is_not_a_pe_is_reported_once_with_the_image_error_text() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml");
    let file = std::fs::read(path).unwrap();
    let image_error = match vect_image::Image::open(&file) {
        Ok(_) => panic!("Cargo.toml is not a PE"),
        Err(e) => e,
    };

    let out = vect_perf::app_dir::test_command(env!("CARGO_BIN_EXE_vectre"))
        .args(["functions", path])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(out.stdout.is_empty(), "{}", String::from_utf8_lossy(&out.stdout));
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert_eq!(stderr, format!("Error: parsing {path}\n\nCaused by:\n    {image_error}\n"));
    // Префикс — один: не `not a PE image: not a usable PE image: …`.
    assert_eq!(stderr.matches("not a usable PE image").count(), 1, "{stderr}");
    assert!(!stderr.contains("not a PE image: not a usable"), "{stderr}");
}

/// F12: `notepad.exe` с `ImageBase` = 0xFFFF_FFFF_FFFF_0000 — база
/// помещается, конец образа (`+ SizeOfImage`) нет: rdex 12 отказывает
/// (`PeLoadError::HeaderGeometry`). `None` — нет файла (не Windows).
fn image_ending_past_the_address_space() -> Option<Vec<u8>> {
    let mut pe = std::fs::read(NOTEPAD).ok()?;
    let e_lfanew = u32::from_le_bytes(pe[0x3C..0x40].try_into().unwrap()) as usize;
    let oh = e_lfanew + 24;
    assert_eq!(u16::from_le_bytes([pe[oh], pe[oh + 1]]), 0x20B, "notepad is PE32+");
    pe[oh + 0x18..oh + 0x20].copy_from_slice(&0xFFFF_FFFF_FFFF_0000u64.to_le_bytes());
    Some(pe)
}

/// F12: тот же вид ошибки у образа, который rdex 12 отвергает за
/// геометрию заголовка: текст загрузчика под `parsing <path>`, код выхода
/// — ошибка, не паника.
#[test]
fn an_image_ending_past_the_address_space_is_reported_as_the_loaders_finding() {
    let Some(pe) = image_ending_past_the_address_space() else { return };
    let path = std::env::temp_dir().join("vect-cli-geometry.exe");
    std::fs::write(&path, &pe).unwrap();
    let out = vect_perf::app_dir::test_command(env!("CARGO_BIN_EXE_vectre"))
        .arg("functions")
        .arg(&path)
        .output()
        .unwrap();
    let _ = std::fs::remove_file(&path);
    assert!(!out.status.success());
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(stderr.starts_with(&format!("Error: parsing {}", path.display())), "{stderr}");
    assert!(stderr.contains("not a usable PE image"), "{stderr}");
    assert!(stderr.contains("runs past the end of the address space"), "{stderr}");
    assert!(!stderr.contains("panicked"), "{stderr}");
}
