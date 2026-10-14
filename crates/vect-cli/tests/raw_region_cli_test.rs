//! RGN-3: `vectre` открывает один файл сырого региона — по имени дампера
//! без флагов, без имени — с `--base`/`--bits`, а без них отказывает,
//! называя флаги.

use std::path::{Path, PathBuf};
use std::process::Output;

use vect_image::test_input::{REGION_CALLEE, region_code32};

fn dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("vect-cli-rgn3-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn vectre(args: &[&str], path: &Path) -> Output {
    vect_perf::app_dir::test_command(env!("CARGO_BIN_EXE_vectre"))
        .args(args)
        .arg(path)
        .output()
        .unwrap()
}

#[test]
fn a_named_region_lists_its_functions_at_its_base() {
    let d = dir("named");
    let path = d.join("region_0000000006CD0000_00001000_RX.bin");
    std::fs::write(&path, region_code32()).unwrap();
    let out = vectre(&["functions"], &path);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(stdout.contains("32-bit, base 0x6cd0000, 2 functions"), "{stdout}");
    assert!(stdout.contains(&format!("{:#018x}", 0x6CD_0000 + REGION_CALLEE)), "{stdout}");
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn an_unnamed_region_needs_base_and_bits_and_takes_them() {
    let d = dir("unnamed");
    let path = d.join("piece.bin");
    std::fs::write(&path, region_code32()).unwrap();
    let out = vectre(&["functions"], &path);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success());
    assert!(stderr.contains("RGN0030") && stderr.contains("--base") && stderr.contains("--bits"));
    assert!(!stderr.contains("panicked"), "{stderr}");

    let out = vectre(&["functions", "--base", "0x10000000", "--bits", "32"], &path);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(stdout.contains("base 0x10000000, 2 functions"), "{stdout}");

    // Данные: функций не ищут.
    let out = vectre(&["functions", "--base", "0x10000000", "--bits", "32", "--data"], &path);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("0 functions"), "{stdout}");

    // Флаги порознь — ошибка с тем, чего не хватает.
    let out = vectre(&["functions", "--base", "0x10000000"], &path);
    assert!(String::from_utf8_lossy(&out.stderr).contains("--bits 32|64"));
    let out = vectre(&["functions", "--base", "0x10000000", "--bits", "16"], &path);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("32 or 64"));
    let _ = std::fs::remove_dir_all(&d);
}
