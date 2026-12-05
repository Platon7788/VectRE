use std::path::Path;

use super::{OpenFailure, local_file_key};

/// Сетевой путь и устройство отвергаются по тексту, `canonicalize` не
/// зовётся вовсе (RV-F1: раньше это проверяла граница «< 2 с» в
/// `workspace_test`, а SMB-рукопожатие к `\\localhost` бывает и
/// быстрее); ссылка в сеть видна по канонической форме.
#[test]
fn shares_and_devices_are_refused_before_canonicalize() {
    let never = |p: &Path| -> std::io::Result<std::path::PathBuf> {
        panic!("canonicalize reached for {}", p.display())
    };
    for bad in [
        r"\\localhost\c$\Windows\System32\notepad.exe",
        r"\\.\pipe\vectre-nope",
        r"\\?\UNC\localhost\c$\x.exe",
        "//localhost/c$/x.exe",
        r"\??\C:\x.exe",
        "//?/C:/../UNC/localhost/c$/x.exe",
        "CON",
    ] {
        let r = local_file_key(Path::new(bad), &never);
        assert!(matches!(r, Err(OpenFailure::NotAFile { .. })), "{bad}: {r:?}");
    }
    let link = |_: &Path| Ok(std::path::PathBuf::from(r"\\?\UNC\host\share\x.exe"));
    let r = local_file_key(Path::new(r"C:\x.exe"), &link);
    assert!(matches!(r, Err(OpenFailure::NotAFile { .. })), "a link to a share: {r:?}");
}
