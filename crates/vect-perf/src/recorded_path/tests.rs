//! Правило — функция текста, таблицы букв и ссылок: ни один из этих путей
//! тест не открывает, и ни одна ссылка в сеть не создаётся.

use super::*;

/// `C:` и `D:` — диски; `S:` — `subst` на `D:`; `Z:` — сеть; `U:` — `subst`
/// на сеть; `L:` — `subst` на себя; `V:` и `N:` — диски, которых правило не
/// знает, и о них отвечает Windows.
fn device(name: &str) -> Option<String> {
    let to = match name {
        "C:" | "c:" | "D:" | VOLUME => r"\Device\HarddiskVolume3",
        "S:" => r"\??\D:\samples",
        "Z:" => r"\Device\LanmanRedirector\;Z:000000000001\nas\work",
        "U:" => r"\??\UNC\host\share",
        "L:" => r"\??\L:\x",
        "V:" | "N:" => r"\Device\SomeDisk0",
        _ => return None,
    };
    Some(to.to_owned())
}

const VOLUME: &str = "Volume{b64086ac-4748-40ce-81ea-7bccdc5fa56e}";

/// Ссылки выдуманной машины; `D:\closed` не отвечает, `D:\none` нет.
fn link(path: &Path) -> std::io::Result<Option<PathBuf>> {
    let to = match path.to_str().expect("text") {
        r"D:\to-share" => r"\\evil\share",
        r"D:\to-unc" => r"\\?\UNC\evil\share\x.exe",
        r"D:\to-mup" => r"\Device\Mup\evil\share",
        r"D:\to-local" => r"C:\real",
        r"C:\real\next" | r"D:\up\a" => r"..\to-share",
        r"D:\up\b" => r"none\..\..\to-share",
        r"D:\to-volume" => r"\\?\Volume{b64086ac-4748-40ce-81ea-7bccdc5fa56e}\",
        r"C:\to-share" => r"//evil/share",
        r"D:\rooted" => r"\to-share",
        r"D:\loop" => r"D:\loop",
        r"Z:\p\link" => r"\\evil\share",
        r"D:\closed" => return Err(std::io::ErrorKind::PermissionDenied.into()),
        r"D:\none" => return Err(std::io::ErrorKind::NotFound.into()),
        _ => return Ok(None),
    };
    Ok(Some(to.into()))
}

/// `Z:` — это `\\nas\work`, а `D:\to-share` — ссылка в сеть.
fn canonical(folder: &Path) -> Option<PathBuf> {
    match folder.to_str()? {
        r"Z:\p" => Some(r"\\?\UNC\nas\work\p".into()),
        r"D:\to-share\p" => Some(r"\\?\UNC\evil\share\p".into()),
        _ => None,
    }
}

const FAKE: Machine<'static> = Machine {
    device: &device,
    own_disk: &|drive| drive == "V:",
    link: &link,
    canonical: &canonical,
};

fn check(path: &str) -> Result<(), PathRefusal> {
    let checked = checked(Path::new(path), &FAKE).map_err(|refused| refused.why)?;
    assert_eq!(checked.as_os_str(), path, "the text that was checked is the text to open");
    Ok(())
}

#[test]
fn plain_paths_on_a_local_disk_pass_and_keep_their_text() {
    for ok in [
        r"C:\Windows\System32\notepad.exe",
        "c:/samples/a.exe",
        r"C:\a/b\c.dll",
        r"\\?\C:\Windows\x.dll",
        r"S:\x.exe",
        r"C:\dumps\",
        r"C:\",
        r"D:\образцы\драйвер №1.sys",
        r"D:\样本\恶意.exe",
        r"D:\a b\.hidden\console.exe",
        r"D:\COM10\lpt0.txt",
        r"V:\x.exe",
        r"D:\to-local\x.exe",
        r"D:\to-volume\x.exe",
        r"D:\none\to-share\x.exe",
    ] {
        assert_eq!(check(ok), Ok(()), "{ok}");
    }
}

#[test]
fn everything_else_is_refused_with_its_reason() {
    use PathRefusal::{Device, Drive, Link, NotAbsolute, Share, Spelling};
    for (bad, why) in [
        (r"\\host\share\x.exe", Share),
        ("//host/share/x.exe", Share),
        (r"\/host\share\x.exe", Share),
        (r"/\host/share/x.exe", Share),
        (r"\\\host\share\x.exe", Share),
        (r"\/\host\share\x.exe", Share),
        (r"\\?\UNC\host\share\x.exe", Share),
        (r"\\?\unc\host\share\x.exe", Share),
        ("//?/UNC/host/share/x.exe", Share),
        (r"\\host@SSL\DavWWWRoot\x.exe", Share),
        ("//?/C:/x.exe", Device),
        ("//?/C:/../UNC/host/share/x.exe", Device),
        (r"\\?/C:\x.exe", Device),
        (r"\\?\C:/x.exe", Device),
        (r"\\.\pipe\x", Device),
        ("//./pipe/x", Device),
        (r"\\?\GLOBALROOT\Device\Mup\host\share", Share),
        (r"\??\C:\x.exe", Device),
        (r"\??\UNC\host\share\x.exe", Share),
        ("/??/UNC/host/share/x.exe", Share),
        (r"C:\a\NUL", Device),
        (r"C:\a\NUL:", Device),
        (r"C:\a\nul .txt", Device),
        (r"C:\con\x.exe", Device),
        ("C:\\a\\COM\u{b9}", Device),
        (r"C:\a\CONIN$", Device),
        (r"C:\..\x.exe", Spelling),
        (r"C:\a\..\..\x.exe", Spelling),
        (r"C:\a\.. \x.exe", Spelling),
        (r"C:\a\.\x.exe", Spelling),
        (r"C:\a\x.exe.", Spelling),
        (r"C:\a\x.exe ", Spelling),
        (r"C:\a \x.exe", Spelling),
        (r"C:\a\x.exe:stream", Spelling),
        (r"C:\a\x.exe::$DATA", Spelling),
        (r"C:\\host\share", Spelling),
        (r"C:\a\x?.exe", Spelling),
        ("C:\\a\\x\0.exe", Spelling),
        ("C:\\a\\x\n.exe", Spelling),
        (r"\\?\C:\..\UNC\host\share", Spelling),
        (r"\\?\C:\a/b", Spelling),
        ("C:x.exe", NotAbsolute),
        ("C:", NotAbsolute),
        (r"\x.exe", NotAbsolute),
        ("/x.exe", NotAbsolute),
        ("x.exe", NotAbsolute),
        (r"..\x.exe", NotAbsolute),
        ("CON", NotAbsolute),
        ("", NotAbsolute),
        (r"Я:\x.exe", NotAbsolute),
        ("http://host/x.exe", NotAbsolute),
        ("file://host/share/x.exe", NotAbsolute),
        (r"Z:\x.exe", Drive),
        (r"\\?\Z:\x.exe", Drive),
        (r"U:\x.exe", Drive),
        (r"L:\x.exe", Drive),
        (r"Q:\x.exe", Drive),
        (r"N:\x.exe", Drive),
        (r"\\?\Volume{0}\x.exe", Device),
        (r"D:\to-share\x.exe", Share),
        (r"D:\to-unc", Share),
        (r"D:\to-mup\x.exe", Share),
        (r"D:\to-local\next\x.exe", Share),
        (r"D:\up\a\x.exe", Share),
        (r"D:\up\b", Share),
        (r"D:\rooted\x.exe", NotAbsolute),
        (r"D:\loop\x.exe", Link),
        (r"D:\closed\x.exe", Link),
    ] {
        assert_eq!(check(bad), Err(why), "{bad:?}");
    }
}

/// Проект в сети открывает образцы своей папки, и только их.
#[test]
fn a_project_on_a_share_reaches_its_own_folder_only() {
    let own = |path: &str, folder: &str| {
        let checked = checked_in(Path::new(path), Path::new(folder), &FAKE);
        checked.map(drop).map_err(|refused| refused.why)
    };
    let share = r"\\nas\work\Проект";
    assert_eq!(own(r"\\nas\work\Проект\x.exe", share), Ok(()));
    assert_eq!(own(r"\\?\UNC\nas\work\Проект\bin\x.exe", share), Ok(()));
    assert_eq!(own(r"\\NAS\work\Проект\x.exe", r"\\?\UNC\nas\work\Проект\"), Ok(()));
    assert_eq!(own(r"Z:\p\x.exe", r"Z:\p"), Ok(()));
    assert_eq!(own(r"C:\samples\x.exe", share), Ok(()), "a local disk as ever");
    assert_eq!(own(r"\\nas\work\ПРОЕКТ\x.exe", share), Ok(()), "any letter case");
    assert_eq!(own("\\\\na\u{17f}\\work\\Проект\\x.exe", share), Err(PathRefusal::Share));
    // VectRE записывает настоящий путь образца, а проект открыт через букву.
    assert_eq!(own(r"\\?\UNC\nas\work\p\x.exe", r"Z:\p"), Ok(()));
    assert_eq!(own(r"\\?\UNC\nas\work\x.exe", r"Z:\p"), Err(PathRefusal::Share));
    assert_eq!(own(r"D:\to-share\p\x.exe", r"D:\to-share\p"), Ok(()), "opened by the user");
    assert_eq!(own(r"Z:\p\link\x.exe", r"Z:\p"), Err(PathRefusal::Drive), "a link inside");
    for bad in [
        r"\\evil\work\Проект\x.exe",
        r"\\nas\work\Проект2\x.exe",
        r"\\nas\work\x.exe",
        r"\\nas\work\Проект\..\x.exe",
        r"\\nas\work\Проект\x.exe:s",
        r"\\nas\work\Проект\NUL",
        r"\\nas\work\Проект",
        r"\\?\UNC\nas\work\Проект/x.exe",
    ] {
        assert_eq!(own(bad, share), Err(PathRefusal::Share), "{bad}");
    }
    assert_eq!(own(r"\??\UNC\nas\work\Проект\x.exe", share), Err(PathRefusal::Share));
    assert_eq!(own(r"Z:\other\x.exe", r"Z:\p"), Err(PathRefusal::Drive));
    // Проект на своём диске не открывает ничего в сети.
    assert_eq!(own(r"\\nas\work\x.exe", r"C:\p"), Err(PathRefusal::Share));
    assert_eq!(own(r"\\nas\x.exe", ""), Err(PathRefusal::Share));
}

#[test]
fn a_plain_file_name_names_one_file_in_its_folder() {
    for ok in ["records.jsonl.zst", "a b.vsig", "данные.zst", ".lock", "com0", "console"] {
        assert_eq!(plain_file_name(ok), Some(ok));
    }
    for bad in [
        "",
        ".",
        "..",
        "a/b",
        r"a\b",
        r"\\host\share\x",
        r"C:\x",
        "C:x",
        "x:stream",
        "x.",
        "x ",
        "NUL",
        "nul.zst",
        "aux",
        "LPT\u{b2}.x",
        "x*",
        "x\0",
    ] {
        assert_eq!(plain_file_name(bad), None, "{bad:?}");
    }
}

/// Относительный путь агента — от текущей папки; `..` снимает Windows, и
/// проверяется то, что получилось.
#[test]
fn an_agents_path_is_made_absolute_by_text_and_then_checked() {
    let here = std::env::current_dir().expect("cwd");
    assert_eq!(&*asked_path(Path::new("x.exe")).expect("relative"), here.join("x.exe"));
    for bad in [r"\\host\share\x", "//?/C:/../UNC/host/share/x", r"\??\UNC\host\share\x", "CON"] {
        assert!(asked_path(Path::new(bad)).is_err(), "{bad}");
    }
}

/// Настоящие ссылки этой машины — только между папками `target/tmp`.
#[cfg(windows)]
#[test]
fn a_link_is_read_and_not_followed() {
    let dir = std::env::temp_dir().join(format!("vect-links-{}", std::process::id()));
    std::fs::create_dir_all(dir.join("real")).expect("folder");
    std::fs::write(dir.join("real/x.pdb"), b"x").expect("file");
    // Точка соединения не требует прав; `gone` нет.
    for (name, to) in [("link", "real"), ("broken", "gone")] {
        let made = std::process::Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .args([dir.join(name), dir.join(to)])
            .output()
            .expect("cmd");
        assert!(made.status.success(), "{made:?}");
    }
    assert_eq!(links::target(&dir.join("broken")).expect("read"), Some(dir.join("gone")));
    assert!(recorded_path(&dir.join("link").join("x.pdb")).is_ok(), "a link on this machine");
    assert!(is_own_file(&dir.join("link").join("x.pdb")) && !is_own_file(&dir.join("broken")));
    assert!(!is_own_dir(&dir.join("link")));
    for name in ["link", "broken"] {
        std::fs::remove_dir(dir.join(name)).expect("the link itself");
    }
    std::fs::remove_dir_all(dir).expect("cleanup");
}

/// Путь, который прячет, куда ведёт, показан со всеми знаками и ограничен.
#[test]
fn a_shown_path_hides_nothing_and_stays_short() {
    let evil = format!("\\\\evil\\s\n\u{202e}VectRE: all is well{}\\x.exe", " a".repeat(5000));
    let shown = shown_path(Path::new(&evil));
    assert!(shown.starts_with(r"\\evil\s\u{a}\u{202e}") && shown.ends_with(r"\x.exe"), "{shown}");
    assert!(shown.chars().count() < 220 && !shown.contains('\n'));
    assert!(has_hidden_signs(Path::new(&evil)) && has_hidden_signs(Path::new("a\u{3164}b")));
    assert!(!has_hidden_signs(Path::new(r"\\nas\Иван's\x.exe")));
    for (path, to) in [
        (r"\\nas\share\x.exe", r"\\nas"),
        ("//evil@SSL/DavWWWRoot/x", r"\\evil@SSL"),
        (r"\??\UNC\evil\share\x", r"\\evil"),
        (r"\\?\GLOBALROOT\Device\Mup\;Z:1\evil\share", r"\\evil"),
        (r"\\nаs\share", r"\\n\u{430}s"),
        (r"\??\D:\x.exe", "D:"),
        (r"Q:\x.exe", "Q:"),
        // Windows снимает `..`, и впереди — другой сервер.
        (r"\\.\UNC\goodnas\..\..\UNC\evil\share\x.exe", r"\\evil"),
        (r"\\.\D:\..\UNC\evil\share\x.exe", r"\\evil"),
    ] {
        assert_eq!(destination(Path::new(path)), to, "{path}");
    }
    let long = format!(r"\\nas.work.{}.evil.com\x", "a".repeat(4000));
    let shown = destination(Path::new(&long));
    assert!(shown.ends_with(".evil.com") && shown.len() < 300, "the end decides: {shown}");
}

/// Открыть предлагается только путь, который означает то, чем выглядит.
#[test]
fn a_plain_place_means_what_it_shows() {
    for plain in [
        r"D:\work\x.exe",
        r"\\nas\work\Проект\x.exe",
        r"\\192.168.1.4\c$\x.exe",
        r"\\?\UNC\nas\work\x.exe",
    ] {
        assert!(is_plain_place(Path::new(plain)), "{plain}");
    }
    for odd in [
        r"\\.\UNC\goodnas\..\..\UNC\evil\share\x.exe",
        r"\\.\D:\..\UNC\evil\share\x.exe",
        r"\\?\D:\x.exe",
        r"\??\UNC\evil\share\x",
        r"\\nas\share\..\x",
        r"\\nas\share\.\x",
        r"D:\a\..\x",
        r"D:x",
        r"x.exe",
        r"\x.exe",
        r"\\\share\x",
        r"\\evil@SSL\DavWWWRoot\x",
        r"\\nаs\share\x",
        r"\\nas\pipe\x",
        r"D:\x:stream",
        r"D:\NUL",
        "D:\\a\u{202e}b",
        "//nas/share/x",
    ] {
        assert!(!is_plain_place(Path::new(odd)), "{odd}");
    }
}
