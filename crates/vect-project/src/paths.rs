//! Ключи аннотаций по адресу и пути: канонический вид, сеть и устройства.

use super::*;

/// Ключ аннотации (имя, комментарий, seed) по адресу: `VA − база` по
/// модулю 2^64 (RV-H H3, находка 5). У PE — обычный RVA: всё, что лежит в
/// образе, не ниже базы. У дампа база — первый модуль, а код ниже неё
/// (модули ниже первого, JIT, распакованные регионы) бывает всегда: там
/// ключ «заворачивается» (`base − 1` → `u64::MAX`). Отображение взаимно
/// однозначно при данной базе — прежнее `saturating_sub` сводило всё ниже
/// базы к ключу 0, и одно имя доставалось всем таким функциям.
///
/// **Формат файла не менялся**: для каждого адреса, который прежние сборки
/// могли записать без потерь (VA ≥ базы), ключ тот же — старые проекты
/// читаются как есть, схема прежняя. Старая сборка читает новый файл, но
/// аннотаций ниже базы дампа не видит (её `база + ключ` насыщается; вывод
/// `vectre functions --project` старой сборки покажет такое имя у адреса
/// `0xFFFF…FFFF`). Обратно: ключи, записанные прежними сборками для адресов
/// ниже базы, были испорчены при записи (UI писал 0, CLI/MCP — сам VA) и
/// восстановить их нельзя; они читаются как `база + ключ`, как и прежде.
#[must_use]
pub fn annotation_key(va: u64, image_base: u64) -> u64 {
    va.wrapping_sub(image_base)
}

/// Обратное к [`annotation_key`]: VA аннотации по ключу и базе образа.
#[must_use]
pub fn annotation_va(key: u64, image_base: u64) -> u64 {
    image_base.wrapping_add(key)
}

/// Адрес, введённый человеком (CLI `project rename`, инструменты MCP) →
/// ключ аннотации. У PE адрес ниже базы — уже RVA (так его печатают
/// дизассемблеры и PDB-утилиты); у дампа адрес всегда VA — ниже базы там
/// живёт настоящий код, и «RVA-сокращение» сделало бы ключ неоднозначным.
#[must_use]
pub fn input_annotation_key(addr: u64, image_base: u64, kind: ImageKind) -> u64 {
    match kind {
        ImageKind::Pe if addr < image_base => addr,
        _ => annotation_key(addr, image_base),
    }
}

/// Сетевой путь или устройство — по одному только тексту пути, без
/// ввода-вывода: префикс не диск (`\\host\share`, `//host/share`,
/// `\\?\UNC\…`, `\\.\pipe\…`, `\\?\GLOBALROOT\…`) или имя DOS-устройства
/// (`CON`, `NUL`, `COM1`…`COM9`, `LPT1`…`LPT9`, с расширением или без —
/// `con.txt` тоже консоль).
///
/// Путь из `.vectre` — недоверенные данные: `canonicalize` / `open` по
/// `\\host\share` — SMB-сессия с NTLM-ответом пользователя, по `CON` или
/// именованному каналу — вечное чтение. Звать до любого ввода-вывода.
pub fn is_share_or_device(path: &Path) -> bool {
    use std::path::{Component, Prefix};
    if let Some(Component::Prefix(p)) = path.components().next()
        && !matches!(p.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_))
    {
        return true;
    }
    // `//host/share` на не-Windows-разборе путей — тоже сеть.
    if let Some(s) = path.to_str()
        && (s.starts_with("\\\\") || s.starts_with("//"))
        && !s.starts_with(r"\\?\")
    {
        return true;
    }
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else { return false };
    let stem = name.split('.').next().unwrap_or_default().trim_end().to_ascii_uppercase();
    match stem.as_str() {
        "CON" | "PRN" | "AUX" | "NUL" => true,
        s => {
            s.len() == 4
                && (s.starts_with("COM") || s.starts_with("LPT"))
                && s.as_bytes()[3].is_ascii_digit()
                && s.as_bytes()[3] != b'0'
        }
    }
}

/// Канонический путь для хранения: `canonicalize` без verbatim-префикса
/// `\\?\` у обычного диска (`\\?\C:\x` → `C:\x`) — так путь читается
/// человеком и совпадает с тем, что показывает проводник.
pub fn canonical_path(path: &Path) -> std::io::Result<PathBuf> {
    let canon = std::fs::canonicalize(path)?;
    Ok(strip_verbatim_disk(canon))
}

/// Запись проекта с путём `stored` ([`ImageRecord::path`]: относительный в
/// файле уже взят от каталога `.vectre`) — тот же файл или папка, что
/// канонический путь `key` ([`canonical_path`])? Одно сравнение для UI и
/// `vectre-mcp`: путь в файле бывает записан не байт в байт так, как его
/// сегодня даёт `canonicalize` — другой регистр (Windows), `.` / `..`
/// относительного пути, `\\?\`, junction или symlink.
///
/// `stored` — **недоверенные данные**: сетевой путь или устройство не
/// трогаются вовсе (ни `canonicalize`, ни `open` — см.
/// [`is_share_or_device`]), относительный — тоже. Есть на диске — сравнение
/// канонических путей; нет — по тексту (без `\\?\`, `.` и `..`; на Windows —
/// без учёта регистра).
#[must_use]
pub fn same_image_path(stored: &Path, key: &Path) -> bool {
    if stored == key {
        return true;
    }
    if is_share_or_device(stored) || !stored.is_absolute() {
        return false;
    }
    let key = strip_verbatim_disk(key.to_path_buf());
    match canonical_path(stored) {
        Ok(canon) => canon == key,
        Err(_) => same_text(&lexical(&strip_verbatim_disk(stored.to_path_buf())), &lexical(&key)),
    }
}

/// Путь без `.` и с `..`, снятыми по тексту (файла нет — спросить не у кого).
fn lexical(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for c in path.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    out
}

fn same_text(a: &Path, b: &Path) -> bool {
    if cfg!(windows) {
        a.to_string_lossy().to_lowercase() == b.to_string_lossy().to_lowercase()
    } else {
        a == b
    }
}

fn strip_verbatim_disk(path: PathBuf) -> PathBuf {
    if let Some(s) = path.to_str()
        && let Some(rest) = s.strip_prefix(r"\\?\")
        && rest.as_bytes().get(1) == Some(&b':')
        && rest.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
    {
        return PathBuf::from(rest);
    }
    path
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use super::{is_share_or_device, strip_verbatim_disk};

    #[test]
    fn shares_and_devices_are_told_apart_from_files_by_the_path_alone() {
        for bad in [
            r"\\attacker\share\x.exe",
            r"//attacker/share/x.exe",
            r"\\?\UNC\attacker\share\x.exe",
            r"\\.\pipe\x",
            r"\\?\GLOBALROOT\Device\HarddiskVolume1\x.exe",
            "CON",
            "con.txt",
            r"C:\x\NUL",
            "COM1",
            "lpt9.exe",
        ] {
            assert!(is_share_or_device(Path::new(bad)), "{bad}");
        }
        for ok in [
            r"C:\Windows\System32\notepad.exe",
            r"\\?\C:\Windows\System32\notepad.exe",
            "notepad.exe",
            "console.exe",
            "COM10",
            "COM0",
            "lpt",
        ] {
            assert!(!is_share_or_device(Path::new(ok)), "{ok}");
        }
    }

    #[test]
    fn verbatim_disk_prefix_is_stripped_but_unc_is_kept() {
        assert_eq!(strip_verbatim_disk(PathBuf::from(r"\\?\C:\x\y.exe")), Path::new(r"C:\x\y.exe"));
        let unc = PathBuf::from(r"\\?\UNC\host\share\x");
        assert_eq!(strip_verbatim_disk(unc.clone()), unc);
    }
}
