//! FID: выбор DLL — нативный x64 PE и пары версий WinSxS (для `function_identity`).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Первые байты PE: 64-битный и без заголовка CLR (не .NET).
pub fn native_x64(path: &Path) -> bool {
    use std::io::Read as _;
    let mut head = vec![0u8; 4096];
    let Ok(n) = std::fs::File::open(path).and_then(|mut f| f.read(&mut head)) else {
        return false;
    };
    head.truncate(n);
    let u16_at = |at: usize| head.get(at..at + 2).map(|b| u16::from_le_bytes([b[0], b[1]]));
    let u32_at =
        |at: usize| head.get(at..at + 4).map(|b| u32::from_le_bytes(b.try_into().unwrap()));
    let Some(pe) = u32_at(0x3C).map(|v| v as usize) else { return false };
    if head.get(pe..pe + 4) != Some(b"PE\0\0") || u16_at(pe + 24) != Some(0x20B) {
        return false;
    }
    // Директория 14 (COM descriptor) у PE32+ — со смещения 0x70 + 14*8.
    u32_at(pe + 24 + 0x70 + 14 * 8) == Some(0)
}

/// Компонент WinSxS: имя, ключ издателя, культура.
type Component = (String, String, String);
/// Версия компонента: числа, текст, каталог.
type Version = (Vec<u32>, String, PathBuf);
/// Пара версий: DLL, старая и новая версия, их пути.
pub type VersionPair = (String, String, String, PathBuf, PathBuf);

/// Пары версий из WinSxS: `(dll, старая версия, новая версия, путь старой, путь новой)`.
pub fn winsxs_pairs(want: usize) -> (usize, Vec<VersionPair>) {
    let root = Path::new(r"C:\Windows\WinSxS");
    let Ok(dir) = std::fs::read_dir(root) else { return (0, Vec::new()) };
    // amd64_<имя>_<ключ>_<версия>_<культура>_<хеш>: справа налево.
    let mut groups: BTreeMap<Component, Vec<Version>> = BTreeMap::new();
    for e in dir.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        let Some(rest) = name.strip_prefix("amd64_") else { continue };
        let parts: Vec<&str> = rest.rsplitn(5, '_').collect();
        let [_hash, culture, version, token, component] = parts[..] else { continue };
        let Ok(ver) = version.split('.').map(str::parse).collect::<Result<Vec<u32>, _>>() else {
            continue;
        };
        if component.contains("resources") {
            continue;
        }
        groups
            .entry((component.to_owned(), token.to_owned(), culture.to_owned()))
            .or_default()
            .push((ver, version.to_owned(), e.path()));
    }
    let mut found: BTreeMap<String, (String, String, PathBuf, PathBuf)> = BTreeMap::new();
    for (_, mut versions) in groups {
        if versions.len() < 2 {
            continue;
        }
        versions.sort();
        let (old, new) = (&versions[0], &versions[versions.len() - 1]);
        let Ok(files) = std::fs::read_dir(&new.2) else { continue };
        for f in files.flatten() {
            let dll = f.file_name().to_string_lossy().to_ascii_lowercase();
            if !dll.ends_with(".dll") || dll.ends_with(".ni.dll") || found.contains_key(&dll) {
                continue;
            }
            let (p_new, p_old) = (f.path(), old.2.join(f.file_name()));
            let (Ok(m_new), Ok(m_old)) = (std::fs::metadata(&p_new), std::fs::metadata(&p_old))
            else {
                continue;
            };
            let sizes = (64 << 10)..=(32 << 20);
            if m_new.len() == m_old.len()
                || !sizes.contains(&m_new.len())
                || !sizes.contains(&m_old.len())
            {
                continue;
            }
            if native_x64(&p_new) && native_x64(&p_old) {
                found.insert(dll, (old.1.clone(), new.1.clone(), p_old, p_new));
            }
        }
    }
    let all: Vec<_> = found.into_iter().collect();
    let step = (all.len() / want.max(1)).max(1);
    let candidates = all.len();
    let picked = all
        .into_iter()
        .step_by(step)
        .take(want)
        .map(|(dll, (vo, vn, po, pn))| (dll, vo, vn, po, pn))
        .collect();
    (candidates, picked)
}

/// Заголовок TSV замороженного списка пар (FID-2).
pub const PAIRS_HEADER: &str = "dll\told_ver\tnew_ver\told_path\tnew_path\told_sha256\tnew_sha256";

/// SHA-256 файла строчными hex; `None` — файла нет или он не читается.
pub fn sha256_file(path: &Path) -> Option<String> {
    use sha2::{Digest, Sha256};
    let bytes = std::fs::read(path).ok()?;
    Some(Sha256::digest(&bytes).iter().map(|b| format!("{b:02x}")).collect())
}

/// `VECTRE_FID_PAIRS_OUT`: выбранные пары в TSV с SHA-256 обеих сторон.
/// Пара, файл которой уже не читается, не пишется — её имя в ответе.
pub fn write_pairs(path: &Path, pairs: &[VersionPair]) -> std::io::Result<Vec<String>> {
    let mut text = format!("{PAIRS_HEADER}\n");
    let mut skipped = Vec::new();
    for (dll, vo, vn, po, pn) in pairs {
        let (Some(ho), Some(hn)) = (sha256_file(po), sha256_file(pn)) else {
            skipped.push(dll.clone());
            continue;
        };
        text.push_str(&format!(
            "{dll}\t{vo}\t{vn}\t{}\t{}\t{ho}\t{hn}\n",
            po.display(),
            pn.display()
        ));
    }
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    std::fs::write(path, text)?;
    Ok(skipped)
}

/// Разбор `VECTRE_FID_PAIRS_IN`: пары, чьи оба файла на месте и с тем же
/// SHA-256, и отчёт об исключённых (`dll: причина`) — исключённая пара
/// ничем не заменяется, чтобы числа сравнивались на одном и том же списке.
pub fn read_pairs(path: &Path) -> Result<(Vec<VersionPair>, Vec<String>), String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut lines = text.lines();
    if lines.next().map(str::trim_end) != Some(PAIRS_HEADER) {
        return Err(format!("{}: header is not `{PAIRS_HEADER}`", path.display()));
    }
    let (mut kept, mut excluded) = (Vec::new(), Vec::new());
    for (n, line) in lines.enumerate() {
        let line = line.trim_end();
        if line.is_empty() {
            continue;
        }
        let f: Vec<&str> = line.split('\t').collect();
        let [dll, vo, vn, po, pn, ho, hn] = f[..] else {
            return Err(format!("{}: line {}: expected 7 fields", path.display(), n + 2));
        };
        let (po, pn) = (PathBuf::from(po), PathBuf::from(pn));
        let check = |p: &Path, want: &str| match sha256_file(p) {
            None => Some(format!("{} missing", p.display())),
            Some(h) if h != want => Some(format!("{} sha256 {h} != {want}", p.display())),
            Some(_) => None,
        };
        let why: Vec<String> = [check(&po, ho), check(&pn, hn)].into_iter().flatten().collect();
        if why.is_empty() {
            kept.push((dll.to_owned(), vo.to_owned(), vn.to_owned(), po, pn));
        } else {
            excluded.push(format!("{dll} {vo} -> {vn}: {}", why.join("; ")));
        }
    }
    Ok((kept, excluded))
}
