//! Читаемые идентификаторы образов (MCP-1, дизайн 2026-10-05 §4.2): агент
//! видит имя файла (`Engine.dll`), а не `img1`.
//!
//! - Идентификатор — имя файла образа. Уже занято другим открытым образом
//!   (без учёта регистра) — `имя~xxxx`: первые 4 hex sha256 канонического
//!   пути, удлиняются, пока не станут уникальными. Первый открытый файл
//!   держит простое имя; тот же файл после перезапуска сервера — то же имя,
//!   если в этот раз он открыт первым из одноимённых.
//! - Принимаются (без учёта регистра): идентификатор, имя файла, полный путь
//!   (как его дали или канонический), `path:<префикс>` хеша пути и старые
//!   `imgN` — псевдоним на время жизни сервера.
//! - Суффикс `~xxxx` и `path:` — хеш **пути**, не содержимого: два файла с
//!   одними байтами — два образа. Прежнее `sha:` (MCP-1) агенты читали как
//!   хеш образца; MCP-2 переименовал его в `path:`, а `sha:` отвечает
//!   «нет такого образа» с подсказкой ([`unknown`]). Хеш содержимого образа
//!   — `sha256` у `project_samples`.
//!
//! Книга общая для обоих хостов: отдельный сервер держит в ней свои образы,
//! GUI-хост — вкладки, которые агент видел.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use super::ImageId;

/// Образ в книге.
#[derive(Debug, Clone)]
pub(crate) struct IdEntry {
    /// Канонический путь файла — идентичность образа.
    pub(crate) key: PathBuf,
    /// Путь, как его дали в первый раз (или путь вкладки), — то, что
    /// печатают заголовки и поле `path` ответов.
    pub(crate) shown: String,
    /// Читаемый идентификатор.
    pub(crate) id: ImageId,
    /// sha256 канонического пути, hex — суффикс при совпадении имён и
    /// `path:<префикс>`.
    hash: String,
}

/// Книга идентификаторов: номер (`imgN`) → образ.
#[derive(Debug, Default)]
pub(crate) struct IdBook {
    next: u32,
    by_n: BTreeMap<u32, IdEntry>,
}

/// sha256 канонического пути (без учёта регистра — пути Windows), hex.
fn path_hash(key: &Path) -> String {
    let text = key.to_string_lossy().to_lowercase();
    let digest = Sha256::digest(text.as_bytes());
    let mut hex = String::with_capacity(64);
    for b in digest {
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

/// Имя файла пути; без имени — путь целиком.
fn file_name(key: &Path) -> String {
    key.file_name()
        .map_or_else(|| key.to_string_lossy().into_owned(), |n| n.to_string_lossy().into_owned())
}

/// «Нет такого образа» для `id`; прежний `sha:<префикс>` — с подсказкой.
pub(crate) fn unknown(id: &ImageId) -> super::NoSuchImage {
    let text = if id.0.trim().starts_with("sha:") {
        format!(
            "{id} (`sha:` was a hash of the path, not of the file, and is gone: use              `path:<prefix>`, the file name or the path)"
        )
    } else {
        id.to_string()
    };
    super::NoSuchImage::Unknown(text)
}

impl IdBook {
    /// Номер образа `key`, если он в книге.
    pub(crate) fn find(&self, key: &Path) -> Option<u32> {
        self.by_n.iter().find(|(_, e)| e.key == key).map(|(n, _)| *n)
    }

    /// Номер образа `key`: прежний или новый (с читаемым идентификатором).
    pub(crate) fn issue(&mut self, key: &Path, shown: impl FnOnce() -> String) -> u32 {
        if let Some(n) = self.find(key) {
            return n;
        }
        let hash = path_hash(key);
        let name = file_name(key);
        let taken = |id: &str| self.by_n.values().any(|e| e.id.0.eq_ignore_ascii_case(id));
        let mut id = name.clone();
        let mut len = 4;
        while taken(&id) && len <= hash.len() {
            id = format!("{name}~{}", &hash[..len]);
            len += 2;
        }
        self.next += 1;
        let entry = IdEntry { key: key.to_path_buf(), shown: shown(), id: ImageId(id), hash };
        self.by_n.insert(self.next, entry);
        self.next
    }

    pub(crate) fn get(&self, n: u32) -> Option<&IdEntry> {
        self.by_n.get(&n)
    }

    pub(crate) fn remove(&mut self, n: u32) -> Option<IdEntry> {
        self.by_n.remove(&n)
    }

    /// Номер образа по тексту агента (см. модуль); `None` — такого нет.
    /// Имя файла, общее у нескольких образов, — неоднозначно: только
    /// идентификатор с суффиксом (или путь).
    pub(crate) fn lookup(&self, text: &str) -> Option<u32> {
        let text = text.trim();
        if let Some(n) = self.by_n.iter().find(|(_, e)| e.id.0.eq_ignore_ascii_case(text)) {
            return Some(*n.0);
        }
        if let Some(n) = text.strip_prefix("img").and_then(|d| d.parse::<u32>().ok())
            && self.by_n.contains_key(&n)
            && !text[3..].starts_with('0')
        {
            return Some(n);
        }
        if let Some(prefix) = text.strip_prefix("path:") {
            let prefix = prefix.to_ascii_lowercase();
            let mut hits =
                self.by_n.iter().filter(|(_, e)| !prefix.is_empty() && e.hash.starts_with(&prefix));
            let first = hits.next()?;
            return hits.next().is_none().then_some(*first.0);
        }
        let as_path = Path::new(text);
        let same_path = |e: &IdEntry| {
            e.shown.eq_ignore_ascii_case(text)
                || e.key.to_string_lossy().eq_ignore_ascii_case(text)
                || e.key == as_path
        };
        if let Some((n, _)) = self.by_n.iter().find(|(_, e)| same_path(e)) {
            return Some(*n);
        }
        // Имя файла без суффикса — только если такой образ один.
        let mut by_name =
            self.by_n.iter().filter(|(_, e)| file_name(&e.key).eq_ignore_ascii_case(text));
        let first = by_name.next()?;
        by_name.next().is_none().then_some(*first.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_file_name_is_the_id_and_a_namesake_gets_a_hash_suffix() {
        let mut book = IdBook::default();
        let a = book.issue(Path::new(r"C:\l2\system\Engine.dll"), || "a".into());
        let b = book.issue(Path::new(r"C:\other\ENGINE.DLL"), || "b".into());
        assert_eq!(book.get(a).unwrap().id.0, "Engine.dll");
        let bid = &book.get(b).unwrap().id.0.clone();
        assert!(bid.starts_with("ENGINE.DLL~") && bid.len() == "ENGINE.DLL~".len() + 4, "{bid}");
        // Тот же файл — тот же номер.
        assert_eq!(book.issue(Path::new(r"C:\l2\system\Engine.dll"), || "x".into()), a);
        // Поиск: id без учёта регистра, imgN, путь, sha-префикс; имя файла,
        // общее у двух, — неоднозначно.
        assert_eq!(book.lookup("engine.dll"), Some(a));
        assert_eq!(book.lookup(bid), Some(b));
        assert_eq!(book.lookup(&format!("img{b}")), Some(b));
        assert_eq!(book.lookup("img07"), None, "a leading zero is not an alias");
        assert_eq!(book.lookup(r"c:\OTHER\engine.dll"), Some(b));
        let by_path = format!("path:{}", &book.get(a).unwrap().hash[..6]);
        assert_eq!(book.lookup(&by_path), Some(a));
        assert_eq!(book.lookup("path:"), None);
        // MCP-2: `sha:` был хешем пути — его больше нет, отказ с подсказкой.
        assert_eq!(book.lookup(&format!("sha:{}", &book.get(a).unwrap().hash[..6])), None);
        assert!(unknown(&ImageId("sha:12ab".into())).to_string().contains("path:"));
        assert_eq!(book.lookup("nope.dll"), None);
        // Закрыли первый — имя свободно, следующий одноимённый получает его.
        book.remove(a);
        let c = book.issue(Path::new(r"D:\x\engine.dll"), || "c".into());
        assert_eq!(book.get(c).unwrap().id.0, "engine.dll");
        assert_eq!(book.lookup("img1"), None, "aliases die with the image");
    }

    #[test]
    fn a_unique_file_name_finds_its_image_even_with_a_suffixed_id() {
        let mut book = IdBook::default();
        let a = book.issue(Path::new(r"C:\a\x.exe"), || "a".into());
        let b = book.issue(Path::new(r"C:\b\x.exe"), || "b".into());
        book.remove(a);
        // Остался один `x.exe` — с суффиксом, но имя файла его находит.
        assert_eq!(book.lookup("x.exe"), Some(b));
    }
}
