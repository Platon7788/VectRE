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
//!
//! MP-3: у GUI-хоста образ — вкладка, и один файл бывает вкладкой двух
//! открытых проектов (и ещё вкладкой без проекта). Тождество образа —
//! (проект, канонический путь); у отдельного сервера проект всегда `None`, и
//! его идентификаторы не изменились. Образ проекта, чьё имя файла уже
//! занято, получает `имя@<проект>` (имя `.vectre` без расширения) — агент
//! видит проект в самом идентификаторе; дальше — суффикс хеша, как прежде
//! (хеш пути вместе с проектом). Путь, `path:` и имя файла, подходящие
//! нескольким образам, — отказ со списком идентификаторов, не догадка.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use super::ImageId;

/// Образ в книге.
#[derive(Debug, Clone)]
pub(crate) struct IdEntry {
    /// Канонический путь файла — идентичность образа (вместе с `project`).
    pub(crate) key: PathBuf,
    /// MP-3: проект вкладки GUI (путь `.vectre`); `None` — образ без
    /// проекта и всякий образ отдельного сервера.
    pub(crate) project: Option<PathBuf>,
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

/// sha256 тождества образа: у образа без проекта — хеш пути (суффиксы
/// отдельного сервера не меняются), у образа проекта — пути и проекта.
fn identity_hash(project: Option<&Path>, key: &Path) -> String {
    match project {
        None => path_hash(key),
        Some(p) => {
            let text = format!("{}\n{}", p.to_string_lossy(), key.to_string_lossy());
            path_hash(Path::new(&text))
        }
    }
}

/// Имя проекта в идентификаторе и текстах: имя `.vectre` без расширения.
pub(crate) fn project_label(project: &Path) -> String {
    project.file_stem().map_or_else(
        || project.to_string_lossy().into_owned(),
        |n| n.to_string_lossy().into_owned(),
    )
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
            "{id} (`sha:` was a hash of the path, not of the file, and is gone: use \
             `path:<prefix>`, the file name or the path)"
        )
    } else {
        id.to_string()
    };
    super::NoSuchImage::Unknown(text)
}

/// Почему текст агента не назвал один образ.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Miss {
    /// Такого нет.
    Unknown,
    /// MP-3: текст подходит нескольким образам — их идентификаторы.
    Ambiguous(Vec<ImageId>),
}

impl Miss {
    /// Ответ агенту, назвавшему образ `id`.
    pub(crate) fn into_error(self, id: &ImageId) -> super::NoSuchImage {
        match self {
            Self::Unknown => unknown(id),
            Self::Ambiguous(ids) => super::NoSuchImage::Ambiguous {
                asked: id.to_string(),
                ids: ids.iter().map(|i| i.0.as_str()).collect::<Vec<_>>().join(", "),
            },
        }
    }
}

impl IdBook {
    /// Номер образа `key` без проекта, если он в книге.
    pub(crate) fn find(&self, key: &Path) -> Option<u32> {
        self.find_in(None, key)
    }

    /// MP-3: номер образа (`project`, `key`), если он в книге.
    pub(crate) fn find_in(&self, project: Option<&Path>, key: &Path) -> Option<u32> {
        self.by_n
            .iter()
            .find(|(_, e)| e.key == key && e.project.as_deref() == project)
            .map(|(n, _)| *n)
    }

    /// Номер образа `key` без проекта: прежний или новый.
    pub(crate) fn issue(&mut self, key: &Path, shown: impl FnOnce() -> String) -> u32 {
        self.issue_in(None, key, shown)
    }

    /// Номер образа (`project`, `key`): прежний или новый (с читаемым
    /// идентификатором, см. модуль).
    pub(crate) fn issue_in(
        &mut self,
        project: Option<&Path>,
        key: &Path,
        shown: impl FnOnce() -> String,
    ) -> u32 {
        if let Some(n) = self.find_in(project, key) {
            return n;
        }
        let hash = path_hash(key);
        let ident = identity_hash(project, key);
        let name = file_name(key);
        let taken = |id: &str| self.by_n.values().any(|e| e.id.0.eq_ignore_ascii_case(id));
        let mut id = name.clone();
        if let Some(p) = project
            && taken(&id)
        {
            id = format!("{name}@{}", project_label(p));
        }
        let stem = id.clone();
        let mut len = 4;
        while taken(&id) && len <= ident.len() {
            id = format!("{stem}~{}", &ident[..len]);
            len += 2;
        }
        self.next += 1;
        let entry = IdEntry {
            key: key.to_path_buf(),
            project: project.map(Path::to_path_buf),
            shown: shown(),
            id: ImageId(id),
            hash,
        };
        self.by_n.insert(self.next, entry);
        self.next
    }

    pub(crate) fn get(&self, n: u32) -> Option<&IdEntry> {
        self.by_n.get(&n)
    }

    pub(crate) fn remove(&mut self, n: u32) -> Option<IdEntry> {
        self.by_n.remove(&n)
    }

    /// Номер образа по тексту агента (см. модуль); `None` — такого нет или
    /// текст неоднозначен ([`Self::resolve`] скажет, чем).
    pub(crate) fn lookup(&self, text: &str) -> Option<u32> {
        self.resolve(text).ok()
    }

    /// Номер образа по тексту агента — или почему его нет. Идентификатор и
    /// `imgN` однозначны всегда; путь, `path:` и имя файла — если подходят
    /// одному образу, иначе [`Miss::Ambiguous`] со списком (MP-3: один файл
    /// во вкладках двух проектов; имя файла, общее у двух образов).
    pub(crate) fn resolve(&self, text: &str) -> Result<u32, Miss> {
        let text = text.trim();
        if let Some(n) = self.by_n.iter().find(|(_, e)| e.id.0.eq_ignore_ascii_case(text)) {
            return Ok(*n.0);
        }
        if let Some(n) = text.strip_prefix("img").and_then(|d| d.parse::<u32>().ok())
            && self.by_n.contains_key(&n)
            && !text[3..].starts_with('0')
        {
            return Ok(n);
        }
        if let Some(prefix) = text.strip_prefix("path:") {
            let prefix = prefix.to_ascii_lowercase();
            return self.one_of(|e| !prefix.is_empty() && e.hash.starts_with(&prefix));
        }
        let as_path = Path::new(text);
        let same_path = |e: &IdEntry| {
            e.shown.eq_ignore_ascii_case(text)
                || e.key.to_string_lossy().eq_ignore_ascii_case(text)
                || e.key == as_path
        };
        match self.one_of(same_path) {
            Err(Miss::Unknown) => {}
            found => return found,
        }
        // Имя файла без суффикса — только если такой образ один.
        self.one_of(|e| file_name(&e.key).eq_ignore_ascii_case(text))
    }

    /// Единственный образ, подходящий `hit`.
    fn one_of(&self, hit: impl Fn(&IdEntry) -> bool) -> Result<u32, Miss> {
        let hits: Vec<(u32, &IdEntry)> =
            self.by_n.iter().filter(|(_, e)| hit(e)).map(|(n, e)| (*n, e)).collect();
        match hits.as_slice() {
            [] => Err(Miss::Unknown),
            [(n, _)] => Ok(*n),
            many => Err(Miss::Ambiguous(many.iter().map(|(_, e)| e.id.clone()).collect())),
        }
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

    /// MP-3: один файл во вкладках двух проектов — два образа; второй
    /// называет свой проект; путь и имя файла неоднозначны — список, не
    /// первый попавшийся.
    #[test]
    fn one_file_in_two_projects_is_two_images_named_by_project() {
        let mut book = IdBook::default();
        let file = Path::new(r"C:\s\calls.exe");
        let (pa, pb) = (Path::new(r"D:\w\alpha.vectre"), Path::new(r"D:\w\beta.vectre"));
        let a = book.issue_in(Some(pa), file, || "a".into());
        let b = book.issue_in(Some(pb), file, || "b".into());
        assert_ne!(a, b);
        assert_eq!(book.get(a).unwrap().id.0, "calls.exe");
        assert_eq!(book.get(b).unwrap().id.0, "calls.exe@beta");
        assert_eq!(
            book.issue_in(Some(pb), file, || "x".into()),
            b,
            "the same pair, the same image"
        );
        // Вкладка без проекта того же файла — третий образ, суффикс хеша.
        let loose = book.issue(file, || "c".into());
        let lid = book.get(loose).unwrap().id.0.clone();
        assert!(lid.starts_with("calls.exe~"), "{lid}");
        // Тёзка в том же проекте `beta` — хеш после имени проекта.
        let other = book.issue_in(Some(pb), Path::new(r"C:\t\calls.exe"), || "d".into());
        let oid = book.get(other).unwrap().id.0.clone();
        assert!(oid.starts_with("calls.exe@beta~"), "{oid}");
        // Идентификаторы однозначны; путь и имя файла — нет.
        assert_eq!(book.resolve("CALLS.EXE@BETA"), Ok(b));
        let Err(Miss::Ambiguous(ids)) = book.resolve(r"C:\s\calls.exe") else {
            panic!("a path of two images is ambiguous")
        };
        let ids: Vec<&str> = ids.iter().map(|i| i.0.as_str()).collect();
        assert_eq!(ids, ["calls.exe", "calls.exe@beta", lid.as_str()]);
        assert!(matches!(book.resolve("calls.exe~"), Err(Miss::Unknown)));
        let text = Miss::Ambiguous(vec![ImageId("x".into()), ImageId("y".into())])
            .into_error(&ImageId("p".into()))
            .to_string();
        assert!(text.starts_with("ambiguous image: p names x, y;"), "{text}");
        // Без проекта — прежние идентификаторы отдельного сервера.
        let mut solo = IdBook::default();
        let s = solo.issue(file, || "s".into());
        assert_eq!(solo.get(s).unwrap().id.0, "calls.exe");
        assert_eq!(solo.find_in(None, file), Some(s));
    }
}
