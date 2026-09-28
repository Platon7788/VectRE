//! Реестр свободных семплов — файлов, которые не входят ни в один проект:
//! открытые без проекта, убранные из проекта, добавленные в хабе.
//!
//! Лежит рядом с `VectRE.app` (портативно, как настройки) в
//! `VectRE.samples.json`: `{"version":1,"samples":[{"path",…}]}`. Чтение
//! никогда не роняет UI: нет файла — пустой реестр. Битый файл (RV-D 25)
//! не стирается следующим сохранением: он переименовывается в
//! `…json.corrupt-<unix-время>` и об этом говорит хаб
//! ([`FreeRegistry::problem`]); не удалось отложить его или прочитать
//! файл вовсе (права, диск) — реестр в этой сессии на диск не пишется.
//! Запись атомарная (временный файл + rename).

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use vect_project::ImageKind;

use super::model::{FreeEntry, SampleMeta, same_path};

pub const FILE_NAME: &str = "VectRE.samples.json";
const VERSION: u32 = 1;

#[derive(Serialize, Deserialize)]
struct FileV1 {
    version: u32,
    #[serde(default)]
    samples: Vec<EntryV1>,
}

#[derive(Serialize, Deserialize)]
struct EntryV1 {
    path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sha256: Option<String>,
    #[serde(default)]
    added: u64,
}

/// Что случилось с файлом реестра при чтении (показывает хаб).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Problem {
    /// Файл был битым и отложен под этим именем; реестр начат заново.
    Corrupt { kept_as: PathBuf },
    /// Файл не прочитан или битый файл не отложен: реестр на диск не
    /// пишется, чтобы не затереть его.
    Unreadable { error: String },
}

/// Реестр в памяти + куда он пишется (`None` — тесты, без диска).
#[derive(Debug, Default)]
pub struct FreeRegistry {
    path: Option<PathBuf>,
    entries: Vec<FreeEntry>,
    version: u64,
    problem: Option<Problem>,
}

impl FreeRegistry {
    /// Путь по умолчанию: рядом с `VectRE.app`.
    #[must_use]
    pub fn default_path() -> Option<PathBuf> {
        crate::settings::store::path().map(|p| p.with_file_name(FILE_NAME))
    }

    /// Прочитать реестр `path` (ошибки — пустой реестр и [`Self::problem`]).
    #[must_use]
    pub fn load(path: Option<PathBuf>) -> Self {
        let (entries, problem) = match path.as_deref().map(read_entries) {
            None => (Vec::new(), None),
            Some(Ok(entries)) => (entries, None),
            Some(Err(problem)) => (Vec::new(), Some(problem)),
        };
        Self { path, entries, version: 0, problem }
    }

    /// Файл реестра при чтении оказался битым или нечитаемым.
    #[must_use]
    pub fn problem(&self) -> Option<&Problem> {
        self.problem.as_ref()
    }

    #[must_use]
    pub fn entries(&self) -> &[FreeEntry] {
        &self.entries
    }

    /// Растёт на каждое изменение.
    #[must_use]
    pub fn version(&self) -> u64 {
        self.version
    }

    /// Добавить; `false` — уже есть (метаданные дополняются).
    pub fn add(&mut self, entry: FreeEntry) -> bool {
        if let Some(e) = self.entries.iter_mut().find(|e| same_path(&e.meta.path, &entry.meta.path))
        {
            let mut changed = false;
            if e.meta.kind.is_none() && entry.meta.kind.is_some() {
                e.meta.kind = entry.meta.kind;
                changed = true;
            }
            if e.meta.sha256.is_none() && entry.meta.sha256.is_some() {
                e.meta.sha256 = entry.meta.sha256;
                changed = true;
            }
            if changed {
                self.version += 1;
            }
            return false;
        }
        self.entries.push(entry);
        self.version += 1;
        true
    }

    pub fn remove(&mut self, path: &Path) -> bool {
        let before = self.entries.len();
        self.entries.retain(|e| !same_path(&e.meta.path, path));
        let changed = self.entries.len() != before;
        if changed {
            self.version += 1;
        }
        changed
    }

    /// Дописать вычисленные вид/хэш. `true` — что-то изменилось.
    pub fn learn(
        &mut self,
        path: &Path,
        kind: Option<ImageKind>,
        sha256: Option<[u8; 32]>,
    ) -> bool {
        let Some(e) = self.entries.iter_mut().find(|e| same_path(&e.meta.path, path)) else {
            return false;
        };
        let mut changed = false;
        if e.meta.kind.is_none() && kind.is_some() {
            e.meta.kind = kind;
            changed = true;
        }
        if e.meta.sha256.is_none() && sha256.is_some() {
            e.meta.sha256 = sha256;
            changed = true;
        }
        if changed {
            self.version += 1;
        }
        changed
    }

    /// Записать на диск (без пути — ничего).
    ///
    /// # Errors
    /// Ошибка записи/переименования временного файла.
    pub fn save(&self) -> std::io::Result<()> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        if let Some(Problem::Unreadable { error }) = &self.problem {
            return Err(std::io::Error::other(format!(
                "{}: not read at startup ({error}) — not overwritten",
                path.display()
            )));
        }
        write_entries(path, &self.entries)
    }
}

fn read_entries(path: &Path) -> Result<Vec<FreeEntry>, Problem> {
    let text = match std::fs::read(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => {
            tracing::warn!(path = %path.display(), %e, "free-sample registry not read");
            return Err(Problem::Unreadable { error: e.to_string() });
        }
    };
    let file: FileV1 = match serde_json::from_slice(&text) {
        Ok(f) => f,
        Err(e) => {
            // Не стирать: отложить, чтобы следующее сохранение писало в
            // чистое место, а битое можно было разобрать руками.
            return match set_aside(path, unix_secs()) {
                Ok(kept_as) => {
                    tracing::warn!(
                        path = %path.display(),
                        kept_as = %kept_as.display(),
                        %e,
                        "free-sample registry is corrupt; set aside"
                    );
                    Err(Problem::Corrupt { kept_as })
                }
                Err(re) => {
                    tracing::warn!(path = %path.display(), %e, %re, "corrupt registry kept in place");
                    Err(Problem::Unreadable { error: format!("{e}; not set aside: {re}") })
                }
            };
        }
    };
    if file.version > VERSION {
        tracing::warn!(
            version = file.version,
            "free-sample registry is newer; reading known fields"
        );
    }
    let mut out: Vec<FreeEntry> = Vec::with_capacity(file.samples.len());
    for e in file.samples {
        if e.path.trim().is_empty() {
            continue;
        }
        let path = PathBuf::from(e.path);
        if out.iter().any(|x| same_path(&x.meta.path, &path)) {
            continue;
        }
        out.push(FreeEntry {
            meta: SampleMeta {
                path,
                kind: e.kind.as_deref().and_then(parse_kind),
                sha256: e.sha256.as_deref().and_then(parse_sha),
            },
            added: e.added,
        });
    }
    Ok(out)
}

/// Отложить битый файл как `<файл>.corrupt-<secs>` (занято — с суффиксом
/// `-N`). Имя занимается той же операцией ФС, что и переименование
/// ([`crate::project_writer::rename_no_clobber`], RV-H H5): «свободно?» и
/// `rename` порознь дали бы второму экземпляру VectRE (или чужому файлу с
/// тем же именем) быть молча заменённым.
fn set_aside(path: &Path, secs: u64) -> std::io::Result<PathBuf> {
    let base = format!("{}.corrupt-{secs}", path.display());
    for n in 0..1000u32 {
        let candidate =
            if n == 0 { PathBuf::from(&base) } else { PathBuf::from(format!("{base}-{n}")) };
        match crate::project_writer::rename_no_clobber(path, &candidate) {
            Ok(()) => return Ok(candidate),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::new(std::io::ErrorKind::AlreadyExists, format!("{base}-*: all taken")))
}

fn unix_secs() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn write_entries(path: &Path, entries: &[FreeEntry]) -> std::io::Result<()> {
    let file = FileV1 {
        version: VERSION,
        samples: entries
            .iter()
            .map(|e| EntryV1 {
                path: e.meta.path.to_string_lossy().into_owned(),
                kind: e.meta.kind.map(|k| k.as_str().to_owned()),
                sha256: e.meta.sha256.map(|s| hex(&s)),
                added: e.added,
            })
            .collect(),
    };
    let text = serde_json::to_string_pretty(&file).map_err(std::io::Error::other)?;
    let tmp = PathBuf::from(format!("{}.tmp", path.display()));
    std::fs::write(&tmp, text)?;
    std::fs::rename(&tmp, path)
}

fn parse_kind(s: &str) -> Option<ImageKind> {
    match s {
        "pe" => Some(ImageKind::Pe),
        "minidump" => Some(ImageKind::Minidump),
        _ => None,
    }
}

fn hex(bytes: &[u8; 32]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn parse_sha(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 || !s.is_ascii() {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!("vectre-free-{tag}-{nanos}.json"))
    }

    fn entry(path: &str, sha: Option<[u8; 32]>) -> FreeEntry {
        FreeEntry {
            meta: SampleMeta { path: path.into(), kind: Some(ImageKind::Minidump), sha256: sha },
            added: 42,
        }
    }

    #[test]
    fn a_missing_file_is_an_empty_registry() {
        let r = FreeRegistry::load(Some(temp("missing")));
        assert!(r.entries().is_empty());
        assert!(FreeRegistry::load(None).entries().is_empty());
    }

    #[test]
    fn save_and_load_round_trip() {
        let path = temp("roundtrip");
        let mut r = FreeRegistry::load(Some(path.clone()));
        assert!(r.add(entry("C:/bin/a.dmp", Some([0xab; 32]))));
        assert!(r.add(entry("C:/bin/b.exe", None)));
        assert!(!r.add(entry("C:/bin/b.exe", None)), "no duplicates");
        r.save().expect("save");
        let back = FreeRegistry::load(Some(path.clone()));
        assert_eq!(back.entries(), r.entries());
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn a_corrupt_file_reads_as_empty_and_bad_fields_are_dropped() {
        let path = temp("corrupt");
        std::fs::write(&path, "{ not json").expect("write");
        let r = FreeRegistry::load(Some(path.clone()));
        assert!(r.entries().is_empty());
        if let Some(Problem::Corrupt { kept_as }) = r.problem() {
            let _ = std::fs::remove_file(kept_as);
        }
        std::fs::write(
            &path,
            r#"{"version":1,"samples":[{"path":"a.exe","kind":"elf","sha256":"zz"},{"path":""}]}"#,
        )
        .expect("write");
        let r = FreeRegistry::load(Some(path.clone()));
        assert_eq!(r.entries().len(), 1);
        assert_eq!(r.entries()[0].meta.kind, None);
        assert_eq!(r.entries()[0].meta.sha256, None);
        let _ = std::fs::remove_file(path);
    }

    /// RV-D 25: битый реестр не стирается следующим сохранением — он
    /// отложен байт в байт, хаб знает об этом, новый реестр пишется рядом.
    #[test]
    fn a_corrupt_registry_is_set_aside_not_overwritten() {
        let path = temp("set-aside");
        std::fs::write(&path, "{ half a registry").expect("write");
        let mut r = FreeRegistry::load(Some(path.clone()));
        let Some(Problem::Corrupt { kept_as }) = r.problem().cloned() else {
            panic!("the corruption is reported: {:?}", r.problem());
        };
        assert_eq!(std::fs::read_to_string(&kept_as).expect("kept"), "{ half a registry");
        assert!(r.add(entry("C:/bin/new.exe", None)));
        r.save().expect("a fresh registry is written next to the kept one");
        assert_eq!(FreeRegistry::load(Some(path.clone())).entries().len(), 1);
        assert_eq!(std::fs::read_to_string(&kept_as).expect("kept"), "{ half a registry");
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(&kept_as);
    }

    /// Имя для битого файла уже занято (прошлый сбой в ту же секунду) —
    /// занятое не заменяется, берётся следующее.
    #[test]
    fn setting_aside_never_replaces_an_earlier_kept_file() {
        let path = temp("aside-taken");
        std::fs::write(&path, "new corrupt").expect("write");
        let taken = PathBuf::from(format!("{}.corrupt-7", path.display()));
        std::fs::write(&taken, "old corrupt").expect("write");
        let kept = set_aside(&path, 7).expect("set aside");
        assert_eq!(kept, PathBuf::from(format!("{}.corrupt-7-1", path.display())));
        assert_eq!(std::fs::read_to_string(&taken).expect("old"), "old corrupt");
        assert_eq!(std::fs::read_to_string(&kept).expect("new"), "new corrupt");
        assert!(!path.exists());
        let _ = std::fs::remove_file(&taken);
        let _ = std::fs::remove_file(&kept);
    }

    /// Нечитаемый (не битый) файл не перезаписывается вовсе.
    #[test]
    fn an_unreadable_registry_is_never_saved_over() {
        let path = temp("unreadable");
        // Каталог на месте файла: чтение падает не с NotFound.
        std::fs::create_dir_all(&path).expect("dir");
        let mut r = FreeRegistry::load(Some(path.clone()));
        assert!(matches!(r.problem(), Some(Problem::Unreadable { .. })), "{:?}", r.problem());
        r.add(entry("C:/bin/x.exe", None));
        assert!(r.save().is_err(), "the unread file is not overwritten");
        let _ = std::fs::remove_dir(&path);
    }

    #[test]
    fn remove_and_learn_bump_the_version() {
        let mut r = FreeRegistry::load(None);
        r.add(entry("/x", None));
        let v = r.version();
        assert!(r.learn(Path::new("/x"), None, Some([1; 32])));
        assert!(!r.learn(Path::new("/x"), None, Some([2; 32])), "known hash is kept");
        assert!(r.remove(Path::new("/x")));
        assert!(!r.remove(Path::new("/x")));
        assert_eq!(r.version(), v + 2);
        assert_eq!(parse_sha(&hex(&[7; 32])), Some([7; 32]));
    }
}
