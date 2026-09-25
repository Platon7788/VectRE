//! Реестр свободных семплов — файлов, которые не входят ни в один проект:
//! открытые без проекта, убранные из проекта, добавленные в хабе.
//!
//! Лежит рядом с `VectRE.app` (портативно, как настройки) в
//! `VectRE.samples.json`: `{"version":1,"samples":[{"path",…}]}`. Чтение
//! никогда не роняет UI: нет файла — пустой реестр, битый файл — пустой
//! реестр и предупреждение в журнал (файл не перезаписывается, пока
//! реестр не изменится). Запись атомарная (временный файл + rename).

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

/// Реестр в памяти + куда он пишется (`None` — тесты, без диска).
#[derive(Debug, Default)]
pub struct FreeRegistry {
    path: Option<PathBuf>,
    entries: Vec<FreeEntry>,
    version: u64,
}

impl FreeRegistry {
    /// Путь по умолчанию: рядом с `VectRE.app`.
    #[must_use]
    pub fn default_path() -> Option<PathBuf> {
        crate::settings::store::path().map(|p| p.with_file_name(FILE_NAME))
    }

    /// Прочитать реестр `path` (ошибки — пустой реестр).
    #[must_use]
    pub fn load(path: Option<PathBuf>) -> Self {
        let entries = path.as_deref().map(read_entries).unwrap_or_default();
        Self { path, entries, version: 0 }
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
        write_entries(path, &self.entries)
    }
}

fn read_entries(path: &Path) -> Vec<FreeEntry> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Vec::new(),
        Err(e) => {
            tracing::warn!(path = %path.display(), %e, "free-sample registry not read");
            return Vec::new();
        }
    };
    let file: FileV1 = match serde_json::from_str(&text) {
        Ok(f) => f,
        Err(e) => {
            tracing::warn!(path = %path.display(), %e, "free-sample registry is corrupt; ignored");
            return Vec::new();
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
    out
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
        assert!(FreeRegistry::load(Some(path.clone())).entries().is_empty());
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
