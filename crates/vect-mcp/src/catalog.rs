//! Что GUI помнит об образцах и проектах (MCP-2, дизайн §5.3): недавние
//! проекты (`recent_projects` в `VectRE.app`) и свободные образцы — файлы
//! вне проектов (`VectRE.samples.json`, реестр хаба). Оба файла лежат рядом
//! с `vect-ui.exe` (портативно); `vectre-mcp` из той же папки читает их же.
//! Только чтение: пишет их GUI.
//!
//! Каталог — [`SETTINGS_DIR_ENV`] или папка исполняемого файла процесса
//! (GUI-хост — сам `vect-ui.exe`). Нет файла, битый файл — пустой список: это
//! память GUI, не данные анализа.

use std::path::{Path, PathBuf};

use serde::Deserialize;

/// Переменная окружения каталога настроек GUI (тесты, нестандартная
/// раскладка).
pub const SETTINGS_DIR_ENV: &str = "VECTRE_SETTINGS_DIR";

/// Файл настроек GUI (`vect-ui/src/settings/store.rs`).
pub const SETTINGS_FILE: &str = "VectRE.app";

/// Реестр свободных образцов хаба (`vect-ui/src/project_hub/registry.rs`).
pub const SAMPLES_FILE: &str = "VectRE.samples.json";

/// Каталог настроек GUI.
#[must_use]
pub fn settings_dir() -> Option<PathBuf> {
    if let Some(dir) = std::env::var_os(SETTINGS_DIR_ENV).filter(|d| !d.is_empty()) {
        return Some(PathBuf::from(dir));
    }
    std::env::current_exe().ok()?.parent().map(Path::to_path_buf)
}

/// Недавние проекты GUI (новые первыми), как их записал GUI.
#[must_use]
pub fn recent_projects(dir: &Path) -> Vec<PathBuf> {
    let Ok(text) = std::fs::read_to_string(dir.join(SETTINGS_FILE)) else { return Vec::new() };
    let mut section = "";
    for line in text.lines().map(str::trim) {
        if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            section = name;
            continue;
        }
        if section != "application" {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else { continue };
        if key.trim() != "recent_projects" {
            continue;
        }
        let Some(raw) = unquote(value.trim()) else { return Vec::new() };
        return raw
            .split('|')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .collect();
    }
    Vec::new()
}

/// Строка формата `.app`: в кавычках, экранированы только `\"` и `\\`.
fn unquote(raw: &str) -> Option<String> {
    let mut chars = raw.strip_prefix('"')?.chars();
    let mut out = String::new();
    loop {
        match chars.next()? {
            '"' => return chars.next().is_none().then_some(out),
            '\\' => match chars.next()? {
                c @ ('"' | '\\') => out.push(c),
                _ => return None,
            },
            c => out.push(c),
        }
    }
}

/// Свободный образец: файл вне проектов, который GUI держит в хабе.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FreeSample {
    pub path: PathBuf,
    /// `pe` / `minidump`, если GUI его уже открывал.
    pub kind: Option<String>,
    /// sha256 байтов файла (hex), если GUI его посчитал.
    pub sha256: Option<String>,
    /// Когда попал в список (UNIX-секунды).
    pub added: u64,
}

#[derive(Deserialize)]
struct FileV1 {
    #[serde(default)]
    samples: Vec<EntryV1>,
}

#[derive(Deserialize)]
struct EntryV1 {
    path: String,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    sha256: Option<String>,
    #[serde(default)]
    added: u64,
}

/// Свободные образцы хаба, новые первыми.
#[must_use]
pub fn free_samples(dir: &Path) -> Vec<FreeSample> {
    let Ok(text) = std::fs::read_to_string(dir.join(SAMPLES_FILE)) else { return Vec::new() };
    let Ok(file) = serde_json::from_str::<FileV1>(&text) else { return Vec::new() };
    let mut out: Vec<FreeSample> = file
        .samples
        .into_iter()
        .map(|e| FreeSample {
            path: PathBuf::from(e.path),
            kind: e.kind,
            sha256: e.sha256,
            added: e.added,
        })
        .collect();
    out.sort_by_key(|a| std::cmp::Reverse(a.added));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recent_projects_and_free_samples_are_read_as_the_gui_writes_them() {
        let dir = std::env::temp_dir().join(format!("vect-mcp-catalog-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join(SETTINGS_FILE),
            "[meta]\nschema = 1\n\n[application]\nlanguage = \"ru\"\nrecent_projects = \
             \"D:\\\\a.vectre|D:\\\\b \\\"q\\\".vectre\"\n",
        )
        .unwrap();
        assert_eq!(
            recent_projects(&dir),
            [PathBuf::from(r"D:\a.vectre"), PathBuf::from(r#"D:\b "q".vectre"#)]
        );
        std::fs::write(
            dir.join(SAMPLES_FILE),
            r#"{"version":1,"samples":[{"path":"C:\\x.dll","added":5},{"path":"C:\\y.exe","kind":"pe","sha256":"ab","added":9}]}"#,
        )
        .unwrap();
        let free = free_samples(&dir);
        assert_eq!(free[0].path, PathBuf::from(r"C:\y.exe"));
        assert_eq!(free[0].sha256.as_deref(), Some("ab"));
        assert_eq!(free[1].kind, None);
        std::fs::write(dir.join(SAMPLES_FILE), "not json").unwrap();
        assert!(free_samples(&dir).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
        assert!(recent_projects(&dir).is_empty());
    }
}
