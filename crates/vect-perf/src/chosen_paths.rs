//! Пути, которые выбрал сам пользователь: диалог, перетаскивание, командная
//! строка, ответ на вопрос о записанном пути.
//!
//! Выбор — свойство пути, а не места, где он записан: образец переходит из
//! проекта в свободные и обратно, и его путь от этого не становится выбранным
//! и не перестаёт им быть. Выбор помнит эта машина для этого пользователя
//! ([`FILE`] в каталоге приложения), а не проект: у того, кто получит проект,
//! путь — снова только записанный.
//!
//! Обычный путь диска открывается и без выбора ([`recorded_path`]), поэтому
//! помнятся только прочие. Ссылка помнится по тому, куда она ведёт.

use std::collections::HashSet;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use crate::recorded_path::{has_hidden_signs, recorded_path, share_text, upper};

/// Файл выбранных путей: строка — владелец, табуляция, путь.
pub const FILE: &str = "chosen_paths.txt";

/// Выбранные пути; без файла — только этого процесса.
#[derive(Debug, Default)]
pub struct ChosenPaths {
    file: Option<PathBuf>,
    session: HashSet<String>,
}

impl ChosenPaths {
    /// Пути этого пользователя на этой машине.
    #[must_use]
    pub fn of_user() -> Self {
        Self::in_file(crate::app_dir::app_dir().map(|dir| dir.join(FILE)))
    }

    #[must_use]
    pub fn in_file(file: Option<PathBuf>) -> Self {
        Self { file, session: HashSet::new() }
    }

    /// Пользователь выбрал этот путь.
    pub fn remember(&mut self, path: &Path) {
        let Some(key) = key(path).filter(|key| !self.has(key)) else { return };
        if let Some(file) = &self.file
            && let Err(e) = append(file, &key)
        {
            tracing::warn!(file = %file.display(), %e, "a chosen path is kept for this session only");
        }
        self.session.insert(key);
    }

    /// Пользователь уже выбирал этот путь.
    #[must_use]
    pub fn contains(&self, path: &Path) -> bool {
        key(path).is_some_and(|key| self.has(&key))
    }

    fn has(&self, key: &str) -> bool {
        let stored = || {
            let text = std::fs::read_to_string(self.file.as_ref()?).ok()?;
            let owner = owner();
            text.lines()
                .filter_map(|line| line.split_once('\t'))
                .any(|(who, path)| who == owner && path == key)
                .then_some(())
        };
        self.session.contains(key) || stored().is_some()
    }
}

/// Как путь помнится; `None` — он открывается и без выбора или его не записать
/// одной строкой.
fn key(path: &Path) -> Option<String> {
    let leads_to = recorded_path(path).err()?.leads_to;
    let plain = !has_hidden_signs(&leads_to);
    plain.then(|| share_text(&leads_to))?.map(|text| text.chars().map(upper).collect())
}

/// Чей это выбор: каталог приложения бывает общим и переносным.
fn owner() -> String {
    ["USERDOMAIN", "USERNAME", "COMPUTERNAME"]
        .map(|name| std::env::var(name).unwrap_or_default().replace(['\t', '\n', '\r'], " "))
        .join("/")
}

fn append(file: &Path, key: &str) -> std::io::Result<()> {
    if let Some(dir) = file.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let mut out = std::fs::OpenOptions::new().create(true).append(true).open(file)?;
    out.write_all(format!("{}\t{key}\n", owner()).as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Windows открывает `\??\D:\…` как файл, а правило — нет: сеть не нужна.
    fn odd(name: &str) -> PathBuf {
        PathBuf::from(format!(r"\??\{}", std::env::temp_dir().join(name).display()))
    }

    #[test]
    fn a_choice_is_kept_for_this_user_on_this_machine_only() {
        let file = std::env::temp_dir().join(format!("vect-chosen-{}.txt", std::process::id()));
        let _ = std::fs::remove_file(&file);
        let mut chosen = ChosenPaths::in_file(Some(file.clone()));
        chosen.remember(&odd("a.exe"));
        chosen.remember(&odd("a.exe"));
        chosen.remember(&std::env::temp_dir().join("plain.exe"));
        let text = std::fs::read_to_string(&file).unwrap();
        assert_eq!(text.lines().count(), 1, "once, and no plain path: {text}");

        let again = ChosenPaths::in_file(Some(file.clone()));
        assert!(again.contains(&odd("A.EXE")) && !again.contains(&odd("b.exe")));
        let (_, path) = text.split_once('\t').unwrap();
        std::fs::write(&file, format!("other/user/pc\t{path}")).unwrap();
        assert!(!again.contains(&odd("a.exe")), "someone else chose it");
        std::fs::remove_file(&file).unwrap();
    }
}
