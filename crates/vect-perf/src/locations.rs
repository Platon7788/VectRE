//! Где лежат данные пользователя (SCR-1): каталог артефактов и под ним
//! хранилища образцов — **один источник для всех хостов** (GUI,
//! `vectre-mcp`, `vectre`): файл [`LOCATIONS_FILE`] в каталоге приложения
//! ([`crate::app_dir`]). Иначе GUI и агент держали бы два разных «idb» одного
//! образца: настройки GUI лежат рядом с его exe, и отдельный сервер их не
//! видит.
//!
//! Формат — строки `ключ = значение`, `#` — комментарий; ключ
//! [`KEY_ARTIFACTS_DIR`]. Нет файла или ключа — каталог по умолчанию
//! `<каталог приложения>\scratch`. Поле «Каталог артефактов» в Настройках
//! GUI пишет этот файл ([`set_artifacts_dir`]); руками — так же.
//! Переменной окружения только для этого каталога нет намеренно: она
//! расходилась бы между хостами, запущенными по-разному (проводник,
//! конфиг MCP-клиента); переносит всё сразу только `VECTRE_APP_DIR`.

use std::path::{Path, PathBuf};

/// Файл расположений в каталоге приложения.
pub const LOCATIONS_FILE: &str = "locations.txt";
/// Ключ каталога артефактов.
pub const KEY_ARTIFACTS_DIR: &str = "artifacts_dir";
/// Подкаталог хранилищ образцов под каталогом артефактов.
pub const SAMPLES_SUBDIR: &str = "samples";

/// Откуда взят путь.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// Из [`LOCATIONS_FILE`].
    File,
    /// По умолчанию (`<каталог приложения>\scratch`).
    Default,
}

impl Source {
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::File => "locations.txt",
            Self::Default => "default",
        }
    }
}

/// Разрешённый путь и откуда он.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Located {
    pub path: PathBuf,
    pub source: Source,
}

/// Путь файла расположений; нет каталога приложения — `None`.
#[must_use]
pub fn locations_file() -> Option<PathBuf> {
    crate::app_dir::app_dir().map(|d| d.join(LOCATIONS_FILE))
}

/// Каталог артефактов, заданный в файле расположений (без умолчания).
#[must_use]
pub fn configured_artifacts_dir() -> Option<PathBuf> {
    let text = std::fs::read_to_string(locations_file()?).ok()?;
    parse(&text, KEY_ARTIFACTS_DIR).map(PathBuf::from)
}

/// Каталог артефактов: файл расположений, иначе `<каталог приложения>\scratch`.
/// Нет каталога приложения — `None`.
#[must_use]
pub fn artifacts_dir() -> Option<Located> {
    if let Some(path) = configured_artifacts_dir() {
        return Some(Located { path, source: Source::File });
    }
    crate::app_dir::app_dir().map(|d| Located { path: d.join("scratch"), source: Source::Default })
}

/// Каталог хранилищ образцов: `<каталог артефактов>\samples`.
#[must_use]
pub fn samples_dir() -> Option<Located> {
    artifacts_dir().map(|l| Located { path: l.path.join(SAMPLES_SUBDIR), source: l.source })
}

/// Подкаталог кэша производного анализа (CAS-1) под каталогом артефактов.
pub const CACHE_SUBDIR: &str = "cache";

/// Корень кэша производного анализа: `<каталог артефактов>\cache` — у GUI,
/// `vectre-mcp` и `vectre` один (тот же файл расположений).
#[must_use]
pub fn cache_dir() -> Option<Located> {
    artifacts_dir().map(|l| Located { path: l.path.join(CACHE_SUBDIR), source: l.source })
}

/// Подкаталог базы сигнатур функций (SIG-0) под каталогом артефактов.
pub const SIGDB_SUBDIR: &str = "sigdb";

/// База сигнатур функций: `<каталог артефактов>\sigdb` — у GUI,
/// `vectre-mcp` и `vectre` одна.
#[must_use]
pub fn sigdb_dir() -> Option<Located> {
    artifacts_dir().map(|l| Located { path: l.path.join(SIGDB_SUBDIR), source: l.source })
}

/// Записать каталог артефактов в файл расположений (`None` или пустой —
/// снять: снова по умолчанию). Прочие строки файла сохраняются; запись —
/// через временный файл.
///
/// # Errors
/// Нет каталога приложения, ошибка записи.
pub fn set_artifacts_dir(dir: Option<&Path>) -> std::io::Result<()> {
    let file = locations_file().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "no app dir (VECTRE_APP_DIR, LOCALAPPDATA)",
        )
    })?;
    write_artifacts_dir(&file, dir)
}

/// [`set_artifacts_dir`] в заданный файл расположений.
fn write_artifacts_dir(file: &Path, dir: Option<&Path>) -> std::io::Result<()> {
    let old = std::fs::read_to_string(file).unwrap_or_default();
    let value = dir.map(|d| d.display().to_string()).filter(|s| !s.trim().is_empty());
    let text = with_key(&old, KEY_ARTIFACTS_DIR, value.as_deref());
    if let Some(parent) = file.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = file.with_extension("txt.tmp");
    std::fs::write(&tmp, text)?;
    std::fs::rename(&tmp, file)
}

/// APPDIR: каталог артефактов в файле `file`, лежавший под старым каталогом
/// приложения `from`, переехал вместе с ним — перенаправить его под `to`.
/// Ответ — (было, стало), если запись сменилась.
///
/// # Errors
/// Ошибка записи файла.
pub(crate) fn rebase_artifacts_dir(
    file: &Path,
    from: &Path,
    to: &Path,
) -> std::io::Result<Option<(PathBuf, PathBuf)>> {
    let Ok(text) = std::fs::read_to_string(file) else { return Ok(None) };
    let Some(old) = parse(&text, KEY_ARTIFACTS_DIR).map(PathBuf::from) else { return Ok(None) };
    if !crate::app_dir::is_under(&old, from) {
        return Ok(None);
    }
    let rest = old.components().skip(from.components().count());
    let new = rest.fold(to.to_path_buf(), |p, c| p.join(c));
    write_artifacts_dir(file, Some(&new))?;
    Ok(Some((old, new)))
}

/// Значение ключа `key` (последнее, непустое).
fn parse(text: &str, key: &str) -> Option<String> {
    text.lines()
        .filter_map(|l| {
            let l = l.trim();
            if l.starts_with('#') {
                return None;
            }
            let (k, v) = l.split_once('=')?;
            (k.trim() == key).then(|| v.trim().to_owned())
        })
        .rfind(|v| !v.is_empty())
}

/// Текст файла с ключом `key = value` (или без него, `None`).
fn with_key(old: &str, key: &str, value: Option<&str>) -> String {
    let mut out: Vec<String> = old
        .lines()
        .filter(|l| l.split_once('=').is_none_or(|(k, _)| k.trim() != key))
        .map(str::to_owned)
        .collect();
    if out.is_empty() {
        out.push(format!(
            "# VectRE: where user data lives, shared by the GUI, vectre-mcp and vectre.\n\
             # {key} = folder for scratch files and per-sample stores (samples\\)"
        ));
    }
    if let Some(v) = value {
        out.push(format!("{key} = {v}"));
    }
    let mut text = out.join("\n");
    text.push('\n');
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_last_non_empty_value_wins_and_comments_are_skipped() {
        let text =
            "# artifacts_dir = C:\\no\nartifacts_dir = D:\\a\nother = x\nartifacts_dir = E:\\b\n";
        assert_eq!(parse(text, KEY_ARTIFACTS_DIR).as_deref(), Some("E:\\b"));
        assert_eq!(parse("artifacts_dir =  \n", KEY_ARTIFACTS_DIR), None);
        assert_eq!(parse("", KEY_ARTIFACTS_DIR), None);
    }

    #[test]
    fn setting_a_key_keeps_other_lines_and_clearing_removes_it() {
        let old = "# note\nother = x\nartifacts_dir = C:\\old\n";
        let set = with_key(old, KEY_ARTIFACTS_DIR, Some("D:\\VectRE\\artifacts"));
        assert_eq!(parse(&set, KEY_ARTIFACTS_DIR).as_deref(), Some("D:\\VectRE\\artifacts"));
        assert!(set.contains("other = x") && set.contains("# note"));
        let cleared = with_key(&set, KEY_ARTIFACTS_DIR, None);
        assert_eq!(parse(&cleared, KEY_ARTIFACTS_DIR), None);
        assert!(cleared.contains("other = x"));
    }
}
