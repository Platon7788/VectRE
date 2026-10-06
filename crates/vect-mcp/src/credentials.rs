//! Ключи агентов (MCP-1, дизайн 2026-10-05 §4.2): стабильные учётные данные
//! вместо случайного токена на каждый старт (тот ломал конфиг клиента после
//! каждого перезапуска `vectre-mcp`).
//!
//! Файл `%LOCALAPPDATA%\VectRE\mcp\credentials.json` (каталог пользователя —
//! ACL его профиля): `{ "keys": [{ "id", "name", "secret_sha256", "created",
//! "last_used" }] }`. Секрет показывается **один раз** — при создании
//! ключа; в файле — только sha256. Ключ — идентичность агента для
//! происхождения записей и журнала ([`crate::caller`]); отзыв — удалить
//! ключ.
//!
//! - `vectre-mcp` по HTTP без `--token` пускает по любому ключу файла; ключа
//!   нет ни одного — заводит `default` и печатает его секрет один раз;
//! - GUI-хост пускает по своему токену из Настроек **и** по ключам файла;
//!   Настройки → MCP → «Подключить агента» заводят именованный ключ.
//!
//! Каталог приложения берётся из `VECTRE_APP_DIR`, если задан (тесты: свой
//! каталог, файлы пользователя не трогаются), иначе `%LOCALAPPDATA%\VectRE`.

use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Переменная окружения каталога приложения (тесты).
pub const APP_DIR_ENV: &str = "VECTRE_APP_DIR";

/// Каталог приложения: [`APP_DIR_ENV`] или `%LOCALAPPDATA%\VectRE`.
#[must_use]
pub fn app_dir() -> Option<PathBuf> {
    if let Some(dir) = std::env::var_os(APP_DIR_ENV).filter(|d| !d.is_empty()) {
        return Some(PathBuf::from(dir));
    }
    std::env::var_os("LOCALAPPDATA").map(|d| PathBuf::from(d).join("VectRE"))
}

/// Файл ключей по умолчанию: `<каталог приложения>\mcp\credentials.json`.
#[must_use]
pub fn default_path() -> Option<PathBuf> {
    app_dir().map(|d| d.join("mcp").join("credentials.json"))
}

/// Ключ агента в файле.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyInfo {
    pub id: u64,
    /// Имя агента (`claude-revr`) — подпись происхождения.
    pub name: String,
    /// sha256 секрета, hex.
    pub secret_sha256: String,
    /// Создан, секунды Unix.
    pub created: u64,
    /// Последнее предъявление (обновляется раз за запуск процесса).
    #[serde(default)]
    pub last_used: Option<u64>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct File {
    #[serde(default)]
    keys: Vec<KeyInfo>,
}

/// Ключи агентов (см. модуль).
#[derive(Debug)]
pub struct Credentials {
    path: PathBuf,
    state: Mutex<State>,
}

#[derive(Debug, Default)]
struct State {
    keys: Vec<KeyInfo>,
    /// Ключи, чей `last_used` уже записан этим процессом.
    touched: Vec<String>,
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn sha_hex(secret: &str) -> String {
    let digest = Sha256::digest(secret.as_bytes());
    digest.iter().fold(String::with_capacity(64), |mut s, b| {
        let _ = std::fmt::Write::write_fmt(&mut s, format_args!("{b:02x}"));
        s
    })
}

/// Сравнение без ранних выходов по содержимому.
fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Почему ключ не заведён.
#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    #[error("a key needs a name: letters, digits, '-', '_' or '.', at most 64")]
    BadName,
    #[error("a key named {0:?} already exists: remove it first or pick another name")]
    Exists(String),
    #[error("writing {path}: {source}")]
    Io { path: String, source: std::io::Error },
}

/// Годится ли имя ключа: печатаемое ASCII без пробелов, `-_.`, до 64.
#[must_use]
pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= crate::caller::NAME_MAX
        && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

impl Credentials {
    /// Прочитать файл `path`; его нет — пусто (создаётся при первом ключе).
    /// Битый файл — пусто с предупреждением в журнале: дверь закрыта для
    /// всех, кроме общего токена, а не распахнута.
    #[must_use]
    pub fn load(path: &Path) -> Self {
        let keys = match std::fs::read(path) {
            Ok(bytes) => match serde_json::from_slice::<File>(&bytes) {
                Ok(f) => f.keys,
                Err(e) => {
                    tracing::warn!(path = %path.display(), %e, "credentials.json is not readable; no agent keys");
                    Vec::new()
                }
            },
            Err(_) => Vec::new(),
        };
        Self { path: path.to_path_buf(), state: Mutex::new(State { keys, touched: Vec::new() }) }
    }

    /// Файл по умолчанию ([`default_path`]); каталога приложения нет —
    /// `None`.
    #[must_use]
    pub fn load_default() -> Option<Self> {
        default_path().map(|p| Self::load(&p))
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Ключи (без секретов, их и нет).
    #[must_use]
    pub fn list(&self) -> Vec<KeyInfo> {
        self.state().keys.clone()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.state().keys.is_empty()
    }

    /// Завести ключ `name`; секрет (32 hex, 128 бит) — в ответе, один раз.
    ///
    /// # Errors
    /// Имя негодно или занято; файл не записался.
    pub fn add(&self, name: &str) -> Result<String, KeyError> {
        if !valid_name(name) {
            return Err(KeyError::BadName);
        }
        let mut st = self.state();
        if st.keys.iter().any(|k| k.name.eq_ignore_ascii_case(name)) {
            return Err(KeyError::Exists(name.to_owned()));
        }
        let secret = crate::http::fresh_token();
        let id = st.keys.iter().map(|k| k.id).max().unwrap_or(0) + 1;
        st.keys.push(KeyInfo {
            id,
            name: name.to_owned(),
            secret_sha256: sha_hex(&secret),
            created: now(),
            last_used: None,
        });
        self.save(&st.keys)?;
        Ok(secret)
    }

    /// Удалить ключ `name`: его секрет больше не открывает дверь. `false` —
    /// такого нет.
    ///
    /// # Errors
    /// Файл не записался.
    pub fn remove(&self, name: &str) -> Result<bool, KeyError> {
        let mut st = self.state();
        let before = st.keys.len();
        st.keys.retain(|k| !k.name.eq_ignore_ascii_case(name));
        if st.keys.len() == before {
            return Ok(false);
        }
        self.save(&st.keys)?;
        Ok(true)
    }

    /// Имя ключа, чей секрет `secret`; `None` — такого нет. Первое
    /// предъявление ключа за запуск записывает `last_used`.
    #[must_use]
    pub fn verify(&self, secret: &str) -> Option<String> {
        let hash = sha_hex(secret);
        let mut st = self.state();
        let name = st
            .keys
            .iter()
            .find(|k| same(k.secret_sha256.as_bytes(), hash.as_bytes()))
            .map(|k| k.name.clone())?;
        if !st.touched.contains(&name) {
            st.touched.push(name.clone());
            let t = now();
            if let Some(k) = st.keys.iter_mut().find(|k| k.name == name) {
                k.last_used = Some(t);
            }
            if let Err(e) = self.save(&st.keys) {
                tracing::warn!(%e, "credentials.json: last_used not saved");
            }
        }
        Some(name)
    }

    /// Атомарно: временный файл рядом и переименование.
    fn save(&self, keys: &[KeyInfo]) -> Result<(), KeyError> {
        let io = |source| KeyError::Io { path: self.path.display().to_string(), source };
        if let Some(dir) = self.path.parent() {
            std::fs::create_dir_all(dir).map_err(io)?;
        }
        let text = serde_json::to_vec_pretty(&File { keys: keys.to_vec() })
            .map_err(|e| io(std::io::Error::other(e)))?;
        let tmp = self.path.with_extension(format!("json.{}.tmp", std::process::id()));
        std::fs::write(&tmp, text).map_err(io)?;
        std::fs::rename(&tmp, &self.path).map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            io(e)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> PathBuf {
        let p = std::env::temp_dir()
            .join(format!("vect-mcp-cred-{tag}-{}", std::process::id()))
            .join("credentials.json");
        let _ = std::fs::remove_file(&p);
        p
    }

    #[test]
    fn a_key_survives_a_restart_and_only_its_hash_is_stored() {
        let path = tmp("restart");
        let c = Credentials::load(&path);
        assert!(c.is_empty());
        let secret = c.add("claude-revr").unwrap();
        assert_eq!(secret.len(), 32);
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(!text.contains(&secret), "the secret is not stored");
        // «Перезапуск»: тот же секрет — тот же агент.
        let again = Credentials::load(&path);
        assert_eq!(again.verify(&secret).as_deref(), Some("claude-revr"));
        assert!(again.list()[0].last_used.is_some());
        assert_eq!(again.verify("nope"), None);
        assert!(matches!(again.add("CLAUDE-revr"), Err(KeyError::Exists(_))));
        assert!(matches!(again.add("bad name"), Err(KeyError::BadName)));
        assert!(again.remove("claude-revr").unwrap());
        assert_eq!(Credentials::load(&path).verify(&secret), None, "revoked");
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn a_broken_file_opens_nothing() {
        let path = tmp("broken");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, b"{not json").unwrap();
        let c = Credentials::load(&path);
        assert!(c.is_empty());
        assert_eq!(c.verify(""), None);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }
}
