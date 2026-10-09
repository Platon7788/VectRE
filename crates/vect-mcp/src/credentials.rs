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
///
/// Файл делят процессы (`vectre-mcp`, GUI-хост, `--add-key` из терминала),
/// у каждого — своя копия. Поэтому:
/// - перед проверкой секрета копия перечитывается, если у файла сменились
///   время записи или длина: отзыв ключа доходит до работающего сервера,
///   новый ключ — тоже;
/// - любая запись (ключ заведён, удалён, `last_used`) — под замком
///   `credentials.json.lock`: прочитать файл заново, изменить только своё,
///   записать атомарно. Копия процесса файл не перетирает: чужой ключ не
///   теряется, отозванный не воскресает;
/// - битый файл не читается как пустой и не перезаписывается: дверь
///   закрыта для ключей, запись отказывает ([`KeyError::Corrupt`]),
///   `vectre-mcp` не стартует ([`Credentials::try_load`]).
#[derive(Debug)]
pub struct Credentials {
    path: PathBuf,
    state: Mutex<State>,
}

/// Время записи и длина файла (`None` — файла нет).
type Stamp = Option<(Option<SystemTime>, u64)>;

#[derive(Debug, Default)]
struct State {
    keys: Vec<KeyInfo>,
    /// Штамп файла, с которого прочитана копия.
    stamp: Stamp,
    /// Файл не разобран: почему.
    corrupt: Option<String>,
    /// Ключи, чей `last_used` уже записан этим процессом.
    touched: Vec<String>,
}

/// Что лежит в файле.
enum OnDisk {
    Missing,
    Keys(Vec<KeyInfo>),
    Corrupt(String),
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

fn stamp_of(path: &Path) -> Stamp {
    std::fs::metadata(path).ok().map(|m| (m.modified().ok(), m.len()))
}

fn read_file(path: &Path) -> OnDisk {
    match std::fs::read(path) {
        Ok(bytes) => match serde_json::from_slice::<File>(&bytes) {
            Ok(f) => OnDisk::Keys(f.keys),
            Err(e) => OnDisk::Corrupt(e.to_string()),
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => OnDisk::Missing,
        Err(e) => OnDisk::Corrupt(e.to_string()),
    }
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
    #[error(
        "{path} is not a readable credentials file ({error}); it is left untouched so its agent \
         keys are not lost — fix it, or move it aside and a new one is created"
    )]
    Corrupt { path: String, error: String },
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
    /// всех, кроме общего токена, а не распахнута; записи в него отказывают.
    #[must_use]
    pub fn load(path: &Path) -> Self {
        let c = Self { path: path.to_path_buf(), state: Mutex::new(State::default()) };
        c.refresh(&mut c.state());
        c
    }

    /// Как [`Self::load`], но битый файл — ошибка с его путём (`vectre-mcp`
    /// не стартует на нём, а не заводит поверх него ключ `default`).
    ///
    /// # Errors
    /// [`KeyError::Corrupt`].
    pub fn try_load(path: &Path) -> Result<Self, KeyError> {
        let c = Self::load(path);
        let corrupt = c.state().corrupt.clone();
        match corrupt {
            Some(error) => Err(KeyError::Corrupt { path: path.display().to_string(), error }),
            None => Ok(c),
        }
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

    /// Перечитать копию, если файл сменился.
    fn refresh(&self, st: &mut State) {
        let stamp = stamp_of(&self.path);
        if stamp == st.stamp {
            return;
        }
        let disk = read_file(&self.path);
        self.take(st, disk, stamp);
    }

    fn take(&self, st: &mut State, disk: OnDisk, stamp: Stamp) {
        st.stamp = stamp;
        match disk {
            OnDisk::Missing => {
                st.keys.clear();
                st.corrupt = None;
            }
            OnDisk::Keys(keys) => {
                st.keys = keys;
                st.corrupt = None;
            }
            OnDisk::Corrupt(e) => {
                if st.corrupt.as_deref() != Some(e.as_str()) {
                    tracing::warn!(path = %self.path.display(), %e, "credentials.json is not readable; no agent keys");
                }
                st.keys.clear();
                st.corrupt = Some(e);
            }
        }
    }

    /// Ключи (без секретов, их и нет).
    #[must_use]
    pub fn list(&self) -> Vec<KeyInfo> {
        let mut st = self.state();
        self.refresh(&mut st);
        st.keys.clone()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        let mut st = self.state();
        self.refresh(&mut st);
        st.keys.is_empty()
    }

    /// Прочитать файл заново под замком, изменить (`f` → `(ответ,
    /// изменено)`), записать, если изменено. Копия процесса — то, что в файле.
    fn update<T>(
        &self,
        f: impl FnOnce(&mut Vec<KeyInfo>) -> Result<(T, bool), KeyError>,
    ) -> Result<T, KeyError> {
        let io = |source| KeyError::Io { path: self.path.display().to_string(), source };
        if let Some(dir) = self.path.parent() {
            std::fs::create_dir_all(dir).map_err(io)?;
        }
        let lock = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(self.path.with_extension("json.lock"))
            .map_err(io)?;
        lock.lock().map_err(io)?;
        let mut st = self.state();
        let stamp = stamp_of(&self.path);
        let disk = read_file(&self.path);
        let mut keys = match &disk {
            OnDisk::Missing => Vec::new(),
            OnDisk::Keys(k) => k.clone(),
            OnDisk::Corrupt(error) => {
                let error = error.clone();
                self.take(&mut st, disk, stamp);
                return Err(KeyError::Corrupt { path: self.path.display().to_string(), error });
            }
        };
        let done = f(&mut keys);
        if let Ok((_, true)) = &done {
            self.save(&keys)?;
            let stamp = stamp_of(&self.path);
            self.take(&mut st, OnDisk::Keys(keys), stamp);
        } else {
            self.take(&mut st, disk, stamp);
        }
        drop(st);
        drop(lock); // замок файла снимается с закрытием
        done.map(|(t, _)| t)
    }

    /// Завести ключ `name`; секрет (32 hex, 128 бит) — в ответе, один раз.
    ///
    /// # Errors
    /// Имя негодно или занято; файл битый или не записался.
    pub fn add(&self, name: &str) -> Result<String, KeyError> {
        if !valid_name(name) {
            return Err(KeyError::BadName);
        }
        self.update(|keys| {
            if keys.iter().any(|k| k.name.eq_ignore_ascii_case(name)) {
                return Err(KeyError::Exists(name.to_owned()));
            }
            let secret = crate::http::fresh_token();
            let id = keys.iter().map(|k| k.id).max().unwrap_or(0) + 1;
            keys.push(KeyInfo {
                id,
                name: name.to_owned(),
                secret_sha256: sha_hex(&secret),
                created: now(),
                last_used: None,
            });
            Ok((secret, true))
        })
    }

    /// Удалить ключ `name`: его секрет больше не открывает дверь. `false` —
    /// такого нет.
    ///
    /// # Errors
    /// Файл битый или не записался.
    pub fn remove(&self, name: &str) -> Result<bool, KeyError> {
        self.update(|keys| {
            let before = keys.len();
            keys.retain(|k| !k.name.eq_ignore_ascii_case(name));
            let removed = keys.len() != before;
            Ok((removed, removed))
        })
    }

    /// Имя ключа, чей секрет `secret`; `None` — такого нет (или его уже
    /// отозвали в файле). Первое предъявление ключа за запуск записывает
    /// `last_used` — только его, в свежий файл.
    #[must_use]
    pub fn verify(&self, secret: &str) -> Option<String> {
        let hash = sha_hex(secret);
        let name = {
            let mut st = self.state();
            self.refresh(&mut st);
            let name = st
                .keys
                .iter()
                .find(|k| same(k.secret_sha256.as_bytes(), hash.as_bytes()))
                .map(|k| k.name.clone())?;
            if st.touched.contains(&name) {
                return Some(name);
            }
            st.touched.push(name.clone());
            name
        };
        let t = now();
        let saved = self.update(|keys| {
            let key = keys
                .iter_mut()
                .find(|k| k.name == name && same(k.secret_sha256.as_bytes(), hash.as_bytes()));
            Ok(key.map_or((false, false), |k| {
                k.last_used = Some(t);
                (true, true)
            }))
        });
        match saved {
            Ok(true) => Some(name),
            Ok(false) => None, // отозван между чтением и записью
            Err(KeyError::Corrupt { .. }) => None,
            Err(e) => {
                tracing::warn!(%e, "credentials.json: last_used not saved");
                Some(name)
            }
        }
    }

    /// Атомарно: временный файл рядом и переименование.
    fn save(&self, keys: &[KeyInfo]) -> Result<(), KeyError> {
        let io = |source| KeyError::Io { path: self.path.display().to_string(), source };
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
    fn a_broken_file_opens_nothing_and_is_never_overwritten() {
        let path = tmp("broken");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, b"{not json").unwrap();
        let c = Credentials::load(&path);
        assert!(c.is_empty());
        assert_eq!(c.verify(""), None);
        // `vectre-mcp` не стартует на нём: ошибка называет файл.
        let err = Credentials::try_load(&path).unwrap_err().to_string();
        assert!(err.contains(&path.display().to_string()) && err.contains("untouched"), "{err}");
        // Ни новый ключ, ни отзыв не пишут поверх битого файла.
        assert!(matches!(c.add("default"), Err(KeyError::Corrupt { .. })));
        assert!(matches!(c.remove("x"), Err(KeyError::Corrupt { .. })));
        assert_eq!(std::fs::read(&path).unwrap(), b"{not json");
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    /// Две копии одного файла (два процесса): ключ, заведённый одной, не
    /// теряется записью другой; `last_used` пишется в свежий файл.
    #[test]
    fn two_holders_of_the_file_do_not_lose_each_others_keys() {
        let path = tmp("two");
        let a = Credentials::load(&path);
        let b = Credentials::load(&path);
        let sa = a.add("alpha").unwrap();
        let sb = b.add("beta").unwrap();
        let names = |c: &Credentials| c.list().into_iter().map(|k| k.name).collect::<Vec<_>>();
        assert_eq!(names(&Credentials::load(&path)), ["alpha", "beta"]);
        // `a` видит ключ `b` без перезапуска; предъявление `a` пишет
        // `last_used` и не стирает чужой ключ.
        assert_eq!(a.verify(&sb).as_deref(), Some("beta"));
        assert_eq!(b.verify(&sa).as_deref(), Some("alpha"));
        let file = Credentials::load(&path).list();
        assert_eq!(file.len(), 2);
        assert!(file.iter().all(|k| k.last_used.is_some()), "{file:?}");
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    /// Отзыв в другом процессе доходит до работающего сервера, и его копия
    /// не воскрешает ключ записью `last_used`.
    #[test]
    fn a_revoked_key_stops_working_in_a_running_server_and_stays_revoked() {
        let path = tmp("revoke");
        let server = Credentials::load(&path);
        let secret = server.add("gamma").unwrap();
        let keep = server.add("delta").unwrap();
        assert_eq!(server.verify(&secret).as_deref(), Some("gamma"));
        let terminal = Credentials::load(&path);
        assert!(terminal.remove("gamma").unwrap());
        assert_eq!(server.verify(&secret), None, "revocation reaches the running server");
        // Первое предъявление другого ключа пишет файл — `gamma` не возвращается.
        assert_eq!(server.verify(&keep).as_deref(), Some("delta"));
        let names: Vec<String> =
            Credentials::load(&path).list().into_iter().map(|k| k.name).collect();
        assert_eq!(names, ["delta"]);
        // Отозван между проверкой копии и записью `last_used` — тоже отказ.
        let fresh = Credentials::load(&path);
        let late = fresh.add("eps").unwrap();
        let other = Credentials::load(&path);
        assert!(other.remove("eps").unwrap());
        assert_eq!(fresh.verify(&late), None);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }
}
