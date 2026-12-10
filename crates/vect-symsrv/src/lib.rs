//! SYM-1: PDB модулей Microsoft с сервера символов Microsoft.
//!
//! Единственный код VectRE, который ходит в сеть. Решение владельца
//! 2026-12-10: по умолчанию PDB скачивается только для модулей самой
//! Windows (файл внутри `%SystemRoot%`, [`is_windows_module`]): запрос
//! называет серверу имя PDB и GUID, и для образца это был бы след.
//!
//! Что делает: `GET <сервер>/<имя>/<GUID><age>/<имя>` через WinHTTP системы
//! (её прокси и сертификаты; перенаправления на CDN — как у WinHTTP),
//! таймауты, потолок размера [`MAX_PDB`]. Байты возвращаются вызывающему:
//! он сверяет их с образом (GUID, age) и только тогда кладёт в хранилище
//! ([`put`]), раскладкой Microsoft — её же читает rdex `find_pdb`.
//!
//! Нет `.pdb` (404) — берётся сжатый `.pd_` (CAB) и распаковывается
//! системным `expand.exe` (`cab.rs`). Чего нет: `file.ptr`, повторных попыток.
//!
//! Выключено, пока не включат ([`set_symbol_download`]): так библиотека в
//! тестах не ходит в сеть, а `vectre`, `vectre-mcp` и GUI включают его при
//! запуске (офлайн — нет). [`SERVER_ENV`] подменяет сервер (`off` —
//! выключить; тесты дают свой локальный).

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

mod cab;
mod winhttp;

/// Сервер символов Microsoft.
pub const MICROSOFT: &str = "https://msdl.microsoft.com/download/symbols";

/// Переменная окружения: свой сервер (`https://…` или `http://…`) вместо
/// [`MICROSOFT`]; `off` — не скачивать ничего.
pub const SERVER_ENV: &str = "VECTRE_SYMBOL_SERVER";

/// Потолок размера PDB (и ответа): больше — отказ, файл не пишется.
pub const MAX_PDB: u64 = 512 * 1024 * 1024;

static ON: AtomicBool = AtomicBool::new(false);

/// Включить или выключить скачивание (со следующего открытия образа).
pub fn set_symbol_download(on: bool) {
    ON.store(on, Ordering::Relaxed);
}

/// Включено ли скачивание.
#[must_use]
pub fn symbol_download() -> bool {
    ON.load(Ordering::Relaxed)
}

/// Куда ходить.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Server {
    pub secure: bool,
    pub host: String,
    pub port: u16,
    /// Путь до каталога символов, без `/` в конце (`/download/symbols`).
    pub base: String,
}

impl Server {
    /// Разобрать `https://host[:port]/path` или `http://…`.
    ///
    /// # Errors
    /// Не `http(s)://`, пустой хост, плохой порт.
    pub fn parse(url: &str) -> Result<Self, String> {
        let (secure, rest) = if let Some(r) = url.strip_prefix("https://") {
            (true, r)
        } else if let Some(r) = url.strip_prefix("http://") {
            (false, r)
        } else {
            return Err(format!("symbol server {url:?}: not an http(s) URL"));
        };
        let (authority, path) = rest.split_once('/').map_or((rest, ""), |(a, p)| (a, p));
        let (host, port) = match authority.rsplit_once(':') {
            Some((h, p)) => {
                (h, p.parse::<u16>().map_err(|_| format!("symbol server {url:?}: bad port"))?)
            }
            None => (authority, if secure { 443 } else { 80 }),
        };
        if host.is_empty() {
            return Err(format!("symbol server {url:?}: no host"));
        }
        let path = path.trim_end_matches('/');
        let base = if path.is_empty() { String::new() } else { format!("/{path}") };
        Ok(Self { secure, host: host.to_owned(), port, base })
    }
}

/// Сервер, если скачивание включено: [`SERVER_ENV`], иначе [`MICROSOFT`].
/// `None` — выключено (переключатель или `off`).
///
/// # Errors
/// [`SERVER_ENV`] задан, но это не URL.
pub fn server() -> Result<Option<Server>, String> {
    if !symbol_download() {
        return Ok(None);
    }
    match std::env::var(SERVER_ENV) {
        Ok(v) if v.eq_ignore_ascii_case("off") => Ok(None),
        Ok(v) if !v.is_empty() => Server::parse(&v).map(Some),
        _ => Server::parse(MICROSOFT).map(Some),
    }
}

/// Имя файла PDB из записи `RSDS` (путь компоновщика или одно имя), если
/// оно годится в URL и путь хранилища: `*.pdb`, до 128 символов, только
/// буквы, цифры, `.`, `_`, `-`, `+`. Иначе `None` — такое не запрашивается.
#[must_use]
pub fn file_name(recorded: &str) -> Option<&str> {
    let name = recorded.rsplit(['\\', '/']).next()?;
    let ok = !name.is_empty()
        && name.len() <= 128
        && name.len() > 4
        && name.get(name.len() - 4..).is_some_and(|e| e.eq_ignore_ascii_case(".pdb"))
        && !name.starts_with('.')
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-+".contains(&b));
    ok.then_some(name)
}

/// Папка ключа в хранилище: GUID (`Data1`–`Data3` little-endian, остальное
/// по порядку) и age — шестнадцатеричные, прописные, age без нулей слева.
#[must_use]
pub fn store_key(guid: &[u8; 16], age: u32) -> String {
    let d1 = u32::from_le_bytes([guid[0], guid[1], guid[2], guid[3]]);
    let d2 = u16::from_le_bytes([guid[4], guid[5]]);
    let d3 = u16::from_le_bytes([guid[6], guid[7]]);
    let rest: String = guid[8..].iter().map(|b| format!("{b:02X}")).collect();
    format!("{d1:08X}{d2:04X}{d3:04X}{rest}{age:X}")
}

/// Скачать PDB `name` с ключом `key` ([`store_key`]).
///
/// # Errors
/// Имя или ключ не годятся, сеть, статус не 200, ответ больше [`MAX_PDB`].
pub fn download(server: &Server, name: &str, key: &str) -> Result<Vec<u8>, String> {
    if file_name(name) != Some(name) {
        return Err(format!("PDB name {name:?} is not requested (not a plain *.pdb name)"));
    }
    if !(33..=40).contains(&key.len()) || !key.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("PDB key {key:?} is not a GUID and age"));
    }
    let path = format!("{}/{name}/{key}/{name}", server.base);
    match winhttp::get(server, &path, MAX_PDB) {
        Ok(bytes) => Ok(bytes),
        // Нет `.pdb` — сервер может хранить его сжатым (`.pd_`, CAB).
        Err(e) if e == "HTTP 404" => {
            let packed = format!("{}_", &name[..name.len() - 1]);
            let cab =
                winhttp::get(server, &format!("{}/{name}/{key}/{packed}", server.base), MAX_PDB)
                    .map_err(|e2| format!("{name} from {}: {e}; {packed}: {e2}", server.host))?;
            cab::unpack(&cab, name).map_err(|e| format!("{packed} from {}: {e}", server.host))
        }
        Err(e) => Err(format!("{name} from {}: {e}", server.host)),
    }
}

/// Положить проверенные байты в хранилище `store` раскладкой Microsoft
/// (`<имя>\<ключ>\<имя>`): через временный файл рядом и переименование, так
/// что читатель не увидит половины файла.
///
/// # Errors
/// Ошибка записи.
pub fn put(store: &Path, name: &str, key: &str, bytes: &[u8]) -> std::io::Result<PathBuf> {
    let dir = store.join(name).join(key);
    std::fs::create_dir_all(&dir)?;
    let target = dir.join(name);
    let temp = dir.join(format!(".{name}.{}.part", std::process::id()));
    std::fs::write(&temp, bytes)?;
    match std::fs::rename(&temp, &target) {
        Ok(()) => Ok(target),
        Err(e) => {
            let _ = std::fs::remove_file(&temp);
            Err(e)
        }
    }
}

/// Файл `path` — модуль самой Windows: после разрешения ссылок он лежит
/// внутри `%SystemRoot%` (`System32`, `SysWOW64`, `WinSxS` …). Только для
/// таких PDB скачивается без отдельной просьбы.
#[must_use]
pub fn is_windows_module(path: &Path) -> bool {
    let root =
        std::env::var_os("SystemRoot").map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from);
    match (std::fs::canonicalize(path), std::fs::canonicalize(&root)) {
        (Ok(file), Ok(root)) => file.starts_with(&root) && file != root,
        _ => false,
    }
}
