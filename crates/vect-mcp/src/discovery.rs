//! Файл обнаружения GUI (MCP-1, дизайн 2026-10-05 §4.2):
//! `<каталог приложения>\gui-host.json` (`VECTRE_APP_DIR`, папка exe или
//! `%LOCALAPPDATA%\VectRE`, [`vect_perf::app_dir`]) — запущен ли GUI,
//! включён ли в нём хост MCP, порт и ключ моста.
//!
//! Пишет GUI: при старте (хост выключен), при каждом запуске / остановке
//! хоста; удаляет при выходе. Читают `vectre-mcp --stdio` (мост: живой GUI с
//! хостом — проксировать к нему, иначе работать отдельным сервером),
//! `vectre-mcp --check` и `server_info` отдельного сервера («GUI запущен,
//! хост выключен — включите в Настройках»).
//!
//! Живость — не только pid: процесс с тем же pid и тем же временем создания
//! ([`vect_perf::governor::process_created`]); файл упавшего GUI — не GUI.
//! Ключ моста — новый на каждый запуск хоста; файл — в каталоге профиля
//! пользователя (его ACL), как и `credentials.json`.

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

/// Файл по умолчанию: `<каталог приложения>\gui-host.json`.
#[must_use]
pub fn default_path() -> Option<PathBuf> {
    vect_perf::app_dir::app_dir().map(|d| d.join("gui-host.json"))
}

/// Что GUI пишет о себе.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuiHost {
    pub pid: u32,
    /// Время создания процесса (FILETIME), 0 — неизвестно.
    pub created: u64,
    /// Версия GUI (`CARGO_PKG_VERSION`) и коммит сборки.
    pub version: String,
    /// Путь `vect-ui.exe`.
    pub exe: String,
    /// Хост MCP включён и слушает.
    pub host_enabled: bool,
    /// Порт хоста на 127.0.0.1 (когда слушает).
    #[serde(default)]
    pub port: Option<u16>,
    /// Ключ моста `vectre-mcp --stdio` (когда слушает).
    #[serde(default)]
    pub bridge_key: Option<String>,
    /// Когда записано, секунды Unix.
    pub written: u64,
}

impl GuiHost {
    /// Запись этого процесса.
    #[must_use]
    pub fn this_process(version: &str, host: Option<(u16, String)>) -> Self {
        let pid = std::process::id();
        Self {
            pid,
            created: vect_perf::governor::process_created(pid).unwrap_or(0),
            version: version.to_owned(),
            exe: std::env::current_exe().map(|p| p.display().to_string()).unwrap_or_default(),
            host_enabled: host.is_some(),
            port: host.as_ref().map(|(p, _)| *p),
            bridge_key: host.map(|(_, k)| k),
            written: SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs()),
        }
    }

    /// Процесс записи жив (тот же pid и то же время создания).
    #[must_use]
    pub fn alive(&self) -> bool {
        self.created != 0 && vect_perf::governor::process_created(self.pid) == Some(self.created)
    }

    /// Адрес хоста MCP, если он слушает.
    #[must_use]
    pub fn url(&self) -> Option<String> {
        self.host_enabled.then_some(self.port?).map(|p| format!("http://127.0.0.1:{p}/mcp"))
    }
}

/// Записать атомарно (временный файл и переименование).
///
/// # Errors
/// Каталог или файл не записались.
pub fn write(path: &Path, host: &GuiHost) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let text = serde_json::to_vec_pretty(host).map_err(std::io::Error::other)?;
    let tmp = path.with_extension(format!("json.{}.tmp", std::process::id()));
    std::fs::write(&tmp, text)?;
    std::fs::rename(&tmp, path).inspect_err(|_| {
        let _ = std::fs::remove_file(&tmp);
    })
}

/// Прочитать запись; нет файла, битый — `None`. Живость не проверяется
/// ([`read_live`]).
#[must_use]
pub fn read(path: &Path) -> Option<GuiHost> {
    serde_json::from_slice(&std::fs::read(path).ok()?).ok()
}

/// Запись живого GUI; файл упавшего — `None`.
#[must_use]
pub fn read_live(path: &Path) -> Option<GuiHost> {
    read(path).filter(GuiHost::alive)
}

/// Удалить файл, если он — запись этого процесса (второе окно
/// `--new-instance` не стирает запись первого).
pub fn remove_own(path: &Path) {
    if read(path).is_some_and(|h| h.pid == std::process::id()) {
        let _ = std::fs::remove_file(path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_record_of_this_process_is_alive_and_a_dead_one_is_not() {
        let path = std::env::temp_dir()
            .join(format!("vect-mcp-disc-{}", std::process::id()))
            .join("gui-host.json");
        let me = GuiHost::this_process("0.1.0", Some((7392, "k".into())));
        write(&path, &me).unwrap();
        let got = read_live(&path).expect("this process is alive");
        assert_eq!(got.url().as_deref(), Some("http://127.0.0.1:7392/mcp"));
        let dead = GuiHost { created: me.created.wrapping_add(1), ..me.clone() };
        write(&path, &dead).unwrap();
        assert!(read_live(&path).is_none(), "same pid, another creation time");
        let off = GuiHost::this_process("0.1.0", None);
        assert_eq!(off.url(), None);
        remove_own(&path);
        assert!(read(&path).is_none());
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }
}
