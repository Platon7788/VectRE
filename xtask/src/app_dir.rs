//! APPDIR-1, страховка `check`/`gates`: шаги `cargo` получают свой
//! `VECTRE_APP_DIR`, если вызывающий его не задал. Тесты дают детям свой
//! каталог сами (`vect_perf::app_dir::test_command`); забытый — всё равно не
//! дойдёт до крошек и ключей владельца (APPDIR: без переменной каталог —
//! папка exe, а прежний `%LOCALAPPDATA%\VectRE` переезжает туда — тесту
//! это запрещено: с переменной переезда нет).

use std::path::{Path, PathBuf};

/// Переменная каталога приложения (`vect_perf::app_dir::APP_DIR_ENV`).
pub const ENV: &str = "VECTRE_APP_DIR";

/// Каталог приложения прогона; свой (временный) удаляется в `drop`.
pub struct RunAppDir {
    path: PathBuf,
    own: bool,
}

impl RunAppDir {
    /// Заданный вызывающим `VECTRE_APP_DIR`, иначе
    /// `<temp>\vectre-xtask-app-<pid>`.
    pub fn new() -> Self {
        match std::env::var_os(ENV).filter(|d| !d.is_empty()) {
            Some(d) => Self { path: d.into(), own: false },
            None => Self {
                path: std::env::temp_dir().join(format!("vectre-xtask-app-{}", std::process::id())),
                own: true,
            },
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for RunAppDir {
    fn drop(&mut self) {
        if self.own {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }
}
