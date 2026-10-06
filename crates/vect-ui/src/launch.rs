//! MG-7: разбор командной строки `vect-ui.exe` и решение «я GUI или отдаю
//! пути запущенному» (спек MG §10). `main.rs` — тонкая обёртка над этим.

use std::ffi::OsString;
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::single_instance::{self, Acquired, Delivery, InstanceName, Listener};

/// Справка `vect-ui --help` (и README).
pub const USAGE: &str = "\
Usage: vect-ui [--new-instance] [--] [FILE...]

FILE            a PE image, a minidump or a .vectre project; several files open
                several tabs, as when dropped onto the window
--new-instance  start a separate window: skip the single-instance lock (a
                second launch normally hands its files to the running VectRE
                and exits)
-h, --help      show this text

Exit codes of a forwarding launch: 0 - the running VectRE took the files;
2 - it did not answer or refused them (the reason is printed).";

/// Разобранная командная строка.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LaunchArgs {
    pub new_instance: bool,
    pub help: bool,
    pub paths: Vec<PathBuf>,
}

/// Флаги — до `--`; всё прочее (и всё после `--`) — пути.
pub fn parse_args(args: impl IntoIterator<Item = OsString>) -> Result<LaunchArgs, String> {
    let mut out = LaunchArgs::default();
    let mut options = true;
    for arg in args {
        if options && let Some(s) = arg.to_str() {
            match s {
                "--" => {
                    options = false;
                    continue;
                }
                "--new-instance" => {
                    out.new_instance = true;
                    continue;
                }
                "-h" | "--help" => {
                    out.help = true;
                    continue;
                }
                _ if s.starts_with("--") => {
                    return Err(format!("unknown option {s}\n\n{USAGE}"));
                }
                _ => {}
            }
        }
        out.paths.push(PathBuf::from(arg));
    }
    Ok(out)
}

/// Как стартовать.
pub enum Start {
    /// `--new-instance`, или замок недоступен системе: GUI без замка.
    Standalone,
    /// Этот процесс — GUI; слушатель отдаётся циклу событий.
    Primary(Listener),
    /// Пути приняты запущенным GUI — выйти с кодом 0.
    Forwarded,
}

/// Почему второй запуск не отдал пути (выход с кодом 2).
#[derive(Debug)]
pub enum LaunchError {
    /// Запущенный GUI не ответил или не принял пути вовремя.
    NotResponding(String),
    /// Запущенный GUI (или сборка сообщения) отверг пути.
    Refused(String),
}

impl fmt::Display for LaunchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotResponding(why) => write!(
                f,
                "VectRE is already running but did not take the files: {why}. Try again, or \
                 start a separate window with --new-instance."
            ),
            Self::Refused(why) => {
                write!(f, "the running VectRE refused the files: {why}")
            }
        }
    }
}

impl std::error::Error for LaunchError {}

/// Сколько захват повторяется после ответов «закрываюсь»: уходящий GUI
/// закрывает канал и отпускает замок первым делом при выходе, так что
/// обычно хватает одного повтора; предел — от зависшего выхода.
const CLOSING_WAIT: Duration = Duration::from_secs(10);

/// Пауза перед повтором после «закрываюсь».
const CLOSING_STEP: Duration = Duration::from_millis(50);

/// Решение для этого запуска. `paths` — уже абсолютные ([`absolutize`]);
/// `cwd` уходит в протокол для старых или чужих клиентов.
pub fn start(args: &LaunchArgs, name: &InstanceName, cwd: &Path) -> Result<Start, LaunchError> {
    if args.new_instance {
        return Ok(Start::Standalone);
    }
    let deadline = Instant::now() + CLOSING_WAIT;
    let mut last = String::from("it kept closing");
    loop {
        if Instant::now() >= deadline {
            return Err(LaunchError::NotResponding(last));
        }
        let client = match single_instance::acquire(name) {
            Ok(Acquired::First(listener)) => return Ok(Start::Primary(listener)),
            Ok(Acquired::Running(client)) => client,
            Err(e) if e.kind() == io::ErrorKind::TimedOut => {
                return Err(LaunchError::NotResponding(e.to_string()));
            }
            Err(e) => {
                // Замок не взять вовсе (сбой системы, чужой объект с тем же
                // именем): GUI нужнее единственности.
                eprintln!("vect-ui: single instance unavailable, starting standalone: {e}");
                return Ok(Start::Standalone);
            }
        };
        match client.forward(cwd, &args.paths) {
            Ok(Delivery::Accepted) => return Ok(Start::Forwarded),
            // Первый уходит — захватить заново: станем первым.
            Ok(Delivery::Closing) => {}
            Ok(Delivery::Busy) => {
                return Err(LaunchError::NotResponding(format!(
                    "its window did not respond within {} s",
                    single_instance::ACK_WAIT.as_secs()
                )));
            }
            Ok(Delivery::Refused(why)) => return Err(LaunchError::Refused(why)),
            Err(e) if e.kind() == io::ErrorKind::InvalidInput => {
                return Err(LaunchError::Refused(e.to_string()));
            }
            Err(e) if e.kind() == io::ErrorKind::TimedOut => {
                return Err(LaunchError::NotResponding(e.to_string()));
            }
            // Обрыв посреди обмена: первый умер или закрывается.
            Err(e) => last = e.to_string(),
        }
        std::thread::sleep(CLOSING_STEP);
    }
}

/// Пути второго запуска — абсолютные от его рабочего каталога (у первого
/// свой).
pub fn absolutize(paths: Vec<PathBuf>) -> io::Result<Vec<PathBuf>> {
    paths.into_iter().map(|p| std::path::absolute(&p)).collect()
}

/// Сообщение запуска: stderr; в release Windows консоли нет — ещё и окно
/// сообщения, но только когда текст больше некуда деть (запуск двойным
/// щелчком: потока вывода нет). Вывод, который забирает родитель (тест,
/// скрипт, `vect-ui --help > файл`), окна не открывает: окно без хозяина
/// поверх рабочего стола ждало бы «OK» человека (MEM-2:
/// `single_instance_test` в release держал такое окно, пока его не закрыли).
pub fn report(message: &str, error: bool) {
    if error {
        eprintln!("vect-ui: {message}");
    } else {
        println!("{message}");
    }
    #[cfg(all(windows, not(debug_assertions)))]
    if !output_is_captured(error) {
        crate::chrome::win32::message_box(message, error);
    }
}

/// Есть ли у процесса поток, куда ушёл текст (`stderr` для ошибки,
/// `stdout` для справки): у GUI-процесса, запущенного без перенаправления,
/// дескриптора нет (null).
#[cfg(windows)]
#[cfg_attr(debug_assertions, allow(dead_code))]
fn output_is_captured(error: bool) -> bool {
    use std::os::windows::io::AsRawHandle;
    let handle = if error { io::stderr().as_raw_handle() } else { io::stdout().as_raw_handle() };
    !handle.is_null()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<LaunchArgs, String> {
        parse_args(args.iter().map(OsString::from))
    }

    /// Под тестом вывод забирает родитель (cargo): окна сообщения нет.
    #[cfg(windows)]
    #[test]
    fn captured_output_means_no_message_box() {
        assert!(output_is_captured(true) && output_is_captured(false));
    }

    #[test]
    fn flags_are_parsed_before_paths_and_dashdash_ends_them() {
        let a = parse(&["--new-instance", "a.exe", "b.dll"]).unwrap();
        assert!(a.new_instance && !a.help);
        assert_eq!(a.paths, vec![PathBuf::from("a.exe"), PathBuf::from("b.dll")]);
        let b = parse(&["a.exe", "--new-instance"]).unwrap();
        assert!(b.new_instance, "a flag after a path is still a flag");
        let c = parse(&["--", "--new-instance"]).unwrap();
        assert!(!c.new_instance);
        assert_eq!(c.paths, vec![PathBuf::from("--new-instance")]);
        assert!(parse(&["-h"]).unwrap().help);
        assert!(parse(&["--bogus"]).unwrap_err().contains("unknown option --bogus"));
        assert_eq!(parse(&[]).unwrap(), LaunchArgs::default());
        assert!(USAGE.contains("--new-instance"));
    }

    #[test]
    fn relative_paths_become_absolute() {
        let abs = absolutize(vec![PathBuf::from("x.exe")]).unwrap();
        assert!(abs[0].is_absolute());
        assert!(abs[0].ends_with("x.exe"));
    }
}
