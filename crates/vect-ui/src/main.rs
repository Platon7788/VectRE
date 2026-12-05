//! Бинарь оболочки. Аргументы — `.vectre` или образы (несколько — несколько
//! вкладок, как drag-and-drop); без аргументов — сплэш и пустая рабочая
//! поверхность. `vect-ui --help` — справка.
//!
//! MG-7: один GUI на пользователя и установку. Второй запуск отдаёт свои
//! пути (абсолютными от своего рабочего каталога) запущенному GUI — там они
//! открываются вкладками, окно выходит вперёд — и выходит: 0 — приняты,
//! 2 — не приняты (причина в stderr; в release Windows — окно сообщения).
//! `--new-instance` пропускает замок: отдельное окно рядом с основным.
//!
//! Release Windows builds set `windows_subsystem = "windows"` so the
//! process does not allocate a console host (the black `cmd.exe` /
//! ConHost window beside the GUI). Debug keeps the console so tracing
//! and `eprintln!` stay visible. Fatal `vect_ui::run` errors still
//! surface on release Windows via a MessageBox. Panics (`panic!` /
//! unwrap / OOB) write `panic-YYYYMMDD-HHMMSS.log` under `<exe>/logs`
//! and show a MessageBox on release Windows.

#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]
#![forbid(unsafe_code)]

use std::process::ExitCode;

use vect_ui::launch::{self, Start};
use vect_ui::single_instance::InstanceName;

/// Второй запуск не отдал пути / негодная командная строка.
const EXIT_LAUNCH: u8 = 2;

fn main() -> ExitCode {
    vect_perf::own_libraries_only();
    let mut args = match launch::parse_args(std::env::args_os().skip(1)) {
        Ok(args) => args,
        Err(e) => {
            launch::report(&e, true);
            return ExitCode::from(EXIT_LAUNCH);
        }
    };
    if args.help {
        launch::report(launch::USAGE, false);
        return ExitCode::SUCCESS;
    }
    let instance = if args.new_instance {
        None
    } else {
        match claim(&mut args) {
            Ok(Start::Primary(listener)) => Some(listener),
            Ok(Start::Standalone) => None,
            Ok(Start::Forwarded) => return ExitCode::SUCCESS,
            Err(e) => {
                launch::report(&e, true);
                return ExitCode::from(EXIT_LAUNCH);
            }
        }
    };
    if let Err(e) = vect_ui::run(args.paths, instance) {
        // Visible on the debug console. Release Windows has no console;
        // `vect_ui::run` already showed a MessageBox before returning.
        eprintln!("{e:#}");
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}

/// Замок этой установки: стать GUI или отдать пути запущенному.
fn claim(args: &mut launch::LaunchArgs) -> Result<Start, String> {
    let cwd = std::env::current_dir().map_err(|e| format!("current directory: {e}"))?;
    args.paths = launch::absolutize(std::mem::take(&mut args.paths))
        .map_err(|e| format!("cannot make the paths absolute: {e}"))?;
    let name = match InstanceName::for_current_exe() {
        Ok(name) => name,
        Err(e) => {
            eprintln!("vect-ui: single instance unavailable, starting standalone: {e}");
            return Ok(Start::Standalone);
        }
    };
    launch::start(args, &name, &cwd).map_err(|e| e.to_string())
}
