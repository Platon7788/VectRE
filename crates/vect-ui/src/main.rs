//! Бинарь оболочки. Аргументы — `.vectre` или образы (несколько — несколько
//! вкладок, как drag-and-drop); без аргументов — сплэш и пустая рабочая
//! поверхность.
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

use std::path::PathBuf;

fn main() {
    let paths: Vec<PathBuf> = std::env::args_os().skip(1).map(PathBuf::from).collect();
    if let Err(e) = vect_ui::run(paths) {
        // Visible on the debug console. Release Windows has no console;
        // `vect_ui::run` already showed a MessageBox before returning.
        eprintln!("{e:#}");
        std::process::exit(1);
    }
}
