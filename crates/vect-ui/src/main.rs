//! Бинарь оболочки. Аргумент — `.vectre` или образ; без аргумента — сплэш
//! и пустая рабочая поверхность.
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
    let path = std::env::args_os().nth(1).map(PathBuf::from);
    if let Err(e) = vect_ui::run(path) {
        // Visible on the debug console. Release Windows has no console;
        // `vect_ui::run` already showed a MessageBox before returning.
        eprintln!("{e:#}");
        std::process::exit(1);
    }
}
