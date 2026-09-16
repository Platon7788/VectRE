//! Бинарь оболочки. Аргумент — `.vectre` или образ; без аргумента — сплэш
//! и пустая рабочая поверхность.

#![forbid(unsafe_code)]

use std::path::PathBuf;

fn main() {
    let path = std::env::args_os().nth(1).map(PathBuf::from);
    if let Err(e) = vect_ui::run(path) {
        eprintln!("{e:#}");
        std::process::exit(1);
    }
}
