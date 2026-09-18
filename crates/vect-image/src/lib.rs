//! Статический read-only вид исполняемого образа.
//!
//! Это не загрузчик процесса: здесь нет PEB, нет живой памяти и нет наката
//! релокаций. Декомпилятору нужны RVA↔адрес, права страниц и границы функций.

#![forbid(unsafe_code)]

mod directories;
mod exports;
mod imports;
mod minidump;
mod pdata;
mod pe;
mod relocs;

pub use directories::ExportedSymbol;
pub use imports::Import;
pub use pdata::FunctionBounds;
pub use pe::{Image, ImageError, Module, Section};
