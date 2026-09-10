//! Статический read-only вид исполняемого образа.
//!
//! Это не загрузчик процесса: здесь нет PEB, нет живой памяти и нет наката
//! релокаций. Декомпилятору нужны RVA↔адрес, права страниц и границы функций.

#![forbid(unsafe_code)]

mod pe;
mod pdata;
mod exports;

pub use pe::{Image, ImageError, Section};
pub use pdata::FunctionBounds;
pub use exports::ExportedSymbol;
