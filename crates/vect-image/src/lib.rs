//! Статический read-only вид исполняемого образа.
//!
//! Это не загрузчик процесса: здесь нет PEB, нет живой памяти и нет наката
//! релокаций. Декомпилятору нужны RVA↔адрес, права страниц и границы функций.

#![forbid(unsafe_code)]

mod directories;
mod exports;
mod imports;
mod minidump;
mod pe;
mod relocs;
mod seeds;

pub use directories::{ExportedSymbol, FunctionBounds};
pub use imports::Import;
pub use minidump::{DumpMeta, GuessedProtection, HiddenEvidence, HiddenModuleInfo, LdrList};
pub use pe::{Image, ImageError, Module, Section};
pub use seeds::{SeedEntry, SeedKind};
