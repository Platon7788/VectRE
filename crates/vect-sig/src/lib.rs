//! База сигнатур функций `sigdb` (SIG-0): формат `.vsig`, чтение, запись,
//! манифест с поколениями, индексы, лицензии пакетов.
//!
//! Раздел ролей (2026-09-24, rdex 2026-10-05): **VectRE** — формат,
//! хранение, импорт корпуса `vectre-sigpack/2` (`D:\vt\vectre-sigcorpus`),
//! индексы по тому, что корпус уже знает (mangled имя, хэши Ghidra FID,
//! связи FID); **rdex** — отпечаток целевой функции, `SignatureSource` и
//! проход сопоставления (K7) → SIG-1. Поэтому здесь нет сопоставления
//! байтов функции: индекс `native` (по замаскированным байтам `raw`) и
//! дерево шаблонов FLIRT/BNSG добавит SIG-1 новыми таблицами — байты и
//! релокации `raw` и шаблоны хранятся целиком, корпус для этого не нужен.
//!
//! Раскладка `<каталог артефактов>\sigdb\`:
//! `manifest.json` (`vsig-manifest/1`, поколение, сегменты) и сегменты
//! `<arch>-<family>-g<поколение>-<n>.vsig` — файлы `VSEG` (`vect_cas`) с
//! тегом `VSIG`, таблицы — модуль [`table`]. Без mmap
//! (`forbid(unsafe_code)`): в памяти — индекс блоков, запись — позиционным
//! чтением.

#![forbid(unsafe_code)]

mod build;
mod codec;
mod db;
mod import;
mod manifest;
mod pack;
mod record;
pub mod table;

pub use build::{TAG, name_hash};
pub use codec::Truncated;
pub use db::{Found, Hit, Query, Relation, Segment, SegmentWarning, SigDb, SigDbError};
pub use import::{
    CompactReport, ImportError, ImportOptions, ImportReport, VerifyReport, compact, default_target,
    import, pack_dirs, verify,
};
pub use manifest::{MANIFEST, Manifest, ManifestPack, ManifestSegment, WriterLock};
pub use pack::{Pack, PackError, PackRelations, priority_of};
pub use record::{Body, Family, FidLibrary, NamedOff, Record, Reloc};
pub use table::{PackInfo, SegmentMeta};

#[cfg(test)]
mod tests;
