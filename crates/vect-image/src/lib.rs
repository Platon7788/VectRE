//! Статический read-only вид исполняемого образа.
//!
//! Это не загрузчик процесса: здесь нет PEB, нет живой памяти и нет наката
//! релокаций. Декомпилятору нужны RVA↔адрес, права страниц и границы функций.

#![forbid(unsafe_code)]

// Пин фасада rdex (R11, план rdex-интеграции §2.3): одно место на весь
// workspace — `vect-db`, `vect-ui` и остальные зависят от `vect-image`,
// так что сломанный пин останавливает и их. Номер двигается на каждое
// добавление/удаление в `rdex::facts` и на каждую объявленную поломку.
// Как поднять: прочитать новые блоки `../remu64/rdex/facts.recorded` и
// строки `docs/VECTRE-HANDOFF.md` §0 за этот номер, поправить наш код под
// `~`/`-`, прогнать `rdex_parity` и `corpus_gate`, и только потом сменить
// число — из коммита не дальше `refs/facts/published` у remu64
// (`git -C ../remu64 merge-base --is-ancestor HEAD refs/facts/published`).
// 9 (R8, 2026-09-25): блок `additive` — только `+` (cancel::*, опции и
// `_with`-двери), ни `~`, ни `-`, нашему коду править нечего. Поднят с
// локального `main` remu64 до публикации: path-dep уже собирается против
// него, и пин 8 останавливал весь workspace. Если блок 9 перепишут до
// `refs/facts/published` — сверить заново.
const _: () = assert!(rdex::facts::FACTS_VERSION == 9);

mod directories;
mod exports;
mod imports;
mod minidump;
mod pe;
pub mod rdex_gap;
mod relocs;
mod seeds;

pub use directories::{ExportedSymbol, FunctionBounds};
pub use imports::Import;
pub use minidump::{DumpMeta, GuessedProtection, HiddenEvidence, HiddenModuleInfo, LdrList};
pub use pe::{Image, ImageError, Module, Section};
pub use relocs::PointerRelocations;
pub use seeds::{SeedEntry, SeedKind};
