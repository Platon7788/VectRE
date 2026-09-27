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
// него, и пин 8 останавливал весь workspace. Блок 9 опубликован
// (`refs/facts/published` = d06115e, 2026-09-25).
// 10 (FACADE3, additive) и 11 (breaking: `demangle::Demangled`
// `#[non_exhaustive]` — мы его не строим и не разбираем, `vect_db::demangle`
// читает `.name`): нашему коду править нечего. Подняты с локального `main`
// remu64 (da122f5) до публикации; оба блока опубликованы без изменений
// (`da122f5` — предок `refs/facts/published` = 793b9b1, где
// `FACTS_VERSION` = 11; проверено 2026-09-26).
// Блок 10 закрыл R18 (демангл в фасаде): переходник `rdex_gap` удалён.
const _: () = assert!(rdex::facts::FACTS_VERSION == 11);

mod cancel;
mod directories;
mod exports;
mod imports;
mod minidump;
mod module_index;
mod pe;
mod relocs;
mod seeds;
#[doc(hidden)]
pub mod test_input;

pub use cancel::{Cancel, Cancelled};
pub use directories::{ExportedSymbol, FunctionBounds};
pub use imports::Import;
pub use minidump::{
    DumpMeta, GuessedProtection, HeaderlessModule, HiddenEvidence, HiddenModuleInfo, LdrList,
};
pub use pe::{Image, ImageError, Module, Section};
pub use relocs::PointerRelocations;
pub use seeds::{SeedEntry, SeedKind};
