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
// 12 (FUZZ-F1, breaking, F12): `PeImage::image()` отвечает `&SparseImage`
// (хранятся только байты файла), `PeImage` — `ByteSource`, но больше не
// `RelocationSource` (`relocation_blocks_typed`), `HeaderGeometry` на
// `ImageBase + SizeOfImage` за потолком, заметки `PE1014`/`PE1015`,
// `MemoryTrait::stretch_at`. `Image::bytes_at` стал `Option<Cow<[u8]>>`
// (заём внутри куска, копия через край в нули или в соседнюю секцию),
// сканы секций — отрезками (`Image::stretches`) или окнами. Поднят с
// локального `main` remu64 (9e3551e) до публикации: блок 12 ещё не в
// `refs/facts/published` (= df14250, проверено 2026-09-29).
// 13 (DEMANGLE-SIG, additive, F13): +31 — `demangle::msvc_structured`,
// типы `demangle::msvc_signature` (`MsvcFunction::key_bytes`,
// `KEY_VERSION`, `LimitKind`), ни `~`, ни `-`; нашему коду править нечего
// (потребитель — стадия CS). Поднят с локального `main` remu64 (07bfd54b)
// до публикации: `refs/facts/published` = 8307e8fb, там ещё 12
// (проверено 2026-09-29).
// 14 (R25, breaking, F14): `PeExport { ordinal, name, aliases, target }`
// `#[non_exhaustive]` — `name` первое имя слота в порядке таблицы имён (было
// последнее), `aliases` — остальные, `names()`; двери экспорта с заметками
// (`PE1004`…`PE1016`), `PeInspect::load_refusal`, заметка `PE0135`. Наше:
// `ExportedSymbol::aliases`, поиск по всем именам слота, заметки экспорта в
// `Image::diagnostics`, проба GUI — `load_refusal` вместо копии правила
// загрузчика. Поднят с локального `main` remu64 (139f3a46) до публикации:
// `refs/facts/published` = 07bfd54b, там ещё 13 (проверено 2026-09-29).
// 15 (R27, breaking, F15): `DiskImageOptions` — поля закрыты, только
// строители (мы его не строим); вид `DumpWithDiskImages` хранит ответ своего
// одного поиска по модулю (`disk_image_outcome`, `DiskImageOutcome`). Наше:
// строка о модуле без образа с диска — из этого ответа, второй поиск
// (`module_image_from_disk`, F26) убран. Поднят с локального `main` remu64
// (42a5d05d) до публикации: `refs/facts/published` = 22516bdf, там ещё 14
// (проверено 2026-10-01).
// 16 (P4, additive, F16): запрос виртуальных вызовов `rdex::virtual_calls::*`,
// `rdex::evidence::{Tier, ObservedEvidence, ProofStep}`, `rtti::{ClassId,
// VTableId}` — 21 новое имя, старые не тронуты; нашему коду править нечего
// (потребитель — стадия CLS, что ей знать — бэклог, раздел CLS). Поднят с
// локального `main` remu64 (e453d522) до публикации: `refs/facts/published` =
// 22516bdf, там ещё 14 (проверено 2026-10-02).
// 17 (K1, additive, F17): кучи захваченного процесса `rdex::dump_heap::*`
// (`walk_dump_heaps`, `DumpHeaps`, `place_at` — 24 имени), старые не тронуты.
// Наше: обход куч дампа — [`Image::dump_heaps`] (раз на образ: запрос
// `vect_db::dump_heaps`, с пробой отмены), отказы и заметки — строками по
// коду в `vect_db::image_diagnostics`, MCP-инструмент `heaps`. Поднят с
// локального `main` remu64 (9d126cfd) до публикации: `refs/facts/published`
// = 534af005, там ещё 16 (проверено 2026-10-02).
// 18 (PEB-TEB64, additive, F18): `MinidumpLoader::process_environment_blocks`
// — PEB каждого мира дампа, подтверждённый self-pointer'ом TEB; TEB читается
// только при доказанной ширине. Сигнатуры `peb_address`/`get_teb_address` те
// же; нашему коду править нечего. Поднят с локального `main` remu64
// (fe749b3d) до публикации (проверено 2026-10-03).
// 19 (K2 + WOW64-CTX + MODSRC, additive, F19): 44 строки `+`, ни `~`, ни
// `-`: перепись объектов дампа `rdex::objects::*` (29 имён), контекст потока
// нужной ширины `MinidumpLoader::thread_context_of_width` (`wow64_context::*`)
// и набор модулей дампа `MinidumpLoader::module_set` (`minidump_modules::*`,
// два предела в `limits`). Нашему коду править нечего: перепись — потребитель
// стадии CLS / окна куч, контексты потоков и набор модулей — тому, кто первым
// их прочитает. Поднят с локального `main` remu64 (0d93a343) до публикации:
// `refs/facts/published` = eb905e80, там ещё 18 (проверено 2026-10-09).
// 20 (R30, additive, F20): 11 строк `+`, ни `~`, ни `-`: каталог отладки
// образа или отображённого модуля `rdex::pe_debug::*` (R30.1: ключ PDB и
// прочие записи, из файла и из памяти), его отказ с кодами `PE0236`…`PE0243`
// и типизированные двери (R30-CODES), `objects::ObjectExtent` — на чём
// стоит протяжённость объекта у `Census::object_at`; `Census` закреплён
// `Send + Sync`, цена переписи измерена. Пачка DBG-1 заменила наш временный
// разбор `RSDS` (`codeview.rs`, удалён) читателем rdex: ключ PDB —
// `Image::pdb_key` (файл) и `Image::module_pdb_key` (модуль дампа, дверь по
// памяти), отказ с кодом — в `vect_db::image_diagnostics`. Поднят с локального `main` remu64 (f8c1d7c1)
// до публикации: `refs/facts/published` = 0f6148d4, там ещё 19 (проверено
// 2026-10-09).
// 21 (K3 + R30.2, additive, F21): опубликован 2026-10-11 (`origin/main`
// remu64 = 99ff51ef, прошёл pre-push gate rdex), 372 имени, ни `~`, ни `-`.
// Карта данных модуля `rdex::data_map` — три двери (файл, память, модуль
// дампа), потолки `limits::MAX_DATA_*` (в т. ч. `MAX_DATA_PROOFS_PER_RULE`,
// `DataItem::repeated_proofs`), коды `PE0244`…`PE0262` (`PE0262` —
// захваченный модуль дампа расходится с файлом, побеждают захваченные
// байты); R30.2 — `DebugPayload::NotRead`/`FileOnly` у записи каталога
// отладки вместо отказа всего каталога. Наше: двери — [`Image::module_data_map`]
// (модуль дампа из набора rdex — дверь дампа, прочий — по памяти, PE — по
// файлу), раз на модуль — запрос `vect_db::module_data_types` (проекция в
// memo), типизированные глобалы в листинге, MCP `data_map`; строки карты с
// кодом — в диагностике образа тем же разбором; ключ PDB — единственная
// `RSDS` среди прочитанных записей, `NotRead`/`FileOnly` — строка
// диагностики на запись (`debug_dir`).
// 21 без смены версии (F22, 2026-10-14): `origin/main` remu64 = 54394514
// (ARCH-AUDIT-3a..d, HOSTREAD, FLAKE-ROOT), подписи те же, ответы новые
// (HANDOFF §1.4): образ из памяти отказывает по незахваченной странице, а
// не читает нули; `.pdata` — только AMD64 (`UnsupportedMachine`); в конце
// `#[non_exhaustive]` — `PeImportsError::NoLibraryName`,
// `PeImportsRebuildError::DelayDirectory`, `VTableEnd::NotRead`,
// `TableEnd::NotRead`; `PE0046` `Degraded` вместо молчаливого `None` (E6);
// скан кода типов — до потолка 1 ГиБ. Наше: отказ и записи не-`Note` типов
// модуля — `vect_db::module_types_answer` (строки в диагностике образа у
// PE, по модулю у дампа, MCP `vtables`), машина не та — фраза
// [`NOT_THIS_MACHINE`] уровня Info, отказ сборки отложенного импорта тем
// же обходом — одной фразой; числа ворот не сдвинулись.
// 22 (R38, 2026-10-16, ломающая): `data_map::RttiObject` снят —
// `ItemKind::Rtti` несёт `rtti::RttiKind`; варианты с полями —
// `#[non_exhaustive]` (у нас `PeRttiError::UnsupportedMachine { machine, .. }`);
// `PE0046`/`PE0042` в реестре — `[Degraded, Note]` (наша R38.1: обход
// `NOT_ONLY_NOTES` в `vect_db::diag_groups` снят — уровень берётся из
// реестра); импорт кончается на дескрипторе без имени (`PE0121`, `PE0122`
// `Degraded`) вместо отказа всего каталога (R38.2).
// 23 (ARCH-AUDIT-2a1, 2026-10-17, добавочная: 31 элемент — `ProcessSnapshot`,
// `SnapshotMemory`, `PieceMemory`, `origin_at`): ответы старых дверей те же —
// сверка до/после на `gate-2a1` (rdex_parity, minidump/heaps/data_map/
// facts_query, L2Reborn `regions` построчно) совпала. RGN-2: модули минидампа
// без страниц — через `snapshot(..).memory(IMAGE_STATIC)` вместо устаревшего
// `memory_with_disk_images` (диапазоны загрузчика из файла не берутся).
// 24 (ARCH-AUDIT-2a2, 2026-10-20, добавочная: `DumpFolder::load`,
// `ProcessWorlds`, `SnapshotKeyVersion` V1/V2 и `key_with`,
// `FolderRegionKind`, PE0280–PE0289): закрепление без перехода — сверка на
// 5d04004b (вся сборка, тесты образов и папок дампа, записанные векторы
// `dump_folder_recorded` по 23 папкам байт в байт). Загрузка папки дверью
// rdex, ключ V2 и миграция хранилищ — отдельная пачка F24.
// 25 (R39 Phase A, 2026-10-20, добавочная: `rdex::facts::PRODUCER_DIGEST` —
// отпечаток кода, произведшего rdex; ускорено переоткрытие, выходы вызовов
// открытия VectRE rdex закрепил до/после): закрепление без перехода. Ключ
// кэша на `PRODUCER_DIGEST` и загрузка папки дверью rdex — пачка F24+F25.
// 26–30 (2026-11-10, пачка F30): 26 R40 `resource_facts`; 27 FACADE4
// `frame_facts`, разбор UNWIND_INFO, `mapped_sections`, отменяемые
// перестройки импортов и стеки потоков; 28 R22 `crt_helpers`; 29 R21 зонд
// функции (breaking: `RunError`/`WinEnvState` non_exhaustive); 30 x86-поиск
// функций в `FunctionMap` по умолчанию (breaking: `ExtentRanges`, новый
// домен отпечатка). Сверка x86 на отложенной выборке не прошла у clang-cl
// `/INCREMENTAL` (HANDOFF «FACTS 30 status») — см. `cancel::map_options`.
// 31 (2026-12-04, добавочная): `CrtHelpers::x87` — функции CRT, берущие
// аргументы на стеке x87. 32 (добавочная): `rdex::emulate` в фасаде.
// 33–40 (2026-12-05, добавочные): мир и сохранённое состояние эмуляции,
// файл программы и потоки; в 38 — кадры исключений x86 и данные C++ EH.
// 41: директория отображённого PE и границы чтения имён экспортов — через фасад.
// 42: общий бюджет запуска и ресурс типизированной остановки.
// 43–44 (2026-12-07): E.2 — продолжения catch как `Continuations`
// (точные / не возвращаются / неизвестны с причиной); E.3 — пролог кадра
// C++ EH x86 (`X86EhProlog`: форма и место записи). 45–46: E.4 — цель
// переходника обработчика (`handler_target`, `X86CxxContext` читает импорты
// один раз на образ); E.5 — разбор catch-фанклетов (протяжённость и выходы),
// продолжения из того же обхода, импорт `_CxxThrowException` не возвращается.
// 47–48: E.6 — место записи кадра без указателя кадра (`RecordBase`: от
// `EBP` или от `ESP` на входе); контекст — `CxxContext` (и x64-дверь
// `x64_cxx_func_info_in`), `CatchHandler::funclet`, выход `PastEnd`,
// `CatchFunclet::unreached`, разрыв `IndexOutOfRange`. 49: тип, который
// ловит catch (`CatchHandler::caught`: `CaughtType`), и
// `adjectives_decoded()`; пока не читаются (их печатает E4). 50: E.9 —
// статический `_CxxThrowException` узнаётся по делу (тело поднимает
// `RaiseException` C++ без продолжения): `FuncletExit::NoReturnCall` несёт
// `basis: NoReturnBasis`; контекст процесса — `CxxContext::with_process`
// (модули папки дампа и их экспорты). 51: E.10 — виды фанклетов
// раскрутки `TailCall`, `Delete`, `ConditionalTailCall`, `CallThenReturn`
// (`FrameThis`, `FuncletTarget`: в образе или вне его); `TailToDtor*`
// принимают один no-op. 52: E.11 — общий вид `Call` (аргументы
// `FuncletArg`, `ecx` — `FuncletThis`, конец — `CallEnd`). 53: диагностика
// прогона эмуляции (`Emulated::stats`, `HandlerEnd`, `last_measured`) и
// флаги `FI_*` / `EH_MAGIC_NUMBER*` в фасаде. 54: ответы `PeInspect`
// (`RichHeader`, `Anomaly`, `SecurityFeatures`, `ClrHeader`, DVRT),
// сертификаты, load config с guard-таблицами, ресурсы и `string_tables` в
// фасаде — только добавления.
const _: () = assert!(rdex::facts::FACTS_VERSION == 55);

mod cancel;
mod crt;
mod data_map;
mod debug_dir;
mod directories;
#[cfg(feature = "emulate")]
pub mod emulate;
mod exports;
mod guard;
mod guest_text;
pub mod heap_words;
mod heaps;
mod imports;
mod minidump;
mod module_files;
mod module_index;
mod module_pdb;
mod ntstatus;
mod pe;
mod region;
mod relocs;
mod section_table;
mod seeds;
mod snapshot;
#[doc(hidden)]
pub mod test_input;
pub mod triage;

pub use cancel::{Cancel, Cancelled};
pub use data_map::DataMapDoor;
pub use debug_dir::{PdbKeyError, pdb_basename};
pub use directories::{ExportedSymbol, FunctionBounds, NOT_THIS_MACHINE};
pub use guard::GuardSlots;
pub use guest_text::GuestText;
pub use heaps::{HeapWalk, heap_diagnostics, width_bits};
pub use imports::Import;
pub use minidump::{
    DumpMeta, GuessedProtection, HeaderlessModule, HiddenEvidence, HiddenModuleInfo, LdrList,
    threads,
};
pub use module_files::{find_pdb, module_files, set_module_files};
pub use module_pdb::{ModulePdbKey, ModuleSymbol, is_this_machines_windows_module, symbol_at};
pub use ntstatus::{exception_label, exception_name};
pub use pe::{ByteStretch, ForwardTarget, Image, ImageError, Module, Section};
/// Ключ PDB (`RSDS`: GUID, age, записанный путь) — тип rdex как есть.
pub use rdex::facts::PdbInfo;
pub use region::{
    BitsFrom, RawRegion, RegionInfo, RegionName, RegionParams, RegionSpec, forget_region,
    parse_hex, parse_region_name, raw_region, region_answer, region_dump_folder, region_identity,
    remember_recorded_region, remember_region,
};
pub use relocs::PointerRelocations;
pub use seeds::{SEEDS_REFUSED, SeedEntry, SeedKind};
pub use snapshot::neighbour_stubs::{
    MAX_BODIES as MAX_NEIGHBOUR_BODIES, MAX_STUB_BYTES, MAX_STUBS,
};
pub use snapshot::neighbours::{
    MAX_NAME_BYTES as MAX_NEIGHBOUR_NAME_BYTES, MAX_NAMES as MAX_NEIGHBOUR_NAMES, NeighbourExport,
    NeighbourModule, Neighbours,
};
pub use snapshot::{
    MANIFEST_NAME, SkippedModule, SnapshotInfo, SnapshotModule, SnapshotRegion, snapshot_folder,
    snapshot_identity,
};
