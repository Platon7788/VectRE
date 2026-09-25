# План интеграции rdex R1 / R2 / R4 / R5 / R7 / R11 (2026-09-24)

Ветка: `stage-quality-hardening` (или отдельная `stage-rdex-integration` от неё,
в месте, без sibling-worktree). Источники:

- статус rdex: `../remu64/docs/VECTRE-REQUESTS-STATUS.md`, строки 35–46;
- API: `../remu64/docs/VECTRE-HANDOFF.md` §0 (строки R1/R2/R4/R7/R11 таблицы
  «Declared breaks») и §6 (фасад `rdex::facts`);
- наши запросы: `docs/handoff/2026-09-23-remu64-requests.md`.

Сигнатуры ниже сверены с исходниками `../remu64` на `main` = `9a51739`
(2026-09-24).

---

## 0. Состояние remu64 до начала (проверить заново перед каждым коммитом)

| что | значение на 2026-09-24 | что это значит для нас |
|---|---|---|
| `../remu64` HEAD | `9a51739` (R1, fix round 3; STATUS: «pending re-review») | R1 ещё может поменяться в fix round |
| `refs/facts/published` | `2f2808e` (R7 fix round 2), **`FACTS_VERSION = 3`** | опубликованы R11, R7, R2, R4, R5; **R1 (версия 4) ещё не опубликован** |
| `origin/main` | `c3155cd`, фасада там нет вовсе | origin отстаёт на 71 коммит |
| `rdex::facts::FACTS_VERSION` в HEAD | `4` | собираем против рабочего дерева `../remu64` (path-dep, не пиним ревизией) |

Проверка публикации (в клоне remu64, не в VectRE):

```
git -C ../remu64 merge-base --is-ancestor <commit> refs/facts/published   # exit 0 = опубликовано
```

**Вывод для порядка:** R2, R4, R11 (без R1-элементов) и R7-замеры можно делать
сейчас; коммит R1 и пин `FACTS_VERSION == 4` — только когда `refs/facts/published`
дойдёт до коммита с R1 (после re-review и зелёного `cargo xtask gate` на их
стороне). Пин `== 3` против HEAD с версией 4 не соберётся — поэтому пин
ставится одним коммитом вместе с R1 (см. §8).

Перед каждым oracle-/corpus-гейтом: `git -C ../remu64 pull` не делаем (у них
локальный main впереди origin) — просто фиксируем `git -C ../remu64 rev-parse HEAD`
в сообщении коммита.

---

## 1. Базовая линия: цифровой отпечаток открытия образа (коммит P0)

Все пункты ниже обещают «те же ответы». Чтобы это было проверяемо, а не на
глаз, первым коммитом — **до** любой правки кода — добавляем эталон.

**Новый тест** `crates/vect-image/tests/rdex_parity.rs` (`#[ignore]`, как
`zz_slow_probe`, запуск `cargo test -p vect-image --release --test rdex_parity -- --ignored`):

- набор: все `corpus/build/*.exe` + список System32
  (`kernelbase.dll`, `ntdll.dll`, `shell32.dll`, `mshtml.dll`, `combase.dll`,
  `user32.dll`, SysWOW64 `kernel32.dll`) — отсутствующие пропускаются с
  `eprintln!`;
- для каждого `Image::open_path`: `Debug`-строка `seed_entries()`,
  `function_bounds_slice()`, `exports_slice()`, `imports_slice()`,
  `diagnostics()`, `sections()` → SHA-256 (`sha2` уже в дереве через rdex;
  если нет в `vect-image` dev-deps — добавить dev-dependency) по каждому
  полю отдельно;
- режим `VECTRE_PARITY_RECORD=1` пишет `crates/vect-image/tests/rdex_parity.recorded`
  (путь → поле → хэш), без него — сравнивает и печатает, **какое поле какого
  образа** разошлось.

Эталон записывается на текущем коде (до P1). Для дампов — отдельный набор
(см. R2/R4): там изменение `imports` ожидаемо, остальные поля — нет.

Вместе с ним фиксируем числа `corpus_gate`:
`cargo test -p vect-db --release --test corpus_gate -- --nocapture` →
строки «corpus a/b = …; all modules …; found beyond the PDB: N» копируем в
сообщение коммита P0. Это эталон для R1 и R7.

---

## 2. R11 — `rdex::facts` (коммиты P1a, P1b)

### 2.1 Что сейчас называет rdex (grep 2026-09-24, рабочее дерево)

Команда: `grep -rn "rdex::\|use rdex\|remu64::memory\|remu64::Permission" --include=*.rs crates`
(комментарии отброшены). Совпадает с `../remu64/rdex/tests/vectre_imports.recorded`
(41 элемент, 54 пары «элемент–файл»); отличие — только временные
неотслеживаемые `crates/vect-image/tests/zz_slow_probe.rs` (в коммит не идёт).

| файл | путь сегодня | эквивалент в `rdex::facts` | с версии |
|---|---|---|---|
| `vect-image/src/directories.rs` | `rdex::pe_exception::{PeRuntimeFunction, chain_parent, read_pe_exception_directory, read_pe_exception_directory_from_memory}` | `rdex::facts::{PeRuntimeFunction, chain_parent, read_pe_exception_directory(_typed), read_pe_exception_directory_from_memory(_typed)}` | 1 |
| там же | `rdex::pe_exports::{PeExport, PeExportTarget, read_pe_exports}` | `rdex::facts::{PeExport, PeExportTarget, read_pe_exports, read_pe_exports_typed}` | 1 |
| там же | `rdex::pe_image::PeImage` | `rdex::facts::PeImage` | 1 |
| там же | `rdex::pe_imports::{PeImport, read_pe_imports, read_pe_delay_imports}` | `rdex::facts::{PeImport, read_pe_imports_with_notes_typed, read_pe_delay_imports_typed}` (см. R1) | 1 |
| там же, `exports.rs`, `minidump.rs` | `remu64::memory::MemoryTrait` | `rdex::facts::MemoryTrait` | 1 |
| `vect-image/src/exports.rs` | `rdex::pe_exports::{PeExportTarget, read_pe_exports_from_memory}` | `rdex::facts::{PeExportTarget, read_pe_exports_from_memory}` | 1 |
| `vect-image/src/imports.rs` | `rdex::pe_imports::{ImportName, PeImport}` | `rdex::facts::{ImportName, PeImport}` | 1 |
| `vect-image/src/minidump.rs` | `rdex::minidump_loader::MinidumpLoader` | `rdex::facts::MinidumpLoader` | 1 |
| там же | `rdex::minidump_streams::MiscInfo` | `rdex::facts::MiscInfo` | 1 |
| там же | `rdex::process_trait::{HandleEntry, ProcessArchitecture, ProcessTrait, VmMemory}` | `rdex::facts::{HandleEntry, ProcessArchitecture, ProcessTrait, VmMemory}` | 1 |
| там же | `rdex::{CrashSummary, ExceptionRecord, Frame}` (корень) | `rdex::facts::{CrashSummary, ExceptionRecord, Frame}` | 1 |
| там же | `rdex::HiddenModule`, `rdex::HiddenEvidence`, `rdex::LdrList` | `rdex::facts::{HiddenModule, HiddenEvidence, LdrList}` | 1 |
| там же | `rdex::pe_image::mapped_headers` | `rdex::facts::mapped_headers` (+ `MappedHeaders`) | 1 |
| там же | `remu64::Permission` | `rdex::facts::Permission` (тот же тип: `remu64::memory::Permission`, реэкспорт в `remu64/src/lib.rs:131`) | 1 |
| `vect-image/src/pe.rs` | `rdex::pe_image::{PeImage, PeLoadError}`, `rdex::limits::MAX_IMAGE_SIZE` | `rdex::facts::{PeImage, PeLoadError, MAX_IMAGE_SIZE}` | 1 |
| `vect-image/src/seeds.rs` | `rdex::diagnostics::Severity`, `rdex::Diagnostics` | `rdex::facts::{Severity, Diagnostics}` (+ `Refusal` — тип `entries`) | 1 |
| там же | `rdex::pe_exception::{HandlerNames, PeRuntimeFunction}` | `rdex::facts::{HandlerNames, PeRuntimeFunction}` | 1 |
| там же | `rdex::pe_seeds::{EntryKind, Seed, cxx_seeds, entry_points_with_diagnostics, scope_seeds}` | `rdex::facts::{…}` те же; после R1 — `scope_seeds_from_parsed`, `cxx_seeds_from_parsed` | 1 / 4 |
| там же | `rdex::pointer_tables::{TableShape, pointer_tables_with_diagnostics}` | `rdex::facts::{TableShape, PtrTable, pointer_tables_with_diagnostics}`; после R1 — `pointer_tables_from_parsed` | 1 / 4 |
| `vect-image/tests/{fixture_test,link_test,minidump_test}.rs` | `rdex::pe_image::PeImage` | `rdex::facts::PeImage` | 1 |
| `vect-ui/src/debug_pane.rs` | `rdex::CrashSummary`, `rdex::Frame` | `rdex::facts::{CrashSummary, Frame}` | 1 |
| `vect-ui/src/sample_probe.rs` | `rdex::PeInspect` | `rdex::facts::PeInspect` | 1 |
| `vect-ui/src/worker.rs:3660` | `rdex::ExceptionRecord { … }` (литерал) | `rdex::facts::ExceptionRecord` | 1 |
| `vect-db/tests/oracle3/mod.rs`, `vect-lift/tests/oracle/mod.rs` | `remu64::memory::{MemoryTrait, OwnedMemory}` | **не трогаем**: это движок remu64, не rdex; §6 прямо говорит «your `remu64::Engine` code keeps importing from remu64» | — |

Итого каждый путь VectRE есть в фасаде — это же проверяет
`facts_test::every_item_vectre_imports_from_rdex_is_in_the_facade` на их стороне.

### 2.2 Чего в фасаде нет (→ запрос обратно в rdex)

Не называются в наших `use`, но наш код от них зависит «на один метод»
(§6 честно оговаривает: inherent-методы `PeImage`/`MinidumpLoader` и
остальные методы `ProcessTrait` не покрыты):

1. `rdex::pe_image::MappedSection` — тип элементов `PeImage::sections()`
   (`pe.rs:347`: `s.rva`, `s.mapped_size`, `s.name`, `s.characteristics`).
2. `rdex::pe_image::ImageMemory` — `PeImage::as_memory()` (`directories.rs:116`,
   передаётся как `&dyn MemoryTrait` в `chain_parent`).
3. `remu64::memory::MemoryRegionRef` — ответ `MemoryTrait::find_region`
   (`minidump.rs:175,184`, поля `address`, `data`). Он remu64-шный, но
   фасад уже тянет `MemoryTrait`, а его методы возвращают этот тип.
4. Для R2 (именование слотов дескриптора без lookup-таблицы, см. §4.4):
   `rdex::pe_imports_rebuild::{rebuild_imports_from_memory_typed, ExportsOf}`
   (+ тип ошибки) — сейчас вне фасада.
5. `rdex::pe_image::ImageSource` — если начнём различать `File`/`Dump`
   (в плане не нужен, упомянуть как «один шаг»).
6. `FunctionMap` из `ParsedImage` (R1 остаток, STATUS row 35 «Not shared yet»):
   `FunctionMap::of_parsed(&ParsedImage, Option<&TypeInfo>)` или аналог —
   чтобы R7-стадия 3 не читала `.pdata`/экспорты/импорты второй раз.
7. R7 отличие (5): `HandlerNames` карты без delay-импортов — у rdex уже
   записан как follow-up; подтвердить приоритет.

Пункты 1–4 оформить одним блоком в `docs/handoff/2026-09-23-remu64-requests.md`
(раздел «R11 follow-up»), 6–7 — там же «R7 follow-up».

### 2.3 Коммиты

- **P1a** `refactor(image): import rdex through rdex::facts` — только
  `vect-image` (src + tests). Плюс:
  - убрать `remu64.workspace = true` из `crates/vect-image/Cargo.toml`
    (после замены `MemoryTrait`/`Permission` на фасадные remu64 в
    `vect-image` больше не называется; комментарий в
    `crates/vect-image/fuzz/Cargo.toml:21` поправить). Это меняет
    `Cargo.lock` (одно ребро) — ожидаемо, делается в этом коммите;
  - тест-ограда `crates/vect-image/tests/rdex_facade_only.rs`: обходит
    `crates/**/src/**/*.rs` и `crates/**/tests/**/*.rs` (кроме `target/`,
    `zz_*`), выбрасывает комментарии (`//`, `///`, `//!`) и падает на любом
    `rdex::` не с префиксом `rdex::facts::` — с именем файла и строки.
    Список исключений пустой; `remu64::` в oracle-тестах не трогает.
  - **пин не ставим** (см. §0).
- **P1b** `refactor(ui): import rdex through rdex::facts` — три файла
  `vect-ui` (`debug_pane.rs`, `sample_probe.rs`, `worker.rs`). Отдельно,
  потому что `vect-ui` сейчас правит другой агент: брать после его мержа,
  диф — три строки `use`.
- Пин `const _: () = assert!(rdex::facts::FACTS_VERSION == 4);` — в
  `crates/vect-image/src/lib.rs`, в коммите R1 (§3), когда версия 4
  опубликована. Одно место на весь workspace: `vect-ui` зависит от
  `vect-image`, так что сломанный пин остановит и его.

**Риски.** Нулевые по поведению (реэкспорты — те же типы). Единственное:
`rdex::facts::Permission` vs `remu64::Permission` — один тип; компилятор
проверит. `cargo clippy --workspace -- -D warnings`, `cargo fmt -p vect-image
--check`.

**Проверка.** `cargo test -p vect-image`; `rdex_parity` — без изменений
(никакой логики не тронуто).

---

## 3. R1 — `ParsedImage` и `*_from_parsed` (коммит P3, после публикации v4)

### 3.1 Новые сигнатуры (`rdex/src/parsed_image.rs`, `pe_seeds.rs`, `pointer_tables.rs`)

```rust
pub struct ParsedImage<'a>  // Debug, Clone, Send + Sync; borrow of &'a PeImage
ParsedImage::new(image: &'a PeImage) -> Self                                   // :110
.with_exception_directory(self, impl Into<Cow<'a, [PeRuntimeFunction]>>) -> Self   // :135
.with_exception_directory_result(self, Result<&'a [PeRuntimeFunction], &PeExceptionError>) -> Self // :165
.discarded(&self) -> &[String]                                                 // :192
.with_exports(self, impl Into<Cow<'a, [PeExport]>>) -> Self                    // :201
.with_imports(self, impl Into<Cow<'a, [PeImport]>>, impl Into<Cow<'a, [ImportNote]>>) -> Self // :214
.exception_directory(&self) -> Result<&[PeRuntimeFunction], &PeExceptionError> // :231
.exports(&self) -> Result<&[PeExport], &PeExportsError>                        // :243
.imports_with_notes(&self) -> Result<(&[PeImport], &[ImportNote]), &PeImportsError> // :256

pe_seeds::scope_seeds_from_parsed(&ParsedImage<'_>, &dyn Fn(u64) -> Option<String>)
    -> anyhow::Result<(Vec<Seed>, Diagnostics)>                                // pe_seeds.rs:502
pe_seeds::cxx_seeds_from_parsed(..)  // та же сигнатура                        // :614
pointer_tables::pointer_tables_from_parsed(&ParsedImage<'_>, Option<&TypeInfo>, &[PeRuntimeFunction])
    -> Result<(Vec<PtrTable>, Diagnostics), PointerTablesError>                // pointer_tables.rs:803
```

Типизированные читатели (все в фасаде с версии 1/R2):
`read_pe_exception_directory_typed(&PeImage) -> Result<Vec<PeRuntimeFunction>, PeExceptionError>`,
`read_pe_exports_typed(&PeImage) -> Result<Vec<PeExport>, PeExportsError>`,
`read_pe_imports_with_notes_typed(&PeImage) -> Result<(Vec<PeImport>, Vec<ImportNote>), PeImportsError>`,
`read_pe_delay_imports_typed(&PeImage) -> Result<Vec<PeImport>, PeImportsError>`.
Старые `anyhow`-двери — ровно `typed.map_err(anyhow::Error::from)`
(`pe_exports.rs:520`, `pe_exception.rs:237`, `pe_imports.rs:449,567`), а ни у
одной из трёх ошибок нет `source()` (`impl std::error::Error for … {}`), так
что `e.to_string()` == прежний `format!("{e:#}")` — текст диагностики не
меняется.

### 3.2 Где сейчас читается повторно

`open_pe` (`crates/vect-image/src/pe.rs:378-383`) уже читает каждую
директорию один раз (`PeDirectories::read`, `directories.rs:53`). Повтор —
внутри rdex:

| вызов | файл:строка | что rdex перечитывает |
|---|---|---|
| `scope_seeds(pe, &resolve)` | `seeds.rs:154` | `.pdata` |
| `cxx_seeds(pe, &resolve)` | `seeds.rs:158` | `.pdata` |
| `pointer_tables_with_diagnostics(pe, None, &functions)` | `seeds.rs:247` | `.pdata`, экспорты, импорты (+ Guard CF / TLS / load config — это остаётся) |

### 3.3 Изменения

**`directories.rs`** — `PeDirectories` хранит типизированные результаты:

```rust
pub(crate) struct PeDirectories {
    pub exports: Result<Vec<PeExport>, PeExportsError>,
    pub pdata: Result<Vec<PeRuntimeFunction>, PeExceptionError>,
    pub imports: Result<(Vec<PeImport>, Vec<ImportNote>), PeImportsError>,
    pub delay_imports: Result<Vec<PeImport>, PeImportsError>,
}

impl PeDirectories {
    pub(crate) fn read(pe: &PeImage) -> Self { /* *_typed readers */ }

    /// Контекст для трёх читателей rdex: ничего не читает заново.
    pub(crate) fn parsed<'a>(&'a self, pe: &'a PeImage) -> ParsedImage<'a> {
        let mut p = ParsedImage::new(pe).with_exception_directory_result(self.pdata.as_deref());
        if let Ok(e) = &self.exports { p = p.with_exports(&e[..]); }
        if let Ok((i, n)) = &self.imports { p = p.with_imports(&i[..], &n[..]); }
        p
    }
}
```

Правила из HANDOFF (§0, R1-строка), которые легко нарушить:

1. **Отказ не подменять пустой таблицей.** На `Err` экспорты/импорты не
   передаём — контекст прочтёт сам и даст тот же отказ; `.pdata` отказ
   передаём как `Err(&e)` через `with_exception_directory_result`.
2. **В `with_imports` — только обычные импорты, без delay.** Старая дверь
   `pointer_tables_with_diagnostics` видела только `read_pe_imports`
   (импортные слоты для Itanium-vtable); склейка с delay (наш IMG-3) идёт
   **только** в `HandlerNames` (`seeds.rs:118-130`) — там её оставить как
   есть.
3. **В контекст — полная таблица `.pdata`,** не результат
   `disjoint_functions` (`seeds.rs:246`). Отфильтрованный срез остаётся
   аргументом `functions` у `pointer_tables_from_parsed`; контекст сверяет
   длину с `size / 12` и концы — урезанную таблицу он бы отбросил и
   перечитал (правильно по ответу, но без выигрыша и с `discarded()`).
4. **`discarded()` — не `debug_assert!`.** HANDOFF советует
   `debug_assert!(parsed.discarded().is_empty())`, но `never_panics`
   (2000 мутаций PE) и fuzz `image_open` идут в debug: если на враждебном
   входе rdex отбросит свою же таблицу, это станет паникой теста. Вместо
   этого: непустой `discarded()` → строка в `diagnostics`
   (`"rdex discarded the exception table VectRE read: {reasons}"`), а
   `rdex_parity` и отдельный тест на корпусе требуют, чтобы её не было.

Места, которые читают текст отказа (`{e}` из `String`), переходят на
`e.to_string()`: `exports_of_pe` (`directories.rs:73`), `bounds_of_pe`
(`:119`), `imports_of_pe` (`imports.rs:52,56`), `seeds_of_pe`
(`seeds.rs:127,134`). Префиксы строк (`"import directory: "` и т.п.) не
меняются — на них опирается `imports_test::an_unreadable_import_directory_is_named_in_diagnostics`.

`ImportNote` из `imports` (у файла, загруженного `PeImage::load`, по
документации пусто: notes бывают только у образа из памяти) —
на всякий случай каждая заметка идёт строкой в `diagnostics` (`Display`
у `ImportNote` есть).

**`seeds.rs`**:

- `seeds_of_pe(pe, dirs)` → `seeds_of_pe(parsed: &ParsedImage<'_>, dirs: &PeDirectories)`:
  `entry_points_with_diagnostics(parsed.image())` без изменений (load config
  и TLS в `ParsedImage` не входят); `scope_seeds_from_parsed(parsed, &resolve)`,
  `cxx_seeds_from_parsed(parsed, &resolve)`. Логику «`have_pdata` и есть
  имена — иначе пропуск» и молчаливое `if let Ok` сохранить дословно.
- `pointer_table_seeds_of_pe(parsed, dirs)`: `pointer_tables_from_parsed(parsed, None, &functions)`.
- юнит-тест `pointer_table_seeds_are_all_executable_on_fptr_x64_od`
  (`seeds.rs:384`) — строит `PeDirectories::read` + `parsed`.

**`pe.rs::open_pe`** (`:377-383`): `let dirs = PeDirectories::read(&pe); let parsed = dirs.parsed(&pe);`
и передать `&parsed` в оба читателя семян; `parsed` живёт до конца блока
(займы `pe` и `dirs`), `pe` потом переезжает в `Inner::Pe(Box::new(pe))` —
значит `parsed` должен умереть раньше (отдельный блок `{ … }`).

**Пин** `FACTS_VERSION == 4` в `vect-image/src/lib.rs` — в этом же коммите.

### 3.4 Тесты

- `crates/vect-image/tests/pdata_test.rs` (+):
  `the_parsed_context_discards_nothing_on_the_corpus` — для каждого
  `corpus/build/*-x64-*.exe`: `Image::open_path`, в `diagnostics()` нет
  строки `"rdex discarded"`.
- юнит в `directories.rs`: `a_refused_pdata_is_handed_in_as_a_refusal_not_an_empty_table` —
  фикстура `pe_fixture::x64()` с битой exception directory (размер не
  кратен 12) → `bounds_of_pe` даёт тот же текст, что до правки, а
  `parsed().exception_directory()` — `Err` с тем же `PeExceptionError`.
- юнит: `delay_imports_are_not_handed_to_the_parsed_context` —
  `parsed.imports_with_notes()` возвращает ровно `dirs.imports`, без delay.
- существующие: `never_panics` (2000 + 256 случаев), `exports_test`,
  `pdata_test`, `imports_test`, `relocs_test`, `pipeline_test`.

### 3.5 Как доказать тождество

1. `rdex_parity` — все поля всех образов равны эталону P0 (включая
   `diagnostics`).
2. `corpus_gate` — те же три числа, что в сообщении P0.
3. Замер (не гейт): `cargo run --release --example profile_open -p vect-cli -- C:/Windows/System32/mshtml.dll`
   до/после, стадия `parse`. Ожидание по замеру rdex: выигрыш ниже шума
   (0.1–0.15 мс на чтение `.pdata` против ≈640 мс проход pointer tables).
   В сообщение коммита — честно «в пределах шума»; ценность — один
   источник директорий, а не скорость.

**Риски.** (a) R1 ещё в re-review → сигнатуры могут сдвинуться; поэтому
коммит после публикации. (b) Порядок `discarded`-проверки: fix round 2/3
отбрасывают несортированную или «чужую» таблицу — у нас таблица своя,
значит ничего не отбрасывается; проверяет тест корпуса. (c) Время жизни
`ParsedImage` (заём `PeImage` до переезда в `Box`).

---

## 4. R2 — импорты модулей дампа (коммиты P2a, P2b, P2c)

### 4.1 Новые сигнатуры (`rdex/src/pe_imports.rs`, всё в фасаде)

```rust
read_pe_imports_from_memory_with_notes_typed(memory: &dyn MemoryTrait, base: u64)
    -> Result<(Vec<PeImport>, Vec<ImportNote>), PeImportsError>               // :663
read_pe_delay_imports_from_memory_typed(memory: &dyn MemoryTrait, base: u64)
    -> Result<Vec<PeImport>, PeImportsError>                                  // :717
enum ImportNote { NoNameTable { library, descriptor, first_thunk, slots, slot_width }, .. } // #[non_exhaustive]
ImportNote::iat_range(&self) -> Option<(u32, u32)>                            // :1634
```

Потолки: `MAX_IMPORT_DESCRIPTORS`, `MAX_IAT_SLOTS`, `MAX_IMPORT_NAME_LENGTH`.
Дескриптор без lookup-таблицы (в System32 таких нет; на хосте — 48
сторонних образов) не именуется из привязанной IAT, а даёт `NoNameTable`
(`PE0120`) с диапазоном слотов.

### 4.2 `vect-image` (P2a)

- `imports.rs`: `Import` получает поле
  `pub importer: Option<String>` — имя файла модуля-импортёра у дампа
  (`file_name_of(&m.name)`), `None` у PE. Без него дерево «Импорты» склеит
  `KERNEL32.dll` всех сотни модулей в одну группу, а MCP-вывод потеряет,
  чей это слот. `Import` строится только в `import_of` (`imports.rs:63`) —
  поле добавляется параметром.
- новая `pub(crate) fn imports_of_dump_module(memory: &dyn MemoryTrait, name: &str, base: u64) -> Read<Import>`
  рядом с `imports_of_pe`: обычные (`…_with_notes_typed`) + delay
  (`…_delay_…_typed`), `delay = true` у вторых; отказ каждой директории —
  своя строка с именем модуля и базой (формат как у
  `bounds_of_dump_module`: `"import directory of {name} at {base:#x}: {e}"`);
  **одна** строка на модуль для всех `NoNameTable`
  (`"{name}: {n} import descriptors without a name table (PE0120), {slots} IAT slots unnamed"`),
  не по строке на дескриптор — сторонних модулей в полном дампе десятки.
- `pe.rs::dump_directories` (`:227-247`): третий читатель в том же цикле
  по модулям с `MZ`; возвращает ещё и `Vec<Import>`; `open_minidump_path`
  (`:197-219`) кладёт их в `image.imports` и сортирует по `iat_addr`
  (слоты разных модулей не пересекаются — модули не пересекаются).
- доки: `Image::imports` (`imports.rs:28-40`: «У minidump пусто…») и поле
  `imports` (`pe.rs:69`) — переписать.

`vect-db` менять не нужно: `import_slot_names` (`names_query.rs:25`)
строит `iat_addr → имя` из `imports_slice()` и начинает называть слоты
дампа сам — печать C назовёт `call [slot]` именем импорта (DEC-4).

### 4.3 UI и MCP (P2b, после мержа потока UI)

- `vect-ui/src/view.rs:153` `ImportRow` + `importer: Option<String>`;
  заполнение — `worker.rs:3565-3577` (`load_catalog`).
- дерево: `catalog_rows.rs:340-380` группирует по `library` без регистра;
  ключ группы → `(importer, library)`, подпись узла `Library` у дампа —
  `"{importer} → {library}"` (у PE `importer == None`, вид прежний).
  Конструкторы `ImportRow` в тестах (`vect-ui/tests/view_state_test.rs:517`,
  `app.rs:7062`, `catalog_rows.rs:723`) получают `importer: None`.
- метки операндов листинга `import_labels` (`worker.rs:3381-3397`) не
  меняются: ключ — `iat_addr`, дамп просто перестаёт давать пустую карту.
- MCP `imports` (`vect-mcp/src/tools/mod.rs:808-818`, структура
  `tools/args.rs:314`): поле `importer` в structuredContent (опциональное,
  `skip_serializing_if = "Option::is_none"` — PE-ответы байт-в-байт прежние)
  и в тексте `"  {iat}  {importer}: {dll}!{what}"` только у дампа; CLI
  `vectre imports` — то же, иначе упадёт `mirror_test`.

### 4.4 Слоты без таблицы имён (P2c, после ответа rdex на §2.2 п.4)

Для `NoNameTable` rdex предлагает `rebuild_imports_from_memory(memory, base, iat: (u32, u32), modules: &[ModuleInfo], exports_of: &ExportsOf) -> Result<(Vec<PeImport>, Vec<u32>)>`
(`pe_imports_rebuild.rs:621`) — именование по адресу в слоте через
экспорты модулей дампа. Граница «что за байты — rdex» говорит брать его,
а не свой обход; но в фасаде его нет → P2c ждёт добавления в фасад. До
тех пор — только строка диагностики (P2a).

**Сделано (FACTS_VERSION 8, FACADE2):** `imports_of_dump_module` на каждую
`NoNameTable` зовёт `rebuild_imports_from_memory_typed(memory, base,
note.iat_range(), modules, exports_of)` (`exports_of` — экспорты модуля
дампа по базе, читаются по требованию); отказ чтения delay-директории —
`rebuild_delay_imports_from_memory_typed`. Строка на модуль:
`"{name}: N import descriptors without a name table (PE0120), S IAT slots:
K named by address through the dump's module exports, S-K unnamed"`.
AdenLand `child_overlay.dmp`: `Core.dll`, `Engine.dll`, `NWindow.dll` — по
одному слоту, все три названы (`user32.dll!MessageBoxW`).

### 4.5 Тесты

- `crates/vect-image/tests/minidump_test.rs` (+):
  `a_dump_module_imports_match_the_same_file_opened_from_disk` —
  `PeImage::load(corpus/build/<x64 exe с delay-load>).image()` →
  `minidump_with_mapped_bytes(base, …)` (помощник уже есть, `:311`) →
  `Image::open_path(dump).imports()` без `importer` == `Image::open(file).imports()`
  (обычные и delay). Если в корпусе нет exe с `/DELAYLOAD` — взять
  System32-образ с delay-load (как `imports_test` IMG-3) и пропускать при
  отсутствии.
- `a_hostile_import_descriptor_count_in_a_dump_module_is_refused_by_name` —
  по образцу `a_hostile_export_count…` (`:297`): зациклить цепочку
  дескрипторов → строка `"import directory of … "` в `diagnostics`,
  образ открыт, без гигабайтных аллокаций.
- `a_dump_module_without_captured_headers_has_no_import_line` — модуль без
  `MZ` не даёт шумовой строки (как экспорты).
- `vect-db/tests/image_query_test.rs` — на дампе `import_slot_names` не пуст.
- `never_panics::no_minidump_garbage_makes_the_loader_panic` — без
  изменений, должен остаться зелёным (новый читатель на мусоре).
- `vect-mcp` `mirror_test`, `tools_test.rs:412` (длина списка = `img.imports().len()`).

### 4.6 Как доказать отсутствие побочных эффектов

`rdex_parity` для PE — без изменений (у PE `importer: None`, `Debug` поля
изменится → **перезаписать эталон в этом же коммите**, показав в сообщении,
что изменилось только поле `imports` через добавку `importer: None`; либо
хэшировать `imports` без нового поля). Для набора дампов: `sections`,
`bounds`, `exports`, `seed_entries` — равны; `imports` — новый; в
`diagnostics` — только ожидаемые строки импорта.

**Риски.** Время открытия полного дампа (сотни модулей × два читателя) —
замерить `profile_open` на `.dump /ma`; потолки rdex ограничивают худший
случай. Шум диагностики — одна строка на модуль.

---

## 5. R4 — `MinidumpLoader::captured_regions()` (коммит P4)

### 5.1 Сигнатура и контракт (`rdex/src/minidump_loader.rs:1058`, `minidump_memory.rs:200,260`)

```rust
MinidumpLoader::captured_regions(&self) -> impl ExactSizeIterator<Item = CapturedRegion<'_>>
CapturedRegion { start() -> u64, end() -> u64 /* exclusive, never wraps */, size() -> usize /* never 0 */,
                 bytes() -> &'a [u8], permissions() -> Permission, protection_source() -> ProtectionSource,
                 contains(u64) -> bool, bytes_at(u64, usize) -> Option<&'a [u8]> }
enum ProtectionSource { Recorded, Unrecognised, Undescribed, NoInfoStream, Mixed, .. } // is_guess()
```

Контракт: регион на каждый непустой дескриптор, **не сливаются и не
режутся**, по возрастанию и не пересекаются; `captured_ranges()` —
ровно их `(start, end)`; каждый диапазон — ровно один регион
`create_memory()` с тем же началом, концом, байтами и правами. Каждый
вызов перестраивает вид — звать один раз.

### 5.2 Что упрощается

Ключевой факт: у дампа **наша `Section` == один захваченный диапазон**
(`minidump.rs:322-333`). Значит, по контракту R4, каждый `Section` дампа
лежит ровно в одном регионе `VmMemory`, и `contiguous_chunks` на секции
дампа всегда даёт ровно один кусок.

| где | сейчас | после R4 |
|---|---|---|
| `minidump.rs::from_loader:314-315` | `captured_ranges()` + `sort_unstable()` | один `captured_regions()`; сортировка не нужна (гарантия порядка) |
| `:323-325` | `if end <= start { continue }` | не нужен (`size()` никогда 0) |
| `:326-327` | `memory.permissions(start).map(…EXEC)` — второй поиск региона на диапазон | `region.permissions().contains(Permission::EXEC)` |
| `:343-344` | `ranges.iter().map(|r| r.1).max()` | конец последнего региона |
| `pe.rs::contiguous_chunks:496-528` + `DumpImage::region_at` (`minidump.rs:173-177`) | IMG-8: цикл по регионам внутри секции | удалить; `From<&Image> for ImageMap` (`pe.rs:591-618`) берёт один `image.bytes_at(start, len)` на секцию; `None` → пропуск секции + строка в `ImageMap` не нужна — это нарушение контракта rdex, ловим `debug_assert!` **только** в этом месте (вход — дамп, прошедший загрузчик rdex, а не мутированный PE; `never_panics` его не строит) |

Путь PE в `ImageMap` не меняется (у PE и было одним куском). Поэтому
подозрение из плана quality-hardening («расхождения `ssa_census` на
kernel32 — `0f7d154` или `a08d161` (IMG-8)») этим не закрывается и не
усугубляется: kernel32 — PE-файл, путь IMG-8 для него и так один кусок.
Зафиксировать это в плане quality-hardening как снятие подозрения с
`a08d161`.

Новое, что даёт R4 (опционально, тем же коммитом): источник прав.
`DumpMeta` (`minidump.rs:89`) + поле
`pub guessed_protection: GuessedProtection { regions: usize, executable: usize, synthetic: bool }`
— сколько регионов имеют `protection_source().is_guess()` и сколько из них
мы считаем исполняемыми. **Не** в `diagnostics()`: синтетические дампы
тестов не пишут memory-info stream (`NoInfoStream` у всех регионов), и
строка сломала бы `assert!(image.diagnostics().is_empty())` в
`minidump_test.rs:226,289`. UI покажет в баннере дампа («права 12 регионов
угаданы»), это его решение.

Новые отказы загрузчика (R4 «Changed answers»): дамп с обоими списками
памяти и дамп с диапазоном до 2^64 теперь не открываются — для нас это
просто `ImageError::NotAMinidump` с текстом rdex.

### 5.3 Тесты

- существующий `the_oracle_image_map_of_a_dump_with_adjacent_ranges_holds_every_byte`
  (`minidump_test.rs:236`) — остаётся зелёным без правок (два диапазона
  встык = две секции = два сегмента).
- (+) `sections_of_a_dump_are_exactly_its_captured_regions_with_their_permissions`:
  на `minidump_with_ranges` (`:333`, несколько диапазонов вразнобой)
  — `(start, end, executable)` секций == `(start, end, permissions & EXEC)`
  регионов; и для каждого региона `permissions() == memory.permissions(start)`
  (прежний источник) — это доказательство тождества старого и нового кода.
- (+) `a_dump_with_both_memory_lists_is_refused_by_the_loader` — только
  если помощник `minidump_with_ranges` умеет писать `MemoryListStream`;
  иначе не добавлять (это тест rdex).
- `never_panics::no_minidump_garbage_makes_the_loader_panic`.
- `module_backed_ranges_are_labelled_and_come_before_anonymous_ranges` (`:95`).

**Проверка тождества:** набор дампов в `rdex_parity` — `sections`, `bounds`,
`exports`, `imports` равны эталону после P2.

---

## 6. R5 — интегрировать нечего; замер на стороне VectRE (коммит P5, только тест/пример)

rdex заменил поиск региона `MinidumpMemory` на `partition_point` + подсказку
на поток, без смены сигнатур. Наш горячий путь: `PageSource::bytes_at`
(`vect-db/src/pages.rs:298`) → `Page` `Repr::Shared` → `Image::bytes_at`
→ `DumpImage::bytes_at` (`vect-image/src/minidump.rs:182`) →
`VmMemory::find_region` — это `MinidumpMemory` **напрямую**, без
`remu64::CowMemory` (`CowMemory` в VectRE не используется; grep
2026-09-24). Значит, остаток из STATUS row 46 (общий `AtomicU64` в
`CowMemory::find_region`) нас не касается — записать это в ответ rdex.

**Предлагаемый замер** (не гейт, `#[ignore]`):
`crates/vect-image/tests/dump_read_bench.rs`:

1. Синтетические дампы через помощник `minidump_with_ranges` (перенести в
   `tests/common/`), 10³, 10⁴, 10⁵ диапазонов по 4 КиБ с дырами.
2. 10⁷ случайных `Image::bytes_at(addr, 16)` по захваченным адресам
   (генератор — `SplitMix64` с фиксированным зерном, адреса заранее в
   векторе), 1 поток и 8 потоков на одном `Arc<Image>`.
3. Печать ns/чтение и отношение 10⁵/10³ (O(log n) → отношение ≪ 100; у
   rdex 2.8–7.6× при росте захваченных байтов). Аллокации — счётчик
   `GlobalAlloc` в тестовом бинаре: ожидание 0 на чтение.
4. Макро: `cargo run --release --example profile_open -p vect-cli -- <full .dump /ma>`
   — стадии `parse` (здесь `PageMap::build` читает каждую страницу) и
   `discovery`; числа — в `docs/handoff/2026-09-23-remu64-requests.md` в
   раздел «R5: замер VectRE».

Сравнение «до/после» на старом rdex не делаем: это потребовало бы второго
дерева remu64 (sibling-worktree запрещён), а их бенч уже меряет пару в одном
прогоне. Наш замер доказывает масштабируемость на **нашем** пути.

---

## 7. R7 — `FunctionMap` как вход (поэтапно, коммиты P7.0–P7.4)

### 7.1 Что rdex дал (`rdex/src/function_map.rs`)

```rust
FunctionMap::of(image: &PeImage, types: Option<&TypeInfo>) -> FunctionMap          // :1198
FunctionMap::of_with_type_recovery(image: &PeImage) -> FunctionMap                  // :1922
FunctionMap::of_mapped_memory(memory: &dyn MemoryTrait, base: u64, types: Option<&TypeInfo>) -> Result<FunctionMap> // :1951
FunctionMap::of_file(file: &[u8]) -> Result<FunctionMap>                            // :1970 (managed или native + type recovery)
FunctionMap::fingerprint(&self) -> FunctionMapFingerprint                           // :1882, SHA-256, 32 байта, Display hex
impl PartialEq + Eq + Hash for FunctionMap   // «те же факты»: base, width, functions, candidates, data, managed; НЕ diagnostics
fn functions(&self) -> &[Function]; fn candidates(&self) -> &[Candidate]; fn data(&self) -> &[DataSymbol];
fn lookup(&self, rva: u32) -> Option<Hit<'_>>   // Hit #[non_exhaustive] → нужен `_ =>`
Function { start: u32, extent: Option<Range<u32>>, fragments: Vec<Range<u32>>, name: Name,
           source: NameSource, aliases: Vec<(Name, NameSource)>, evidence: Vec<Evidence>, code: FunctionCode }
```

Форма — `Arc<FunctionMap>` без обёртки (`Send + Sync + Eq + Hash + Clone + 'static`).
Цена: отпечаток 2 % сборки (mshtml 8.6 из 417 мс; chrome.dll 65 мс из
3.26 с); `==` равных карт — 2.6 / 21 мс; на одном `Arc` — меньше мкс.
В фасаде с версии 2/3 (`FunctionMap`, `FunctionMapFingerprint`, `Hit`,
`Function`, `Candidate`, `DataSymbol`, `DataKind`, `Evidence`, `Name`,
`HeaderName`, `NameSource`, `FunctionCode`, `Token`).

### 7.2 Шесть расхождений с нашей сборкой (HANDOFF §0 R7) и решение по каждому

| # | расхождение | наше решение |
|---|---|---|
| 1 | Guard EH-continuation и longjmp-цели — не начала в карте; мы сеем их доверенными (`SeedKind::GuardEhContinuation/GuardLongJumpTarget`) | Прав rdex (точка возобновления внутри функции). Проверить на корпусе в P7.0: сколько «found beyond the PDB» дают эти два рода. Если > 0 — убрать их из доверенных уже в P7.3 |
| 2 | C++ EH `SeparatedSegment` — не начало в карте; у нас `Other` (проверяемое) | Следовать карте; `corpus_gate` покажет |
| 3 | COM-vtable и `FnSlice` не `Evidence` в карте | Оставить наш `pointer_table_seeds_of_pe` (через `pointer_tables_from_parsed` после R1) для этих форм |
| 4 | `.pdata` `BeginAddress` в `int3`-заполнителе: карта сдвигает `start`, `extent` оставляет; сплошной заполнитель — не функция | Семя — `start` карты; `FunctionBounds` — из `extent` (как сейчас `.pdata`). Проверить `frame_gate`/`structure_gate` на затронутых функциях |
| 5 | `HandlerNames` карты без delay-импортов (наш IMG-3) | Факт, которого у карты нет → follow-up rdex (§2.2 п.7); до него — оставить наш `scope_seeds_from_parsed` с именами IMG-3 и объединять |
| 6 | Уровни доверия: карта «доказывает» Catch/UnwindAction funclets (`Evidence::Seed(EntryKind::CxxFunclet{..})`), у нас все funclets проверяются кодом; `candidates()` — другая популяция | Своя таблица «род доказательства → доверенный/проверяемый»; CxxFunclet остаётся проверяемым (как `SeedKind::needs_code_check`), `candidates()`, `VtableSlot`, `RelocatedPointer` — проверяемые |

### 7.3 Этапы

**P7.0 — сравнение без изменения поведения.**
`crates/vect-db/tests/function_map_parity.rs` (`#[ignore]`): по каждому
`corpus/build/*.exe` — `FunctionMap::of_file(bytes)` против наших семян
(`entry_point`, `exports`, `seed_entries` по родам, `.pdata` без
фрагментов) и против PDB-истины `corpus_gate` (`common::corpus::*`).
Таблица: начала только у нас / только у карты / общие — по родам
доказательства; сколько из «только у карты» есть в PDB; время
`of_file` против `Image::open`. Результат — раздел в этом плане, он
решает строки 1, 2, 6 таблицы выше числами.

**P7.1 — карта как запрос salsa, только чтение.**
`crates/vect-db/src/facts_query.rs`:

```rust
#[salsa::tracked(returns(ref))]
pub fn function_map(db: &dyn Db, img: ImageInput) -> Option<Arc<FunctionMap>>
```

Нужен доступ к `PeImage` из `Image`: `vect_image::Image::pe(&self) -> Option<&PeImage>`
(новый метод, `None` у дампа). Почему tracked-запрос, а не поле входа на
этом этапе: `parsed` неизменяем (`HIGH`), патчи живут в `PageMap` и на
факты образа не влияют (карта — о файле, как и `Image`), а ленивость
избавляет UI от +0.4–3 с на открытие, пока у карты нет потребителя.
`Eq` карты позволяет salsa backdate-ить результат; `Arc::eq` сначала
сравнивает указатели.
Отмены у сборки карты нет (R8 в очереди rdex) — поэтому в P7.1 запрос
зовут только тесты и CLI; UI — нет.

**P7.2 — имена из карты (`NameSource`).**
`names_query.rs`: `rdex_names(db, img) -> BTreeMap<u64, String>` — только
имена, которых у нас нет своим источником:

| `rdex NameSource` / `Name` | место в свёртке VectRE |
|---|---|
| `ExportTable` (`Exported`, `ExportedOrdinal`) | уже покрыт `export_names` — **не** берём (наше `ord_N` против их `#N` — договор зеркала; правило «главное имя = старший ординал» у нас совпадает: `export_names` собирает по возрастанию ординала, последний выигрывает — подтвердить тестом) |
| `EntryPoint` (`HeaderDerived`: `start` / `DllEntryPoint`) | rdex-производное |
| `TlsDirectory` (`TlsCallback_N`) | rdex-производное |
| `ImportDirectory` (`ImportThunk`) | rdex-производное |
| `Rtti` (`VtableSlot`) | rdex-производное |
| `LoadConfig` | rdex-производное |
| `ClrMetadata` (`ManagedMethod`) | как экспорт (объявлено компилятором) — ставить в слот `export` |
| `Address` (`Synthetic`) | не берём — это наш `sub_{X}` |

Свёртка `folded_function_name` (`names_query.rs:50`) получает пятый
аргумент: **overlay → export → pdb → rdex → `sub_`**. Текущий порядок
overlay/export/pdb не трогаем (переход на порядок O5 архитектурного разбора
`User > Pdb > Export > Signature > Rdex > Discovered` — отдельное решение,
меняющее выход CLI/MCP; FLIRT/sigdb — слот `Signature` между pdb и rdex
по `docs/rdex-flirt-and-types-boundary.md`). UI свою сборку не
расширяет (ARCH-15): новое имя подключается только в `fold_names`, UI
перейдёт на него в M5.
Гейт: `mirror_test` (CLI и MCP видят одно), `decomp_query_test`, числа
`corpus_gate` не меняются (имена на discovery не влияют).

**P7.3 — семена из карты (PE).**
`functions` (`vect-db/src/queries.rs:73-129`) берёт `seeds`/`checked`/`bounds`
не из `Image::seed_entries()`, а из `function_map`:

- доверенные: `Function.start` с доказательством `Pdata` (не `Fragment`),
  `Seed(EntryPoint|DllMain|Export|TlsCallback|GuardCfFunction|SeHandler|ScopeFilter|ScopeHandler|ExceptionHandler)`,
  `DirectCall`, `ImportThunk`, `DelayLoadStub`;
- проверяемые (`checked`): `Seed(CxxFunclet{..})`, `VtableSlot`,
  `RelocatedPointer`, `candidates()`, плюс наш `pointer_table_seeds_of_pe`
  (расхождение 3) и наш `scope_seeds` с IMG-3-именами (расхождение 5);
- `bounds`/`parent`: `extent` + `fragments` (в т.ч. `RUNTIME_FUNCTION_INDIRECT`,
  которые наш `bounds_of_pe` не следует).

`Image::seed_entries()` остаётся для дампов и как запасной путь, пока
карта `None` (управляемый образ без нативного кода и т.п.).
Discovery (`vect_analysis::discover_functions_cancellable(code, dis, seeds, checked, bounds)`,
`discovery.rs:129`) не меняется: это наш рекурсивный обход с CFG — граница
«rdex — что за байты, VectRE — что следует для программы».
Гейты: `corpus_gate` (доля `corpus a/b` не падает, «found beyond the PDB»
не растёт), `structure_gate`, `frame_gate`, `high_gate`, `incremental_gate`
(карта не зависит от страниц — патч не должен инвалидировать `function_map`),
`user_seeds_test`.

**P7.4 — вход salsa и отпечаток в проекте.**
Когда (a) у сборки есть отмена (R8) и (b) в `open_pe` больше не нужна
своя сборка семян, карту строим **при открытии** рядом с `Image` и кладём
в `ImageInput` полем `#[returns(ref)] pub function_map: Option<Arc<FunctionMap>>`
с `Durability::HIGH` (как `parsed`). Тогда же:
- `FunctionMapFingerprint` входит в штамп `Project::set_function_index`
  (сейчас sha256 файла, размер/mtime, семена — см. quality-hardening, поток B):
  обновление rdex, меняющее факты, само инвалидирует сохранённый индекс
  функций;
- открытие PE делает одно чтение директорий: для этого нужен
  `FunctionMap` из `ParsedImage` (§2.2 п.6 — запрос в rdex);
- дампы: `of_mapped_memory(memory, base, None)` на каждый модуль с
  захваченной заголовочной страницей — первые семена для дампа вообще
  (`seed_entries` дампа сейчас пуст, `pe.rs:209`). Только с отменой R8:
  модулей сотни.

### 7.4 Связь с архитектурным разбором (`docs/architecture/2026-09-23-architecture-review.md`)

- **ARCH-16** («граница с rdex декларирована, не исполнена») закрывается
  P7.3: источник фактов о функциях — `FunctionMap`/`Evidence`, свои
  остаются только проход pointer tables для COM/FnSlice и delay-имена
  обработчиков (обе — до follow-up rdex).
- **O5 / `NameSource`** (§4.5): P7.2 вводит слот `Rdex(FunctionMap)`;
  перенос в `vect-core::NameSource` и `resolved_names(img)` с провенансом —
  этап M5, не здесь.
- **ARCH-14** (`.pdata` в запросах `vect-db`): `bounds` из `extent` карты —
  формат-нейтральны; `ImageFormat::seeds()/bounds()` (§4.4) на этапе M8
  реализуется поверх карты.
- **M8 `SeedProvider`/`NameProvider`**: карта — первый провайдер обоих.
- **ARCH-15** (UI свёртка имён): не расширять UI отдельно — только
  `fold_names`.

**Риски R7.** Время открытия (+0.4 с mshtml, +3.3 с chrome.dll до P7.4,
пока сборка двойная) — поэтому ленивый запрос в P7.1–P7.3. Нет отмены
(R8) — UI не зовёт до P7.4. Смена доверия funclets (расхождение 6) —
вызывает «invented function» в `corpus_gate`, если ошибиться с таблицей
доверия. `Hit` `#[non_exhaustive]` — `match` с `_ =>`.

### 7.5 Итоги P7.0 (2026-09-24, rdex `0f426e9`, `FACTS_VERSION` 6)

`crates/vect-db/tests/function_map_parity.rs`, два `#[ignore]`-теста.

**Корпус (84 exe, правда — PDB всех модулей).** Начал в обоих 4883; только
у карты 47 (из них в PDB 3 — все три `DirectCall` на lua-x64-O2, из пяти
промахов `corpus_gate` там); только у VectRE 4977 (в PDB 3791 — x86, где
у карты нет `.pdata`-обхода `DirectCall`). По родам карты: `Pdata` 2821/2821
в PDB и у нас; `DirectCall` 3794 (в PDB 2778, у нас 3789); `ImportThunk`
1058 (в PDB 0 — PDB thunk-ов не держит, у нас 1014); `ExceptionHandler` 59
(в PDB 17 — остальное импортные обработчики). `candidates()` 415, в PDB 331,
все найдены нами. Время: `FunctionMap::of_file` 27,6 мс на весь корпус
против 235,5 мс `vect_db::open + functions`. Guard CF / TLS / C++ EH в
корпусе нет — строки 1, 2, 6 он не решает.

**System32 (kernelbase, combase, user32, shell32; PDB нет).** Обоих 56 304;
только у карты 48; только у VectRE 882. Наши `seed_entries` против начал
карты: `GuardCf` 27 174/27 174; `Other` (C++ funclets) 1137/1137;
`ScopeFilter`/`ScopeHandler`/`PointerTable` — все в карте;
**`GuardEhContinuation` 587 — у нас все стали функциями, в карте ни
одного** (587 из 882 «только у VectRE»). Карта: `Seed(CxxFunclet)` 1148 —
все найдены и нами (через проверку кода); `DelayLoadStub` 2238,
`RelocatedPointer` 21 641, `VtableSlot` 2. Время карты 22–207 мс против
100–1015 мс нашего открытия с обнаружением.

**Решения по §7.2.** Строка 1 — прав rdex: 587 точек возобновления EH
сеются у нас доверенными и становятся функциями; в P7.3 `GuardEhContinuation`
(и `GuardLongJumpTarget`, в выборке их нет) убрать из доверенных. Строка 2 —
`SeparatedSegment` отдельно не виден; решать по `corpus_gate`/C++-выборке в
P7.3. Строка 6 — CxxFunclet оставить проверяемым: доверие не нужно, все
1148 и так находятся. P7.3 в этой ветке не делается (только замер).

**Замер P7.3 (не переключение).** Тест
`discovery_seeded_from_the_function_map_against_todays_functions`: тот же
обход VectRE, но семена и границы — из карты по таблице доверия §7.3
(`GuardEhContinuation`/`GuardLongJumpTarget` не сеются; наши
`PointerTable` — проверяемые, наши scope-семена с IMG-3 — доверенные).
Корпус: PDB-попаданий 7663/7832 против сегодняшних 7660 (+3 — те же
`DirectCall` на lua-x64-O2), «сверх PDB» 2244 против 2200: +1 на каждый
x64 exe — thunk импорта `jmp [IAT]` (`Seed(ExceptionHandler)` у карты;
`corpus_gate` такой адрес объясняет), на lua-x64-O2 +3 thunk-а. Потерь на
корпусе нет. System32: kernelbase −121/+20, combase −105/+17, user32
−90/+11, shell32 −258/+1 — потери (574) почти ровно 587 семян
`GuardEhContinuation`, которые карта началами не считает. Вывод: таблица
доверия безопасна на корпусе; переключение — отдельным решением, с
`corpus_gate`/`structure_gate`/`frame_gate`/`high_gate`/`incremental_gate`.

**Поправки семян по §7.2 (2026-09-24, rdex `9567af0`, `FACTS_VERSION` 8).**
Без переключения на карту (P7.3 не сделан): `SeedKind::starts_a_function`
— `GuardEhContinuation`, `GuardLongJumpTarget` и новый
`CxxSeparatedSegment` (раньше `Other`) остаются в `seed_entries`, но
`queries::functions` началами их не сеет (строки 1, 2); `.pdata`-начало в
`int3`-заполнителе сеется после заполнителя, запись из одного заполнителя
не сеется (строка 4; правило rdex `pdata_start` повторено в
`queries::pdata_start` — в фасаде его нет). Замер (`functions()` до →
после; все потерянные адреса — ровно семена EH-continuation/longjmp, ни
одной функции, достижимой только из кода возобновления, не потеряно —
значит, как семена обхода они CFG не нужны): kernelbase 6213 → 6092
(−121), ntdll 4799 → 4628 (−171), shell32 32 040 → 31 782 (−258), mshtml
74 258 → 74 144 (−114), user32 x64 3003 → 2913 (−90), combase 15 930 →
15 825 (−105), user32 x86 3210 → 3210. Против PDB (публичные символы
Microsoft) и Ghidra 12.1 (`cargo xtask compare-ghidra --json`):
kernelbase recall 5972/6008 до и после, сверх PDB 241 → 120, «только у
нас» против Ghidra 180 → 59, общих с Ghidra 6033 → 6033; user32 x64 recall
2895/2915 до и после, сверх PDB 108 → 18, «только у нас» 98 → 8, общих
2905 → 2905. `corpus_gate` — все строки те же (в корпусе нет ни Guard EH,
ни `int3` в начале `.pdata`, ни отделённых сегментов). На System32
`SeparatedSegment` и `int3`-начал нет (карта: 0 сдвинутых) — строки 2 и 4
проверены только юнит-тестами (`queries::tests`, случаи задачи PAD rdex).

---

## 8. Порядок коммитов

| # | коммит | зависит от | гейты |
|---|---|---|---|
| P0 | `test(image): rdex parity digest over corpus and System32` (+ числа `corpus_gate` в сообщении) | — | `cargo test -p vect-image` |
| P1a | `refactor(image): import rdex through rdex::facts; drop the direct remu64 dep` (+ `rdex_facade_only`) | v3 опубликован (есть) | `cargo test -p vect-image`, `rdex_parity`, clippy |
| P2a | `feat(image): dump modules get their imports through rdex (R2)` | P1a | `cargo test -p vect-image`, `never_panics`, `rdex_parity` (PE без изменений) |
| P4 | `refactor(image): dump sections from captured_regions; drop IMG-8 chunking (R4)` | P1a | `cargo test -p vect-image`, `rdex_parity` (дампы), `oracle_test` в `vect-db` |
| P5 | `test(image): dump read scaling bench (R5 measurement)` | — | `#[ignore]`, числа в handoff |
| P7.0 | `test(db): FunctionMap vs VectRE seeds on the corpus (R7 stage 0)` | P1a | `#[ignore]`, итоги — в этот план |
| — | запрос в rdex: §2.2 (п.1–4, 6, 7) + ответ по R5/row 46 | P7.0 | — |
| P3 | `refactor(image): share parsed directories with rdex readers (R1); pin FACTS_VERSION 4` | `refs/facts/published` ⊇ R1 | `rdex_parity`, `corpus_gate` (те же числа), `never_panics`, fuzz `image_open` 60 с (`cargo xtask fuzz`) |
| P1b | `refactor(ui): import rdex through rdex::facts` | мерж потока UI | `cargo test -p vect-ui` |
| P2b | `feat(ui,mcp): importer column for dump imports` | P2a, мерж потока UI | `cargo test -p vect-ui`, `mirror_test`, `tools_test` |
| P7.1 | `feat(db): function_map query (R7 stage 1)` | P3 | `cargo test -p vect-db` |
| P7.2 | `feat(db): rdex-derived names in fold_names (R7 stage 2)` | P7.1 | `mirror_test`, `decomp_query_test`, `corpus_gate` без изменений |
| P7.3 | `feat(db): seeds and bounds from FunctionMap (R7 stage 3)` | P7.0-итоги, P7.2 | `corpus_gate`, `structure_gate`, `frame_gate`, `high_gate`, `incremental_gate`, `oracle_mode64/32` не нужен (лифтер не тронут) |
| P2c | `feat(image): name unnamed IAT slots of dump modules via rdex rebuild` | фасад с `rebuild_imports_from_memory_typed` | как P2a |
| P7.4 | `feat(db,project): FunctionMap as salsa input; fingerprint in function-index stamp; dump module maps` | R8 в rdex, `FunctionMap` из `ParsedImage` | все гейты декомпиляции + `open_path_test`, `snapshot_test` |

Каждый коммит: `cargo fmt -p <crate> --check` (никогда `--all`),
`cargo clippy --workspace -- -D warnings`, в сообщении — `git -C ../remu64 rev-parse --short HEAD`.

## 9. Что не входит

R3 (загрузка PE без чтения файла), R6, R8, R9, R10 — в очереди rdex;
item 46 (`CowMemory`) — не наш путь (§6).

## R8 (отмена) — готовность к интеграции (2026-09-24)

Статус у rdex: реализация в ветке `wr8` (fix round 1, на ревью), **в `main`
remu64 ещё не слита**; VectRE берёт `../remu64` с `main` (живой path-dep,
без пина) — до слияния подключать нечего. API (HANDOFF §7 на `wr8`):
`rdex::cancel::{CancelProbe = Arc<dyn Fn() -> bool + Send + Sync>,
probe_from_flag(Arc<AtomicBool>), Cancelled, is_cancelled, ReadOptions}`,
в фасаде с версии 9; у каждого долгого читателя дверь `_with(.., options)`,
например `FunctionMap::of_with(&PeImage, Option<&TypeInfo>,
&FunctionMapOptions) -> Result<FunctionMap, Cancelled>`. Контракт: без пробы
результат тот же; отмена — отказ, не частичный результат; липкая; освобождение
памяти отменённого вызова — на потоке `rdex-cancel-reaper`, не нашем.

Когда `wr8` будет в `main` (и `refs/facts/published` на версии ≥ 9):
1. `FACTS_VERSION == 9` (vect-image), сборка и `rdex_parity` зелёные.
2. `function_map` (P7.1) → `FunctionMap::of_with` с пробой от флага эпохи
   вкладки (`probe_from_flag(epoch_cancel.clone())`), `Cancelled` → salsa
   `Cancelled::Local`, как `with_discovery_cancel`; тест: закрытие вкладки
   во время построения карты → < 100 мс, мемо не записано.
3. P7.4: карта как salsa-вход и отпечаток в штампе индекса функций.
4. Длинные двери дампа (сканы, перестройка импортов) — через `_with`
   с той же пробой; трек больших дампов BD-4/BD-6.

### R8 — сделано (2026-09-25, `stage-quality-hardening`, rdex `d06115e`, v9)

**Где VectRE зовёт долгие двери rdex и чем они теперь останавливаются.**
Всё — через фасад (`rdex_facade_only` зелёный, `rdex_gap.rs` не тронут).

| место | дверь rdex | проба |
|---|---|---|
| `vect_image::Image::open_path_with` / `open_bytes_with` → `seeds_of_pe` | `scope_seeds_from_parsed_with`, `cxx_seeds_from_parsed_with` | `vect_image::Cancel` (новый тип, `Option<CancelProbe>`) |
| то же → `pointer_table_seeds_of_pe` | `pointer_tables_from_parsed_with` (самая долгая дверь открытия) | то же |
| открытие дампа (`minidump::open_path`) | `MinidumpLoader::hidden_modules_with` + проба между шагами | то же |
| `Image::dump_directories` (модули дампа) | наш цикл: проба перед каждым модулем | то же |
| `Image::pointer_relocations(&Cancel)` у дампа | `PeImage::from_mapped_memory_with` + проба перед модулем | то же |
| `Image::module_type_map(base, &Cancel)` (листинг UI: `layout_near`) | `of_with_type_recovery_with`, `from_mapped_memory_with` | то же |
| `Image::function_map(&Cancel)` (новый; `vect_db::function_map`) | `FunctionMap::of_parsed_with` | то же |

Не отменяемы (двери нет, коротко): `entry_points_with_diagnostics`,
`PeImage::load`, `PeDirectories::read`, `thread_stacks_all` (50–200 мс на
дамп), `rebuild_imports_from_memory*` (по модулю); после каждого — проба.

**Проба в запросах** (`vect-db/src/cancel.rs`, метод `Db::rdex_cancel`):
флаг задания потока (`with_discovery_cancel` — эпоха вкладки UI, закрытие
пула), локальная отмена salsa (`cancellation_token`) и **ожидающая запись**:
salsa держит флаг ревизии у себя, владеющей пробе он не виден, поэтому
событие `DidSetCancellationFlag` (пишущий поток, после флага и до ожидания
клонов) двигает общий счётчик `Writes`, а проба сравнивает его со своим
снимком (порядок «счётчик → `unwind_if_revision_cancelled`» закрывает
гонку). Отказ rdex → `unwind_if_revision_cancelled` (`PendingWrite`), иначе
`salsa::Cancelled::Local`: memo нет, `catch_cancelled` даёт `None`. Запросы:
`function_map`, `module_layout`, `pointer_relocations`. Открытие вне базы:
`vect_db::open_path_with(path, pdb, &job_cancel())`, отказ —
`OpenError::is_cancelled`; UI (`open_job_db` / `open_job_image` в
`worker.rs`: `LoadFunctions`, кэш-путь, `LoadCatalog`, `ProbeSample`)
превращает его в `vect_db::unwind_cancelled()` — тот же путь, что отмена
запроса («image closed while loading»). MCP: патч (`ImageSlot::patch`)
больше не ждёт конца сборки карты в чужом снимке — проба видит запись.

**Замеры** (release, этот хост под нагрузкой; `rdex_cancel_test`
`--ignored`, флаг через треть полной сборки, mshtml.dll System32):

| что | до R8 (закрытие ждёт конца) | после: от флага до возврата |
|---|---|---|
| открытие (`open_path_with`) | 687 / 1995 мс (два прогона) | 3.7 / 29.7 мс |
| `function_map` | 478 / 1389 мс | 17.6 мс |
| `module_layout` (карта с RTTI) | 578 / 1418 мс | 11.1 / 19.4 мс |
| вкладка через пул (`LoadFunctions` → `CloseImage`) | полное открытие | 3.6 мс (2026-09-26, открытие 644 мс, закрыта на 215 мс) |
| выход (`Worker::shutdown`) посреди открытия | до `POOL_EXIT_WAIT` 750 мс, поток отсоединялся | 5.1 мс, пул присоединён (открытие 830 мс, выход на 277 мс) |

Повтор 2026-09-26 (`rdex_cancel_test --ignored`, release, mshtml.dll):
открытие 577 мс → отмена за 4.6 мс; `function_map` 407 → 2.1 мс;
`module_layout` 484 → 3.9 мс.

**Тесты.** `vect-image/tests/cancel_test.rs` (контракт 1 — молчащая проба
даёт тот же образ; стоп на любом вопросе — отказ или полный образ, не часть;
карта с RTTI и `function_map` — отказ, не «карта без типов»; дамп),
`vect-db/tests/rdex_cancel_test.rs` (memo отказа нет; открытие под
поднятым флагом; ожидающая запись поднимает пробу живого снимка; замер —
`#[ignore]`), `vect-ui` `worker.rs`
(`a_closed_epoch_stops_rdex_builds_and_the_open_without_a_memo`, замер через
пул — `#[ignore]`).

**BD-11 (вытеснение salsa).** Вытеснение требует `&mut Database`, то есть
отмены всех снимков; до R8 снимок в сборке карты держал запись секунды
(до 10 с на msedge.dll), теперь — миллисекунды: счётчик `Writes` видит и
запись-вытеснение. Остаётся (BD-11): точка вытеснения — тот же путь, что
патч (`&mut` под замком слота), и повтор отменённых чтений (`catch_cancelled`
+ новый снимок) у UI, как у MCP `with_db`.

### P7.4 — статус (2026-09-25)

Сделано — **отпечаток в штампе индекса функций**, но не карты, а фактов,
из которых индекс считается сегодня: `vect_db::discovery_facts(db, img)` —
SHA-256 над `FACTS_VERSION`, разрядностью, базой, входом,
`seed_entries`, `.pdata`-границами, экспортами и импортами (доли мс).
`FunctionIndex::facts` (`#[serde(default)]`: запись до P7.4 — пусто, не
совпадёт); UI получает отпечаток в `Msg::Opened`, сохраняет с индексом, а
кэш-путь `LoadFunctions` сверяет его со свежим образом и при расхождении
делает полное обнаружение. Дыра, которую это закрывает: обновление rdex,
поменявшее семена при том же файле (как v8 — `GuardEhContinuation`),
раньше отдавало старый индекс.

Не сделано, и почему:
1. **Карта как поле `ImageInput`, строящаяся при открытии.** Потребителя в
   обнаружении нет (P7.3 не переключён), а сборка при открытии — +0,5 с на
   mshtml.dll и +8,6 с на msedge.dll к каждому открытию ради одних имён
   CLI/MCP. Ленивый отменяемый запрос `function_map` даёт то же (memo,
   backdate по `Eq`) без этой цены. Шаги, когда P7.3 будет готов:
   (a) `open_pe` строит карту `Image::function_map(&cancel)` вместо
   `seeds_of_pe`/`pointer_table_seeds_of_pe` (кроме расхождений 3 и 5
   §7.2); (b) `ImageInput` получает `#[returns(ref)] function_map:
   Option<Arc<FunctionMap>>` c `Durability::HIGH`, запрос `function_map`
   становится чтением поля; (c) `discovery_facts` берёт
   `FunctionMap::fingerprint` вместо `seed_entries`, `DISCOVERY_FACTS_FORMAT`
   → `/2`.
2. **Карты модулей дампа** (`of_mapped_memory_with` на модуль с
   заголовками): отмена теперь есть, но семян дампа обнаружение не ждёт
   (`seed_entries` дампа пуст) — это P7.3 для дампов и трек BD; дверь та же
   проба `Cancel`, цикл по модулям — как `dump_directories`.
3. Штамп не ловит смену **своего** кода обнаружения VectRE (модель
   noreturn и т.п.) — это не факты rdex; нужен номер версии обнаружения в
   `DISCOVERY_FACTS_FORMAT` при каждой смене поведения `functions`
   (отдельное решение, до этого шага так было и раньше).
4. MCP `tasks/cancel` не доходит до пробы: `with_db` проверяет токен
   запроса только между попытками; мост `CancellationToken` → флаг
   `with_discovery_cancel` в `spawn_blocking` — следующий шаг MCP.

### R8 — итог (2026-09-26): закрыт

Доведено после остановки на «cached branch restructure»:
- кэш-путь `LoadFunctions`: устаревший индекс (отпечаток фактов не тот)
  больше не открывает образ второй раз — уже открытый слот уходит в
  `load_functions(.., Some(slot), ..)`, разбор один на задание;
- `Msg::Opened::dump_meta` — `Option<Box<DumpMeta>>` (строка `facts`
  перевела вариант за порог `clippy::large_enum_variant`);
- замеры UI (`vect-ui` `--ignored`, release): закрытие вкладки 3.6 мс,
  выход 5.1 мс посреди разбора mshtml.dll (тест
  `exiting_mid_open_of_a_big_image_joins_the_pool_within_the_bound`);
- тест UI без `Msg::Opened` не сохраняет индекс (нет штампа фактов —
  `a_function_index_without_rdex_facts_is_not_persisted`).

Статус пунктов раздела:
1. Пин фасада — `FACTS_VERSION == 11` (блоки 10–11 с локального `main`
   remu64, публикации ещё нет — сверить при `refs/facts/published`).
2. `_with`-двери через фасад, отказ = отмена salsa без memo — **сделано**
   (таблица выше).
3. P7.4 — **частично**: отпечаток фактов в штампе индекса — сделано; карта
   как salsa-вход — **отложено** (причины — «P7.4 — статус», п. 1: нет
   потребителя до P7.3, +0,5…8,6 с к каждому открытию).
4. Длинные двери дампа — открытие, директории модулей, релокации, карты
   модулей — сделано; `rebuild_imports_from_memory*` и
   `thread_stacks_all` двери `_with` у rdex не имеют (коротки; проба после
   каждого). Просьбы к rdex не нужны, пока BD-4/BD-6 не покажут их на
   дампах ≥ 1 ГБ.
5. `rdex_gap` → `rdex::facts::any` (R18 закрыт блоком 10) — сделано отдельным
   коммитом вслед за R8.
