# Handoff rdex → vect-image — план реализации

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `vect-image` открывает minidump через rdex без копии (`VmMemory` над mmap), читает экспорты и `.pdata` через rdex, называет отказы rdex в `Image::diagnostics()`, и `pdata_test` снова зелёный.

**Architecture:** новый модуль `directories.rs` — единственное место отображения `rdex → vect-image` (экспорты, `.pdata` файла, `.pdata` модуля дампа) и текстов отказа. `Image` считает эти три вещи при открытии и хранит их; `Arc<Image>` в salsa — неизменяемые данные. `DumpImage` держит `VmMemory` вместо владеющих `Vec<u8>`; `Image::open_path` — новый основной вход, `open(bytes)` для `MDMP` отказывает по имени. Собственные парсеры директорий файла удаляются; reader экспортов **модулей дампа** остаётся временно (rdex не отдаёт публично).

**Tech Stack:** Rust 1.98, rdex/remu64 — живой path-dep `../remu64` (`main`), salsa 0.28.2.

**Spec:** `docs/superpowers/specs/2026-09-18-handoff-rdex-design.md`

## Global Constraints

- Ветка `stage-handoff-rdex` (уже создана от `master` `a1b2dfa`, spec в ней). Sibling-worktree не создавать.
- `../remu64` **не редактировать**; перед воротами `git -C ../remu64 pull --ff-only`. Если remu64 ломает тест VectRE — это находка (чья сторона права), не повод пинить.
- Перед каждым коммитом: `cargo fmt --all --check && cargo clippy --workspace --all-targets -- -D warnings` зелёные; `cargo test -p vect-image` зелёный (задачи 2–4), `cargo test -p vect-db` (задача 5).
- `crates/vect-image/src/lib.rs` сохраняет `#![forbid(unsafe_code)]`.
- Паника в `vect-image` — баг уровня CVE (спек §6.5): каждое сложение адресов из файла — `checked_*`; индексация — `get`, не `[]`.
- Тексты диагностик — ровно по spec §4/§5: `"export directory: {e:#}"`, `"exception directory: {e:#}"`, `"exception directory of {name} at {base:#x}: {e:#}"`.
- Порядок `exports()` — по возрастанию `ordinal`, стабильно.
- Сигнатуры наружу `exports() -> Vec<ExportedSymbol>`, `function_bounds() -> Vec<FunctionBounds>`, `imports() -> Vec<Import>` не меняются.
- Коммиты завершать `Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>`.

## Карта файлов

| Файл | Ответственность после стадии |
|---|---|
| `crates/vect-image/src/directories.rs` (новый) | типы `ExportedSymbol`, `FunctionBounds`; `exports_of_pe`, `bounds_of_pe`, `bounds_of_dump_module`; тексты отказов |
| `crates/vect-image/src/pe.rs` | `Image`: `open_path`/`open`, хранимые `exports`/`bounds`/`diagnostics`, `pe_views`/`data_directory` только для дампа |
| `crates/vect-image/src/minidump.rs` | `DumpImage { memory: VmMemory, … }`, `open_path`, `bytes_at` через `find_region`, mapped-заголовки для reader'а экспортов дампа |
| `crates/vect-image/src/exports.rs` | **только** reader экспортов модулей дампа (временный) |
| `crates/vect-image/src/pdata.rs` | удаляется |
| `crates/vect-image/src/lib.rs` | `mod directories;` вместо `mod pdata;`; реэкспорт типов из `directories` |
| `crates/vect-image/tests/pe_fixture/mod.rs` | `Export.forward`, `export_directory_size_offset()` |
| `crates/vect-image/tests/{exports,pdata,minidump}_test.rs` | новые контракты |
| `crates/vect-db/src/lib.rs` | `open_path`, `open_path_with_pdb`, общий `build_database` |
| `crates/vect-db/tests/open_path_test.rs` (новый) | `open_path` ≡ `open(bytes)` на корпусе |
| `crates/vect-cli/src/main.rs`, `crates/vect-mcp/src/workspace.rs`, `crates/vect-ui/src/worker.rs` | переход на путь |

---

### Task 1: Ворота remu64 и точка отсчёта

**Files:**
- Read-only: `../remu64` (pull), `Cargo.lock` (может обновиться от pull — коммитится, если изменился)

**Interfaces:** нет.

- [ ] **Step 1: Синхронизировать remu64**

Run:
```bash
git -C /d/GitHub/Rust_Projects/remu64 pull --ff-only 2>&1 | tail -1
git -C /d/GitHub/Rust_Projects/remu64 status -sb | head -1
git -C /d/GitHub/Rust_Projects/remu64 log -1 --format='%h %s'
```
Expected: `## main...origin/main` (допустимо `[ahead N]` — локальные коммиты владельца; **не** `[behind]`). Записать хэш — он пойдёт в журнал задачи 6.

- [ ] **Step 2: remu64 собственные ворота по handoff §5**

Run:
```bash
cd /d/GitHub/Rust_Projects/remu64 && cargo test -p remu64 --lib 2>&1 | grep -E "^test result" | tail -1
cd /d/GitHub/Rust_Projects/remu64 && RDEX_REQUIRE_MINIDUMP_ORACLE=1 cargo test -p rdex --test minidump_host_oracle 2>&1 | grep -E "^test result|FAILED" | tail -3
```
Expected: обе строки `test result: ok`. Красный здесь — стоп, доложить (это не наша сторона).

- [ ] **Step 3: VectRE компилируется против текущего main**

Run:
```bash
cd /d/GitHub/Rust_Projects/VectRE && cargo check --workspace --all-targets 2>&1 | tail -2
git status --short
```
Expected: `Finished`. Если `Cargo.lock` изменился — это pull подтянул новые версии транзитивных зависимостей remu64:
```bash
git add Cargo.lock && git commit -q -m "chore: Cargo.lock after ../remu64 pull

Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>"
```
Иначе коммита нет.

- [ ] **Step 4: Точка отсчёта — какие тесты vect-image красные до правок**

Run: `cargo test -p vect-image 2>&1 | grep -E "^test .* FAILED|^test result" | grep -v "ok\."`
Expected: ровно один `FAILED`: `a_table_that_runs_past_the_end_of_the_image_stops_rather_than_reading_garbage` (pdata_test). Это то, что стадия чинит в задаче 3.

---

### Task 2: Экспорты PE-файла через rdex + `Image::diagnostics()`

**Files:**
- Create: `crates/vect-image/src/directories.rs`
- Modify: `crates/vect-image/src/lib.rs`, `crates/vect-image/src/pe.rs`, `crates/vect-image/src/exports.rs`
- Modify: `crates/vect-image/tests/pe_fixture/mod.rs:39-45` (`Export`), `:191-194` (размер директории), `:245-283` (`put_export_directory`), `+ export_directory_size_offset()`
- Test: `crates/vect-image/tests/exports_test.rs`

**Interfaces:**
- Produces: `vect_image::ExportedSymbol { name: String, addr: u64, ordinal: u16 }` (тот же тип, новый модуль); `Image::diagnostics(&self) -> &[String]`; `pub(crate) struct Read<T> { items: Vec<T>, refused: Option<String> }` с `Read::refused(String)`; `pub(crate) fn exports_of_pe(pe: &PeImage) -> Read<ExportedSymbol>`; поля `Image { exports, bounds, diagnostics }` (`bounds: Vec<FunctionBounds>` заполняется старым `pdata.rs`, переименованным в `pdata_bounds`; задача 3 заменит); `Image::dump_exports(&self) -> Vec<ExportedSymbol>` в `exports.rs`. В этой задаче `directories.rs` содержит **только** `ExportedSymbol`, `Read<T>`, `exports_of_pe` — `FunctionBounds` и `bounds_*` добавляет задача 3 (иначе clippy `dead_code`).

- [ ] **Step 1: Фикстура — форвардер и смещение размера export-директории**

`crates/vect-image/tests/pe_fixture/mod.rs`. Заменить `Export`:

```rust
/// Один экспорт. Пустое `name` — только ординал: слот в AddressOfFunctions
/// без записи в Name Pointer Table. `forward = Some("OTHER.dll.Name")` —
/// форвардер: слот указывает на эту строку внутри директории, `rva`
/// тогда не используется.
#[derive(Clone)]
pub struct Export {
    pub name: &'static str,
    pub rva: u32,
    pub forward: Option<&'static str>,
}

impl Export {
    pub fn code(name: &'static str, rva: u32) -> Self {
        Export { name, rva, forward: None }
    }

    pub fn forward(name: &'static str, target: &'static str) -> Self {
        Export { name, rva: 0, forward: Some(target) }
    }
}
```

В `put_export_directory` заменить цикл записи адресов и цикл имён на:

```rust
        // Адреса кода — сразу; форвардеры получат адрес своей строки ниже,
        // когда та будет записана вслед за именами.
        for (i, export) in self.exports.iter().enumerate() {
            let off = at + (addr_rva - EDATA_RVA) as usize + i * 4;
            write32(f, off, export.rva);
        }

        let mut string_at = strings_rva;
        let mut name_i = 0usize;
        for (i, export) in self.exports.iter().enumerate() {
            if export.name.is_empty() {
                continue;
            }
            let name_off = at + (names_rva - EDATA_RVA) as usize + name_i * 4;
            write32(f, name_off, string_at);

            let ord_off = at + (ordinals_rva - EDATA_RVA) as usize + name_i * 2;
            write16(f, ord_off, i as u16);

            let bytes = export.name.as_bytes();
            let dst = at + (string_at - EDATA_RVA) as usize;
            f[dst..dst + bytes.len()].copy_from_slice(bytes);
            string_at += bytes.len() as u32 + 1;
            name_i += 1;
        }

        // Строки форвардеров лежат внутри директории (`[EDATA_RVA, EDATA_RVA +
        // FILE_ALIGNMENT)`): именно по этому признаку загрузчик отличает
        // форвардер от кода.
        for (i, export) in self.exports.iter().enumerate() {
            let Some(target) = export.forward else {
                continue;
            };
            let off = at + (addr_rva - EDATA_RVA) as usize + i * 4;
            write32(f, off, string_at);
            let bytes = target.as_bytes();
            let dst = at + (string_at - EDATA_RVA) as usize;
            f[dst..dst + bytes.len()].copy_from_slice(bytes);
            string_at += bytes.len() as u32 + 1;
        }
```

После `exception_directory_size_offset()` добавить:

```rust
/// Файловое смещение поля `Size` у директории экспорта в 64-битной фикстуре.
/// Та же раскладка, что у `exception_directory_size_offset`.
pub fn export_directory_size_offset() -> usize {
    let nt = 0x80usize;
    let oh = nt + 4 + 20;
    let dirs = oh + 0x70;
    dirs + DIR_EXPORT * 8 + 4
}
```

- [ ] **Step 2: Failing tests**

`crates/vect-image/tests/exports_test.rs` целиком:

```rust
mod pe_fixture;

use pe_fixture::Export;
use vect_image::Image;

#[test]
fn reads_named_exports_with_their_addresses() {
    let file = pe_fixture::x64()
        .with_exports(vec![Export::code("parse_header", 0x1000), Export::code("free_header", 0x1040)])
        .build();
    let image = Image::open(&file).expect("valid fixture");
    let base = image.base();

    let exports = image.exports();
    assert_eq!(exports.len(), 2);
    assert_eq!(exports[0].name, "parse_header");
    assert_eq!(exports[0].addr, base + 0x1000);
    assert_eq!(exports[0].ordinal, 1);
    assert_eq!(exports[1].name, "free_header");
    assert_eq!(exports[1].addr, base + 0x1040);
    assert_eq!(exports[1].ordinal, 2);
    assert!(image.diagnostics().is_empty(), "{:?}", image.diagnostics());
}

#[test]
fn an_image_without_an_export_directory_yields_nothing() {
    let file = pe_fixture::x64().build();
    let image = Image::open(&file).expect("valid fixture");
    assert!(image.exports().is_empty());
    assert!(image.diagnostics().is_empty());
}

#[test]
fn an_ordinal_only_slot_is_named_ord_n_and_exports_are_sorted_by_ordinal() {
    // Слот 0 без имени → `ord_1`; именованный слот 1 → ординал 2. Порядок —
    // по ординалу, не «именованные сначала».
    let file = pe_fixture::x64()
        .with_exports(vec![Export::code("", 0x1000), Export::code("named", 0x1040)])
        .build();
    let image = Image::open(&file).expect("valid fixture");
    let names: Vec<(String, u16)> = image.exports().iter().map(|e| (e.name.clone(), e.ordinal)).collect();
    assert_eq!(names, vec![("ord_1".to_string(), 1), ("named".to_string(), 2)]);
}

#[test]
fn a_forwarder_is_skipped_and_the_rest_are_kept() {
    let file = pe_fixture::x64()
        .with_exports(vec![
            Export::code("real", 0x1000),
            Export::forward("Forwarded", "OTHER.dll.Target"),
            Export::code("also_real", 0x1040),
        ])
        .build();
    let image = Image::open(&file).expect("valid fixture");
    let base = image.base();
    let got: Vec<(String, u64, u16)> =
        image.exports().iter().map(|e| (e.name.clone(), e.addr, e.ordinal)).collect();
    assert_eq!(
        got,
        vec![("real".to_string(), base + 0x1000, 1), ("also_real".to_string(), base + 0x1040, 3)],
        "forwarder (ordinal 2) is not code and must not become a seed"
    );
    assert!(image.diagnostics().is_empty(), "{:?}", image.diagnostics());
}

#[test]
fn a_zero_address_slot_is_a_hole_not_an_export() {
    let file = pe_fixture::x64()
        .with_exports(vec![Export::code("real", 0x1000), Export::code("hole", 0)])
        .build();
    let image = Image::open(&file).expect("valid fixture");
    let names: Vec<String> = image.exports().iter().map(|e| e.name.clone()).collect();
    assert_eq!(names, vec!["real".to_string()]);
}

#[test]
fn an_export_directory_too_small_to_be_one_is_named_in_diagnostics_not_fatal() {
    let mut file = pe_fixture::x64().with_exports(vec![Export::code("real", 0x1000)]).build();
    let at = pe_fixture::export_directory_size_offset();
    file[at..at + 4].copy_from_slice(&16u32.to_le_bytes());
    let image = Image::open(&file).expect("a directory the code does not need must not close the image");
    assert!(image.exports().is_empty());
    let diag = image.diagnostics();
    assert_eq!(diag.len(), 1, "{diag:?}");
    assert!(diag[0].starts_with("export directory: "), "{diag:?}");
    assert!(diag[0].contains("smaller than IMAGE_EXPORT_DIRECTORY"), "{diag:?}");
}
```

- [ ] **Step 3: Убедиться, что красно**

Run: `cargo test -p vect-image --test exports_test 2>&1 | grep -E "^error(\[E[0-9]+\])?" | sort | uniq -c`
Expected: `E0599` (`no method named diagnostics`), `E0599` (`no function or associated item named code/forward` — если фикстура ещё не пересобрана, сначала убедиться, что шаг 1 применён), и/или `E0063` (`missing field forward`) в других тестах, использующих литерал `Export { … }` — `grep -rn "Export {" crates/vect-image/tests` покажет их; переписать на `Export::code(name, rva)`.

- [ ] **Step 4: `directories.rs`**

Создать `crates/vect-image/src/directories.rs`:

```rust
//! Директории PE, которые читает rdex: экспорты и `.pdata`.
//!
//! Здесь только отображение `rdex → vect-image` и текст отказа для
//! [`Image::diagnostics`](crate::Image::diagnostics). Сам разбор — в rdex: у
//! него за каждой директорией стоит host-оракул, у копии парсера здесь его
//! не было бы (handoff §2).

use rdex::pe_exports::{PeExportTarget, read_pe_exports};
use rdex::pe_image::PeImage;

/// Экспортированный символ: имя (или `ord_N`, если в Name Pointer Table
/// записи нет), адрес и ординал (`Base` + индекс в AddressOfFunctions).
#[derive(Debug, Clone)]
pub struct ExportedSymbol {
    pub name: String,
    pub addr: u64,
    pub ordinal: u16,
}

/// Что rdex прочитал — и одна строка, если отказал. Отказ не закрывает
/// образ: директория, которая коду не нужна, не должна этого делать; но и
/// молчать о ней нельзя.
pub(crate) struct Read<T> {
    pub items: Vec<T>,
    pub refused: Option<String>,
}

impl<T> Read<T> {
    fn refused(text: String) -> Self {
        Read { items: Vec::new(), refused: Some(text) }
    }
}

/// Экспорты PE-файла. Форвардеры — не код, пропускаются (отдельный список
/// — roadmap «позже»). Слот с RVA 0 — дыра в AddressOfFunctions, не функция;
/// фильтруем сами, на `object` не полагаемся. Порядок — по ординалу.
pub(crate) fn exports_of_pe(pe: &PeImage) -> Read<ExportedSymbol> {
    let base = pe.base();
    let raw = match read_pe_exports(pe) {
        Ok(raw) => raw,
        Err(e) => return Read::refused(format!("export directory: {e:#}")),
    };
    let mut items: Vec<ExportedSymbol> = raw
        .into_iter()
        .filter_map(|e| {
            let PeExportTarget::Address { rva } = e.target else {
                return None;
            };
            if rva == 0 {
                return None;
            }
            // checked: база — из файла и ничем не ограничена.
            let addr = base.checked_add(u64::from(rva))?;
            let name = e.name.unwrap_or_else(|| format!("ord_{}", e.ordinal));
            Some(ExportedSymbol { name, addr, ordinal: e.ordinal })
        })
        .collect();
    items.sort_by_key(|s| s.ordinal);
    Read { items, refused: None }
}
```

- [ ] **Step 5: `lib.rs` и `pdata.rs`**

`lib.rs`:
```rust
mod directories;
mod exports;
mod imports;
mod minidump;
mod pdata;
mod pe;

pub use directories::ExportedSymbol;
pub use imports::Import;
pub use pdata::FunctionBounds;
pub use pe::{Image, ImageError, Module, Section};
```
(`pub use exports::ExportedSymbol;` удалить.)

`pdata.rs`: `pub fn function_bounds(&self) -> Vec<FunctionBounds>` переименовать в
`pub(crate) fn pdata_bounds(&self) -> Vec<FunctionBounds>` (тело без изменений) — публичный
`function_bounds()` теперь отдаёт хранимое поле (шаг 6). Задача 3 удалит файл.

- [ ] **Step 6: `pe.rs` — хранимые экспорты и diagnostics**

В `pub struct Image` добавить поля:

```rust
pub struct Image {
    inner: Inner,
    sections: Vec<Section>,
    modules: Vec<Module>,
    /// Прочитано при открытии: экспорты (PE — rdex; дамп — reader по
    /// mapped-заголовкам, см. `exports.rs`), границы `.pdata`, и что rdex
    /// отказался читать. `Arc<Image>` в salsa — неизменяемые данные.
    exports: Vec<ExportedSymbol>,
    bounds: Vec<FunctionBounds>,
    diagnostics: Vec<String>,
}
```

`use crate::directories::{self, ExportedSymbol}; use crate::pdata::FunctionBounds;` (после задачи 3 — `crate::directories::FunctionBounds`).

`open_minidump`:
```rust
    fn open_minidump(file: &[u8]) -> Result<Self, ImageError> {
        let (dump, sections, modules) = minidump::open(file)?;
        let mut image = Self {
            inner: Inner::Dump(dump),
            sections,
            modules,
            exports: Vec::new(),
            bounds: Vec::new(),
            diagnostics: Vec::new(),
        };
        image.exports = image.dump_exports();
        image.bounds = image.pdata_bounds(); // задача 4 заменит на rdex по памяти
        Ok(image)
    }
```

`open_pe`, после `let modules = …`:
```rust
        let exports = directories::exports_of_pe(&pe);
        let diagnostics: Vec<String> = exports.refused.into_iter().collect();
        let mut image = Self {
            inner: Inner::Pe(pe),
            sections,
            modules,
            exports: exports.items,
            bounds: Vec::new(),
            diagnostics,
        };
        image.bounds = image.pdata_bounds(); // задача 3 заменит на directories::bounds_of_pe
        Ok(image)
```
На этом шаге `.pdata` PE всё ещё читается старым кодом — задача 3 меняет ровно это.

Публичные методы:
```rust
    /// Экспорты образа по возрастанию ординала. PE — через `rdex::read_pe_exports`
    /// (форвардеры пропущены, слот с RVA 0 — дыра); модули дампа — по их
    /// отображённым заголовкам. Отказ rdex — в [`diagnostics`](Self::diagnostics).
    pub fn exports(&self) -> Vec<ExportedSymbol> {
        self.exports.clone()
    }

    /// Границы функций из директории исключений (x64 `.pdata`); у x86 пусто.
    pub fn function_bounds(&self) -> Vec<FunctionBounds> {
        self.bounds.clone()
    }

    /// Что rdex отказался читать при открытии — по строке на директорию, текст
    /// rdex как есть. Пусто — всё прочитано. Не ошибка открытия: директория,
    /// которая коду не нужна, не закрывает образ; но и молчать о ней нельзя.
    pub fn diagnostics(&self) -> &[String] {
        &self.diagnostics
    }
```

`pe_views()`: арм `Inner::Pe(_) => Vec::new()` (reader экспортов файла больше не наш); `data_directory`: `Inner::Pe(_) => None`.

- [ ] **Step 7: `exports.rs` — только дамп**

Заменить публичный `exports()` на:

```rust
impl Image {
    /// Экспорты модулей дампа по их отображённым заголовкам.
    ///
    /// Временно: rdex читает экспорты модуля из памяти только внутри
    /// `PeSymbolizer` (приватно). Запрошено у remu64:
    /// `read_pe_exports_from_memory(&dyn MemoryTrait, base)` — после этого этот
    /// reader удаляется вместе с `mapped_headers`/`mapped_data_directory`.
    /// Для PE-файла `pe_views()` пуст — там экспорты читает rdex (`directories`).
    pub(crate) fn dump_exports(&self) -> Vec<ExportedSymbol> {
        let mut out = Vec::new();
        for view in self.pe_views() {
            out.extend(self.exports_of(&view));
        }
        out.sort_by_key(|s| s.ordinal);
        out
    }
```
`use crate::directories::ExportedSymbol;` вместо локального определения (удалить `pub struct ExportedSymbol` из `exports.rs`). Остальное (`exports_of`, `export_slot`, `entry`, `read_c_string`, `ordinal_number`, `read32`) — без изменений.

- [ ] **Step 8: Зелёный**

Run:
```bash
cargo fmt --all && cargo clippy -p vect-image --all-targets -- -D warnings && cargo test -p vect-image --test exports_test --test search_name_test 2>&1 | grep -E "^test result|FAILED"
cargo test -p vect-db --test search_name_test 2>&1 | grep -E "^test result|FAILED"
```
Expected: exports_test `6 passed`; vect-db `search_name_test` (`ord_1`) `ok`. `cargo test -p vect-image` целиком: по-прежнему ровно один FAILED — `pdata_test::a_table_that_runs_past…` (задача 3).

- [ ] **Step 9: Commit**

```bash
git add crates/vect-image
git commit -q -F - <<'EOF'
feat(image): PE exports via rdex::read_pe_exports; Image::diagnostics()

The file-side export walker is gone: rdex reads the directory (it has a host
oracle behind it), vect-image only maps PeExport to ExportedSymbol —
forwarders skipped, RVA 0 is a hole, ordinal-only slots are ord_N, sorted by
ordinal. A directory rdex refuses is named in diagnostics() and leaves
exports() empty instead of closing the image. The mapped-module reader stays
for minidumps until rdex exposes read_pe_exports_from_memory.

Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>
EOF
```

---

### Task 3: `.pdata` через rdex — файл; `pdata_test` зелёный

**Files:**
- Modify: `crates/vect-image/src/directories.rs` (добавить `FunctionBounds`, `bounds_of_pe`, `bounds_of_dump_module`, `bounds_from_table` из задачи 2, если там отложены), `crates/vect-image/src/pe.rs`, `crates/vect-image/src/lib.rs`
- Delete: `crates/vect-image/src/pdata.rs`
- Test: `crates/vect-image/tests/pdata_test.rs`

**Interfaces:**
- Consumes: `Read<T>`, `Image { bounds, diagnostics }` из задачи 2.
- Produces: `vect_image::FunctionBounds` из `directories`; `directories::bounds_of_pe(&PeImage) -> Read<FunctionBounds>`; `directories::bounds_of_dump_module(&dyn MemoryTrait, &str, u64) -> Read<FunctionBounds>` (используется в задаче 4).

- [ ] **Step 1: Failing tests**

`crates/vect-image/tests/pdata_test.rs` целиком (первые два теста — как сегодня, проверить по файлу и оставить; остальные заменить/добавить):

```rust
mod pe_fixture;

use pe_fixture::RuntimeFunction;
use vect_image::Image;

#[test]
fn reads_function_bounds_from_the_exception_directory() {
    let file = pe_fixture::x64()
        .with_pdata(vec![
            RuntimeFunction { begin_rva: 0x1000, end_rva: 0x1020 },
            RuntimeFunction { begin_rva: 0x1020, end_rva: 0x1080 },
        ])
        .build();
    let image = Image::open(&file).expect("valid fixture");
    let base = image.base();
    let bounds: Vec<(u64, u64)> = image.function_bounds().iter().map(|b| (b.start, b.end)).collect();
    assert_eq!(bounds, vec![(base + 0x1000, base + 0x1020), (base + 0x1020, base + 0x1080)]);
    assert!(image.diagnostics().is_empty(), "{:?}", image.diagnostics());
}

#[test]
fn an_image_without_an_exception_directory_yields_nothing() {
    // Ни один x86-образ не несёт `.pdata` — это не пустой случай, а норма для
    // 32-битного мира: функции там ищет спуск.
    let file = pe_fixture::x86().build();
    let image = Image::open(&file).expect("valid fixture");
    assert!(image.function_bounds().is_empty());

    let file = pe_fixture::x86()
        .with_pdata(vec![RuntimeFunction { begin_rva: 0x1000, end_rva: 0x1020 }])
        .build();
    let image = Image::open(&file).expect("valid fixture");
    assert!(image.function_bounds().is_empty(), "PE32 has no .pdata even if a directory says so");
    assert!(image.diagnostics().is_empty());
}

#[test]
fn an_entry_whose_end_is_not_past_its_begin_is_dropped() {
    let file = pe_fixture::x64()
        .with_pdata(vec![
            RuntimeFunction { begin_rva: 0x1000, end_rva: 0x1000 },
            RuntimeFunction { begin_rva: 0x1020, end_rva: 0x1080 },
        ])
        .build();
    let image = Image::open(&file).expect("valid fixture");
    let bounds: Vec<(u64, u64)> = image.function_bounds().iter().map(|b| (b.start, b.end)).collect();
    assert_eq!(bounds, vec![(image.base() + 0x1020, image.base() + 0x1080)]);
}

#[test]
fn a_directory_that_runs_past_size_of_image_refuses_the_image_by_name() {
    // rdex отвергает такую директорию на `PeImage::load`: директории, не
    // помещающейся в образ, который она описывает, верить нельзя. Раньше
    // vect-image открывал образ и «читал сколько есть»; теперь отказ назван.
    let mut file = pe_fixture::x64()
        .with_pdata(vec![RuntimeFunction { begin_rva: 0x1000, end_rva: 0x1020 }])
        .build();
    let at = pe_fixture::exception_directory_size_offset();
    file[at..at + 4].copy_from_slice(&u32::MAX.to_le_bytes());
    let err = match Image::open(&file) {
        Ok(_) => panic!("a forged directory size must refuse the image"),
        Err(e) => e.to_string(),
    };
    assert!(err.contains("data directory 3"), "{err}");
    assert!(err.contains("past SizeOfImage"), "{err}");
}

#[test]
fn a_table_that_is_not_sorted_is_refused_into_diagnostics_not_read_wrong() {
    let file = pe_fixture::x64()
        .with_pdata(vec![
            RuntimeFunction { begin_rva: 0x1020, end_rva: 0x1080 },
            RuntimeFunction { begin_rva: 0x1000, end_rva: 0x1020 },
        ])
        .build();
    let image = Image::open(&file).expect("the image itself is fine");
    assert!(image.function_bounds().is_empty(), "a table RtlLookupFunctionEntry cannot search is no table");
    let diag = image.diagnostics();
    assert_eq!(diag.len(), 1, "{diag:?}");
    assert!(diag[0].starts_with("exception directory: "), "{diag:?}");
    assert!(diag[0].contains("not sorted by BeginAddress"), "{diag:?}");
}

#[test]
fn a_size_that_is_not_whole_entries_is_refused_into_diagnostics() {
    let mut file = pe_fixture::x64()
        .with_pdata(vec![RuntimeFunction { begin_rva: 0x1000, end_rva: 0x1020 }])
        .build();
    let at = pe_fixture::exception_directory_size_offset();
    file[at..at + 4].copy_from_slice(&16u32.to_le_bytes()); // 12 + 4: не кратно 12, внутри образа
    let image = Image::open(&file).expect("the image itself is fine");
    assert!(image.function_bounds().is_empty());
    let diag = image.diagnostics();
    assert_eq!(diag.len(), 1, "{diag:?}");
    assert!(diag[0].contains("not a multiple of the 12-byte"), "{diag:?}");
}

#[test]
fn verify_exception_directory_size_offset() {
    // Sanity check: the offset calculation in the helper should point to the Size field
    // of the exception directory. Read it from an unmodified fixture with one pdata entry
    // and confirm it reads 12 (one RUNTIME_FUNCTION).
    let file = pe_fixture::x64()
        .with_pdata(vec![RuntimeFunction { begin_rva: 0x1000, end_rva: 0x1020 }])
        .build();

    let offset = pe_fixture::exception_directory_size_offset();
    let size_bytes = &file[offset..offset + 4];
    let size = u32::from_le_bytes([size_bytes[0], size_bytes[1], size_bytes[2], size_bytes[3]]);

    assert_eq!(size, 12, "exception directory size offset is wrong: expected 12, got {}", size);
}
```

(`verify_exception_directory_size_offset` — как в сегодняшнем файле, без изменений: он проверяет
фикстуру, не парсер. Старые тесты «forged size → читает сколько есть» и «only the well-formed
entry survives» заменены на `a_directory_that_runs_past_size_of_image_refuses_the_image_by_name`
и `an_entry_whose_end_is_not_past_its_begin_is_dropped`.)

- [ ] **Step 2: Убедиться, что красно**

Run: `cargo test -p vect-image --test pdata_test 2>&1 | grep -E "^test .*(ok|FAILED)"`
Expected: `a_directory_that_runs_past_size_of_image_refuses_the_image_by_name … ok` (rdex уже отказывает), `a_table_that_is_not_sorted… FAILED` и `a_size_that_is_not_whole_entries… FAILED` (старый reader читает «сколько есть» и diagnostics пусты).

- [ ] **Step 3: `directories.rs` — `.pdata`**

В `crates/vect-image/src/directories.rs` добавить импорты и код:

```rust
use rdex::pe_exception::{PeRuntimeFunction, read_pe_exception_directory};

/// Границы функции, как их объявил компилятор (`RUNTIME_FUNCTION`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FunctionBounds {
    pub start: u64,
    pub end: u64,
}

/// `.pdata` PE-файла. rdex гарантирует кратность 12 и сортировку по `begin`,
/// но не `end > begin` — этот фильтр наш.
pub(crate) fn bounds_of_pe(pe: &PeImage) -> Read<FunctionBounds> {
    match read_pe_exception_directory(pe) {
        Ok(table) => Read { items: bounds_from_table(pe.base(), &table), refused: None },
        Err(e) => Read::refused(format!("exception directory: {e:#}")),
    }
}

fn bounds_from_table(base: u64, table: &[PeRuntimeFunction]) -> Vec<FunctionBounds> {
    table
        .iter()
        .filter_map(|f| {
            if f.end <= f.begin {
                return None;
            }
            // Запись, указывающая за край адресного пространства, — не
            // функция; следующая запись может быть в порядке.
            Some(FunctionBounds {
                start: base.checked_add(u64::from(f.begin))?,
                end: base.checked_add(u64::from(f.end))?,
            })
        })
        .collect()
}
```

`pe.rs`, `open_pe`: заменить `image.bounds = image.pdata_bounds();` на чтение до сборки `Image`:
```rust
        let exports = directories::exports_of_pe(&pe);
        let bounds = directories::bounds_of_pe(&pe);
        let diagnostics: Vec<String> = exports.refused.into_iter().chain(bounds.refused).collect();
        Ok(Self {
            inner: Inner::Pe(pe),
            sections,
            modules,
            exports: exports.items,
            bounds: bounds.items,
            diagnostics,
        })
```
`open_minidump`: строку `image.bounds = image.pdata_bounds();` удалить, оставив
`bounds: Vec::new()` с комментарием `// задача 4: .pdata модулей — rdex по памяти дампа`.
Между этим коммитом и задачей 4 дампы без `.pdata`-затравок — один коммит внутри ветки,
`minidump_test` границ не проверяет.

Удалить `crates/vect-image/src/pdata.rs`; в `lib.rs`: убрать `mod pdata;`, реэкспорт —
`pub use directories::{ExportedSymbol, FunctionBounds};`. В `pe.rs`:
`use crate::directories::{self, ExportedSymbol, FunctionBounds};`.

- [ ] **Step 4: Зелёный**

Run:
```bash
cargo fmt --all && cargo clippy -p vect-image --all-targets -- -D warnings && cargo test -p vect-image 2>&1 | grep -E "^test result|FAILED"
```
Expected: **0 FAILED** во всём `vect-image` (в том числе `pipeline_test`, `link_test`, `never_panics` — они идут через `function_bounds()`). `minidump_test` пока зелёный на старом `DumpImage`.

- [ ] **Step 5: Commit**

```bash
git add -A crates/vect-image
git commit -q -F - <<'EOF'
feat(image): .pdata via rdex::read_pe_exception_directory; pdata.rs removed

rdex is stricter than the reader it replaces: a directory past SizeOfImage
refuses the image at load (named), a table that is not whole entries or not
sorted by BeginAddress is refused into diagnostics() and yields no bounds.
The end <= begin filter stays ours. pdata_test, red on master since the
live remu64 moved, now states the new contract.

Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>
EOF
```

---

### Task 4: Minidump без копии — `VmMemory`, `Image::open_path`, `.pdata` модулей из памяти

**Files:**
- Modify: `crates/vect-image/src/minidump.rs` (переписать), `crates/vect-image/src/pe.rs` (`open_path`, `open_bytes`, `open_minidump_path`, `dump_bounds`)
- Test: `crates/vect-image/tests/minidump_test.rs`, `crates/vect-image/tests/never_panics.rs` (проверить, что есть случай `MDMP`+мусор; если нет — добавить)

**Interfaces:**
- Consumes: `Read<T>`, `bounds_from_table` (задача 3).
- Produces: `Image::open_path(&Path) -> Result<Image, ImageError>`; `DumpImage::memory(&self) -> &dyn MemoryTrait`; `directories::bounds_of_dump_module(&dyn MemoryTrait, &str, u64) -> Read<FunctionBounds>`; `Image::open(bytes)` с `MDMP` → `Err(ImageError::NotAMinidump(..))`, текст содержит `Image::open_path`.

- [ ] **Step 1: Failing tests**

В `crates/vect-image/tests/minidump_test.rs`:

Добавить сверху (после `use vect_image::Image;`):
```rust
mod pe_fixture;

use std::path::PathBuf;

/// Фикстура дампа на диске: rdex отображает файл (mmap), а не читает байты —
/// поэтому путь. Файл удаляется при drop.
struct DumpFile(PathBuf);

impl DumpFile {
    fn write(bytes: &[u8]) -> Self {
        let n = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = std::env::temp_dir().join(format!("vect-image-test-{}-{n}.dmp", std::process::id()));
        std::fs::write(&path, bytes).expect("write dump fixture");
        DumpFile(path)
    }
}

impl Drop for DumpFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn library_temp_files() -> usize {
    std::fs::read_dir(std::env::temp_dir())
        .map(|d| {
            d.filter_map(Result::ok)
                .filter(|e| {
                    let name = e.file_name().to_string_lossy().into_owned();
                    name.starts_with("vect-image-") && !name.starts_with("vect-image-test-") && name.ends_with(".dmp")
                })
                .count()
        })
        .unwrap_or(0)
}
```

Заменить `a_minidump_fixture_yields_mapped_bytes`:
```rust
#[test]
fn a_minidump_fixture_yields_mapped_bytes_without_copying_the_file() {
    let dump =
        minidump_with_mapped_bytes(PAYLOAD_ADDR, PAYLOAD, MODULE_BASE, MODULE_SIZE, MODULE_NAME);
    let file = DumpFile::write(&dump);
    let before = library_temp_files();
    let image = Image::open_path(&file.0).expect("rdex must accept this dump");
    assert_eq!(library_temp_files(), before, "the library must not spill the dump into temp_dir()");

    assert_eq!(image.bytes_at(PAYLOAD_ADDR, PAYLOAD.len()), Some(PAYLOAD));
    assert_eq!(image.bytes_at(PAYLOAD_ADDR + PAYLOAD.len() as u64, 1), None);
    assert_eq!(image.bytes_at(PAYLOAD_ADDR + 1, PAYLOAD.len()), None, "a read past the region end is None, not a shorter slice");
    assert_eq!(image.bytes_at(0, 1), None);

    let modules = image.modules();
    assert!(
        modules.iter().any(|m| m.base == MODULE_BASE && m.size == u64::from(MODULE_SIZE)),
        "dump modules: {modules:?}"
    );
    assert!(modules.iter().any(|m| m.name.ends_with("app.exe")), "dump modules: {modules:?}");
    assert!(
        image.sections().iter().any(|s| s.contains(PAYLOAD_ADDR)),
        "sections: {:?}",
        image.sections()
    );
    assert_eq!(image.bits(), 64);
    assert!(image.diagnostics().is_empty(), "no module header is captured, so nothing to diagnose: {:?}", image.diagnostics());
}

#[test]
fn minidump_bytes_are_refused_by_name_open_by_path_instead() {
    let dump =
        minidump_with_mapped_bytes(PAYLOAD_ADDR, PAYLOAD, MODULE_BASE, MODULE_SIZE, MODULE_NAME);
    let err = match Image::open(&dump) {
        Ok(_) => panic!("a dump is mapped by rdex, not copied: bytes have no path to map"),
        Err(e) => e.to_string(),
    };
    assert!(err.contains("minidump"), "{err}");
    assert!(err.contains("Image::open_path"), "{err}");
}

#[test]
fn overlapping_captured_ranges_are_refused_by_the_loader() {
    // Два дескриптора памяти, описывающие один байт двумя способами. Раньше
    // отказывал vect-image; теперь — rdex, и текст его.
    let dump = minidump_with_two_ranges(PAYLOAD_ADDR, PAYLOAD, PAYLOAD_ADDR + 4, PAYLOAD);
    let file = DumpFile::write(&dump);
    let err = match Image::open_path(&file.0) {
        Ok(_) => panic!("overlapping ranges cannot be one address space"),
        Err(e) => e.to_string(),
    };
    assert!(err.contains("overlaps"), "{err}");
}

#[test]
fn a_module_with_captured_headers_gets_its_pdata_from_memory() {
    // Отображённый (не файловый) образ: rdex сам раскладывает фикстуру по
    // RVA — берём `PeImage::image()` и кладём его в дамп одним диапазоном по
    // базе модуля. Тогда заголовки, директории и `.pdata` лежат там, где их
    // ждёт загрузчик.
    let pe_file = pe_fixture::x64()
        .with_pdata(vec![
            pe_fixture::RuntimeFunction { begin_rva: 0x1000, end_rva: 0x1020 },
            pe_fixture::RuntimeFunction { begin_rva: 0x1020, end_rva: 0x1080 },
        ])
        .build();
    let mapped = rdex::pe_image::PeImage::load(&pe_file).expect("fixture is a PE").image().to_vec();
    let base = pe_fixture::PREFERRED_BASE_64;
    let dump = minidump_with_mapped_bytes(base, &mapped, base, pe_fixture::SIZE_OF_IMAGE, r"C:\mapped.exe");
    let file = DumpFile::write(&dump);
    let image = Image::open_path(&file.0).expect("rdex must accept this dump");
    let bounds: Vec<(u64, u64)> = image.function_bounds().iter().map(|b| (b.start, b.end)).collect();
    assert_eq!(bounds, vec![(base + 0x1000, base + 0x1020), (base + 0x1020, base + 0x1080)]);
    assert!(image.diagnostics().is_empty(), "{:?}", image.diagnostics());
    assert_eq!(image.entry_point(), Some(base + 0x1000));
}
```

Сборщик дампа обобщить на несколько диапазонов. Заменить тело `minidump_with_mapped_bytes`:

```rust
/// Compact minidump: SystemInfo + MemoryList + ModuleList. Not rdex's CONTEXT builder.
fn minidump_with_mapped_bytes(
    addr: u64,
    payload: &[u8],
    module_base: u64,
    module_size: u32,
    module_name: &str,
) -> Vec<u8> {
    minidump_with_ranges(&[(addr, payload)], module_base, module_size, module_name)
}

fn minidump_with_two_ranges(addr_a: u64, bytes_a: &[u8], addr_b: u64, bytes_b: &[u8]) -> Vec<u8> {
    minidump_with_ranges(&[(addr_a, bytes_a), (addr_b, bytes_b)], MODULE_BASE, MODULE_SIZE, MODULE_NAME)
}

/// Один `MINIDUMP_MEMORY_DESCRIPTOR` на диапазон: StartOfMemoryRange (u64),
/// DataSize (u32), Rva (u32) — 16 байт; данные всех диапазонов лежат подряд
/// сразу за каталогом потоков.
fn minidump_with_ranges(
    ranges: &[(u64, &[u8])],
    module_base: u64,
    module_size: u32,
    module_name: &str,
) -> Vec<u8> {
    let mut name = Vec::new();
    let units: Vec<u16> = module_name.encode_utf16().collect();
    name.extend_from_slice(&((units.len() * 2) as u32).to_le_bytes());
    for u in units {
        name.extend_from_slice(&u.to_le_bytes());
    }

    let stream_count = 3u32;
    let dir_rva = 32u32;
    let body_rva = dir_rva + stream_count * 12;

    let payload_rva = body_rva;
    let payload_len: usize = ranges.iter().map(|(_, b)| b.len()).sum();
    let sys_rva = payload_rva + payload_len as u32;
    let sys_size = 56u32;
    let mem_rva = sys_rva + sys_size;
    let mem_size = 4 + 16 * ranges.len() as u32;
    let mod_rva = mem_rva + mem_size;
    let mod_size = 4 + 108;
    let name_rva = mod_rva + mod_size;

    let mut f = vec![0u8; name_rva as usize + name.len()];
    put32(&mut f, 0, MDMP);
    put32(&mut f, 4, MDMP_VERSION);
    put32(&mut f, 8, stream_count);
    put32(&mut f, 12, dir_rva);

    put32(&mut f, dir_rva as usize, SYSTEM_INFO_STREAM);
    put32(&mut f, dir_rva as usize + 4, sys_size);
    put32(&mut f, dir_rva as usize + 8, sys_rva);

    put32(&mut f, dir_rva as usize + 12, MEMORY_LIST_STREAM);
    put32(&mut f, dir_rva as usize + 16, mem_size);
    put32(&mut f, dir_rva as usize + 20, mem_rva);

    put32(&mut f, dir_rva as usize + 24, MODULE_LIST_STREAM);
    put32(&mut f, dir_rva as usize + 28, mod_size);
    put32(&mut f, dir_rva as usize + 32, mod_rva);

    put32(&mut f, mem_rva as usize, ranges.len() as u32);
    let mut at = payload_rva as usize;
    for (i, (addr, bytes)) in ranges.iter().enumerate() {
        f[at..at + bytes.len()].copy_from_slice(bytes);
        let d = mem_rva as usize + 4 + i * 16;
        put64(&mut f, d, *addr);
        put32(&mut f, d + 8, bytes.len() as u32);
        put32(&mut f, d + 12, at as u32);
        at += bytes.len();
    }

    put16(&mut f, sys_rva as usize, ARCH_AMD64);
    put16(&mut f, sys_rva as usize + 2, 6);
    f[sys_rva as usize + 6] = 8;
    f[sys_rva as usize + 7] = 1;
    put32(&mut f, sys_rva as usize + 8, 10);
    put32(&mut f, sys_rva as usize + 16, 22631);
    put32(&mut f, sys_rva as usize + 20, 2);

    put32(&mut f, mod_rva as usize, 1);
    let m = mod_rva as usize + 4;
    put64(&mut f, m, module_base);
    put32(&mut f, m + 8, module_size);
    put32(&mut f, m + 20, name_rva);

    f[name_rva as usize..name_rva as usize + name.len()].copy_from_slice(&name);
    f
}
```
(`put16`/`put32`/`put64` — уже в файле.)

- [ ] **Step 2: Убедиться, что красно**

Run: `cargo test -p vect-image --test minidump_test 2>&1 | grep -E "^error(\[E[0-9]+\])?" | sort | uniq -c`
Expected: `E0599 no function or associated item named open_path`.

- [ ] **Step 3: `directories.rs` — `.pdata` модуля из памяти; `minidump.rs` — переписать**

В `crates/vect-image/src/directories.rs` добавить (импорт `read_pe_exception_directory_from_memory`
в существующий `use rdex::pe_exception::{…}`; `use remu64::memory::MemoryTrait;`):

```rust
/// `.pdata` модуля, отображённого в памяти дампа. Вызывать только для модуля,
/// у которого захвачена заголовочная страница: для остальных отказ rdex —
/// шум, не диагностика.
pub(crate) fn bounds_of_dump_module(
    memory: &dyn MemoryTrait,
    name: &str,
    base: u64,
) -> Read<FunctionBounds> {
    match read_pe_exception_directory_from_memory(memory, base) {
        Ok(table) => Read { items: bounds_from_table(base, &table), refused: None },
        Err(e) => Read::refused(format!("exception directory of {name} at {base:#x}: {e:#}")),
    }
}
```

`crates/vect-image/src/minidump.rs` целиком (кроме блока `mapped_*`, см. ниже):

```rust
//! Minidump как read-only [`Image`](crate::Image) через публичный загрузчик rdex.
//!
//! `MinidumpLoader::load(path)` отображает файл (mmap) и отдаёт `VmMemory` —
//! `Arc<dyn MemoryTrait + Send + Sync + 'static>`, — которая держит отображение
//! живым дольше загрузчика. Байты не копируются: каждый диапазон — срез в
//! файл. Страницы, которых в дампе нет, в диапазонах отсутствуют:
//! [`bytes_at`](crate::Image::bytes_at) возвращает `None`, не выдумывает
//! нули и не виснет. Пересечение диапазонов отвергает сам загрузчик.

use std::path::Path;

use rdex::minidump_loader::MinidumpLoader;
use rdex::process_trait::{ProcessArchitecture, ProcessTrait, VmMemory};
use remu64::Permission;
use remu64::memory::MemoryTrait;

use crate::pe::{ImageError, Module, Section};

/// Память дампа как её отдал rdex, плюс то, что образу нужно знать о ней.
pub(crate) struct DumpImage {
    memory: VmMemory,
    bits: u32,
    base: u64,
    end: u64,
    entry_point: Option<u64>,
    /// Сумма длин захваченных диапазонов — потолок для reader'а экспортов
    /// модулей (`PeView::cap`).
    captured_len: usize,
}

impl DumpImage {
    pub(crate) fn bits(&self) -> u32 {
        self.bits
    }

    pub(crate) fn base(&self) -> u64 {
        self.base
    }

    pub(crate) fn end(&self) -> u64 {
        self.end
    }

    pub(crate) fn entry_point(&self) -> Option<u64> {
        self.entry_point
    }

    pub(crate) fn captured_len(&self) -> usize {
        self.captured_len
    }

    /// Память для читателей rdex по адресу (`.pdata` модуля).
    pub(crate) fn memory(&self) -> &dyn MemoryTrait {
        &*self.memory
    }

    /// `len` байт по `addr`, если `[addr, addr + len)` лежит внутри **одного**
    /// захваченного диапазона. Регион `MinidumpMemory` — это один диапазон
    /// дампа, так что дырка между страницами — `None`.
    pub(crate) fn bytes_at(&self, addr: u64, len: usize) -> Option<&[u8]> {
        let end = addr.checked_add(len as u64)?;
        let region = self.memory.find_region(addr)?;
        let region_end = region.address.checked_add(region.data.len() as u64)?;
        if end > region_end {
            return None;
        }
        let off = usize::try_from(addr - region.address).ok()?;
        region.data.get(off..off.checked_add(len)?)
    }
}

/// Открыть дамп по пути через [`MinidumpLoader`].
pub(crate) fn open_path(path: &Path) -> Result<(DumpImage, Vec<Section>, Vec<Module>), ImageError> {
    let loader = MinidumpLoader::load(path)
        .map_err(|e| ImageError::NotAMinidump(format!("{}: {e:#}", path.display())))?;
    from_loader(&loader)
}

fn from_loader(
    loader: &MinidumpLoader<'static>,
) -> Result<(DumpImage, Vec<Section>, Vec<Module>), ImageError> {
    let bits = match loader.get_architecture() {
        ProcessArchitecture::X86 => 32,
        ProcessArchitecture::X64 => 64,
        ProcessArchitecture::Arm64 => {
            return Err(ImageError::NotAMinidump("ARM64 minidump is not an x86 image".into()));
        }
    };

    // `list_modules`, не `find_module_for_address`: у последнего третий
    // элемент — offset, не size (handoff §1.1).
    let modules: Vec<Module> = loader
        .list_modules()
        .into_iter()
        .map(|(name, base, size)| Module { name, base, size })
        .collect();

    let memory: VmMemory = loader
        .create_memory()
        .map_err(|e| ImageError::NotAMinidump(format!("mapping the dump's memory: {e:#}")))?;

    let mut ranges = loader.captured_ranges();
    ranges.sort_unstable();
    let mut sections: Vec<Section> = Vec::with_capacity(ranges.len());
    let mut captured_len = 0usize;
    for &(start, end) in &ranges {
        if end <= start {
            continue;
        }
        let executable =
            memory.permissions(start).map(|p| p.contains(Permission::EXEC)).unwrap_or(false);
        let name = modules
            .iter()
            .find(|m| m.size != 0 && start >= m.base && start < m.base.saturating_add(m.size))
            .map(|m| file_name_of(&m.name).to_string())
            .unwrap_or_default();
        sections.push(Section { name, start, end, executable });
        captured_len = captured_len.saturating_add(usize::try_from(end - start).unwrap_or(usize::MAX));
    }

    let base = modules.first().map(|m| m.base).or_else(|| ranges.first().map(|r| r.0)).unwrap_or(0);
    let end = ranges.iter().map(|r| r.1).max().unwrap_or(base);

    let mut dump = DumpImage { memory, bits, base, end, entry_point: None, captured_len };
    dump.entry_point = modules.first().and_then(|m| dump.mapped_entry_point(m.base));
    Ok((dump, sections, modules))
}

fn file_name_of(path: &str) -> &str {
    path.rsplit_once(['/', '\\']).map(|(_, name)| name).unwrap_or(path)
}
```

Дальше в файле — `impl DumpImage { fn mapped_entry_point, pub(crate) fn mapped_pe_bits, pub(crate) fn mapped_data_directory, fn mapped_headers }` и `struct MappedHeaders` — **без изменений** (они нужны reader'у экспортов модулей; над `mapped_headers` добавить строку doc: `/// Временно — до `mapped_data_directory` в rdex (spec §7).`). Удалить: `TEMP_SEQ`, `write_temp`, `open(bytes)`, `MappedRange`, `range_containing`, цикл `for pair in ranges.windows(2)`, `use std::sync::atomic`, `use rdex::minidump_memory::MinidumpMemory`.

- [ ] **Step 4: `pe.rs` — `open_path`, отказ по байтам, `.pdata` дампа**

```rust
    /// Основной вход. `MDMP` → rdex `MinidumpLoader::load(path)`: файл
    /// отображается, не копируется. Иначе — PE: файл читается целиком и
    /// разбирается `PeImage::load`, как из байтов.
    pub fn open_path(path: &Path) -> Result<Self, ImageError> {
        let mut magic = [0u8; 4];
        let sniff = std::fs::File::open(path).and_then(|mut f| {
            use std::io::Read as _;
            f.read_exact(&mut magic)
        });
        if let Err(e) = sniff {
            return Err(ImageError::NotAPe(format!("reading {}: {e}", path.display())));
        }
        if &magic == MINIDUMP_MAGIC {
            return Self::open_minidump_path(path);
        }
        let file = std::fs::read(path)
            .map_err(|e| ImageError::NotAPe(format!("reading {}: {e}", path.display())))?;
        Self::open_pe(&file)
    }

    /// То же, что [`open`](Self::open): байты, не путь. Дамп из байтов не
    /// открывается — rdex отображает файл, а копировать дамп в память ради
    /// разбора значило бы ровно то, от чего эта стадия ушла.
    pub fn open_bytes(file: &[u8]) -> Result<Self, ImageError> {
        if file.starts_with(MINIDUMP_MAGIC) {
            return Err(ImageError::NotAMinidump(
                "a minidump is opened by path (Image::open_path): rdex maps the file, it does not copy it"
                    .into(),
            ));
        }
        Self::open_pe(file)
    }

    fn open_minidump_path(path: &Path) -> Result<Self, ImageError> {
        let (dump, sections, modules) = minidump::open_path(path)?;
        let mut image = Self {
            inner: Inner::Dump(dump),
            sections,
            modules,
            exports: Vec::new(),
            bounds: Vec::new(),
            diagnostics: Vec::new(),
        };
        image.exports = image.dump_exports();
        let (bounds, diagnostics) = image.dump_bounds();
        image.bounds = bounds;
        image.diagnostics = diagnostics;
        Ok(image)
    }

    /// `.pdata` каждого модуля дампа, у которого захвачена заголовочная
    /// страница. Модуль без неё пропускается молча: `MiniDumpNormal` страниц
    /// модулей не пишет вовсе, и сотня «does not begin with MZ» была бы
    /// шумом. В диагностику попадает только таблица, которая есть и отвергнута.
    fn dump_bounds(&self) -> (Vec<FunctionBounds>, Vec<String>) {
        let Inner::Dump(dump) = &self.inner else {
            return (Vec::new(), Vec::new());
        };
        let mut bounds = Vec::new();
        let mut diagnostics = Vec::new();
        for m in &self.modules {
            if self.bytes_at(m.base, 2) != Some(b"MZ") {
                continue;
            }
            let read = directories::bounds_of_dump_module(dump.memory(), &m.name, m.base);
            bounds.extend(read.items);
            diagnostics.extend(read.refused);
        }
        (bounds, diagnostics)
    }
```

`open()` остаётся `Self::open_bytes(file)`; старый `open_minidump(file)` удалить. `use std::path::Path;`.

- [ ] **Step 5: Зелёный**

Run:
```bash
cargo fmt --all && cargo clippy -p vect-image --all-targets -- -D warnings && cargo test -p vect-image 2>&1 | grep -E "^test result|FAILED"
grep -rn "to_vec()" crates/vect-image/src/minidump.rs; grep -rn "overlap" crates/vect-image/src; echo "(both greps must print nothing)"
```
Expected: 0 FAILED; оба grep пустые.

- [ ] **Step 6: Commit**

```bash
git add -A crates/vect-image
git commit -q -F - <<'EOF'
feat(image): minidump through rdex VmMemory — mapped, not copied; Image::open_path

MinidumpLoader::load(path) maps the file; create_memory() hands out an
Arc<dyn MemoryTrait + Send + Sync> over that mapping, which is what
Arc<Image> in salsa needs. The temp file, the per-range to_vec() and the
overlap check are gone (the loader refuses overlap itself, by name).
Image::open(bytes) refuses MDMP by name — a dump has no path to map. Module
.pdata comes from rdex's memory-side reader for modules whose header page
is captured; the mapped export reader stays until rdex exposes one.

Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>
EOF
```

---

### Task 5: `vect_db::open_path` и переход CLI / MCP / UI на путь

**Files:**
- Modify: `crates/vect-db/src/lib.rs:278-315`
- Create: `crates/vect-db/tests/open_path_test.rs`
- Modify: `crates/vect-cli/src/main.rs:263-268` (`open`), `:376` (rename), `:669` (`incremental`), 15× `let (_, db, img) = open(path)?;`
- Modify: `crates/vect-mcp/src/workspace.rs:189-196`, `:501-505`
- Modify: `crates/vect-ui/src/worker.rs:749-756`, `:1052-1053`

**Interfaces:**
- Produces: `vect_db::open_path(&Path) -> Result<(Database, ImageInput), OpenError>`, `vect_db::open_path_with_pdb(&Path, Option<&[u8]>) -> …`.
- Consumes: `Image::open_path`.

- [ ] **Step 1: Failing test**

`crates/vect-db/tests/open_path_test.rs`:

```rust
//! `open_path` и `open(bytes)` — одна и та же база: тот же образ, те же
//! функции. Путь нужен дампам (rdex отображает файл); PE через путь — это
//! `fs::read` внутри, и результат обязан совпасть с чтением снаружи.

mod common;

use std::path::Path;

use vect_db::queries::functions;

#[test]
fn open_path_agrees_with_open_bytes_on_a_corpus_exe() {
    let exe = common::corpus::corpus_dir().join("cond-x64-Od.exe");
    let file = std::fs::read(&exe).expect("corpus exe is built");
    let (db_bytes, img_bytes) = vect_db::open(&file).expect("valid PE");
    let (db_path, img_path) = vect_db::open_path(&exe).expect("valid PE by path");

    assert_eq!(img_bytes.parsed(&db_bytes).base(), img_path.parsed(&db_path).base());
    assert_eq!(img_bytes.parsed(&db_bytes).bits(), img_path.parsed(&db_path).bits());
    // `functions` отдаёт `Vec<u64>` — адреса входов, отсортированные.
    assert_eq!(functions(&db_bytes, img_bytes), functions(&db_path, img_path));
    assert!(
        img_path.parsed(&db_path).diagnostics().is_empty(),
        "{:?}",
        img_path.parsed(&db_path).diagnostics()
    );
}

#[test]
fn open_path_names_a_missing_file() {
    let err = match vect_db::open_path(Path::new("no-such-vect-db-open-path.exe")) {
        Ok(_) => panic!("a missing file cannot open"),
        Err(e) => e.to_string(),
    };
    assert!(err.contains("no-such-vect-db-open-path.exe"), "{err}");
}
```

(`common::corpus::corpus_dir()` уже есть в `crates/vect-db/tests/common/corpus.rs`; `mod common;`
подключает `tests/common/mod.rs` — как в `corpus_gate.rs`.)

- [ ] **Step 2: Убедиться, что красно**

Run: `cargo test -p vect-db --test open_path_test 2>&1 | grep -E "^error(\[E[0-9]+\])?" | sort | uniq -c`
Expected: `E0425 cannot find function open_path`.

- [ ] **Step 3: `vect-db`**

В `lib.rs` заменить `open_with_pdb`:

```rust
/// Открыть образ и, если даны, положить байты PDB во вход. Разбор TPI —
/// в [`types`], не здесь: битый файл станет диагностикой, не `OpenError`.
pub fn open_with_pdb(file: &[u8], pdb: Option<&[u8]>) -> Result<(Database, ImageInput), OpenError> {
    build_database(Arc::new(Image::open(file)?), pdb)
}

/// То же по пути. Дампу путь необходим: rdex отображает файл, а не читает
/// байты (`Image::open_path`); PE через путь — `fs::read` внутри.
pub fn open_path(path: &Path) -> Result<(Database, ImageInput), OpenError> {
    open_path_with_pdb(path, None)
}

pub fn open_path_with_pdb(path: &Path, pdb: Option<&[u8]>) -> Result<(Database, ImageInput), OpenError> {
    build_database(Arc::new(Image::open_path(path)?), pdb)
}

fn build_database(image: Arc<Image>, pdb: Option<&[u8]>) -> Result<(Database, ImageInput), OpenError> {
    let executed: Arc<Mutex<Vec<String>>> = Default::default();
    // … тело нынешнего `open_with_pdb` от `let executed` до `Ok((db, img))`, без изменений …
}
```

- [ ] **Step 4: CLI**

`crates/vect-cli/src/main.rs`:

```rust
/// Открыть образ базой по пути: дамп rdex отображает, PE читает сам.
fn open(path: &str) -> Result<(Database, ImageInput)> {
    let pdb = sidecar_pdb(Path::new(path));
    open_path_with_pdb(Path::new(path), pdb.as_deref()).with_context(|| format!("parsing {path}"))
}
```
(в `use vect_db::{…}` заменить `open_with_pdb` на `open_path_with_pdb`.)

15 мест `let (_, db, img) = open(path)?;` → `let (db, img) = open(path)?;`:
```bash
sed -i 's/let (_, db, img) = open(path)?;/let (db, img) = open(path)?;/' crates/vect-cli/src/main.rs
grep -c "let (db, img) = open(path)?;" crates/vect-cli/src/main.rs   # ожидается 15
```

`incremental` (строка ~669): оракул кэша переоткрывает базу по байтам (`vect_db::oracle::step`), и это PE-оракул:
```rust
fn incremental(path: &str, patches: usize) -> Result<()> {
    let (mut db, img) = open(path)?;
    // `step` открывает свежую базу из байтов: оракул кэша — про PE. Дамп
    // отображается, не копируется, и патч дампа этот оракул не поддерживает.
    let file = std::fs::read(path).with_context(|| format!("reading {path}"))?;
    if file.starts_with(b"MDMP") {
        bail!("{path}: оракул кэша работает по байтам PE; minidump отображается, не копируется");
    }
```

`rename` (строка ~376): заменить `std::fs::read(&rec.path)` + `Image::open(&file)` на
```rust
    let image = vect_image::Image::open_path(&rec.path)
        .with_context(|| format!("parsing {}", rec.path.display()))?;
```
(и удалить строку `let file = …`).

- [ ] **Step 5: MCP**

`crates/vect-mcp/src/workspace.rs`, `ImageSlot::open`:
```rust
        let pdb = vect_db::sidecar_pdb(path);
        let (db, img) = vect_db::open_path_with_pdb(path, pdb.as_deref())
            .map_err(|source| OpenFailure::Parse { path: shown.clone(), source })?;
```
(удалить `let file = std::fs::read(path)…`; `OpenFailure::Read` остаётся — его строит `metadata` в `Workspace::open` ~458.)

Переоткрытие по `rec.path` (~501): заменить `fs::read` + `Image::open(&file)` на
```rust
        let image = Image::open_path(&rec.path)
            .map_err(|e| vect_project::Error::NotAnImage(format!("{}: {e}", rec.path.display())))?;
```
(`vect_project::Error::MissingPath` живёт в `vect-project` и строится там — здесь просто не используется.)

- [ ] **Step 6: UI**

`crates/vect-ui/src/worker.rs`, `load_functions` (~749–756):
```rust
    let pdb_bytes = match pdb {
        Some(p) => std::fs::read(p).ok(),
        None => vect_db::sidecar_pdb(path),
    };
    report(AnalysisPhase::Parsing, Some(0.18), shown.clone());
    let (db, img) = open_path_with_pdb(path, pdb_bytes.as_deref())
        .map_err(|e| format!("parsing {shown}: {e}"))?;
```
(удалить `let file = std::fs::read(path)…` и `report(Reading, 0.08)` оставить — он до чтения.) В `use vect_db::{…}` — `open_path_with_pdb` вместо `open_with_pdb`.

`load_catalog` (~1052):
```rust
    let image = vect_image::Image::open_path(path).map_err(|e| format!("parsing {shown}: {e}"))?;
```
(удалить `let file = std::fs::read(path)…`.)

- [ ] **Step 7: Зелёный**

Run:
```bash
cargo fmt --all --check && cargo clippy --workspace --all-targets -- -D warnings
cargo test -p vect-db --test open_path_test 2>&1 | grep -E "^test result|FAILED"
cargo test -p vect-cli -p vect-mcp -p vect-ui 2>&1 | grep -E "^test result|FAILED" | grep -v "ok\." ; echo "(nothing above = green)"
```
Expected: clippy зелёный; `open_path_test 2 passed`; ни одного FAILED в cli/mcp/ui (`real_image_test` и `tools_test` идут по системным DLL — если их нет на машине, они сами skip).

- [ ] **Step 8: Commit**

```bash
git add crates/vect-db crates/vect-cli crates/vect-mcp crates/vect-ui
git commit -q -F - <<'EOF'
feat(db,cli,mcp,ui): open images by path — a dump is mapped by rdex, not read

vect_db::open_path[_with_pdb] beside open[_with_pdb]; CLI, MCP and the UI
worker hand the path down instead of fs::read + bytes. The cache oracle
(`incremental`) still reopens from bytes and now refuses a minidump by name.

Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>
EOF
```

---

### Task 6: Полные ворота, журнал, roadmap, ответ на handoff, merge

**Files:**
- Create: `docs/superpowers/journals/2026-09-18-handoff-rdex-journal.md`
- Modify: `docs/superpowers/plans/2026-09-15-roadmap.md` (раздел «Где мы сейчас»)

**Interfaces:** нет.

- [ ] **Step 1: remu64 не ушёл вперёд с задачи 1**

Run: `git -C /d/GitHub/Rust_Projects/remu64 pull --ff-only 2>&1 | tail -1; git -C /d/GitHub/Rust_Projects/remu64 log -1 --format=%h`
Expected: `Already up to date.` и тот же хэш, что в задаче 1. Если нет — `cargo check --workspace` и заново `cargo test -p vect-image`; расхождение — в журнал.

- [ ] **Step 2: Полный прогон**

Run:
```bash
cargo fmt --all --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace --no-fail-fast > /tmp/handoff_gate.log 2>&1; echo "exit=$?"
grep -cE "^test result" /tmp/handoff_gate.log; grep -E "^test result" /tmp/handoff_gate.log | awk '{p+=$4; f+=$6; i+=$8} END {print "passed="p" failed="f" ignored="i}'; grep -E "^test .* FAILED" /tmp/handoff_gate.log
```
Expected: `exit=0`, **failed=0**, `passed` ≥ 1145 + 12 (новые тесты) − 0; список FAILED пуст. ~50 минут (`high_gate` ~15 мин, oracle 3 компилирует корпус через `cl`).

Сверка с журналом cleanup: `corpus_gate`, `high_gate`, `oracle3_gate`, `structure_gate`, `signature_gate`, `frame_gate` — `ok` с теми же числами passed. Изменение числа в любом из них — не «шум», а находка: записать в журнал, какая функция и почему (rdex отдал другой `.pdata`/экспорт, чем наш старый reader).

- [ ] **Step 3: Журнал**

`docs/superpowers/journals/2026-09-18-handoff-rdex-journal.md`:

```markdown
# Журнал: handoff rdex → vect-image (2026-09-18)

## Зачем
`../remu64/docs/VECTRE-HANDOFF.md` (2026-09-18): rdex отдаёт `VmMemory` над mmap, экспорты и
`.pdata` с host-оракулом; VectRE держал свои копии парсеров и копировал дамп через temp-файл.
Spec: `docs/superpowers/specs/2026-09-18-handoff-rdex-design.md`.

remu64 на воротах: `<хэш из задачи 1>` (`main`, `cargo test -p remu64 --lib` ok,
`minidump_host_oracle` ok).

## Что сделано
- `vect-image/src/directories.rs` — единственное отображение rdex → VectRE; `pdata.rs` удалён;
  `exports.rs` — только reader модулей дампа (временный).
- `Image::open_path`; `open(bytes)` с `MDMP` отказывает по имени; `DumpImage { memory: VmMemory }`
  — без temp-файла, `to_vec()` и своего overlap-check.
- `Image::diagnostics()` — отказы rdex названы; `.pdata` модулей дампа — через
  `read_pe_exception_directory_from_memory` (только модули с захваченной заголовочной страницей).
- `vect_db::open_path[_with_pdb]`; CLI/MCP/UI открывают по пути; `incremental` отказывает дампу.
- `pdata_test` — новый контракт (отказ на load назван; unsorted / не кратно 12 → diagnostics).

## Ворота
<вставить итог шага 2: бинарники / passed / failed / ignored; оракулы с числами>

## Просьбы к remu64 (ответ на handoff §4)
1. `pe_exports::read_pe_exports_from_memory(&dyn MemoryTrait, base) -> Result<Vec<PeExport>>` —
   то, что `PeSymbolizer` делает приватно; снимет reader экспортов модулей дампа в `vect-image`.
2. `mapped_data_directory(memory, base, index)` рядом с `mapped_exception_directory` — снимет
   `mapped_headers` в `vect-image/src/minidump.rs`.

## Изменения поведения (названные)
- Образ с data-directory за `SizeOfImage` больше не открывается (rdex); раньше читался «сколько есть».
- `.pdata` не кратная 12 / не отсортированная → пусто + diagnostics (раньше — частичное чтение).
- `vectre incremental` на дампе — отказ (раньше работал через копию во temp).
- Порядок `exports()` — по ординалу (раньше: именованные, затем безымянные).

## Не сделано (сознательно)
- Форвардеры как символы; delay-imports; `thread_names`/`exception` в UI; `FunctionExecutor` (H);
  unwinder (волна 5 rdex).
```

- [ ] **Step 4: Roadmap**

В `docs/superpowers/plans/2026-09-15-roadmap.md`, после абзаца «2026-09-18 — cleanup.» добавить:

```markdown
**2026-09-18 — handoff rdex.** `vect-image` на rdex: дамп отображается (`VmMemory`), экспорты и
`.pdata` — rdex, отказы — `Image::diagnostics()` (`stage-handoff-rdex`, журнал
`2026-09-18-handoff-rdex-journal.md`). Просьбы к remu64 — в журнале. Дальше — **H**.
```
и в таблице стадий после строки `G` добавить `| **handoff** | rdex внутрь vect-image | **готово** | дамп без копии; экспорты/.pdata с host-оракулом; diagnostics |`.

- [ ] **Step 5: Commit, merge, push**

```bash
git add docs/superpowers
git commit -q -F - <<'EOF'
docs(journal,roadmap): закрытие handoff rdex — ворота зелёные, просьбы к remu64, дальше H

Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>
EOF
git switch master && git merge --no-ff stage-handoff-rdex -m "Merge stage-handoff-rdex: 6 — rdex inside vect-image, dump mapped not copied

Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>"
cargo fmt --all --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test -p vect-image -p vect-db 2>&1 | grep -E "^test result" | grep -v "ok\." ; echo "(nothing above = green)"
git push origin master && git branch -d stage-handoff-rdex
```
Expected: merge-коммит; быстрая проверка зелёная (полный прогон уже сделан на том же дереве в шаге 2 — `git diff --stat <docs-commit> master` пуст); push ok.
