# Стадия A1: от PE-файла до CFG — план реализации

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Открыть PE-файл, найти в нём функции и построить граф потока управления для каждой — фундамент, на который встают лифтер (A2), SSA (A3) и query-движок (A4).

**Architecture:** Четыре библиотечных крейта и один бинарный. `vect-image` даёт статический read-only вид образа поверх `rdex::PeImage`. `vect-disasm` — тонкая обёртка `iced-x86`. `vect-ir` хранит CFG в плоских аренах. `vect-analysis` содержит **чистые функции-ядра**: они принимают явные входы через трейт `CodeSource` и не знают ни про базу данных, ни про формат образа. Это то, что позволит в A4 обернуть их в запросы `salsa`, не переписывая.

**Tech Stack:** Rust stable 1.98, edition 2024 · `rdex` (path) · `iced-x86 1.21` · `thiserror 2.0` · `rustc-hash 2.1` · `smallvec 1.16` · `proptest 1.11` · `clap 4.6`

**Spec:** `docs/superpowers/specs/2026-09-10-vectre-architecture-design.md`

## Global Constraints

- **Rust stable только.** Никаких `#![feature]`. Toolchain: `channel = "stable"`, floor `rust-version = "1.98"`, `edition = "2024"` — совпадает с воркспейсом remu64 (спек §10.3).
- **`vect-ir` не знает, что существует x86.** Знание об архитектуре живёт только в `vect-disasm` и `vect-lift` (спек §3).
- **Ядра анализов — обычные функции без базы данных**, принимающие явные входы. Никаких лайфтаймов `'db`, никакого `salsa` вне `vect-db` (спек §5.3).
- **`vect-image` не паникует никогда.** Все ошибки через `Result`. Паника в парсере образа — баг уровня CVE (спек §6.5).
- **Ни одного `+` на адресах.** `base` — это `ImageBase`, взятый из файла как есть; нижележащий загрузчик его величину не ограничивает (проверено: `rdex/src/pe_image.rs` пропускает базу у самого потолка `u64`). Поэтому **любое** сложение адреса с величиной, пришедшей из файла, идёт через `checked_add`, а переполнение трактуется как «этого адреса нет» — `break`, `continue` или `None`, — а не как ошибка формата. Обычный `+` роняет нас паникой переполнения в debug и молча заворачивает адреса в release; обе ветки запрещены. Это правило нарушалось справочным кодом самого плана в задачах 3 и 4 и было поймано ревью оба раза.
- **Ни одного `Vec::with_capacity` от величины из файла** без потолка. Директория, объявившая размер под `u32::MAX`, иначе попросит резерв в гигабайты ещё до того, как прочитан первый байт таблицы. Потолок берётся из того, что физически помещается в образ.
- **`iced-x86` строго `1.21`** — тот же, что в remu64. Расхождение декодера превратилось бы в «расхождение семантики» в оракуле A2 (спек §10.3).
- **Все внешние пути объявляются один раз** в `[workspace.dependencies]` корневого `Cargo.toml`; крейты ссылаются через `.workspace = true` (спек §10.2).
- **`rdex` подключается с `default-features = false`** — это отключает его git-зависимость `pdb`; типы из PDB придут через `pdb2` на стадии C.
- Плоские арены, индексы `u32`, никаких `Box`/`Rc` в структурах IR (спек §4.5).

---

## Структура файлов

| Файл | Ответственность |
|---|---|
| `Cargo.toml` | воркспейс, `[workspace.dependencies]`, `[workspace.package]` |
| `crates/vect-image/src/lib.rs` | `Image`, `ImageError`, реэкспорты |
| `crates/vect-image/src/pe.rs` | открытие PE поверх `rdex::PeImage`, доступ к байтам, права секций |
| `crates/vect-image/src/pdata.rs` | разбор `IMAGE_DIRECTORY_ENTRY_EXCEPTION` → границы функций |
| `crates/vect-image/src/exports.rs` | разбор таблицы экспортов → адреса-затравки |
| `crates/vect-image/tests/pe_fixture/mod.rs` | построитель минимального PE (x64 и x86) |
| `crates/vect-image/tests/open_test.rs` | открытие, база, разрядность, доступ к байтам |
| `crates/vect-image/tests/pdata_test.rs` | границы функций из `.pdata` |
| `crates/vect-image/tests/exports_test.rs` | адреса экспортов |
| `crates/vect-image/tests/never_panics.rs` | свойство «мутация байтов не роняет парсер» |
| `crates/vect-disasm/src/lib.rs` | `Disassembler`, `Decoded`, `Flow` |
| `crates/vect-disasm/tests/decode_test.rs` | декод, классификация потока, цели переходов |
| `crates/vect-ir/src/lib.rs` | реэкспорты |
| `crates/vect-ir/src/cfg.rs` | `BlockId`, `BasicBlock`, `Cfg`, `CfgBuilder` |
| `crates/vect-ir/tests/cfg_test.rs` | построение, поиск блока по адресу |
| `crates/vect-analysis/src/lib.rs` | реэкспорты |
| `crates/vect-analysis/src/code_source.rs` | трейт `CodeSource` |
| `crates/vect-analysis/src/cfg_recovery.rs` | рекурсивный спуск по одной функции |
| `crates/vect-analysis/src/discovery.rs` | обнаружение функций всего образа |
| `crates/vect-analysis/tests/cfg_recovery_test.rs` | CFG на рукописном ассемблере |
| `crates/vect-analysis/tests/discovery_test.rs` | затравки + спуск + границы `.pdata` |
| `crates/vect-cli/src/main.rs` | команды `functions` и `cfg` |

---

## Task 1: Воркспейс и path-зависимости

**Files:**
- Create: `Cargo.toml`
- Create: `crates/vect-image/Cargo.toml`
- Create: `crates/vect-image/src/lib.rs`
- Test: `crates/vect-image/tests/link_test.rs`

**Interfaces:**
- Consumes: ничего.
- Produces: воркспейс, в котором `rdex::pe_image::PeImage` доступен из кода VectRE.

- [ ] **Step 1: Написать падающий тест**

`crates/vect-image/tests/link_test.rs`:

```rust
//! Доказывает, что path-зависимость на rdex действительно резолвится и
//! линкуется. Это первое, что ломается при переносе репозиториев, и первое,
//! что должно ломаться громко.

#[test]
fn rdex_refuses_a_file_that_is_not_a_pe() {
    let not_a_pe = b"this is not a PE image at all, not even close";
    let result = rdex::pe_image::PeImage::load(not_a_pe);
    assert!(result.is_err(), "rdex must refuse non-PE input");
}
```

- [ ] **Step 2: Запустить тест и убедиться, что он падает**

Run: `cargo test -p vect-image --test link_test`
Expected: FAIL — воркспейса ещё нет, `error: could not find Cargo.toml`.

- [ ] **Step 3: Создать корневой `Cargo.toml`**

```toml
[workspace]
resolver = "3"
members = ["crates/*"]

[workspace.package]
version      = "0.1.0"
edition      = "2024"
rust-version = "1.98"
authors      = ["Platon"]
license      = "UNLICENSED"
publish      = false

# Все внешние пути объявляются здесь и только здесь. После слияния remu64
# внутрь VectRE (см. спек §10.2) меняются ровно эти две строки на
# `path = "crates/remu64"` и `path = "crates/rdex"`, и ни один крейт-манифест
# не трогается.
[workspace.dependencies]
remu64 = { path = "../remu64/remu64" }
# `default-features = false` убирает из графа его git-зависимость `pdb`.
# Типы из PDB придут через `pdb2` на стадии C.
rdex   = { path = "../remu64/rdex", default-features = false }

# Внутренние крейты.
vect-image    = { path = "crates/vect-image" }
vect-disasm   = { path = "crates/vect-disasm" }
vect-ir       = { path = "crates/vect-ir" }
vect-analysis = { path = "crates/vect-analysis" }

# Тот же декодер, что в remu64. Расхождение версий превратило бы «другая
# инструкция» в «другая семантика» в оракуле стадии A2.
iced-x86   = "1.21"
thiserror  = "2.0"
anyhow     = "1.0"
rustc-hash = "2.1"
smallvec   = "1.16"
clap       = { version = "4.6", features = ["derive"] }
proptest   = { version = "1.11", default-features = false, features = ["std", "bit-set"] }

[profile.release]
debug = true
```

- [ ] **Step 4: Создать `crates/vect-image/Cargo.toml`**

```toml
[package]
name = "vect-image"
version.workspace      = true
edition.workspace      = true
rust-version.workspace = true
authors.workspace      = true
license.workspace      = true
publish.workspace      = true

[dependencies]
rdex.workspace      = true
thiserror.workspace = true

[dev-dependencies]
proptest.workspace = true
```

- [ ] **Step 5: Создать `crates/vect-image/src/lib.rs`**

```rust
//! Статический read-only вид исполняемого образа.
//!
//! Это не загрузчик процесса: здесь нет PEB, нет живой памяти и нет наката
//! релокаций. Декомпилятору нужны RVA↔адрес, права страниц и границы функций.

#![forbid(unsafe_code)]
```

- [ ] **Step 6: Запустить тест и убедиться, что он проходит**

Run: `cargo test -p vect-image --test link_test`
Expected: PASS.

- [ ] **Step 7: Коммит**

```bash
git add Cargo.toml crates/vect-image
git commit -m "Workspace, and the path dependency that proves remu64 is reachable"
```

---

## Task 2: Тестовая фикстура — минимальный PE

**Files:**
- Create: `crates/vect-image/tests/pe_fixture/mod.rs`
- Test: `crates/vect-image/tests/fixture_test.rs`

**Interfaces:**
- Consumes: `rdex::pe_image::PeImage` (Task 1).
- Produces: `pe_fixture::Fixture`, `pe_fixture::x64()`, `pe_fixture::x86()`, константы `TEXT_RVA`, `PDATA_RVA`, `EDATA_RVA`, `PREFERRED_BASE_64`, `PREFERRED_BASE_32`, `SIZE_OF_IMAGE`. Используется в задачах 3, 4, 5, 6, 10.

**Почему своя, а не из rdex.** У `rdex/tests/pe_fixture/mod.rs` фикстура заточена под импорты и не строит `.pdata` — а `.pdata` для нас главный источник границ функций. Тестовые модули к тому же не экспортируются из крейта, так что переиспользовать её технически нельзя.

- [ ] **Step 1: Написать падающий тест**

`crates/vect-image/tests/fixture_test.rs`:

```rust
mod pe_fixture;

#[test]
fn the_x64_fixture_is_a_pe_that_rdex_accepts() {
    let file = pe_fixture::x64().build();
    let image = rdex::pe_image::PeImage::load(&file).expect("fixture must be a valid PE");
    assert_eq!(image.base(), pe_fixture::PREFERRED_BASE_64);
    assert!(image.is_64_bit());
    assert_eq!(
        image.entry_point(),
        Some(pe_fixture::PREFERRED_BASE_64 + u64::from(pe_fixture::TEXT_RVA))
    );
}

#[test]
fn the_x86_fixture_is_a_pe_that_rdex_accepts() {
    let file = pe_fixture::x86().build();
    let image = rdex::pe_image::PeImage::load(&file).expect("fixture must be a valid PE");
    assert_eq!(image.base(), pe_fixture::PREFERRED_BASE_32);
    assert!(!image.is_64_bit());
}
```

- [ ] **Step 2: Запустить и убедиться, что падает**

Run: `cargo test -p vect-image --test fixture_test`
Expected: FAIL — `file not found for module pe_fixture`.

- [ ] **Step 3: Написать построитель**

`crates/vect-image/tests/pe_fixture/mod.rs`:

```rust
//! Минимальный, но настоящий PE — тот, который `rdex::PeImage` принимает.
//!
//! Всё расположение зафиксировано константами, а не вычисляется. Фикстура, у
//! которой поехала раскладка, делает каждый рукописный адрес в тестах неверным
//! так, что это выглядит багом анализатора.

#![allow(dead_code)]

pub const SECTION_ALIGNMENT: u32 = 0x1000;
pub const FILE_ALIGNMENT: u32 = 0x200;
pub const SIZE_OF_HEADERS: u32 = 0x400;

/// Где лежит исполняемый код. Точка входа = начало этой секции.
pub const TEXT_RVA: u32 = 0x1000;
/// Где лежит таблица `RUNTIME_FUNCTION`.
pub const PDATA_RVA: u32 = 0x2000;
/// Где лежит директория экспортов.
pub const EDATA_RVA: u32 = 0x3000;
pub const SIZE_OF_IMAGE: u32 = 0x4000;

pub const PREFERRED_BASE_64: u64 = 0x0001_4000_0000;
pub const PREFERRED_BASE_32: u64 = 0x1000_0000;

const IMAGE_SCN_CNT_CODE: u32 = 0x0000_0020;
const IMAGE_SCN_CNT_INITIALIZED_DATA: u32 = 0x0000_0040;
const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
const IMAGE_SCN_MEM_READ: u32 = 0x4000_0000;

const DIR_EXPORT: usize = 0;
const DIR_EXCEPTION: usize = 3;

/// Одна запись `RUNTIME_FUNCTION` (x64): начало, конец, ссылка на unwind-данные.
#[derive(Clone, Copy)]
pub struct RuntimeFunction {
    pub begin_rva: u32,
    pub end_rva: u32,
}

/// Один экспорт по имени.
#[derive(Clone)]
pub struct Export {
    pub name: &'static str,
    pub rva: u32,
}

pub struct Fixture {
    bits64: bool,
    base: u64,
    text: Vec<u8>,
    pdata: Vec<RuntimeFunction>,
    exports: Vec<Export>,
}

/// 64-битная фикстура: точка входа `ret`, ничего лишнего.
pub fn x64() -> Fixture {
    Fixture {
        bits64: true,
        base: PREFERRED_BASE_64,
        text: vec![0xC3], // ret
        pdata: Vec::new(),
        exports: Vec::new(),
    }
}

/// 32-битная фикстура. У x86-образов `.pdata` не бывает — это часть контракта,
/// который проверяет `pdata_test.rs`.
pub fn x86() -> Fixture {
    Fixture {
        bits64: false,
        base: PREFERRED_BASE_32,
        text: vec![0xC3],
        pdata: Vec::new(),
        exports: Vec::new(),
    }
}

impl Fixture {
    /// Заменить содержимое `.text`. Байты кладутся по [`TEXT_RVA`].
    pub fn with_text(mut self, text: Vec<u8>) -> Self {
        self.text = text;
        self
    }

    pub fn with_pdata(mut self, entries: Vec<RuntimeFunction>) -> Self {
        self.pdata = entries;
        self
    }

    pub fn with_exports(mut self, exports: Vec<Export>) -> Self {
        self.exports = exports;
        self
    }

    pub fn build(&self) -> Vec<u8> {
        let optional_size: u16 = if self.bits64 { 0xF0 } else { 0xE0 };
        let section_count: u16 = 3;

        let text_raw = SIZE_OF_HEADERS;
        let pdata_raw = text_raw + FILE_ALIGNMENT;
        let edata_raw = pdata_raw + FILE_ALIGNMENT;
        let file_len = (edata_raw + FILE_ALIGNMENT) as usize;

        let mut f = vec![0u8; file_len];

        // ── DOS header ───────────────────────────────────────────────────────
        f[0] = b'M';
        f[1] = b'Z';
        write32(&mut f, 0x3C, 0x80); // e_lfanew

        let nt = 0x80usize;
        f[nt] = b'P';
        f[nt + 1] = b'E';

        // ── IMAGE_FILE_HEADER ────────────────────────────────────────────────
        let fh = nt + 4;
        write16(&mut f, fh, if self.bits64 { 0x8664 } else { 0x014C }); // Machine
        write16(&mut f, fh + 2, section_count);
        write16(&mut f, fh + 16, optional_size);
        // EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE
        write16(&mut f, fh + 18, 0x0022);

        // ── IMAGE_OPTIONAL_HEADER ────────────────────────────────────────────
        let oh = fh + 20;
        write16(&mut f, oh, if self.bits64 { 0x020B } else { 0x010B }); // Magic
        write32(&mut f, oh + 0x04, FILE_ALIGNMENT); // SizeOfCode
        write32(&mut f, oh + 0x10, TEXT_RVA); // AddressOfEntryPoint
        write32(&mut f, oh + 0x14, TEXT_RVA); // BaseOfCode

        // Дальше раскладка расходится: у PE32 после BaseOfCode идёт BaseOfData
        // (u32), а ImageBase — тоже u32; у PE32+ ImageBase — u64 и BaseOfData
        // нет вовсе. Отсюда сдвиг на 4 байта во всём хвосте.
        let tail = if self.bits64 {
            write64(&mut f, oh + 0x18, self.base);
            oh + 0x20
        } else {
            write32(&mut f, oh + 0x18, 0); // BaseOfData
            write32(&mut f, oh + 0x1C, self.base as u32);
            oh + 0x20
        };

        write32(&mut f, tail, SECTION_ALIGNMENT);
        write32(&mut f, tail + 4, FILE_ALIGNMENT);
        write16(&mut f, tail + 8, 6); // MajorOperatingSystemVersion
        write16(&mut f, tail + 16, 6); // MajorSubsystemVersion
        write32(&mut f, tail + 24, SIZE_OF_IMAGE);
        write32(&mut f, tail + 28, SIZE_OF_HEADERS);
        write16(&mut f, tail + 36, 3); // Subsystem = CONSOLE

        // Числовые поля стека и кучи — четыре значения указательной ширины,
        // затем LoaderFlags (u32) и NumberOfRvaAndSizes (u32). Отсюда и вся
        // разница в смещениях: у PE32+ эта четвёрка занимает 32 байта, у PE32 —
        // 16, так что директории начинаются на 16 байт раньше.
        //
        // Абсолютные смещения от начала optional header, для сверки с SDM:
        //   PE32+ : 0x68 LoaderFlags, 0x6C NumberOfRvaAndSizes, 0x70 DataDirectory
        //   PE32  : 0x58 LoaderFlags, 0x5C NumberOfRvaAndSizes, 0x60 DataDirectory
        // `tail` = oh + 0x20 в обоих случаях.
        let dirs = if self.bits64 {
            write32(&mut f, tail + 0x4C, 16); // NumberOfRvaAndSizes @ oh+0x6C
            tail + 0x50 // DataDirectory @ oh+0x70
        } else {
            write32(&mut f, tail + 0x3C, 16); // NumberOfRvaAndSizes @ oh+0x5C
            tail + 0x40 // DataDirectory @ oh+0x60
        };

        if !self.pdata.is_empty() {
            write32(&mut f, dirs + DIR_EXCEPTION * 8, PDATA_RVA);
            write32(
                &mut f,
                dirs + DIR_EXCEPTION * 8 + 4,
                (self.pdata.len() * 12) as u32,
            );
        }
        if !self.exports.is_empty() {
            write32(&mut f, dirs + DIR_EXPORT * 8, EDATA_RVA);
            write32(&mut f, dirs + DIR_EXPORT * 8 + 4, FILE_ALIGNMENT);
        }

        // ── Таблица секций ───────────────────────────────────────────────────
        let sections = dirs + 16 * 8;
        put_section(
            &mut f,
            sections,
            b".text",
            TEXT_RVA,
            text_raw,
            IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ,
        );
        put_section(
            &mut f,
            sections + 40,
            b".pdata",
            PDATA_RVA,
            pdata_raw,
            IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
        );
        put_section(
            &mut f,
            sections + 80,
            b".edata",
            EDATA_RVA,
            edata_raw,
            IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
        );

        // ── Содержимое секций ────────────────────────────────────────────────
        let text_at = text_raw as usize;
        f[text_at..text_at + self.text.len()].copy_from_slice(&self.text);

        for (i, entry) in self.pdata.iter().enumerate() {
            let at = pdata_raw as usize + i * 12;
            write32(&mut f, at, entry.begin_rva);
            write32(&mut f, at + 4, entry.end_rva);
            write32(&mut f, at + 8, 0); // UnwindInfoAddress — нам не нужен
        }

        if !self.exports.is_empty() {
            self.put_export_directory(&mut f, edata_raw as usize);
        }

        f
    }

    /// `IMAGE_EXPORT_DIRECTORY` с таблицами адресов, имён и ординалов подряд.
    fn put_export_directory(&self, f: &mut [u8], at: usize) {
        let n = self.exports.len() as u32;
        let addr_rva = EDATA_RVA + 40;
        let names_rva = addr_rva + n * 4;
        let ordinals_rva = names_rva + n * 4;
        let strings_rva = ordinals_rva + n * 2;

        write32(f, at + 16, 1); // Base (первый ординал)
        write32(f, at + 20, n); // NumberOfFunctions
        write32(f, at + 24, n); // NumberOfNames
        write32(f, at + 28, addr_rva);
        write32(f, at + 32, names_rva);
        write32(f, at + 36, ordinals_rva);

        let mut string_at = strings_rva;
        for (i, export) in self.exports.iter().enumerate() {
            let off = at + (addr_rva - EDATA_RVA) as usize + i * 4;
            write32(f, off, export.rva);

            let name_off = at + (names_rva - EDATA_RVA) as usize + i * 4;
            write32(f, name_off, string_at);

            let ord_off = at + (ordinals_rva - EDATA_RVA) as usize + i * 2;
            write16(f, ord_off, i as u16);

            let bytes = export.name.as_bytes();
            let dst = at + (string_at - EDATA_RVA) as usize;
            f[dst..dst + bytes.len()].copy_from_slice(bytes);
            string_at += bytes.len() as u32 + 1;
        }
    }
}

fn put_section(f: &mut [u8], at: usize, name: &[u8], rva: u32, raw: u32, characteristics: u32) {
    f[at..at + name.len()].copy_from_slice(name);
    write32(f, at + 8, SECTION_ALIGNMENT); // VirtualSize
    write32(f, at + 12, rva); // VirtualAddress
    write32(f, at + 16, FILE_ALIGNMENT); // SizeOfRawData
    write32(f, at + 20, raw); // PointerToRawData
    write32(f, at + 36, characteristics);
}

pub fn write16(f: &mut [u8], at: usize, v: u16) {
    f[at..at + 2].copy_from_slice(&v.to_le_bytes());
}

pub fn write32(f: &mut [u8], at: usize, v: u32) {
    f[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

pub fn write64(f: &mut [u8], at: usize, v: u64) {
    f[at..at + 8].copy_from_slice(&v.to_le_bytes());
}
```

- [ ] **Step 4: Запустить и убедиться, что проходит**

Run: `cargo test -p vect-image --test fixture_test`
Expected: PASS для обоих тестов.

Если `PeImage::load` отказывает — читать текст ошибки: `rdex` называет конкретное поле заголовка. Смотреть `rdex/src/pe_image.rs::load_typed`.

- [ ] **Step 5: Коммит**

```bash
git add crates/vect-image/tests
git commit -m "A PE small enough to reason about and real enough for rdex to load"
```

---

## Task 3: `vect-image` — открытие образа и доступ к байтам

**Files:**
- Create: `crates/vect-image/src/pe.rs`
- Modify: `crates/vect-image/src/lib.rs`
- Test: `crates/vect-image/tests/open_test.rs`

**Interfaces:**
- Consumes: `pe_fixture` (Task 2).
- Produces:
  - `vect_image::Image` с методами `open(&[u8]) -> Result<Image, ImageError>`, `base() -> u64`, `bits() -> u32`, `entry_point() -> Option<u64>`, `bytes_at(u64, usize) -> Option<&[u8]>`, `is_executable(u64) -> bool`, `sections() -> &[Section]`
  - `vect_image::Section { name: String, start: u64, end: u64, executable: bool, writable: bool }`
  - `vect_image::ImageError`

  Используется в задачах 4, 5, 6, 10, 11 и в `vect-analysis` через трейт `CodeSource`.

- [ ] **Step 1: Написать падающий тест**

`crates/vect-image/tests/open_test.rs`:

```rust
mod pe_fixture;

use vect_image::Image;

#[test]
fn reports_base_bitness_and_entry_point() {
    let file = pe_fixture::x64().build();
    let image = Image::open(&file).expect("valid fixture");

    assert_eq!(image.base(), pe_fixture::PREFERRED_BASE_64);
    assert_eq!(image.bits(), 64);
    assert_eq!(
        image.entry_point(),
        Some(pe_fixture::PREFERRED_BASE_64 + u64::from(pe_fixture::TEXT_RVA))
    );
}

#[test]
fn a_32_bit_image_reports_32() {
    let file = pe_fixture::x86().build();
    let image = Image::open(&file).expect("valid fixture");
    assert_eq!(image.bits(), 32);
}

#[test]
fn bytes_at_returns_the_code_that_was_put_there() {
    // `mov eax, 1` / `ret`
    let text = vec![0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3];
    let file = pe_fixture::x64().with_text(text.clone()).build();
    let image = Image::open(&file).expect("valid fixture");

    let entry = image.entry_point().expect("fixture declares an entry point");
    assert_eq!(image.bytes_at(entry, text.len()), Some(&text[..]));
}

#[test]
fn bytes_outside_the_image_are_none_rather_than_a_panic() {
    let file = pe_fixture::x64().build();
    let image = Image::open(&file).expect("valid fixture");

    assert_eq!(image.bytes_at(image.base() - 1, 1), None);
    assert_eq!(image.bytes_at(image.base() + 0xFFFF_FFFF, 1), None);
    // Начало внутри, конец за краем — самый частый источник паник.
    let last = image.base() + u64::from(pe_fixture::SIZE_OF_IMAGE) - 1;
    assert_eq!(image.bytes_at(last, 2), None);
}

#[test]
fn only_the_code_section_is_executable() {
    let file = pe_fixture::x64().build();
    let image = Image::open(&file).expect("valid fixture");

    assert!(image.is_executable(image.base() + u64::from(pe_fixture::TEXT_RVA)));
    assert!(!image.is_executable(image.base() + u64::from(pe_fixture::PDATA_RVA)));
}

#[test]
fn a_file_that_is_not_a_pe_is_an_error_not_a_panic() {
    assert!(Image::open(b"MZ but nothing after it").is_err());
    assert!(Image::open(&[]).is_err());
}

#[test]
fn a_base_at_the_top_of_the_address_space_is_an_error_not_an_overflow() {
    // `ImageBase` приходит из файла и ничем не ограничен. Обычное сложение
    // `base + rva` на такой базе паникует переполнением в debug и молча
    // заворачивается в release. Обе ветки запрещены спеком §6.5.
    //
    // Требует `Fixture::with_base` (добавляется в pe_fixture вместе с этим
    // тестом). Если нижележащий загрузчик сам отвергает такой образ раньше
    // нас, тест всё равно проходит — `is_err()` верно в обоих случаях, а
    // наша проверка остаётся эшелонированной обороной; отметить это в отчёте.
    let file = pe_fixture::x64().with_base(u64::MAX - 0x1000).build();
    assert!(Image::open(&file).is_err());
}
```

- [ ] **Step 2: Запустить и убедиться, что падает**

Run: `cargo test -p vect-image --test open_test`
Expected: FAIL — `unresolved import vect_image::Image`.

- [ ] **Step 3: Реализовать**

`crates/vect-image/src/pe.rs`:

```rust
use rdex::pe_image::PeImage;

/// Почему открытие образа может не состояться.
///
/// Один вариант, а не десять: вызывающему нужно знать, что файл не разобран,
/// а подробность живёт в тексте. Разбирать причину программно некому.
#[derive(Debug, thiserror::Error)]
pub enum ImageError {
    #[error("not a usable PE image: {0}")]
    NotAPe(String),
}

/// Одна секция образа в адресах, а не в RVA.
#[derive(Debug, Clone)]
pub struct Section {
    pub name: String,
    pub start: u64,
    pub end: u64,
    pub executable: bool,
    pub writable: bool,
}

impl Section {
    pub fn contains(&self, addr: u64) -> bool {
        (self.start..self.end).contains(&addr)
    }
}

/// Статический read-only вид образа.
pub struct Image {
    pe: PeImage,
    sections: Vec<Section>,
}

const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;

impl Image {
    /// Разобрать `file` и отобразить его по предпочитаемой базе.
    ///
    /// Предпочитаемая база — намеренно: аналитик смотрит на адреса из образа, и
    /// молча переехавший образ печатал бы адреса, не совпадающие ни с чем.
    pub fn open(file: &[u8]) -> Result<Self, ImageError> {
        let pe = PeImage::load(file).map_err(|e| ImageError::NotAPe(e.to_string()))?;
        let base = pe.base();

        // Арифметика адресов секций — checked, и это не педантизм.
        // `base` — это `OptionalHeader.ImageBase`, взятый из файла как есть:
        // нижележащий загрузчик его величину ничем не ограничивает. Образ,
        // объявивший базу у самого потолка `u64`, при обычном `+` роняет нас
        // паникой переполнения в debug и молча заворачивает адреса в release.
        // Спек §6.5 не оставляет тут выбора: паника в `vect-image` — баг
        // уровня CVE.
        //
        // Отказ целиком, а не пропуск отдельной секции: секция, чей диапазон
        // не помещается в адресное пространство, недостижима, и молчаливое
        // выбрасывание заставило бы `is_executable` врать про остальной файл.
        let mut sections = Vec::with_capacity(pe.sections().len());
        for s in pe.sections() {
            let start = base.checked_add(u64::from(s.rva)).ok_or_else(|| {
                ImageError::NotAPe(format!(
                    "section {:?} starts past the end of the address space",
                    s.name
                ))
            })?;
            let end = start.checked_add(u64::from(s.mapped_size)).ok_or_else(|| {
                ImageError::NotAPe(format!(
                    "section {:?} ends past the end of the address space",
                    s.name
                ))
            })?;
            sections.push(Section {
                name: s.name.clone(),
                start,
                end,
                executable: s.characteristics & IMAGE_SCN_MEM_EXECUTE != 0,
                writable: s.characteristics & IMAGE_SCN_MEM_WRITE != 0,
            });
        }

        Ok(Self { pe, sections })
    }

    pub fn base(&self) -> u64 {
        self.pe.base()
    }

    /// Ширина указателя в битах — 32 или 64.
    ///
    /// Число, а не перечисление: этот крейт не знает и не должен знать, какая
    /// архитектура за этой шириной стоит. Своё перечисление здесь означало бы
    /// ровно то знание, которое живёт в `vect-disasm`.
    pub fn bits(&self) -> u32 {
        if self.pe.is_64_bit() { 64 } else { 32 }
    }

    pub fn entry_point(&self) -> Option<u64> {
        self.pe.entry_point()
    }

    pub fn sections(&self) -> &[Section] {
        &self.sections
    }

    /// `len` байт по адресу `addr`, или `None`, если диапазон не помещается
    /// целиком в образ.
    ///
    /// Отдельно проверяется, что *конец* внутри: диапазон, начинающийся у
    /// последнего байта, — самый частый способ уронить парсер.
    pub fn bytes_at(&self, addr: u64, len: usize) -> Option<&[u8]> {
        let rva = addr.checked_sub(self.base())?;
        let start = usize::try_from(rva).ok()?;
        let end = start.checked_add(len)?;
        let image = self.pe.image();
        if end > image.len() {
            return None;
        }
        Some(&image[start..end])
    }

    pub fn is_executable(&self, addr: u64) -> bool {
        self.sections
            .iter()
            .any(|s| s.executable && s.contains(addr))
    }

    /// Доступ к нижележащему образу — нужен разборщикам директорий внутри
    /// этого крейта (`pdata`, `exports`), но не наружу.
    ///
    /// `allow(dead_code)` — потому что первый вызывающий приезжает следующей
    /// задачей: `pdata.rs` (задача 4), затем `exports.rs` (задача 5). Снять
    /// атрибут обязана задача 4, вместе с этим абзацем.
    #[allow(dead_code)]
    pub(crate) fn pe(&self) -> &PeImage {
        &self.pe
    }
}
```

`crates/vect-image/src/lib.rs`:

```rust
//! Статический read-only вид исполняемого образа.
//!
//! Это не загрузчик процесса: здесь нет PEB, нет живой памяти и нет наката
//! релокаций. Декомпилятору нужны RVA↔адрес, права страниц и границы функций.

#![forbid(unsafe_code)]

mod pe;

pub use pe::{Image, ImageError, Section};
```

- [ ] **Step 4: Запустить и убедиться, что проходит**

Run: `cargo test -p vect-image --test open_test`
Expected: PASS — все шесть тестов.

- [ ] **Step 5: Коммит**

```bash
git add crates/vect-image
git commit -m "Image: a read-only view where a range that runs off the end is None, not a panic"
```

---

## Task 4: `vect-image` — границы функций из `.pdata`

**Files:**
- Create: `crates/vect-image/src/pdata.rs`
- Modify: `crates/vect-image/src/lib.rs`
- Test: `crates/vect-image/tests/pdata_test.rs`

**Interfaces:**
- Consumes: `Image` (Task 3), `pe_fixture::RuntimeFunction` (Task 2).
- Produces: `vect_image::FunctionBounds { start: u64, end: u64 }` и `Image::function_bounds() -> Vec<FunctionBounds>`. Используется в задачах 10 и 11.

**Почему это первый источник функций.** У x64 PE `.pdata` обязателен по ABI и содержит карту функций, составленную самим компилятором: начало, конец, пролог. Это ground truth, который в ELF пришлось бы восстанавливать анализом (спек §9).

- [ ] **Step 1: Написать падающий тест**

`crates/vect-image/tests/pdata_test.rs`:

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

    let bounds = image.function_bounds();
    assert_eq!(bounds.len(), 2);
    assert_eq!(bounds[0].start, base + 0x1000);
    assert_eq!(bounds[0].end, base + 0x1020);
    assert_eq!(bounds[1].start, base + 0x1020);
    assert_eq!(bounds[1].end, base + 0x1080);
}

#[test]
fn an_image_without_an_exception_directory_yields_nothing() {
    // Ни один x86-образ не несёт `.pdata` — это не пустой случай, а норма для
    // половины целевой платформы.
    let file = pe_fixture::x86().build();
    let image = Image::open(&file).expect("valid fixture");
    assert!(image.function_bounds().is_empty());
}

#[test]
fn entries_with_end_before_begin_are_dropped_rather_than_trusted() {
    let file = pe_fixture::x64()
        .with_pdata(vec![
            RuntimeFunction { begin_rva: 0x1000, end_rva: 0x1020 },
            RuntimeFunction { begin_rva: 0x1080, end_rva: 0x1040 }, // задом наперёд
            RuntimeFunction { begin_rva: 0x1100, end_rva: 0x1100 }, // пустая
        ])
        .build();
    let image = Image::open(&file).expect("valid fixture");

    let bounds = image.function_bounds();
    assert_eq!(bounds.len(), 1, "only the well-formed entry survives");
    assert_eq!(bounds[0].start, image.base() + 0x1000);
}

#[test]
fn a_table_that_runs_past_the_end_of_the_image_stops_rather_than_reading_garbage() {
    // Директория объявляет больше записей, чем помещается в секцию. Читаем
    // столько, сколько реально есть, и останавливаемся — а не берём то, что
    // лежит за краем, и не резервируем память под объявленный размер.
    let mut file = pe_fixture::x64()
        .with_pdata(vec![RuntimeFunction { begin_rva: 0x1000, end_rva: 0x1020 }])
        .build();

    // Раздуть объявленный размер директории исключений до предела `u32`.
    let dir_size_at = pe_fixture::exception_directory_size_offset();
    file[dir_size_at..dir_size_at + 4].copy_from_slice(&u32::MAX.to_le_bytes());

    let image = Image::open(&file).expect("the header itself is still well-formed");
    let bounds = image.function_bounds();
    assert!(
        bounds.len() < 16,
        "a forged size must not turn into that many entries, got {}",
        bounds.len()
    );
}
```

Тесту нужен один помощник в фикстуре — файловое смещение поля `Size` директории
исключений. Добавить в `crates/vect-image/tests/pe_fixture/mod.rs`:

```rust
/// Файловое смещение поля `Size` у директории исключений в 64-битной фикстуре.
///
/// Существует ради одного теста — про объявленный размер, которому нельзя
/// верить. Считается из той же раскладки, что и `build`, а не переписывается
/// числом: константа здесь разъехалась бы с раскладкой молча.
pub fn exception_directory_size_offset() -> usize {
    let nt = 0x80usize;
    let oh = nt + 4 + 20;
    let dirs = oh + 0x70; // PE32+: DataDirectory
    dirs + DIR_EXCEPTION * 8 + 4 // +4 — поле Size, после Rva
}
```

- [ ] **Step 2: Запустить и убедиться, что падает**

Run: `cargo test -p vect-image --test pdata_test`
Expected: FAIL — `no method named function_bounds`.

- [ ] **Step 3: Реализовать**

`crates/vect-image/src/pdata.rs`:

```rust
use crate::Image;

/// Границы функции, как их объявил компилятор.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FunctionBounds {
    pub start: u64,
    pub end: u64,
}

/// `IMAGE_DIRECTORY_ENTRY_EXCEPTION`.
const DIR_EXCEPTION: usize = 3;
/// `RUNTIME_FUNCTION` в x64: `BeginAddress`, `EndAddress`, `UnwindInfoAddress`.
const RUNTIME_FUNCTION_SIZE: usize = 12;

impl Image {
    /// Границы функций из директории исключений.
    ///
    /// Пусто для 32-битных образов: `.pdata` есть только там, где его требует
    /// x64 ABI. Это не деградация — это то, почему на x86 понадобится
    /// рекурсивный спуск (задача 10).
    ///
    /// Записи разбираются недоверчиво: файл может быть враждебным, а таблица —
    /// подделанной. Запись, у которой конец не строго больше начала, молча
    /// выбрасывается, потому что доверять ей было бы хуже, чем не иметь её.
    pub fn function_bounds(&self) -> Vec<FunctionBounds> {
        if self.bits() != 64 {
            return Vec::new();
        }
        let Some((rva, size)) = self.pe().data_directory(DIR_EXCEPTION) else {
            return Vec::new();
        };

        let base = self.base();

        // Сколько записей объявляет директория — и сколько их может быть на
        // самом деле. `size` пришёл из файла и не проверен ничем: директория,
        // объявившая размер под `u32::MAX`, попросила бы резерв на гигабайты
        // ещё до того, как прочитан первый байт таблицы. Потолок — то, что
        // физически помещается в образ.
        let declared = size as usize / RUNTIME_FUNCTION_SIZE;
        let possible = self.pe().image().len() / RUNTIME_FUNCTION_SIZE;
        let count = declared.min(possible);
        let mut out = Vec::with_capacity(count);

        for i in 0..count {
            // checked, потому что `base` — это `ImageBase` из файла, ничем не
            // ограниченный. Переполнение означает, что таблица не адресуема, и
            // дальше читать нечего.
            let Some(at) = base
                .checked_add(u64::from(rva))
                .and_then(|a| a.checked_add((i * RUNTIME_FUNCTION_SIZE) as u64))
            else {
                break;
            };
            let Some(entry) = self.bytes_at(at, RUNTIME_FUNCTION_SIZE) else {
                // Таблица уходит за край образа — дальше читать нечего.
                break;
            };
            let begin_rva = u32::from_le_bytes([entry[0], entry[1], entry[2], entry[3]]);
            let end_rva = u32::from_le_bytes([entry[4], entry[5], entry[6], entry[7]]);

            if end_rva <= begin_rva {
                continue;
            }
            let (Some(start), Some(end)) = (
                base.checked_add(u64::from(begin_rva)),
                base.checked_add(u64::from(end_rva)),
            ) else {
                // Запись указывает за край адресного пространства: функции по
                // такому адресу нет, но следующая запись может быть в порядке.
                continue;
            };
            out.push(FunctionBounds { start, end });
        }

        out
    }
}
```

Добавить в `crates/vect-image/src/lib.rs`:

```rust
mod pdata;

pub use pdata::FunctionBounds;
```

- [ ] **Step 4: Запустить и убедиться, что проходит**

Run: `cargo test -p vect-image --test pdata_test`
Expected: PASS — все три теста.

- [ ] **Step 5: Коммит**

```bash
git add crates/vect-image
git commit -m ".pdata: the compiler's own map of where the functions are"
```

---

## Task 5: `vect-image` — экспорты как затравки

**Files:**
- Create: `crates/vect-image/src/exports.rs`
- Modify: `crates/vect-image/src/lib.rs`
- Test: `crates/vect-image/tests/exports_test.rs`

**Interfaces:**
- Consumes: `Image` (Task 3), `pe_fixture::Export` (Task 2).
- Produces: `vect_image::ExportedSymbol { name: String, addr: u64 }` и `Image::exports() -> Vec<ExportedSymbol>`. Используется в задачах 10 и 11.

- [ ] **Step 1: Написать падающий тест**

`crates/vect-image/tests/exports_test.rs`:

```rust
mod pe_fixture;

use pe_fixture::Export;
use vect_image::Image;

#[test]
fn reads_named_exports_with_their_addresses() {
    let file = pe_fixture::x64()
        .with_exports(vec![
            Export { name: "parse_header", rva: 0x1000 },
            Export { name: "free_header", rva: 0x1040 },
        ])
        .build();
    let image = Image::open(&file).expect("valid fixture");
    let base = image.base();

    let exports = image.exports();
    assert_eq!(exports.len(), 2);
    assert_eq!(exports[0].name, "parse_header");
    assert_eq!(exports[0].addr, base + 0x1000);
    assert_eq!(exports[1].name, "free_header");
    assert_eq!(exports[1].addr, base + 0x1040);
}

#[test]
fn an_image_without_an_export_directory_yields_nothing() {
    let file = pe_fixture::x64().build();
    let image = Image::open(&file).expect("valid fixture");
    assert!(image.exports().is_empty());
}
```

- [ ] **Step 2: Запустить и убедиться, что падает**

Run: `cargo test -p vect-image --test exports_test`
Expected: FAIL — `no method named exports`.

- [ ] **Step 3: Реализовать**

`crates/vect-image/src/exports.rs`:

```rust
use crate::Image;

/// Экспортированное имя и адрес, на который оно указывает.
#[derive(Debug, Clone)]
pub struct ExportedSymbol {
    pub name: String,
    pub addr: u64,
}

/// `IMAGE_DIRECTORY_ENTRY_EXPORT`.
const DIR_EXPORT: usize = 0;
/// Насколько далеко ищется терминирующий ноль имени, прежде чем сдаться.
const MAX_NAME: usize = 512;

impl Image {
    /// Экспорты по имени — вторая после `.pdata` группа затравок для поиска
    /// функций, и единственная на x86.
    ///
    /// Форвардеры (запись, чей адрес указывает внутрь самой директории
    /// экспортов) пропускаются: это не код, а строка `"OTHER.dll.Name"`.
    pub fn exports(&self) -> Vec<ExportedSymbol> {
        let Some((dir_rva, dir_size)) = self.pe().data_directory(DIR_EXPORT) else {
            return Vec::new();
        };
        let base = self.base();
        let Some(dir) = self.entry(base, dir_rva, 0, 0, 40) else {
            return Vec::new();
        };

        let declared = read32(dir, 24) as usize; // NumberOfNames
        let addr_rva = read32(dir, 28); // AddressOfFunctions
        let names_rva = read32(dir, 32); // AddressOfNames
        let ordinals_rva = read32(dir, 36); // AddressOfNameOrdinals

        // Потолок на `NumberOfNames`: каждое имя стоит минимум четырёх байт в
        // таблице указателей, так что больше, чем образ вмещает таких записей,
        // их быть не может. Без потолка объявленное число под `u32::MAX`
        // означало бы резерв на гигабайты по одному полю из файла.
        let count = declared.min(self.pe().image().len() / 4);

        let forwarder = u64::from(dir_rva)..u64::from(dir_rva) + u64::from(dir_size);
        let mut out = Vec::with_capacity(count);

        for i in 0..count {
            let i = i as u64;
            let Some(name_ptr) = self.entry(base, names_rva, i, 4, 4) else {
                break;
            };
            let Some(ordinal) = self.entry(base, ordinals_rva, i, 2, 2) else {
                break;
            };
            let ordinal = u64::from(u16::from_le_bytes([ordinal[0], ordinal[1]]));

            let Some(func) = self.entry(base, addr_rva, ordinal, 4, 4) else {
                continue;
            };
            let func_rva = u64::from(read32(func, 0));
            if func_rva == 0 || forwarder.contains(&func_rva) {
                continue;
            }

            let Some(name) = base
                .checked_add(u64::from(read32(name_ptr, 0)))
                .and_then(|at| self.read_c_string(at))
            else {
                continue;
            };
            let Some(addr) = base.checked_add(func_rva) else {
                continue;
            };
            out.push(ExportedSymbol { name, addr });
        }

        out
    }

    /// `len` байт элемента `index` таблицы, начинающейся с `rva`, с шагом
    /// `stride`.
    ///
    /// Существует потому, что каждое из этих сложений берёт слагаемые из файла:
    /// `base` — это `ImageBase`, ничем не ограниченный, `rva` и `index` тоже
    /// пришли из разбираемых байтов. Обычный `+` здесь роняет нас паникой
    /// переполнения в debug и молча заворачивает адрес в release. Переполнение
    /// и выход за край образа — одно и то же событие для вызывающего: такого
    /// элемента нет.
    fn entry(&self, base: u64, rva: u32, index: u64, stride: u64, len: usize) -> Option<&[u8]> {
        let at = base
            .checked_add(u64::from(rva))?
            .checked_add(index.checked_mul(stride)?)?;
        self.bytes_at(at, len)
    }

    /// Строка до нулевого байта, не длиннее [`MAX_NAME`].
    ///
    /// Предел не косметический: у враждебного образа строка может «не
    /// кончаться» до конца образа, и без него один экспорт стоил бы мегабайта.
    fn read_c_string(&self, addr: u64) -> Option<String> {
        let bytes = (0..MAX_NAME)
            .map_while(|i| {
                // checked: `addr` уже собран из величин файла и может стоять у
                // самого потолка адресного пространства.
                let at = addr.checked_add(i as u64)?;
                self.bytes_at(at, 1).map(|b| b[0])
            })
            .take_while(|&b| b != 0)
            .collect::<Vec<u8>>();
        if bytes.is_empty() {
            return None;
        }
        String::from_utf8(bytes).ok()
    }
}

fn read32(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}
```

Добавить в `crates/vect-image/src/lib.rs`:

```rust
mod exports;

pub use exports::ExportedSymbol;
```

- [ ] **Step 4: Запустить и убедиться, что проходит**

Run: `cargo test -p vect-image --test exports_test`
Expected: PASS — оба теста.

- [ ] **Step 5: Коммит**

```bash
git add crates/vect-image
git commit -m "Exports: the only seed x86 gets, and the one .pdata cannot give"
```

---

## Task 6: `vect-image` не паникует — свойство, а не пожелание

**Files:**
- Test: `crates/vect-image/tests/never_panics.rs`
- Create: `xtask/Cargo.toml`, `xtask/src/main.rs`
- Modify: `Cargo.toml` (добавить `xtask` в members)

**Interfaces:**
- Consumes: весь публичный API `vect-image` (задачи 3–5).
- Produces: `cargo xtask fuzz` — опциональный вход в `cargo-fuzz`.

**Почему свойством, а не только фаззером.** `cargo-fuzz` требует nightly-тулчейн, а у проекта жёсткое ограничение stable (спек, Global Constraints). Поэтому **воротами** служит property-тест на `proptest`, который ходит в `cargo test` и в CI как обычный тест, а `cargo-fuzz` остаётся опциональным углублением через `cargo xtask fuzz` с явным `+nightly`.

- [ ] **Step 1: Написать падающий тест**

`crates/vect-image/tests/never_panics.rs`:

```rust
mod pe_fixture;

use proptest::prelude::*;
use vect_image::Image;

/// Значения, на которых ломаются разборщики: границы, знаковые переходы и
/// потолки. Случайное число почти никогда не попадает в такое, а поле,
/// выставленное в одно из них, попадает всегда.
const INTERESTING_U32: &[u32] = &[
    0,
    1,
    0x0000_FFFF,
    0x7FFF_FFFF,
    0x8000_0000,
    0xFFFF_FFF0,
    u32::MAX,
];

const INTERESTING_U64: &[u64] = &[
    0,
    1,
    // `as`, а не `u64::from`: `From::from` не является const-функцией на
    // stable, и в инициализаторе константы не компилируется.
    u32::MAX as u64,
    0x8000_0000_0000_0000,
    u64::MAX - 0x1_0000,
    u64::MAX - 0x1000,
    u64::MAX,
];

/// Валидная фикстура с одной испорченной величиной — байтом, 32-битным или
/// 64-битным полем.
///
/// Это не «случайные байты»: случайные байты почти всегда отсекаются на
/// сигнатуре `MZ` и не доходят ни до одного разборщика. Мутация валидного
/// образа — вход, который проходит первые проверки и ломается глубоко, то есть
/// ровно там, где живут интересные паники.
///
/// **Почему трёх видов мутации, а не одного перевёрнутого байта.** Одиночная
/// инверсия байта структурно не достаёт до класса переполнений, ради которого
/// этот тест в основном и существует: у базы фикстуры `0x0001_4000_0000` даже
/// старший байт, выставленный в `0xFF`, оставляет до потолка `u64` запас
/// порядка 7·10¹⁶ — больше, чем любое 32-битное слагаемое. Проверено
/// негативным контролем: с откаченным `checked_add` в `pdata.rs` тест на одном
/// байте всё равно проходил. Запись целого поля из набора крайних значений
/// достаёт и до базы у потолка, и до объявленного размера под `u32::MAX`, и до
/// директории, перенесённой, а не сдвинутой на байт.
fn mutated_pe() -> impl Strategy<Value = Vec<u8>> {
    let original = pe_fixture::x64()
        .with_pdata(vec![pe_fixture::RuntimeFunction { begin_rva: 0x1000, end_rva: 0x1020 }])
        .with_exports(vec![pe_fixture::Export { name: "f", rva: 0x1000 }])
        .build();
    let len = original.len();

    let one_byte = {
        let original = original.clone();
        (0..len, any::<u8>()).prop_map(move |(at, value)| {
            let mut file = original.clone();
            file[at] = value;
            file
        })
    };

    let one_u32 = {
        let original = original.clone();
        (0..len / 4, prop::sample::select(INTERESTING_U32)).prop_map(move |(slot, value)| {
            let mut file = original.clone();
            let at = slot * 4;
            file[at..at + 4].copy_from_slice(&value.to_le_bytes());
            file
        })
    };

    let one_u64 = (0..len / 8, prop::sample::select(INTERESTING_U64)).prop_map(
        move |(slot, value)| {
            let mut file = original.clone();
            let at = slot * 8;
            file[at..at + 8].copy_from_slice(&value.to_le_bytes());
            file
        },
    );

    prop_oneof![one_byte, one_u32, one_u64]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2000))]

    /// Каждый публичный вход `vect-image` либо отвечает, либо возвращает
    /// ошибку. Паники нет ни при каком входе — это контракт крейта, а не
    /// свойство текущей реализации.
    #[test]
    fn no_input_makes_the_parser_panic(file in mutated_pe()) {
        let Ok(image) = Image::open(&file) else {
            return Ok(());
        };
        let _ = image.function_bounds();
        let _ = image.exports();
        let _ = image.sections();

        // Обход всего адресного пространства образа шагом в страницу, включая
        // хвост, где диапазон заведомо выйдет за край.
        //
        // Арифметика насыщающая, и это не педантизм: мутация может выставить
        // базу к самому потолку `u64`, и обычное сложение уронило бы паникой
        // сам тест — то есть ворота сообщили бы о панике там, где её нет.
        let base = image.base();
        let ceiling = base
            .saturating_add(u64::from(pe_fixture::SIZE_OF_IMAGE))
            .saturating_add(0x2000);
        let mut addr = base;
        while addr < ceiling {
            let _ = image.bytes_at(addr, 16);
            let _ = image.is_executable(addr);
            let Some(next) = addr.checked_add(0x1000) else {
                break;
            };
            addr = next;
        }
    }
}
```

- [ ] **Step 2: Запустить и посмотреть результат**

Run: `cargo test -p vect-image --test never_panics`

Ожидание — **не обязательно PASS**. Этот тест написан, чтобы найти паники в коде задач 3–5. Если он падает, каждая паника чинится в соответствующем модуле, и `proptest` сам сохранит минимальный воспроизводящий вход в `crates/vect-image/proptest-regressions/`.

Наиболее вероятные находки, по опыту такого кода:
- `read32(dir, 24)` в `exports.rs` индексирует срез напрямую — но срез гарантированно 40 байт по `bytes_at`, так что здесь безопасно; а вот `read32(name_ptr, 0)` на срезе из 4 байт — тоже.
- Арифметика `base + u64::from(rva) + i * 4` может переполниться при базе близко к `u64::MAX`. Чинить через `checked_add`.

- [ ] **Step 3: Починить найденные паники**

Правило починки: **не `unwrap`, не `expect`, не индексирование срезов** в коде разбора. Любое чтение — через `bytes_at`, любая арифметика адресов — через `checked_add`/`checked_mul`.

Пример правки в `exports.rs`, если тест нашёл переполнение:

```rust
let at = base
    .checked_add(u64::from(names_rva))
    .and_then(|a| a.checked_add((i as u64).checked_mul(4)?));
let Some(at) = at else { break };
let Some(name_ptr) = self.bytes_at(at, 4) else { break };
```

- [ ] **Step 4: Запустить снова и убедиться, что проходит**

Run: `cargo test -p vect-image --test never_panics`
Expected: PASS — 2000 случаев.

- [ ] **Step 5: Добавить `xtask` с опциональным фаззингом**

`xtask/Cargo.toml`:

```toml
[package]
name = "xtask"
version.workspace      = true
edition.workspace      = true
rust-version.workspace = true
publish                = false

[dependencies]
anyhow.workspace = true
```

`xtask/src/main.rs`:

```rust
//! Инструменты сборки как крейт, а не как скрипты.
//!
//! `xtask` — член воркспейса намеренно: `cargo clippy --workspace` и
//! `cargo test --workspace` тогда покрывают и сам инструмент.

use std::process::Command;

fn main() -> anyhow::Result<()> {
    match std::env::args().nth(1).as_deref() {
        Some("fuzz") => fuzz(),
        other => {
            eprintln!("usage: cargo xtask fuzz\n  (got: {other:?})");
            std::process::exit(2);
        }
    }
}

/// Углублённый фаззинг `vect-image` через `cargo-fuzz`.
///
/// **Требует nightly и потому не является воротами.** Ворота — это
/// `crates/vect-image/tests/never_panics.rs`, который ходит в обычном
/// `cargo test` на stable. Здесь nightly запрашивается явно, чтобы
/// `rust-toolchain.toml` проекта остался stable.
fn fuzz() -> anyhow::Result<()> {
    let status = Command::new("cargo")
        .args(["+nightly", "fuzz", "run", "image_open", "--", "-max_total_time=60"])
        .status()?;
    anyhow::ensure!(status.success(), "cargo-fuzz reported failure");
    Ok(())
}
```

Добавить в корневой `Cargo.toml`:

```toml
members = ["crates/*", "xtask"]
```

- [ ] **Step 6: Проверить, что воркспейс всё ещё собирается целиком**

Run: `cargo test --workspace`
Expected: PASS.

- [ ] **Step 7: Коммит**

```bash
git add crates/vect-image xtask Cargo.toml
git commit -m "A parser of hostile input does not panic, and a test says so on stable"
```

---

## Task 7: `vect-disasm` — обёртка декодера

**Files:**
- Create: `crates/vect-disasm/Cargo.toml`
- Create: `crates/vect-disasm/src/lib.rs`
- Test: `crates/vect-disasm/tests/decode_test.rs`

**Interfaces:**
- Consumes: `iced-x86 1.21`.
- Produces:
  - `vect_disasm::Disassembler::new(bits: u32) -> Result<Disassembler, DisasmError>`
  - `vect_disasm::Disassembler::decode_at(&self, bytes: &[u8], addr: u64) -> Decoded`
  - `vect_disasm::Decoded { addr: u64, len: u8, flow: Flow, target: Option<u64>, text: String }`
  - `vect_disasm::Flow { Next, Jump, CondJump, Call, Return, IndirectJump, IndirectCall, Invalid }`

  Используется в задачах 9, 10, 11 и всей стадией A2.

- [ ] **Step 1: Написать падающий тест**

`crates/vect-disasm/tests/decode_test.rs`:

```rust
use iced_x86::code_asm::*;
use vect_disasm::{Disassembler, Flow};

const ORIGIN: u64 = 0x1_4000_1000;

fn assemble(f: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> Vec<u8> {
    let mut a = CodeAssembler::new(64).expect("64-bit assembler");
    f(&mut a).expect("assembles");
    a.assemble(ORIGIN).expect("encodes")
}

#[test]
fn a_plain_instruction_is_flow_next() {
    let code = assemble(|a| a.mov(rax, 1i64));
    let dis = Disassembler::new(64).expect("64 is a valid bitness");

    let d = dis.decode_at(&code, ORIGIN);
    assert_eq!(d.addr, ORIGIN);
    assert_eq!(d.len as usize, code.len());
    assert_eq!(d.flow, Flow::Next);
    assert_eq!(d.target, None);
}

#[test]
fn ret_is_a_return() {
    let code = assemble(|a| a.ret());
    let dis = Disassembler::new(64).expect("valid bitness");
    assert_eq!(dis.decode_at(&code, ORIGIN).flow, Flow::Return);
}

#[test]
fn a_conditional_branch_reports_its_target() {
    // jz +2 (на два байта вперёд от конца инструкции)
    let mut a = CodeAssembler::new(64).expect("assembler");
    let mut target = a.create_label();
    a.jz(target).expect("jz");
    a.nop().expect("nop");
    a.nop().expect("nop");
    a.set_label(&mut target).expect("label");
    a.ret().expect("ret");
    let code = a.assemble(ORIGIN).expect("encodes");

    let dis = Disassembler::new(64).expect("valid bitness");
    let d = dis.decode_at(&code, ORIGIN);
    assert_eq!(d.flow, Flow::CondJump);
    assert_eq!(d.target, Some(ORIGIN + d.len as u64 + 2));
}

#[test]
fn a_direct_call_reports_its_target() {
    let mut a = CodeAssembler::new(64).expect("assembler");
    let mut callee = a.create_label();
    a.call(callee).expect("call");
    a.ret().expect("ret");
    a.set_label(&mut callee).expect("label");
    a.ret().expect("ret");
    let code = a.assemble(ORIGIN).expect("encodes");

    let dis = Disassembler::new(64).expect("valid bitness");
    let d = dis.decode_at(&code, ORIGIN);
    assert_eq!(d.flow, Flow::Call);
    assert!(d.target.is_some());
}

#[test]
fn an_indirect_call_has_no_static_target() {
    let code = assemble(|a| a.call(rax));
    let dis = Disassembler::new(64).expect("valid bitness");

    let d = dis.decode_at(&code, ORIGIN);
    assert_eq!(d.flow, Flow::IndirectCall);
    assert_eq!(d.target, None, "an indirect target is not statically known");
}

#[test]
fn garbage_decodes_as_invalid_with_a_nonzero_length() {
    let dis = Disassembler::new(64).expect("valid bitness");
    // 0xFF 0xFF — не образует валидной инструкции.
    let d = dis.decode_at(&[0xFF, 0xFF], ORIGIN);
    assert_eq!(d.flow, Flow::Invalid);
    assert!(d.len > 0, "an invalid instruction must still advance the cursor");
}

#[test]
fn an_empty_slice_is_invalid_rather_than_a_panic() {
    let dis = Disassembler::new(64).expect("valid bitness");
    let d = dis.decode_at(&[], ORIGIN);
    assert_eq!(d.flow, Flow::Invalid);
}

#[test]
fn an_unsupported_bitness_is_an_error() {
    assert!(Disassembler::new(8).is_err());
}
```

- [ ] **Step 2: Запустить и убедиться, что падает**

Run: `cargo test -p vect-disasm`
Expected: FAIL — крейта нет.

- [ ] **Step 3: Создать `crates/vect-disasm/Cargo.toml`**

```toml
[package]
name = "vect-disasm"
version.workspace      = true
edition.workspace      = true
rust-version.workspace = true
authors.workspace      = true
license.workspace      = true
publish.workspace      = true

[dependencies]
iced-x86.workspace  = true
thiserror.workspace = true

[dev-dependencies]
# Тесты собирают инструкции вручную. Тот же крейт, что уже в зависимостях,
# так что это фича, а не новая зависимость — тот же приём, что в remu64.
iced-x86 = { workspace = true, features = ["code_asm"] }
```

- [ ] **Step 4: Реализовать**

`crates/vect-disasm/src/lib.rs`:

```rust
//! Дизассемблер: единственное место в VectRE, кроме `vect-lift`, которое знает,
//! что существует x86.
//!
//! Отдельно от лифтера намеренно. Листинг, поиск сигнатур и SimHash по опкодам
//! нужны без лифтинга; и это ровно та граница, на которой после слияния
//! пристыкуется remu64, декодирующий тем же `iced-x86 1.21`.

#![forbid(unsafe_code)]

use iced_x86::{Decoder, DecoderOptions, FlowControl, Formatter, Instruction, NasmFormatter};

#[derive(Debug, thiserror::Error)]
pub enum DisasmError {
    #[error("unsupported bitness {0}: expected 16, 32 or 64")]
    UnsupportedBitness(u32),
}

/// Что инструкция делает с потоком управления.
///
/// Огрублённая проекция `iced_x86::FlowControl`: восстановлению CFG важно
/// различать «есть ли статически известная цель» и «продолжается ли поток
/// дальше», а не полный список причин.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flow {
    /// Поток продолжается на следующей инструкции.
    Next,
    /// Безусловный переход по известному адресу.
    Jump,
    /// Условный переход: поток идёт и на цель, и на следующую инструкцию.
    CondJump,
    /// Вызов по известному адресу; поток возвращается на следующую инструкцию.
    Call,
    /// Возврат: поток обрывается.
    Return,
    /// Переход по вычисляемому адресу — цель статически неизвестна.
    IndirectJump,
    /// Вызов по вычисляемому адресу.
    IndirectCall,
    /// Байты не образуют инструкции.
    Invalid,
}

impl Flow {
    /// Продолжается ли поток на следующей инструкции.
    pub fn falls_through(self) -> bool {
        matches!(self, Flow::Next | Flow::CondJump | Flow::Call | Flow::IndirectCall)
    }

    /// Заканчивает ли эта инструкция базовый блок.
    pub fn terminates_block(self) -> bool {
        !matches!(self, Flow::Next | Flow::Call | Flow::IndirectCall)
    }
}

/// Одна декодированная инструкция в том виде, в каком её потребляет анализ.
#[derive(Debug, Clone)]
pub struct Decoded {
    pub addr: u64,
    pub len: u8,
    pub flow: Flow,
    /// Статически известная цель перехода или вызова.
    pub target: Option<u64>,
    /// Текст в синтаксисе NASM — для листинга и сообщений.
    pub text: String,
}

impl Decoded {
    /// Адрес следующей инструкции.
    ///
    /// `saturating`, а не `+`: адрес приходит из образа, чья база не
    /// ограничена ничем, и инструкция у самого потолка адресного пространства
    /// иначе роняет нас переполнением. Насыщение здесь — верный ответ: за
    /// `u64::MAX` следующей инструкции нет, и вызывающий отбросит этот адрес
    /// как неисполняемый. Вызывающие обязаны считать `next_addr() <= addr`
    /// концом обхода — см. `recover_cfg`.
    pub fn next_addr(&self) -> u64 {
        self.addr.saturating_add(u64::from(self.len))
    }
}

pub struct Disassembler {
    bits: u32,
}

impl Disassembler {
    pub fn new(bits: u32) -> Result<Self, DisasmError> {
        match bits {
            16 | 32 | 64 => Ok(Self { bits }),
            other => Err(DisasmError::UnsupportedBitness(other)),
        }
    }

    pub fn bits(&self) -> u32 {
        self.bits
    }

    /// Декодировать одну инструкцию из начала `bytes`, считая, что она лежит по
    /// адресу `addr`.
    ///
    /// Никогда не отказывает: нерасшифруемые байты возвращаются как
    /// [`Flow::Invalid`] с ненулевой длиной. Отказ здесь заставил бы каждого
    /// вызывающего решать, на сколько сдвинуться, а решение везде одно.
    pub fn decode_at(&self, bytes: &[u8], addr: u64) -> Decoded {
        if bytes.is_empty() {
            return Decoded {
                addr,
                len: 1,
                flow: Flow::Invalid,
                target: None,
                text: "(no bytes)".into(),
            };
        }

        let mut decoder = Decoder::with_ip(self.bits, bytes, addr, DecoderOptions::NONE);
        let mut insn = Instruction::default();
        decoder.decode_out(&mut insn);

        if insn.is_invalid() {
            return Decoded {
                addr,
                len: 1,
                flow: Flow::Invalid,
                target: None,
                text: "(bad)".into(),
            };
        }

        let flow = match insn.flow_control() {
            FlowControl::Next => Flow::Next,
            FlowControl::UnconditionalBranch => Flow::Jump,
            FlowControl::ConditionalBranch => Flow::CondJump,
            FlowControl::Call => Flow::Call,
            FlowControl::Return => Flow::Return,
            FlowControl::IndirectBranch => Flow::IndirectJump,
            FlowControl::IndirectCall => Flow::IndirectCall,
            // Прерывание, `xbegin` и исключение обрывают линейный поток так, что
            // статически продолжить его нечем. Для восстановления CFG это то же
            // самое, что косвенный переход без известной цели.
            FlowControl::Interrupt
            | FlowControl::XbeginXabortXend
            | FlowControl::Exception => Flow::IndirectJump,
        };

        let target = matches!(flow, Flow::Jump | Flow::CondJump | Flow::Call)
            .then(|| insn.near_branch_target())
            .filter(|&t| t != 0);

        let mut text = String::new();
        NasmFormatter::new().format(&insn, &mut text);

        Decoded {
            addr,
            len: insn.len() as u8,
            flow,
            target,
            text,
        }
    }
}
```

- [ ] **Step 5: Запустить и убедиться, что проходит**

Run: `cargo test -p vect-disasm`
Expected: PASS — восемь тестов.

- [ ] **Step 6: Коммит**

```bash
git add crates/vect-disasm
git commit -m "Disassembler: the projection of FlowControl that CFG recovery actually needs"
```

---

## Task 8: `vect-ir` — структуры CFG

**Files:**
- Create: `crates/vect-ir/Cargo.toml`
- Create: `crates/vect-ir/src/lib.rs`
- Create: `crates/vect-ir/src/cfg.rs`
- Test: `crates/vect-ir/tests/cfg_test.rs`

**Interfaces:**
- Consumes: ничего (крейт не знает про x86 — Global Constraints).
- Produces:
  - `vect_ir::BlockId(u32)` с `index() -> usize`
  - `vect_ir::BasicBlock { start: u64, end: u64, succs: SmallVec<[BlockId; 2]> }`
  - `vect_ir::Cfg` с `entry()`, `block(BlockId)`, `block_at(u64)`, `blocks()`, `len()`, `is_empty()`
  - `vect_ir::CfgBuilder` с `new(entry_addr)`, `add_block(start, end)`, `add_edge(from, to)`, `build()`

  Используется в задачах 9, 10, 11 и всей стадией A3.

- [ ] **Step 1: Написать падающий тест**

`crates/vect-ir/tests/cfg_test.rs`:

```rust
use vect_ir::CfgBuilder;

#[test]
fn a_diamond_has_four_blocks_and_the_edges_that_make_it_one() {
    //   entry ──┬──> then ──┐
    //           └──> else ──┴──> join
    let mut b = CfgBuilder::new(0x1000);
    let entry = b.add_block(0x1000, 0x1010);
    let then_ = b.add_block(0x1010, 0x1020);
    let else_ = b.add_block(0x1020, 0x1030);
    let join = b.add_block(0x1030, 0x1040);
    b.add_edge(entry, then_);
    b.add_edge(entry, else_);
    b.add_edge(then_, join);
    b.add_edge(else_, join);
    let cfg = b.build();

    assert_eq!(cfg.len(), 4);
    assert_eq!(cfg.entry(), Some(entry));
    assert_eq!(cfg.block(entry).succs.len(), 2);
    assert_eq!(cfg.block(join).succs.len(), 0);
}

#[test]
fn an_empty_builder_yields_a_graph_with_no_entry_rather_than_a_dangling_one() {
    // Пустой граф — законное значение: `recover_cfg` возвращает его для точки
    // входа, которая не является кодом. Раз входного блока нет, `entry()`
    // обязан сказать `None`, а не выдать индекс, по которому `block()`
    // запаникует.
    let cfg = CfgBuilder::new(0x1000).build();

    assert!(cfg.is_empty());
    assert_eq!(cfg.entry(), None);
    assert_eq!(cfg.block_at(0x1000), None);
}

#[test]
fn block_at_finds_the_block_containing_an_address_not_only_its_start() {
    let mut b = CfgBuilder::new(0x1000);
    let first = b.add_block(0x1000, 0x1010);
    let second = b.add_block(0x1010, 0x1020);
    let cfg = b.build();

    assert_eq!(cfg.block_at(0x1000), Some(first));
    assert_eq!(cfg.block_at(0x1008), Some(first), "an address inside the block");
    assert_eq!(cfg.block_at(0x1010), Some(second), "end is exclusive");
    assert_eq!(cfg.block_at(0x0FFF), None);
    assert_eq!(cfg.block_at(0x1020), None);
}

#[test]
fn a_duplicate_edge_is_recorded_once() {
    // `jz` на собственную следующую инструкцию даёт две одинаковые дуги.
    // В CFG это одна дуга, иначе счёт предшественников поедет.
    let mut b = CfgBuilder::new(0x1000);
    let one = b.add_block(0x1000, 0x1010);
    let two = b.add_block(0x1010, 0x1020);
    b.add_edge(one, two);
    b.add_edge(one, two);
    let cfg = b.build();

    // Проверяем не только количество: строитель, который просто выбрасывает
    // каждую вторую дугу независимо от цели, дал бы ту же единицу.
    assert_eq!(cfg.block(one).succs.len(), 1);
    assert_eq!(cfg.block(one).succs[0], two);
}
```

- [ ] **Step 2: Запустить и убедиться, что падает**

Run: `cargo test -p vect-ir`
Expected: FAIL — крейта нет.

- [ ] **Step 3: Создать `crates/vect-ir/Cargo.toml`**

```toml
[package]
name = "vect-ir"
version.workspace      = true
edition.workspace      = true
rust-version.workspace = true
authors.workspace      = true
license.workspace      = true
publish.workspace      = true

[dependencies]
rustc-hash.workspace = true
smallvec.workspace   = true
```

- [ ] **Step 4: Реализовать**

`crates/vect-ir/src/cfg.rs`:

```rust
use rustc_hash::FxHashMap;
use smallvec::SmallVec;

/// Индекс блока в арене CFG.
///
/// `u32`, а не указатель: граф хранится плоско, обход идёт линейно по кэшу, а
/// клонирование CFG для «а что если» — это `memcpy`, а не обход структуры.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BlockId(u32);

impl BlockId {
    pub fn index(self) -> usize {
        self.0 as usize
    }
}

/// Базовый блок: полуинтервал адресов `[start, end)` и его преемники.
///
/// `SmallVec<[BlockId; 2]>`, потому что у подавляющего большинства блоков
/// ноль, один или два преемника; куча выделяется только под таблицу переходов.
#[derive(Debug, Clone)]
pub struct BasicBlock {
    pub start: u64,
    pub end: u64,
    pub succs: SmallVec<[BlockId; 2]>,
}

/// Граф потока управления одной функции.
#[derive(Debug, Clone)]
pub struct Cfg {
    blocks: Vec<BasicBlock>,
    entry: Option<BlockId>,
    /// Начало блока → его идентификатор. Заполняется один раз при `build`.
    by_start: FxHashMap<u64, BlockId>,
}

impl Cfg {
    /// Входной блок, если он есть.
    ///
    /// `Option`, а не `BlockId`, потому что пустой граф — законное значение:
    /// `recover_cfg` возвращает его для точки входа, которая не является
    /// исполняемым кодом. У такого графа входного блока не существует, и
    /// подпись обязана это признавать. Возврат `BlockId(0)` «за неимением
    /// лучшего» превращал бы `cfg.block(cfg.entry())` в панику при обращении —
    /// то есть переносил бы ошибку с места, где её видно, туда, где не видно.
    pub fn entry(&self) -> Option<BlockId> {
        self.entry
    }

    /// Блок по идентификатору.
    ///
    /// # Panics
    ///
    /// Паникует, если `id` получен от другого графа. Плоская арена — решение
    /// ради скорости обхода, и поколенческих меток у идентификаторов нет; но
    /// `BlockId` не сконструировать снаружи — единственный источник —
    /// [`CfgBuilder::add_block`], — так что перепутать графы можно только
    /// намеренно.
    pub fn block(&self, id: BlockId) -> &BasicBlock {
        &self.blocks[id.index()]
    }

    pub fn len(&self) -> usize {
        self.blocks.len()
    }

    pub fn is_empty(&self) -> bool {
        self.blocks.is_empty()
    }

    pub fn blocks(&self) -> impl Iterator<Item = (BlockId, &BasicBlock)> {
        self.blocks
            .iter()
            .enumerate()
            .map(|(i, b)| (BlockId(i as u32), b))
    }

    /// Блок, содержащий `addr`, — не только тот, что с него начинается.
    ///
    /// Это то, что нужно для «показать, откуда взялась эта строка»: адрес из
    /// середины блока встречается чаще, чем его начало.
    pub fn block_at(&self, addr: u64) -> Option<BlockId> {
        if let Some(&id) = self.by_start.get(&addr) {
            return Some(id);
        }
        self.blocks
            .iter()
            .position(|b| (b.start..b.end).contains(&addr))
            .map(|i| BlockId(i as u32))
    }
}

/// Накопитель CFG.
///
/// Отдельно от `Cfg`, потому что готовый граф неизменяем: анализы получают
/// снимок, а не структуру, которую кто-то ещё может дописать.
pub struct CfgBuilder {
    blocks: Vec<BasicBlock>,
    entry_addr: u64,
}

impl CfgBuilder {
    pub fn new(entry_addr: u64) -> Self {
        Self { blocks: Vec::new(), entry_addr }
    }

    pub fn add_block(&mut self, start: u64, end: u64) -> BlockId {
        let id = BlockId(self.blocks.len() as u32);
        self.blocks.push(BasicBlock { start, end, succs: SmallVec::new() });
        id
    }

    /// Добавить дугу. Повторная дуга между теми же блоками игнорируется.
    pub fn add_edge(&mut self, from: BlockId, to: BlockId) {
        let succs = &mut self.blocks[from.index()].succs;
        if !succs.contains(&to) {
            succs.push(to);
        }
    }

    pub fn build(self) -> Cfg {
        let by_start = self
            .blocks
            .iter()
            .enumerate()
            .map(|(i, b)| (b.start, BlockId(i as u32)))
            .collect();

        // Блок, начинающийся с точки входа, — если он есть. Его может не быть:
        // у функции, чья точка входа не декодировалась, блоков нет вовсе.
        // Именно поэтому `entry` здесь `Option`, а не «нулевой за неимением
        // лучшего»: индекс, не указывающий ни на что, паникует не здесь, а у
        // того, кто им воспользуется.
        let entry = self
            .blocks
            .iter()
            .position(|b| b.start == self.entry_addr)
            .map(|i| BlockId(i as u32));

        Cfg { blocks: self.blocks, entry, by_start }
    }
}
```

`crates/vect-ir/src/lib.rs`:

```rust
//! Структуры промежуточного представления.
//!
//! Этот крейт не знает, что существует x86, и не должен узнать: знание об
//! архитектуре живёт в `vect-disasm` и `vect-lift`. Здесь только структуры
//! данных — никакой логики анализа.

#![forbid(unsafe_code)]

mod cfg;

pub use cfg::{BasicBlock, BlockId, Cfg, CfgBuilder};
```

- [ ] **Step 5: Запустить и убедиться, что проходит**

Run: `cargo test -p vect-ir`
Expected: PASS — три теста.

- [ ] **Step 6: Коммит**

```bash
git add crates/vect-ir
git commit -m "CFG in a flat arena: u32 indices, no Box, no knowledge of x86"
```

---

## Task 9: `vect-analysis` — восстановление CFG одной функции

**Files:**
- Create: `crates/vect-analysis/Cargo.toml`
- Create: `crates/vect-analysis/src/lib.rs`
- Create: `crates/vect-analysis/src/code_source.rs`
- Create: `crates/vect-analysis/src/cfg_recovery.rs`
- Test: `crates/vect-analysis/tests/cfg_recovery_test.rs`

**Interfaces:**
- Consumes: `vect_disasm::{Disassembler, Flow}` (Task 7), `vect_ir::{Cfg, CfgBuilder, BlockId}` (Task 8).
- Produces:
  - `vect_analysis::CodeSource` — трейт с `bytes_at(&self, u64, usize) -> Option<&[u8]>` и `is_executable(&self, u64) -> bool`
  - `vect_analysis::recover_cfg(code: &dyn CodeSource, dis: &Disassembler, entry: u64, limit: Option<u64>) -> Cfg`

  Используется в задачах 10, 11 и стадией A3 (там же обретёт SSA).

**Почему через трейт, а не через `Image`.** Ядро анализа обязано быть чистой функцией от явных входов, без базы данных и без знания формата образа (Global Constraints, спек §5.3). Это то, что позволит в A4 обернуть его в запрос `salsa` одной строкой — и то, что делает тест возможным на голом срезе байтов.

- [ ] **Step 1: Написать падающий тест**

`crates/vect-analysis/tests/cfg_recovery_test.rs`:

```rust
use iced_x86::code_asm::*;
use vect_analysis::{CodeSource, recover_cfg};
use vect_disasm::Disassembler;

const ORIGIN: u64 = 0x1_4000_1000;

/// Простейший источник кода: один срез, лежащий по фиксированному адресу.
struct Slice {
    base: u64,
    bytes: Vec<u8>,
}

impl CodeSource for Slice {
    fn bytes_at(&self, addr: u64, len: usize) -> Option<&[u8]> {
        let off = usize::try_from(addr.checked_sub(self.base)?).ok()?;
        let end = off.checked_add(len)?;
        (end <= self.bytes.len()).then(|| &self.bytes[off..end])
    }

    fn is_executable(&self, addr: u64) -> bool {
        (self.base..self.base + self.bytes.len() as u64).contains(&addr)
    }
}

fn source(f: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> Slice {
    let mut a = CodeAssembler::new(64).expect("assembler");
    f(&mut a).expect("assembles");
    Slice { base: ORIGIN, bytes: a.assemble(ORIGIN).expect("encodes") }
}

#[test]
fn a_straight_line_function_is_one_block() {
    let code = source(|a| {
        a.mov(rax, 1i64)?;
        // `2i32`, а не `2i64`: у `add r64` нет формы с 64-битным
        // непосредственным операндом — он единственный у `mov` (movabs).
        // Кодируется как `add rax, 2` со знаковым расширением imm32.
        a.add(rax, 2i32)?;
        a.ret()
    });
    let dis = Disassembler::new(64).expect("valid bitness");

    let cfg = recover_cfg(&code, &dis, ORIGIN, None);
    assert_eq!(cfg.len(), 1);
    let entry = cfg.entry().expect("a one-block graph has an entry");
    assert_eq!(cfg.block(entry).start, ORIGIN);
    assert!(cfg.block(entry).succs.is_empty(), "ret has no successor");
}

#[test]
fn a_conditional_branch_splits_into_three_blocks() {
    let mut a = CodeAssembler::new(64).expect("assembler");
    let mut taken = a.create_label();
    a.test(rax, rax).expect("test");
    a.jz(taken).expect("jz");
    a.mov(rax, 1i64).expect("mov");     // fallthrough
    a.ret().expect("ret");
    a.set_label(&mut taken).expect("label");
    a.mov(rax, 2i64).expect("mov");     // taken
    a.ret().expect("ret");
    let code = Slice { base: ORIGIN, bytes: a.assemble(ORIGIN).expect("encodes") };

    let dis = Disassembler::new(64).expect("valid bitness");
    let cfg = recover_cfg(&code, &dis, ORIGIN, None);

    assert_eq!(cfg.len(), 3, "head, fallthrough, taken");
    let entry = cfg.entry().expect("a non-empty graph has an entry");
    assert_eq!(cfg.block(entry).succs.len(), 2);
}

#[test]
fn a_jump_backwards_closes_a_loop_without_looping_forever() {
    let mut a = CodeAssembler::new(64).expect("assembler");
    let mut top = a.create_label();
    a.set_label(&mut top).expect("label");
    a.dec(rax).expect("dec");
    a.jnz(top).expect("jnz");
    a.ret().expect("ret");
    let code = Slice { base: ORIGIN, bytes: a.assemble(ORIGIN).expect("encodes") };

    let dis = Disassembler::new(64).expect("valid bitness");
    let cfg = recover_cfg(&code, &dis, ORIGIN, None);

    let entry = cfg.entry().expect("a non-empty graph has an entry");
    assert!(
        cfg.block(entry).succs.contains(&entry),
        "the loop head is its own successor"
    );
}

#[test]
fn a_call_does_not_leave_the_function() {
    let mut a = CodeAssembler::new(64).expect("assembler");
    let mut callee = a.create_label();
    a.call(callee).expect("call");
    a.ret().expect("ret");
    a.set_label(&mut callee).expect("label");
    a.ret().expect("ret");
    let code = Slice { base: ORIGIN, bytes: a.assemble(ORIGIN).expect("encodes") };

    let dis = Disassembler::new(64).expect("valid bitness");
    let cfg = recover_cfg(&code, &dis, ORIGIN, None);

    // Тело вызываемого — отдельная функция, а не блок этой. Один блок:
    // `call` + `ret`, потому что `call` не завершает базовый блок.
    assert_eq!(cfg.len(), 1);
}

#[test]
fn recovery_stops_at_the_limit_even_if_the_code_runs_on() {
    let code = source(|a| {
        a.nop()?;
        a.nop()?;
        a.nop()?;
        a.ret()
    });
    let dis = Disassembler::new(64).expect("valid bitness");

    // Граница из `.pdata` обрезает функцию раньше, чем встретится `ret`.
    let cfg = recover_cfg(&code, &dis, ORIGIN, Some(ORIGIN + 2));
    assert_eq!(cfg.len(), 1);
    let entry = cfg.entry().expect("a one-block graph has an entry");
    assert!(cfg.block(entry).end <= ORIGIN + 2);
}

#[test]
fn an_entry_outside_the_code_yields_an_empty_graph() {
    let code = source(|a| a.ret());
    let dis = Disassembler::new(64).expect("valid bitness");

    let cfg = recover_cfg(&code, &dis, ORIGIN + 0x1_0000, None);
    assert!(cfg.is_empty());
}
```

- [ ] **Step 2: Запустить и убедиться, что падает**

Run: `cargo test -p vect-analysis`
Expected: FAIL — крейта нет.

- [ ] **Step 3: Создать `crates/vect-analysis/Cargo.toml`**

```toml
[package]
name = "vect-analysis"
version.workspace      = true
edition.workspace      = true
rust-version.workspace = true
authors.workspace      = true
license.workspace      = true
publish.workspace      = true

[dependencies]
vect-disasm.workspace = true
vect-ir.workspace     = true
rustc-hash.workspace  = true

[dev-dependencies]
iced-x86 = { workspace = true, features = ["code_asm"] }
```

- [ ] **Step 4: Реализовать трейт**

`crates/vect-analysis/src/code_source.rs`:

```rust
/// Откуда анализ берёт байты.
///
/// Трейт, а не `vect_image::Image`, по двум причинам, и обе структурные:
/// ядро анализа обязано быть чистой функцией от явных входов (иначе его нельзя
/// будет обернуть в запрос `salsa` на стадии A4), и тест обязан уметь подать
/// голый срез, а не собирать ради него PE.
pub trait CodeSource {
    /// `len` байт по адресу `addr`, или `None`, если диапазон не помещается.
    fn bytes_at(&self, addr: u64, len: usize) -> Option<&[u8]>;

    /// Лежит ли `addr` в исполняемой области.
    fn is_executable(&self, addr: u64) -> bool;
}
```

- [ ] **Step 5: Реализовать восстановление CFG**

`crates/vect-analysis/src/cfg_recovery.rs`:

```rust
use rustc_hash::{FxHashMap, FxHashSet};
use vect_disasm::{Disassembler, Flow};
use vect_ir::{BlockId, Cfg, CfgBuilder};

use crate::CodeSource;

/// Сколько байт максимум пробуем декодировать за одну инструкцию.
/// Длиннее валидной инструкции x86 не бывает.
const MAX_INSN: usize = 15;

/// Восстановить CFG функции, начинающейся в `entry`, рекурсивным спуском.
///
/// `limit` — верхняя граница функции, когда она известна из `.pdata`. Без него
/// спуск идёт, пока поток не оборвётся: у функции без `ret` (хвостовой вызов,
/// `noreturn`) это правильное поведение, а вот у функции, чей последний байт
/// упирается в следующую, — нет, и там граница обязательна.
///
/// **Два прохода, а не один.** Первый находит все адреса, куда управление может
/// прийти; второй режет по ним. Одним проходом это не делается: переход назад,
/// в середину уже разобранного блока, обязан этот блок расколоть, а к моменту
/// его обнаружения блок уже записан.
pub fn recover_cfg(
    code: &dyn CodeSource,
    dis: &Disassembler,
    entry: u64,
    limit: Option<u64>,
) -> Cfg {
    let within = |addr: u64| code.is_executable(addr) && limit.is_none_or(|l| addr < l);

    if !within(entry) {
        return CfgBuilder::new(entry).build();
    }

    // ── Проход 1: линейный спуск, сбор лидеров ───────────────────────────────
    let mut leaders: FxHashSet<u64> = FxHashSet::default();
    leaders.insert(entry);

    // Для каждого адреса инструкции — её длина и поток. Заполняется один раз и
    // переиспользуется вторым проходом, чтобы не декодировать дважды.
    let mut insns: FxHashMap<u64, (u8, Flow, Option<u64>)> = FxHashMap::default();

    let mut queue = vec![entry];
    let mut seen: FxHashSet<u64> = FxHashSet::default();

    while let Some(mut addr) = queue.pop() {
        loop {
            if !within(addr) || !seen.insert(addr) {
                break;
            }
            let Some(bytes) = window(code, addr, limit) else { break };
            let d = dis.decode_at(bytes, addr);
            insns.insert(addr, (d.len, d.flow, d.target));

            if d.flow == Flow::Invalid {
                break;
            }

            if let Some(target) = d.target {
                if matches!(d.flow, Flow::Jump | Flow::CondJump) && within(target) {
                    leaders.insert(target);
                    queue.push(target);
                }
            }

            let next = d.next_addr();
            if d.flow.terminates_block() {
                // Блок кончился. У условного перехода поток продолжается и на
                // следующей инструкции — она становится отдельным лидером; у
                // `jmp`, `ret` и косвенного перехода следующая инструкция
                // достижима только чужой дугой, и сами мы её не заводим.
                if d.flow.falls_through() && within(next) {
                    leaders.insert(next);
                    queue.push(next);
                }
                break;
            }
            addr = next;
        }
    }

    // ── Проход 2: нарезка блоков по лидерам ──────────────────────────────────
    let mut sorted: Vec<u64> = leaders.iter().copied().filter(|a| insns.contains_key(a)).collect();
    sorted.sort_unstable();

    let mut builder = CfgBuilder::new(entry);
    let mut id_of: FxHashMap<u64, BlockId> = FxHashMap::default();
    // Дуги накапливаются по адресам и проставляются после, когда все блоки уже
    // получили идентификаторы.
    let mut edges: Vec<(u64, u64)> = Vec::new();

    for &start in &sorted {
        let mut addr = start;
        let end = loop {
            let Some(&(len, flow, target)) = insns.get(&addr) else {
                break addr;
            };
            let next = addr.saturating_add(u64::from(len));
            if next <= addr {
                // Инструкция нулевой длины или адрес у самого потолка `u64`:
                // и то и другое означает, что курсор не двинется, а цикл
                // никогда не кончится. Ни одно из двух не должно случаться,
                // но «не должно» — не то, на чём стоит вешать зависание.
                break next;
            }

            if flow == Flow::Invalid {
                break next;
            }
            if let Some(target) = target {
                if matches!(flow, Flow::Jump | Flow::CondJump) && leaders.contains(&target) {
                    edges.push((start, target));
                }
            }
            if flow.terminates_block() {
                if flow.falls_through() && leaders.contains(&next) {
                    edges.push((start, next));
                }
                break next;
            }
            // Следующая инструкция — лидер, значит здесь блок кончается и
            // передаёт управление ей.
            if leaders.contains(&next) {
                edges.push((start, next));
                break next;
            }
            addr = next;
        };

        id_of.insert(start, builder.add_block(start, end));
    }

    for (from, to) in edges {
        if let (Some(&f), Some(&t)) = (id_of.get(&from), id_of.get(&to)) {
            builder.add_edge(f, t);
        }
    }

    builder.build()
}

/// Окно байтов под одну инструкцию: до 15 байт, обрезанное границей функции и
/// концом доступной памяти.
fn window<'a>(code: &'a dyn CodeSource, addr: u64, limit: Option<u64>) -> Option<&'a [u8]> {
    let mut want = MAX_INSN;
    if let Some(limit) = limit {
        want = want.min(usize::try_from(limit.saturating_sub(addr)).unwrap_or(MAX_INSN));
    }
    // У последней инструкции образа полных 15 байт может не быть — сужаем окно,
    // пока что-то не отдастся.
    (1..=want).rev().find_map(|n| code.bytes_at(addr, n))
}
```

`crates/vect-analysis/src/lib.rs`:

```rust
//! Анализы. Каждый — обычная функция от явных входов: ни базы данных, ни
//! лайфтаймов, ни знания о формате образа.
//!
//! Это не стилистическое предпочтение, а условие стадии A4: обернуть чистую
//! функцию в запрос `salsa` стоит одной строки, а вытащить её обратно из
//! запроса — переписывания.

#![forbid(unsafe_code)]

mod cfg_recovery;
mod code_source;

pub use cfg_recovery::recover_cfg;
pub use code_source::CodeSource;
```

- [ ] **Step 6: Запустить и убедиться, что проходит**

Run: `cargo test -p vect-analysis --test cfg_recovery_test`
Expected: PASS — шесть тестов.

- [ ] **Step 7: Коммит**

```bash
git add crates/vect-analysis
git commit -m "CFG recovery in two passes, because a backward jump splits a block already written"
```

---

## Task 10: `vect-analysis` — обнаружение функций во всём образе

**Files:**
- Create: `crates/vect-analysis/src/discovery.rs`
- Modify: `crates/vect-analysis/src/lib.rs`
- Test: `crates/vect-analysis/tests/discovery_test.rs`

**Interfaces:**
- Consumes: `CodeSource`, `recover_cfg` (Task 9), `Disassembler` (Task 7).
- Produces: `vect_analysis::discover_functions(code: &dyn CodeSource, dis: &Disassembler, seeds: &[u64], bounds: &[(u64, u64)]) -> Vec<u64>`. Используется в задаче 11.

**Порядок источников затравок** (спек §9): `.pdata` — карта самого компилятора; экспорты и точка входа; затем цели прямых `call`, найденные спуском. Косвенные вызовы в A1 не разрешаются — это работа таблиц переходов и CFG-таблицы `/guard:cf` на более поздней стадии.

- [ ] **Step 1: Написать падающий тест**

`crates/vect-analysis/tests/discovery_test.rs`:

```rust
use iced_x86::code_asm::*;
use vect_analysis::{CodeSource, discover_functions};
use vect_disasm::Disassembler;

const ORIGIN: u64 = 0x1_4000_1000;

struct Slice {
    base: u64,
    bytes: Vec<u8>,
}

impl CodeSource for Slice {
    fn bytes_at(&self, addr: u64, len: usize) -> Option<&[u8]> {
        let off = usize::try_from(addr.checked_sub(self.base)?).ok()?;
        let end = off.checked_add(len)?;
        (end <= self.bytes.len()).then(|| &self.bytes[off..end])
    }

    fn is_executable(&self, addr: u64) -> bool {
        (self.base..self.base + self.bytes.len() as u64).contains(&addr)
    }
}

#[test]
fn a_direct_call_makes_its_target_a_function() {
    let mut a = CodeAssembler::new(64).expect("assembler");
    let mut callee = a.create_label();
    a.call(callee).expect("call");
    a.ret().expect("ret");
    a.set_label(&mut callee).expect("label");
    a.mov(rax, 7i64).expect("mov");
    a.ret().expect("ret");
    let code = Slice { base: ORIGIN, bytes: a.assemble(ORIGIN).expect("encodes") };

    let dis = Disassembler::new(64).expect("valid bitness");
    let found = discover_functions(&code, &dis, &[ORIGIN], &[]);

    assert_eq!(found.len(), 2, "the entry and the thing it calls");
    assert_eq!(found[0], ORIGIN);
    assert!(found[1] > ORIGIN);
}

#[test]
fn results_are_sorted_and_deduplicated() {
    let mut a = CodeAssembler::new(64).expect("assembler");
    let mut callee = a.create_label();
    a.call(callee).expect("first call");
    a.call(callee).expect("second call to the same place");
    a.ret().expect("ret");
    a.set_label(&mut callee).expect("label");
    a.ret().expect("ret");
    let code = Slice { base: ORIGIN, bytes: a.assemble(ORIGIN).expect("encodes") };

    let dis = Disassembler::new(64).expect("valid bitness");
    let found = discover_functions(&code, &dis, &[ORIGIN], &[]);

    assert_eq!(found.len(), 2);
    assert!(found.windows(2).all(|w| w[0] < w[1]), "sorted, no duplicates");
}

#[test]
fn pdata_bounds_are_seeds_on_their_own() {
    // Функция, на которую никто не ссылается, но которую объявляет `.pdata`.
    // Спуск её бы не нашёл — а компилятор про неё знает.
    let mut a = CodeAssembler::new(64).expect("assembler");
    a.ret().expect("ret");
    a.nop().expect("padding");
    a.mov(rax, 1i64).expect("orphan body");
    a.ret().expect("ret");
    let bytes = a.assemble(ORIGIN).expect("encodes");
    let orphan = ORIGIN + 2;
    let code = Slice { base: ORIGIN, bytes };

    let dis = Disassembler::new(64).expect("valid bitness");
    let found = discover_functions(&code, &dis, &[ORIGIN], &[(orphan, orphan + 8)]);

    assert!(found.contains(&ORIGIN));
    assert!(found.contains(&orphan), ".pdata declares it, so it is a function");
}

#[test]
fn a_seed_outside_executable_memory_is_dropped() {
    let code = Slice {
        base: ORIGIN,
        bytes: CodeAssembler::new(64)
            .and_then(|mut a| {
                a.ret()?;
                a.assemble(ORIGIN)
            })
            .expect("encodes"),
    };
    let dis = Disassembler::new(64).expect("valid bitness");

    let found = discover_functions(&code, &dis, &[ORIGIN, ORIGIN + 0x10_0000], &[]);
    assert_eq!(found, vec![ORIGIN]);
}

#[test]
fn no_seeds_means_no_functions_rather_than_a_linear_sweep() {
    let code = Slice {
        base: ORIGIN,
        bytes: CodeAssembler::new(64)
            .and_then(|mut a| {
                a.ret()?;
                a.assemble(ORIGIN)
            })
            .expect("encodes"),
    };
    let dis = Disassembler::new(64).expect("valid bitness");

    assert!(discover_functions(&code, &dis, &[], &[]).is_empty());
}
```

- [ ] **Step 2: Запустить и убедиться, что падает**

Run: `cargo test -p vect-analysis --test discovery_test`
Expected: FAIL — `unresolved import vect_analysis::discover_functions`.

- [ ] **Step 3: Реализовать**

`crates/vect-analysis/src/discovery.rs`:

```rust
use rustc_hash::FxHashSet;
use vect_disasm::{Disassembler, Flow};
use vect_ir::Cfg;

use crate::{CodeSource, recover_cfg};

/// Найти начала функций образа.
///
/// `seeds` — точка входа и экспорты; `bounds` — пары `(начало, конец)` из
/// `.pdata`. Каждое начало из `bounds` само по себе является затравкой: у
/// функции, на которую никто не ссылается прямо, других свидетельств нет, а
/// компилятор про неё знает.
///
/// **Только прямые вызовы.** Косвенные цели в A1 не разрешаются: для этого
/// нужны таблицы переходов и таблица `/guard:cf`, и это отдельная работа.
/// Здесь важнее не выдумать функцию там, где её нет: ложное начало отравляет
/// весь анализ ниже по течению.
///
/// **Никакого линейного прочёсывания.** Пустой список затравок даёт пустой
/// результат, а не попытку разобрать всю секцию: линейная развёртка на
/// данных внутри `.text` производит мусорные функции пачками.
pub fn discover_functions(
    code: &dyn CodeSource,
    dis: &Disassembler,
    seeds: &[u64],
    bounds: &[(u64, u64)],
) -> Vec<u64> {
    let mut found: FxHashSet<u64> = FxHashSet::default();
    let mut queue: Vec<u64> = Vec::new();

    for &addr in seeds.iter().chain(bounds.iter().map(|(start, _)| start)) {
        if code.is_executable(addr) && found.insert(addr) {
            queue.push(addr);
        }
    }

    while let Some(start) = queue.pop() {
        let limit = bounds
            .iter()
            .find(|(begin, _)| *begin == start)
            .map(|(_, end)| *end);
        let cfg = recover_cfg(code, dis, start, limit);

        for target in direct_call_targets(code, dis, &cfg) {
            if code.is_executable(target) && found.insert(target) {
                queue.push(target);
            }
        }
    }

    let mut out: Vec<u64> = found.into_iter().collect();
    out.sort_unstable();
    out
}

/// Цели прямых `call` внутри уже построенного CFG.
fn direct_call_targets(code: &dyn CodeSource, dis: &Disassembler, cfg: &Cfg) -> Vec<u64> {
    let mut out = Vec::new();

    for (_, block) in cfg.blocks() {
        let mut addr = block.start;
        while addr < block.end {
            // Окно сужается у самого конца блока — там полных 15 байт может не
            // быть, и это нормальный случай, а не ошибка.
            let Some(bytes) = (1..=15usize)
                .rev()
                .find_map(|n| code.bytes_at(addr, n))
            else {
                break;
            };
            let d = dis.decode_at(bytes, addr);
            if d.flow == Flow::Call {
                if let Some(target) = d.target {
                    out.push(target);
                }
            }
            if d.len == 0 {
                break;
            }
            addr = d.next_addr();
        }
    }

    out
}
```

Добавить в `crates/vect-analysis/src/lib.rs`:

```rust
mod discovery;

pub use discovery::discover_functions;
```

- [ ] **Step 4: Запустить и убедиться, что проходит**

Run: `cargo test -p vect-analysis`
Expected: PASS — все тесты обоих файлов.

- [ ] **Step 5: Коммит**

```bash
git add crates/vect-analysis
git commit -m "Function discovery from seeds, and no linear sweep to invent the rest"
```

---

## Task 11: `vect-cli` — и проверка на настоящей DLL

**Files:**
- Create: `crates/vect-cli/Cargo.toml`
- Create: `crates/vect-cli/src/main.rs`
- Modify: `crates/vect-image/src/lib.rs` (реализация `CodeSource` для `Image`)
- Modify: `crates/vect-image/Cargo.toml` (зависимость на `vect-analysis`)
- Test: `crates/vect-cli/tests/real_image_test.rs`

**Interfaces:**
- Consumes: всё предыдущее.
- Produces: бинарь `vectre` с командами `functions <path>` и `cfg <path> <addr>`.

**Почему `CodeSource` для `Image` реализуется здесь, а не в задаче 3.** Раньше было не на чем: трейт появился только в задаче 9. Реализация живёт в `vect-image`, потому что зависимость направлена туда — `vect-analysis` не должен знать про образы.

- [ ] **Step 1: Написать падающий тест**

`crates/vect-cli/tests/real_image_test.rs`:

```rust
//! Host-oracle: тот же приём, что в `rdex/tests/pe_image_host_oracle.rs`.
//! Проверяет не эталонное значение, а то, что на настоящих образах ничего не
//! разваливается и результат правдоподобен. Синтетическая фикстура этого
//! доказать не может — у неё три секции и одна инструкция.

use std::path::Path;

use vect_analysis::{discover_functions, recover_cfg};
use vect_disasm::Disassembler;
use vect_image::Image;

/// Небольшие системные DLL, присутствующие на любой современной Windows.
const SAMPLES_64: &[&str] = &[
    r"C:\Windows\System32\wintrust.dll",
    r"C:\Windows\System32\netapi32.dll",
];
const SAMPLES_32: &[&str] = &[r"C:\Windows\SysWOW64\wintrust.dll"];

fn check(path: &str) {
    if !Path::new(path).exists() {
        eprintln!("skipping {path}: not present on this host");
        return;
    }
    let file = std::fs::read(path).expect("readable");
    let image = Image::open(&file).expect("a system DLL is a valid PE");
    let dis = Disassembler::new(image.bits()).expect("32 or 64");

    let bounds: Vec<(u64, u64)> = image
        .function_bounds()
        .iter()
        .map(|b| (b.start, b.end))
        .collect();
    let mut seeds: Vec<u64> = image.exports().iter().map(|e| e.addr).collect();
    seeds.extend(image.entry_point());

    let functions = discover_functions(&image, &dis, &seeds, &bounds);
    assert!(
        functions.len() > 50,
        "{path}: found only {} functions, which is not plausible",
        functions.len()
    );

    // CFG первых полусотни функций строится и непуст.
    for &start in functions.iter().take(50) {
        let limit = bounds.iter().find(|(b, _)| *b == start).map(|(_, e)| *e);
        let cfg = recover_cfg(&image, &dis, start, limit);
        assert!(!cfg.is_empty(), "{path}: empty CFG at {start:#x}");
    }
}

#[test]
fn x64_system_dlls_yield_plausible_function_sets() {
    for path in SAMPLES_64 {
        check(path);
    }
}

#[test]
fn x86_system_dlls_yield_plausible_function_sets() {
    // На x86 `.pdata` нет — весь набор приходит из экспортов и спуска. Это тот
    // путь, которым пойдёт половина целевых образов.
    for path in SAMPLES_32 {
        check(path);
    }
}
```

- [ ] **Step 2: Запустить и убедиться, что падает**

Run: `cargo test -p vect-cli`
Expected: FAIL — крейта нет, и `Image` не реализует `CodeSource`.

- [ ] **Step 3: Реализовать `CodeSource` для `Image`**

Добавить в `crates/vect-image/Cargo.toml`:

```toml
vect-analysis.workspace = true
```

Добавить в конец `crates/vect-image/src/pe.rs`:

```rust
/// Образ как источник кода для анализов.
///
/// Направление зависимости именно такое: `vect-image` знает про
/// `vect-analysis`, а не наоборот. Анализ не должен знать, что бывают форматы
/// образов, — иначе его нельзя будет прогнать на голом срезе в тесте.
impl vect_analysis::CodeSource for Image {
    fn bytes_at(&self, addr: u64, len: usize) -> Option<&[u8]> {
        Image::bytes_at(self, addr, len)
    }

    fn is_executable(&self, addr: u64) -> bool {
        Image::is_executable(self, addr)
    }
}
```

- [ ] **Step 4: Создать `crates/vect-cli/Cargo.toml`**

```toml
[package]
name = "vect-cli"
version.workspace      = true
edition.workspace      = true
rust-version.workspace = true
authors.workspace      = true
license.workspace      = true
publish.workspace      = true

[[bin]]
name = "vectre"
path = "src/main.rs"

[dependencies]
vect-image.workspace    = true
vect-disasm.workspace   = true
vect-analysis.workspace = true
vect-ir.workspace       = true
anyhow.workspace        = true
clap.workspace          = true
```

- [ ] **Step 5: Реализовать CLI**

`crates/vect-cli/src/main.rs`:

```rust
//! Командная строка VectRE.
//!
//! На стадии A1 это ещё не «зеркало запросов» из спека §2 — query-движка нет.
//! Но команды выбраны те, что зеркалом станут: `functions` и `cfg` — это
//! будущие запросы `func_starts` и `cfg(func)`, и переименовывать их потом не
//! придётся.

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use vect_analysis::{discover_functions, recover_cfg};
use vect_disasm::Disassembler;
use vect_image::Image;

#[derive(Parser)]
#[command(name = "vectre", version, about = "VectRE — reverse engineering engine")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Перечислить найденные функции.
    Functions {
        /// Путь к PE-образу.
        path: String,
    },
    /// Напечатать CFG одной функции.
    Cfg {
        path: String,
        /// Адрес начала функции, например `0x140001000`.
        #[arg(value_parser = parse_addr)]
        addr: u64,
    },
}

fn parse_addr(s: &str) -> Result<u64, String> {
    let t = s.trim_start_matches("0x").trim_start_matches("0X");
    u64::from_str_radix(t, 16).map_err(|e| format!("not a hex address: {e}"))
}

fn main() -> Result<()> {
    match Cli::parse().command {
        Command::Functions { path } => functions(&path),
        Command::Cfg { path, addr } => cfg(&path, addr),
    }
}

/// Загрузить образ и собрать всё, что служит затравками.
fn load(path: &str) -> Result<(Image, Disassembler, Vec<u64>, Vec<(u64, u64)>)> {
    let file = std::fs::read(path).with_context(|| format!("reading {path}"))?;
    let image = Image::open(&file).with_context(|| format!("parsing {path}"))?;
    let dis = Disassembler::new(image.bits())?;

    let bounds = image
        .function_bounds()
        .iter()
        .map(|b| (b.start, b.end))
        .collect();
    let mut seeds: Vec<u64> = image.exports().iter().map(|e| e.addr).collect();
    seeds.extend(image.entry_point());

    Ok((image, dis, seeds, bounds))
}

fn functions(path: &str) -> Result<()> {
    let (image, dis, seeds, bounds) = load(path)?;
    let found = discover_functions(&image, &dis, &seeds, &bounds);

    println!(
        "{path}: {}-bit, base {:#x}, {} functions",
        image.bits(),
        image.base(),
        found.len()
    );
    for addr in found {
        println!("  {addr:#018x}");
    }
    Ok(())
}

fn cfg(path: &str, addr: u64) -> Result<()> {
    let (image, dis, _, bounds) = load(path)?;
    let limit = bounds.iter().find(|(b, _)| *b == addr).map(|(_, e)| *e);
    let cfg = recover_cfg(&image, &dis, addr, limit);

    if cfg.is_empty() {
        bail!("{addr:#x} is not executable code in {path}");
    }

    println!("{addr:#x}: {} blocks", cfg.len());
    for (id, block) in cfg.blocks() {
        let succs: Vec<String> = block
            .succs
            .iter()
            .map(|s| format!("{:#x}", cfg.block(*s).start))
            .collect();
        let marker = if Some(id) == cfg.entry() { "*" } else { " " };
        println!(
            "{marker} {:#x}..{:#x} -> [{}]",
            block.start,
            block.end,
            succs.join(", ")
        );
    }
    Ok(())
}
```

- [ ] **Step 6: Запустить тесты и убедиться, что проходят**

Run: `cargo test --workspace`
Expected: PASS. Host-oracle тесты пропускают отсутствующие на машине DLL с сообщением, а не падают.

- [ ] **Step 7: Проверить руками на настоящем образе**

```bash
cargo run -p vect-cli -- functions "C:\Windows\System32\wintrust.dll" | head -20
cargo run -p vect-cli -- cfg "C:\Windows\System32\wintrust.dll" 0x<адрес из вывода выше>
```

Что проверять глазами:
- число функций правдоподобно (сотни, не единицы и не сотни тысяч);
- у CFG есть блоки, дуги указывают на существующие адреса, входной блок помечен `*`;
- на `SysWOW64\wintrust.dll` (32 бита) функции тоже находятся, хотя `.pdata` там нет.

- [ ] **Step 8: Прогнать линтеры**

Run: `cargo clippy --workspace --all-targets -- -D warnings && cargo fmt --all --check`
Expected: чисто.

- [ ] **Step 9: Коммит**

```bash
git add crates Cargo.toml
git commit -m "vectre functions and vectre cfg, checked against DLLs nobody wrote for us"
```

---

## Что даёт A1 и чего в нём нет

**Есть:** открытие PE обеих разрядностей, границы функций из `.pdata`, экспорты, дизассемблер, обнаружение функций, CFG, CLI, свойство «парсер не паникует».

**Нет намеренно:**

| Чего нет | Где появится |
|---|---|
| VIR, лифтер, интерпретатор, оракул 1 | A2 |
| SSA, схлопывание флагов, оракул 2 | A3 |
| `vect-db`, инкрементальность, оракул кэша | A4 |
| таблицы переходов, `/guard:cf`, косвенные цели | A2 (нужен лифтер) |
| PDB, типы, демангл | стадия C |
| MCP | стадия F |

**Передано в A2 финальным ревью ветки.** Три вещи признаны настоящими и отложены осознанно:

1. **Экспорты по ординалу не становятся затравками.** `vect-image::exports()` перечисляет только
   именованные. На x86, где `.pdata` не существует, экспорты — единственный источник затравок,
   поэтому функция, экспортированная лишь по ординалу, просто теряется. Это функциональная
   дыра, а не недосмотр реализации: задача 5 была так сформулирована.
2. **`vect-image` зависит от `vect-analysis`,** чтобы держать `impl CodeSource for Image`. Ребро
   ациклично, но развёрнуто против диаграммы §3 спека и втягивает `iced-x86` в замыкание
   зависимостей парсера враждебного ввода. Правильный дом трейта — листовой крейт, которого
   ещё нет; переносить дважды дороже, чем один раз.
3. **`Decoded.text` не читает никто,** а `NasmFormatter` строит строку на каждом декодировании.
   Форму этого типа определит лифтер — решать сейчас значит гадать, а менять после того, как
   на него обопрётся A2, дороже.

**Предел алгоритма, найденный ревью задачи 9.** Спуск по лидерам режет блоки только на
границах инструкций, до которых дошёл сам обход. Переход, целящийся **внутрь** уже
разобранной инструкции — типичный приём обфускации, где один и тот же байт читается как
хвост одной инструкции и как начало другой, — такой границей не является, и на выходе
получаются два блока с перекрывающимися диапазонами. Это свойство спуска по лидерам как
такового, а не дефект реализации: тем же страдают все дизассемблеры без отдельного
разрешения перекрытий. Чинится это не здесь: правильное место — стадия G (деобфускация),
где перекрывающиеся потоки разбираются вместе с прочими приёмами анти-дизассемблирования.
До тех пор ограничение записано здесь и в док-комментарии `recover_cfg`.

**Открытый вопрос, который A1 не решает.** `recover_cfg` без `limit` идёт, пока поток не оборвётся. На x86, где `.pdata` нет, это значит, что функция, заканчивающаяся хвостовым вызовом, может слиться со следующей. Правильное решение — граница «до начала следующей известной функции», и оно требует, чтобы набор функций был уже известен, то есть второго прохода поверх `discover_functions`. Это осознанно отложено до A2, где появятся таблицы переходов и картина станет полнее.
