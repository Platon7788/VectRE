# Стадия A4: движок запросов `vect-db` — план реализации

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Крейт `vect-db` — единственное место, где виден salsa: входы (образ, страницы кода), ключ функции, запросы `functions`/`cfg`/`vir_low`/`vir_ssa`/переписи; CLI ходит через запросы; патч байта пересчитывает только зависимое — и оракул кэша доказывает на пяти образах, что инкрементальный результат побайтово равен пересчёту с нуля.

**Architecture:** Байты кода лежат в базе страницами по 4096 + 15 байт нахлёста (одна инструкция никогда не рвётся между страницами, и каждый `bytes_at` зависит ровно от одной страницы). `PageSource` реализует `CodeSource` над базой, так что ядра A1–A3 не меняются и базу не видят. Запросы — `#[salsa::tracked(returns(ref))]` по строчке на ядро; результаты получают `PartialEq` ради отката даты. Патч — `set_bytes` одной страницы. Счётчик пересчётов — события `WillExecute`. Оракул кэша — свежая база на патченных байтах против инкрементальной.

**Tech Stack:** Rust stable 1.98, edition 2024 · `salsa 0.28.2` (проверен по исходникам в `~/.cargo/registry/src/*/salsa-0.28.2`) · `rustc-hash` · `thiserror` · `clap`

**Spec:** `docs/superpowers/specs/2026-09-12-stage-a4-query-engine-design.md`

**Предшественник:** `docs/superpowers/plans/2026-09-12-stage-a3-ssa.md` (A3, слита в `master`), журнал `docs/superpowers/journals/2026-09-12-stage-a3-journal.md`.

## Global Constraints

- **Rust stable только.** `rust-version = "1.98"`, `edition = "2024"`.
- **salsa виден только в `vect-db`.** Ни один другой крейт не импортирует `salsa`; ядра (`vect-analysis`, `vect-lift`, …) получают `&dyn CodeSource` и структуры, никогда `&dyn Db`.
- **Ядра не меняются**, кроме `#[derive(PartialEq)]` на результатах (§5 спека).
- **`PageSource::bytes_at(addr, len)` ≡ `Image::bytes_at(addr, len)` для всех исполняемых адресов и `len ≤ 16`** — иначе CFG через базу и CFG напрямую разойдутся, и существующие тесты CLI это поймают.
- **Вывод команд `vectre` не меняется** — `real_image_test`, `census_test`, `ssa_census_test`, `ssa_real_image_test` зелёные без правок ожиданий.
- **Оракул кэша — ворота, не отчёт.** Расхождение инкрементального результата с пересчётом с нуля — дефект учёта зависимостей, пока не доказано обратное.
- **Каждая задача заканчивается зелёными** `cargo fmt --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace`.
- **Ветка `stage-a4` в основном чекауте**; коммиты по задаче; `Co-Authored-By` среда вырезает.
- **Код в плане — справочный.** Судья — тесты и оракул кэша; API salsa — по исходникам крейта (`tests/*.rs`, `examples/*`), не по памяти.

## Порядок и измерение

Метрика стадии — `vectre incremental <path> --patches 8` (задача 4): расхождений с пересчётом с нуля / доля пересчитанных `vir_ssa` на патч / время. Журнал `docs/superpowers/journals/2026-09-12-stage-a4-journal.md` создаётся в задаче 1.

## Структура файлов

| Файл | Ответственность | Задача |
|---|---|---|
| `crates/vect-db/Cargo.toml`, `src/lib.rs` | **Создать.** `Database`, `Db`, `open`, реэкспорт. | 1 |
| `crates/vect-db/src/pages.rs` | **Создать.** `Page`, `PageMap`, `PageSource`, `PAGE`/`HALO`, `patch`. | 1, 3 |
| `crates/vect-db/src/queries.rs` | **Создать.** Все `#[salsa::tracked]` запросы. | 2 |
| `crates/vect-db/src/census.rs`, `ssa_census.rs` | **Переехать** из `vect-cli/src/`, стать запросами. | 5 |
| `crates/vect-db/src/oracle.rs` | **Создать.** `compare_with_fresh`, выбор патчей. | 4 |
| `crates/vect-db/tests/*.rs` | Тесты каждой задачи; ворота. | 1–4 |
| `crates/vect-ir/src/{cfg,op,ssa,layout}.rs`, `vect-analysis/src/{lift_function,ssa_build}.rs` | `#[derive(PartialEq)]`. | 2 |
| `crates/vect-cli/src/main.rs` | Команды через базу; `incremental`. | 4, 5 |
| `Cargo.toml` (workspace) | `salsa = "0.28.2"`, `vect-db`. | 1 |
| `docs/superpowers/journals/2026-09-12-stage-a4-journal.md` | **Создать.** | 1, 6 |

---

## Task 1: Крейт `vect-db` — база, страницы, `PageSource`

**Files:**
- Create: `crates/vect-db/Cargo.toml`, `crates/vect-db/src/lib.rs`, `crates/vect-db/src/pages.rs`
- Modify: `Cargo.toml` (workspace deps: `salsa = "0.28.2"`, `vect-db = { path = "crates/vect-db" }`)
- Test: `crates/vect-db/tests/pages_test.rs`
- Create: `docs/superpowers/journals/2026-09-12-stage-a4-journal.md`

**Interfaces:**
```rust
pub const PAGE: u64 = 4096;
pub const HALO: usize = 15;                         // Disassembler::max_insn_len()
#[salsa::input] pub struct ImageInput { #[returns(ref)] pub parsed: Arc<Image> }
#[salsa::input] pub struct Page { pub start: u64, pub end: u64 /* конец секции, не страницы */, #[returns(ref)] pub bytes: Vec<u8> }
pub struct PageMap { starts: Vec<u64>, pages: Vec<Page> }  // отсортировано по start
impl PageMap { pub fn page_at(&self, addr: u64) -> Option<Page>; pub fn len(&self) -> usize; }
#[salsa::db] pub trait Db: salsa::Database { fn pages(&self) -> &PageMap; }
#[salsa::db] #[derive(Clone)] pub struct Database { storage: salsa::Storage<Self>, pages: Arc<PageMap>, executed: Arc<Mutex<Vec<String>>> }
impl Database { pub fn take_executed(&self) -> Vec<String>; }
pub fn open(file: &[u8]) -> Result<(Database, ImageInput), OpenError>;   // OpenError::{NotAPe(String)}
pub struct PageSource<'db> { db: &'db dyn Db, image: &'db Image }
impl CodeSource for PageSource<'_> { fn bytes_at(&self, addr, len) -> Option<&[u8]>; fn is_executable(&self, addr) -> bool; }
impl<'db> PageSource<'db> { pub fn new(db: &'db dyn Db, img: ImageInput) -> Self; }
```
Страницы строятся по исполняемым секциям (`Image::sections()`, `Section::executable`): для каждой секции — страницы `[s, min(s + PAGE, end))` с нахлёстом до `min(s + PAGE + HALO, end)`; байты — через `image.bytes_at(start, len)`. `bytes_at(addr, len)`: `page = page_at(addr)`; `off = addr − page.start`; `None`, если `len > HALO + 1`, или `addr + len > page.end` (конец **секции** — чтобы совпасть с `Image::bytes_at`, который через секцию не читает), или `off + len > bytes.len()`; иначе `&page.bytes(db)[off..off+len]`. `is_executable` — `image.sections().iter().any(|s| s.executable && s.contains(addr))` (то же, что делает `Image`; проверить `impl CodeSource for Image` в `vect-image` и повторить его правило дословно).

- [ ] **Step 1: Тесты** (`crates/vect-db/tests/pages_test.rs`; реальный образ — как в `census_test`: пропуск, если нет на хосте)

```rust
use vect_analysis::CodeSource;
use vect_db::{HALO, PAGE, PageSource, open};

fn notepad() -> Option<Vec<u8>> {
    let p = r"C:\Windows\System32\notepad.exe";
    std::path::Path::new(p).exists().then(|| std::fs::read(p).unwrap())
}

#[test]
fn pages_cover_every_executable_byte_and_nothing_else() {
    let Some(file) = notepad() else { return };
    let (db, img) = open(&file).unwrap();
    let image = img.parsed(&db);
    let text: Vec<_> = image.sections().iter().filter(|s| s.executable).collect();
    let expected: u64 = text.iter().map(|s| (s.end - s.start).div_ceil(PAGE)).sum();
    assert_eq!(db.pages().len() as u64, expected);
    assert!(db.pages().page_at(text[0].start).is_some());
    assert!(db.pages().page_at(text[0].start - 1).is_none() || image.sections().iter().any(|s| s.executable && s.contains(text[0].start - 1)));
}

#[test]
fn page_source_agrees_with_the_image_on_every_executable_address_and_length() {
    // Ровно то условие, при котором CFG через базу равен CFG напрямую.
    let Some(file) = notepad() else { return };
    let (db, img) = open(&file).unwrap();
    let image = img.parsed(&db);
    let src = PageSource::new(&db, img);
    for s in image.sections().iter().filter(|s| s.executable) {
        for addr in s.start..s.end {
            for len in 1..=(HALO + 1) {
                assert_eq!(src.bytes_at(addr, len), image.bytes_at(addr, len), "{addr:#x}+{len}");
            }
            assert_eq!(src.is_executable(addr), image.is_executable(addr));
        }
    }
}

#[test]
fn a_request_longer_than_the_halo_is_refused() {
    let Some(file) = notepad() else { return };
    let (db, img) = open(&file).unwrap();
    let start = img.parsed(&db).sections().iter().find(|s| s.executable).unwrap().start;
    assert!(PageSource::new(&db, img).bytes_at(start, HALO + 2).is_none());
}

#[test]
fn a_file_that_is_not_a_pe_is_an_open_error() {
    assert!(open(b"not a pe").is_err());
}
```

Перебор `addr × 16` по всему `.text` notepad (~150 КБ × 16) — секунды в debug; если дольше 20 с, шагать по адресам с шагом 7 и покрыть границы страниц явно (`start + PAGE − 8 ..= start + PAGE + 8` для каждой страницы).

- [ ] **Step 2: Провал компиляции**

- [ ] **Step 3: Реализация**

`crates/vect-db/Cargo.toml`: deps `salsa.workspace`, `vect-image`, `vect-analysis`, `vect-disasm`, `vect-lift`, `vect-ir`, `vect-vir-interp`, `rustc-hash`, `thiserror`.

`lib.rs`:

```rust
//! Фасад над salsa — единственное место в VectRE, где salsa виден.
//!
//! Ядра (`vect-analysis`, `vect-lift`) — чистые функции от явных входов; здесь
//! каждая становится запросом одной строкой: вытянуть вход, позвать ядро.
//! Апгрейд salsa стоит правки этого крейта и ничего больше (спек §5.3).

#![forbid(unsafe_code)]

mod pages;
mod queries;   // Task 2

pub use pages::{HALO, PAGE, Page, PageMap, PageSource, patch};
pub use queries::*;

use std::sync::{Arc, Mutex};
use vect_image::Image;

#[salsa::input]
pub struct ImageInput {
    #[returns(ref)]
    pub parsed: Arc<Image>,
}

#[salsa::db]
pub trait Db: salsa::Database {
    fn pages(&self) -> &PageMap;
}

#[salsa::db]
#[derive(Clone)]
pub struct Database {
    storage: salsa::Storage<Self>,
    pages: Arc<PageMap>,
    /// Имена запросов, которые исполнялись (событие `WillExecute`), — счётчик
    /// пересчётов для оракула кэша. Собираются всегда: дёшево, и это то, что
    /// делает инкрементальность числом, а не впечатлением.
    executed: Arc<Mutex<Vec<String>>>,
}

#[salsa::db]
impl salsa::Database for Database {}

#[salsa::db]
impl Db for Database {
    fn pages(&self) -> &PageMap { &self.pages }
}

#[derive(Debug, thiserror::Error)]
pub enum OpenError {
    #[error("not a PE image: {0}")]
    NotAPe(String),
}

pub fn open(file: &[u8]) -> Result<(Database, ImageInput), OpenError> {
    let image = Arc::new(Image::open(file).map_err(|e| OpenError::NotAPe(e.to_string()))?);
    let executed: Arc<Mutex<Vec<String>>> = Default::default();
    let storage = salsa::Storage::new(Some(Box::new({
        let executed = executed.clone();
        move |event: salsa::Event| {
            if let salsa::EventKind::WillExecute { database_key } = event.kind {
                executed.lock().unwrap().push(format!("{database_key:?}"));
            }
        }
    })));
    let mut db = Database { storage, pages: Arc::new(PageMap::default()), executed };
    let img = ImageInput::new(&db, image.clone()); // затем set durability HIGH — см. ниже
    let pages = PageMap::build(&mut db, &image);
    db.pages = Arc::new(pages);
    Ok((db, img))
}
```

Длительность: `ImageInput::new` — поле `parsed` получит `Durability::LOW` по умолчанию; поднять сразу: `img.set_parsed(&mut db).with_durability(salsa::Durability::HIGH).to(image.clone())` (сеттер требует `&mut Database`; см. `tests/input_field_durability.rs` в salsa — там же видно, есть ли конструктор с длительностью; если у `new` есть builder-форма `ImageInput::builder(...).parsed_durability(HIGH).new(db)` — использовать её). То же для страниц: `Page::new(...)` затем `set_bytes(...).with_durability(HIGH)` или builder.

Имя запроса в событии: `format!("{database_key:?}")` даёт `Debug` ключа — содержит имя функции (`vir_ssa(Id(…))`); тест проверяет `contains("vir_ssa")`. Если `Debug` ключа в 0.28.2 печатает только индексы — взять `db.ingredient_debug_name(database_key.ingredient_index())` (есть в `salsa::Database`) и записать в журнал, какая форма сработала.

`pages.rs`: `PageMap::build(db, image)` — обход исполняемых секций; `page_at` — `partition_point` по `starts`; `PageSource` как в интерфейсе; `patch` — задача 3 (заглушка не нужна: функция появится там).

- [ ] **Step 4: Зелёный; журнал; коммит**

```bash
git commit -m "Give the analyses a database: code pages as inputs, and a source that reads them"
```

---

## Task 2: Запросы

**Files:**
- Create: `crates/vect-db/src/queries.rs`
- Modify: `crates/vect-ir/src/{cfg.rs, op.rs, ssa.rs, layout.rs}`, `crates/vect-analysis/src/{lift_function.rs, ssa_build.rs}` — `#[derive(PartialEq)]` (и `Eq` где выводится)
- Test: `crates/vect-db/tests/queries_test.rs`

**Interfaces:**
```rust
#[salsa::interned] pub struct Function { pub entry: u64 }
#[salsa::tracked(returns(ref))] pub fn function_bounds(db: &dyn Db, img: ImageInput) -> Vec<(u64, u64)>;
#[salsa::tracked(returns(ref))] pub fn functions(db: &dyn Db, img: ImageInput) -> Vec<u64>;
#[salsa::tracked(returns(ref))] pub fn cfg(db: &dyn Db, img: ImageInput, f: Function) -> Cfg;
#[salsa::tracked(returns(ref))] pub fn vir_low(db: &dyn Db, img: ImageInput, f: Function) -> LiftedFunc;
#[salsa::tracked(returns(ref))] pub fn vir_ssa(db: &dyn Db, img: ImageInput, f: Function) -> Result<SsaFunc, SsaBuildError>;
pub fn disassembler(bits: u32) -> Disassembler;  // не запрос; создаётся на месте
```

- [ ] **Step 1: Тесты** — для notepad64 (и SysWOW64 notepad — 32 бита): `functions(db, img)` == `discover_functions(&image, &dis, &seeds, &bounds)` (тот же список, тот же порядок); для первых 50 функций `cfg` == `recover_cfg(&image, …, limit)` (по `PartialEq`), `vir_low` == `lift_function(...)`, `vir_ssa` == `build_ssa + run_passes` (по `PartialEq` `SsaFunc`); повторный вызов `vir_ssa` той же функции не исполняется повторно (`take_executed()` после второго вызова не содержит `vir_ssa`).

- [ ] **Step 2: Провал; Step 3: реализация**

```rust
#[salsa::tracked(returns(ref))]
pub fn functions(db: &dyn Db, img: ImageInput) -> Vec<u64> {
    let image = img.parsed(db);
    let dis = disassembler(image.bits());
    let mut seeds: Vec<u64> = image.exports().iter().map(|e| e.addr).collect();
    seeds.extend(image.entry_point());
    discover_functions(&PageSource::new(db, img), &dis, &seeds, function_bounds(db, img))
}

#[salsa::tracked(returns(ref))]
pub fn cfg(db: &dyn Db, img: ImageInput, f: Function) -> Cfg {
    let image = img.parsed(db);
    let entry = f.entry(db);
    let limit = function_bounds(db, img).iter().find(|(b, _)| *b == entry).map(|(_, e)| *e);
    recover_cfg(&PageSource::new(db, img), &disassembler(image.bits()), entry, limit)
}

#[salsa::tracked(returns(ref))]
pub fn vir_low(db: &dyn Db, img: ImageInput, f: Function) -> LiftedFunc {
    let image = img.parsed(db);
    lift_function(&PageSource::new(db, img), &disassembler(image.bits()), cfg(db, img, f), &X86Lifter::new(image.bits()))
}

#[salsa::tracked(returns(ref))]
pub fn vir_ssa(db: &dyn Db, img: ImageInput, f: Function) -> Result<SsaFunc, SsaBuildError> {
    let lifter = X86Lifter::new(img.parsed(db).bits());
    let mut ssa = build_ssa(vir_low(db, img, f), cfg(db, img, f), &lifter.layout())?;
    run_passes(&mut ssa);
    Ok(ssa)
}
```

`PartialEq`: `Cfg` (содержит `FxHashMap<u64, BlockId>` — `PartialEq` выводится для `HashMap`), `BasicBlock`, `FuncIr`, `BlockIr`, `LiftedFunc`, `Refusal` (`LiftError: PartialEq` уже), `SsaFunc`, `SsaBlock`, `RegisterLayout`, `SsaBuildError`. `Image` в `Arc` — вход, не результат; `PartialEq` не нужен. Если `Disassembler`/`X86Lifter` создавать дорого (нет — они хранят `bits`), кэш не заводить.

`Result<SsaFunc, SsaBuildError>` как результат запроса — `returns(ref)` отдаёт `&Result<…>`.

- [ ] **Step 4: Зелёный; коммит** — `git commit -m "One query per analysis: the cores stay pure, the database remembers"`

---

## Task 3: Патчи и счёт пересчётов

**Files:**
- Modify: `crates/vect-db/src/pages.rs` (`patch`)
- Test: `crates/vect-db/tests/patch_test.rs`

**Interfaces:**
```rust
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum PatchError { #[error("{0:#x} is not code")] NotCode(u64), #[error("{0:#x}+{1} crosses a page boundary")] CrossesPage(u64, usize) }
pub fn patch(db: &mut Database, addr: u64, bytes: &[u8]) -> Result<(), PatchError>;
```

- [ ] **Step 1: Тесты** (notepad64):
  1. `patching_one_byte_reexecutes_ssa_only_for_the_functions_that_read_that_page`: `vir_ssa` для всех функций; `take_executed()`; выбрать функцию `f` и байт `a` в середине блока длиной ≥ 4 (не первый байт функции, не последний блока); `patch(&mut db, a, &[0x90])`; снова `vir_ssa` для всех; `executed` содержит `vir_ssa` для функций, чей `cfg` (до патча) имел блок, накрывающий `a` (или страницу `a` — точнее: функций, чей CFG читал страницу `page_at(a)`: вычислить как «функция имеет блок, пересекающий `[page.start, page.start + PAGE + HALO)`»), и ни для одной другой; `cfg`/`vir_low` — то же множество; `functions` пересчитан (есть в `executed`), а его результат равен прежнему.
  2. `patching_the_first_bytes_of_a_page_updates_the_previous_pages_halo`: патч по `page.start + 3`; `PageSource::bytes_at(page.start − 2, 8)` (из предыдущей страницы) показывает новый байт.
  3. `a_patch_outside_code_or_across_a_page_is_an_error`.
  4. `after_a_patch_the_page_is_low_durability_and_the_rest_stay_high`: проверить через события — после патча и повторного `functions`, запрос `function_bounds` (зависит только от `ImageInput`, HIGH) **не** в `executed`.

- [ ] **Step 2: Провал; Step 3: реализация** — `patch`: `page_at(addr)`; `off`; `CrossesPage`, если `off + bytes.len() > PAGE`; новый `Vec<u8>` = старые `bytes(db)` с заменой; `page.set_bytes(db).to(new)`; если `off < HALO` — у предыдущей страницы (если есть и её `end` покрывает `addr`) заменить байты нахлёста по смещению `PAGE + off`. Длительность после `set_bytes` — salsa понижает до `LOW` сама (проверить в `tests/input_setter_preserves_durability.rs` в salsa — если сеттер **сохраняет** длительность, явно `.with_durability(Durability::LOW)`; записать, что выяснилось).

- [ ] **Step 4: Зелёный; коммит** — `git commit -m "A patch touches one page, and the database recomputes only what read it"`

---

## Task 4: Оракул кэша, `vectre incremental`, ворота, снимок

**Files:**
- Create: `crates/vect-db/src/oracle.rs`
- Modify: `crates/vect-cli/src/main.rs` (`Incremental { path, #[arg(long, default_value_t = 8)] patches: usize }`)
- Test: `crates/vect-db/tests/incremental_gate.rs`, `crates/vect-db/tests/snapshot_test.rs`

**Interfaces:**
```rust
pub struct PatchPlan { pub function: u64, pub addr: u64, pub byte: u8 }
pub fn plan_patches(db: &dyn Db, img: ImageInput, k: usize, seed: u64) -> Vec<PatchPlan>;  // детерминированно: xorshift; функция из functions(); байт из середины первого блока длиной ≥ 4; значение = старый байт ^ 0x01 (не nop, чтобы точно менять семантику)
pub struct CacheDivergence { pub function: u64, pub what: String }
pub struct IncrementalReport { pub functions: usize, pub reexecuted_ssa: usize, pub divergences: Vec<CacheDivergence>, pub census_equal: bool }
pub fn step(db: &mut Database, img: ImageInput, file: &[u8], applied: &mut Vec<PatchPlan>, next: PatchPlan) -> IncrementalReport;
```
`step`: `patch` → `take_executed()` → `vir_ssa` всех функций → счёт `vir_ssa` в `executed` → свежие байты = `file` с наложенными `applied + next` → `open` → сравнение: множество `functions` равно; для каждой функции `Display` SSA (или `format!("{e}")` ошибки) равен; `census`/`ssa_census(4)` равны (задача 5 переносит их; до неё — сравнивать только SSA и `functions`; после — расширить).

- [ ] **Step 1: Тесты** — ворота по пяти образам (`SAMPLES` как в `census_test`): `plan_patches(8, seed 0xA4_2026)`; для каждого шага `divergences.is_empty()` и `reexecuted_ssa as f64 / functions < 0.10`; печать по шагу; `assert!(any)`. Снимок: `let snap = db.clone(); std::thread::spawn(move || cfg(&snap, img, f).len()).join()` == `cfg(&db, img, f).len()` (`ImageInput`/`Function` — `Copy`, `Send`).

- [ ] **Step 2: Провал; Step 3: реализация** (`oracle.rs` + команда). Команда печатает таблицу по шагам и итог; код выхода 1 при расхождении.

- [ ] **Step 4: Прогон ворот на пяти образах в `--release`; время и доля — в журнал.** Расхождение = дефект учёта зависимостей (страница не записана как зависимость, `PartialEq` неполон, нахлёст не обновлён) — чинить в задачах 1–3, не в сравнении.

- [ ] **Step 5: Коммит** — `git commit -m "The cache is honest: after eight patches on five images, incremental equals from scratch"`

---

## Task 5: CLI через базу; переписи — запросы

**Files:**
- Move: `crates/vect-cli/src/census.rs` → `crates/vect-db/src/census.rs`; `crates/vect-cli/src/ssa_census.rs` → `crates/vect-db/src/ssa_census.rs` (функции `take` становятся `#[salsa::tracked(returns(ref))] pub fn census(db, img) -> Census` / `pub fn ssa_census(db, img, states: usize) -> SsaCensus`; `render_ssa` — в `vect-db` как обычная функция над `&SsaFunc`)
- Modify: `crates/vect-cli/src/main.rs` (все команды через `open` + запросы; `load` исчезает), `crates/vect-cli/tests/{census_test, ssa_census_test, ssa_real_image_test}.rs` (`#[path]`-включения заменяются на `vect_db::…`)
- Modify: `crates/vect-db/src/oracle.rs` — сравнение расширяется на `census`/`ssa_census`

- [ ] **Step 1:** существующие тесты CLI — как ворота: их ожидания не меняются. Добавить один тест: `vectre cfg` через базу печатает то же, что печатал (снимок вывода на входной функции notepad64 до и после — сравнить строки, полученные из функции печати, а не из процесса).
- [ ] **Step 2–3:** переезд; `census` внутри зовёт `cfg(db, img, f)`/`vir_low` — тогда перепись после патча пересчитывается только по затронутым функциям (и это проверяет оракул кэша: `census_equal`).
- [ ] **Step 4: Зелёный; коммит** — `git commit -m "The command line asks the database, and the censuses become queries"`

---

## Task 6: Закрытие

- [ ] Доккомментарии: `vect-db/src/lib.rs` (что где, правило «ядра не видят базу», `rayon` только в листовом ядре — §5.5), `vect-analysis/src/lib.rs` (то же правило со стороны ядер).
- [ ] Раздел «## Что даёт A4 и чего в нём нет» в этот план: числа `incremental` по пяти образам (доля пересчёта на патч, время, пиковая память, если измерена), «Не входит» из спека §2, follow-ups (lru; страница как единица — не функция: записать, что единица инвалидации де-факто — страница ∩ функция, и это мельче спека §5.2, но честнее).
- [ ] Журнал: итог, находки, рулинги; ledger — при закрытии.
- [ ] Ворота; коммит — `git commit -m "Say what A4 promises: one place where salsa lives, and a cache proven equal to recomputation"`.

---

## Что даёт A4 и чего в нём нет

**Что даёт.** Один крейт, где виден salsa; ядра без правок (кроме `derive`); CLI
через запросы с побайтно тем же выводом; и кэш, который доказан числом. Числа —
`vectre incremental <path> --patches 8` в `--release` на a69b3c2 (те же значения
печатают ворота `incremental_gate`; план патчей детерминирован зерном `0xA4_2026`,
и счётчики от прогона к прогону не меняются):

| образ | функций | `cfg` заново, в среднем | `vir_ssa` заново, в среднем | макс. доля SSA за патч | расхождений | переписи на последнем шаге | время (прогрев + 8 шагов) |
|---|---|---|---|---|---|---|---|
| notepad64 | 451 (→ 452 после 1-го патча) | 40,2 | 1,1 | 2 / 452 = 0,44 % | **0** | равны | 11,4 с |
| kernel32 | 2 602 | 50,2 | 0,9 | 1 / 2602 = 0,04 % | **0** | равны | 63,8 с |
| wintrust64 | 1 571 | 26,8 | 1,4 | 4 / 1571 = 0,25 % | **0** | равны | 32,1 с |
| wintrust32 | 925 | 18,5 | 1,0 | 1 / 925 = 0,11 % | **0** | равны | 25,9 с |
| notepad32 | 259 (→ 260 после 6-го патча) | 15,5 | 1,1 | 2 / 260 = 0,77 % | **0** | равны | 9,7 с |

Читается это так: патч одного байта пересчитывает `cfg`/`vir_low` у читателей
страницы (10–236 функций — все откатываются по дате, кроме одной), `vir_ssa` — почти
всегда у одной функции; порог ворот «< 10 %» перекрыт на порядок с запасом (худшее —
0,77 %). Ноль расхождений на сорока шагах и равные переписи после восьми патчей на
каждом образе — это и есть обещание стадии. Время: ворота целиком — 57,1 с в
`--release` на свободной машине (задача 5); при снятии чисел закрытия машина была
занята чужими процессами (три `find /` на 100 % CPU), и та же команда шла в 2–2,5
раза дольше (ворота — 130,5 с; шаги без прогрева 11,9 / 45,4 / 28,0 / 14,9 / 5,4 с
против 4,6 / 16,9 / 10,9 / 9,8 / 3,8 с в задаче 5). Счётчики от этого не зависят.

**Пиковая память** (`PeakWorkingSet64` процесса, опрос по 25 мс до выхода — после
выхода счётчик отдаёт ноль; `--release`):

| команда | образ | пик рабочего набора |
|---|---|---|
| `incremental --patches 8` | kernel32 | **815 МиБ** |
| `incremental --patches 8` | notepad64 | 248 МиБ |
| `ssa-census` (одна база: `cfg`, `vir_low`, `vir_ssa_raw`, `ssa_verdict`) | kernel32 | 270 МиБ |
| `census` (одна база: `cfg`, `function_census`) | kernel32 | 26 МиБ |

`incremental` — худший случай по построению: он держит *две* полные базы (живую и
свежую) со всеми мемо всех функций — `cfg`, `vir_low`, `vir_ssa_raw`, `vir_ssa`,
`function_census`, `ssa_verdict`, — то есть около 400 МиБ на базу для 2 602 функций
kernel32, ≈150 КиБ на функцию со всеми шестью мемо и записями зависимостей.
Суждение: при таком числе второй мемо SSA на функцию (`vir_ssa_raw` рядом с
`vir_ssa`, оставленный ради карты перенумерации R11, которая нужна `ssa_verdict`)
**приемлем** — это одна из шести записей на функцию, и даже полный отказ от неё
не уменьшил бы пик вдвое. Если число когда-нибудь станет неприемлемым (образ на
порядок больше kernel32 или несколько образов в одной базе, стадия D), рычаг
известен: `#[salsa::tracked(lru = N)]` на `vir_ssa_raw` — salsa оставит N последних
мемо, а остальные будет считать заново по требованию. В A4 `lru` не добавлен: спек
§2 велел сначала измерить, и измерение говорит «не сейчас».

**Не входит** (спек §2), без изменений:

| Что | Куда |
|---|---|
| Персистентность входов (redb), аннотации, undo/redo | D |
| Сигнатуры и цикличные запросы (`cycle_fn`) | B/C |
| Пул воркеров, снимки для UI, приоритет по видимости (§5.5) | E |
| Вытесняющая политика памяти (`lru`) | по измерению — см. выше |
| MCP/CLI как зеркало запросов целиком | F |

**Follow-ups**, не сделанное осознанно:

- **`lru`** — по измерению; число снято, рычаг назван, добавлять пока незачем.
- **Единица инвалидации де-факто — страница ∩ функция**, не функция. Архитектурный
  спек §5.2 говорит «функция», но `PageSource` записывает зависимость от страницы, а
  запрос — по функции, и после патча заново исполняются запросы тех функций, чьи
  инструкции лежат на тронутой странице (в среднем 15–50 из сотен и тысяч), из них
  по дате не откатывается одна. Это мельче спека и честнее: «функция» как единица
  предполагала бы, что патч в `f` трогает только `f`, а на деле читатели страницы
  проверяются все — просто дёшево. Записано здесь и в доккомментарии `vect-db`,
  спек §5.2 не правится.
- **`cargo test --workspace` в debug шёл около 15 минут** (задача 5), потому что
  интерпретатор VIR (`vect-vir-interp`) в debug медленный, а ворота A3 и A4 гоняют его
  по всем функциям пяти образов. Решено сразу после закрытия, по решению пользователя:
  `[profile.dev.package.{vect-vir-interp, remu64, iced-x86}] opt-level = 2` в
  `Cargo.toml` — 6 мин 14 с; и `-C target-cpu=x86-64-v3` в `.cargo/config.toml` как
  локальный дефолт с пометкой «убрать перед распространением» (≈ 7 % на воротах в
  release). Числа — в журнале, «Профиль сборки».
- **Слепое пятно оракула 2, унаследованное от A3**: большинство функций корпуса
  останавливаются на первом неотображённом глобале (`SameError`), и сравнение Low
  против SSA на них доказывает меньше, чем хотелось бы. A4 это не меняет и не
  ухудшает — переписи через базу печатают побайтно то же, что печатали.

---

## Самопроверка плана по спеку

| Спек | Задача |
|---|---|
| §4.1 страницы, HALO, `bytes_at` ≡ `Image::bytes_at` | 1 |
| §4.2 образ как вход HIGH | 1 |
| §4.3 `Function`, `PageSource` | 1, 2 |
| §4.4 база, `take_executed`, `Clone` | 1, 4 |
| §5 запросы, `PartialEq` результатов | 2, 5 |
| §6 патчи, нахлёст, длительность, счёт пересчётов | 3 |
| §7 оракул кэша, `incremental`, ворота, снимок | 4 |
| §8 CLI через базу, переписи — запросы | 5 |
| §9 риски: память измерить, правило про `rayon` | 6 |
