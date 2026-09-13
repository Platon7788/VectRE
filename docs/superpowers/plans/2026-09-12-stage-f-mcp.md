# Стадия F — `vect-mcp` — план реализации

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** MCP-сервер `vectre-mcp` (Streamable HTTP на `127.0.0.1`, потом stdio), инструменты которого — зеркало запросов `vect-db`: много образов, параллельные чтения из общего кэша, `patch` с инкрементальным пересчётом, долгие переписи как задачи с прогрессом и отменой; вывод для CLI-двойников побайтово равен `vectre`.

**Architecture:** Общие принтеры выносятся из `vect-cli` в новый крейт `vect-print` (CLI и MCP печатают одной функцией). Новые анализы (`listing`, `direct_calls`/`call_graph`, `imports`, `strings`) — запросы `vect-db`; `find_bytes` — функция. `vect-mcp`: `Workspace` (образы → `ImageSlot { Mutex<(Database, ImageInput)> }`), `VectServer: ServerHandler` на `rmcp 3.3` (`#[tool_router]`), чтение = снимок `db.clone()` + `spawn_blocking`, запись = мьютекс + `vect_db::patch`, читатели повторяют при `salsa::Cancelled`; `TaskManager` для переписей.

**Tech Stack:** Rust stable 1.98, edition 2024; `rmcp = "3.3.0"` (features `server`, `macros`, `schemars`, `transport-streamable-http-server`, `transport-io`; в тестах — `client`, `transport-streamable-http-client-reqwest`, `transport-child-process`), `tokio 1` (`rt-multi-thread`, `macros`, `net`, `signal`), `axum 0.8`, `tower-http` (auth-слой — нет: свой middleware из 20 строк), `schemars 1`, `serde`/`serde_json`, `base64 0.22`, `clap 4.6`.

**Spec:** `docs/superpowers/specs/2026-09-12-stage-f-mcp-design.md`

## Global Constraints

- **Rust stable только.** `rust-version = "1.98"`, `edition = "2024"`.
- **Логики анализа в сервере нет.** Инструмент = регистрация над запросом `vect-db` (или функцией `vect-db`/`vect-print`): аргументы → запрос → `Json` + текст. Новый анализ — запрос в `vect-db` с тестами по ядрам.
- **salsa виден только в `vect-db`.** `vect-mcp` и `vect-print` не импортируют `salsa`; `salsa::Cancelled` ловится через функцию `vect_db::catch_cancelled` (задача 3).
- **Вывод `vectre` не меняется.** Тесты `real_image_test`, `census_test`, `ssa_census_test`, `ssa_real_image_test`, `not_a_pe_test` зелёные без правок ожиданий; `vect-print` — извлечение, не переписывание.
- **Зеркало побайтово.** Для `functions`, `cfg`, `vir`, `ssa`, `census`, `ssa_census` текст ответа MCP равен stdout `vectre` (у `ssa_census` — без строки времени; см. задачу 4).
- **Только `127.0.0.1`.** Не-loopback `--listen` — ошибка запуска.
- **Снимок живёт внутри одного `spawn_blocking`** и никогда не ждёт мьютекса `db`. Нарушение — дедлок при `patch` (A4, `Database` doc).
- **Каждая задача заканчивается зелёными** `cargo fmt --all --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace`.
- **Ветка `stage-f` в основном чекауте**; коммиты по задаче; `Co-Authored-By` среда вырезает.
- **Код в плане — справочный.** Судья — тесты; API `rmcp` — по исходникам крейта (`~/.cargo/registry/src/*/rmcp-3.3.0/`, `examples/` в репозитории SDK), не по памяти.

## Порядок и измерение

Метрика стадии — четыре теста-ворот `vect-mcp/tests` (спек §2) и живой прогон. Журнал `docs/superpowers/journals/2026-09-12-stage-f-journal.md` создаётся в задаче 1; каждая задача дописывает `### Задача N` (что сделано, числа, отклонения от плана и почему).

## Структура файлов

```
crates/vect-print/                 # НОВЫЙ: принтеры результатов запросов (CLI и MCP)
  Cargo.toml
  src/lib.rs                       # pub fn functions/cfg/vir/ssa/census/ssa_census -> String
crates/vect-image/src/imports.rs   # НОВЫЙ: Image::imports() над rdex::pe_imports
crates/vect-db/src/
  listing_query.rs                 # НОВЫЙ: listing(db, img, f) -> Listing
  calls_query.rs                   # НОВЫЙ: direct_calls(db, img, f), call_graph(db, img)
  image_query.rs                   # НОВЫЙ: imports(db, img), strings(db, img)
  find.rs                          # НОВЫЙ: find_bytes(db, img, pattern) — функция
  lib.rs                           # re-exports; catch_cancelled
crates/vect-mcp/                   # НОВЫЙ
  Cargo.toml
  src/lib.rs                       # VectServer, ServerHandler impl, get_info
  src/workspace.rs                 # Workspace, ImageSlot, ImageId, снимок/патч
  src/tools/mod.rs                 # #[tool_router] impl VectServer — все инструменты
  src/tools/args.rs                # структуры аргументов/результатов (schemars)
  src/tools/cursor.rs              # пагинация
  src/resources.rs                 # vectre://… ресурсы
  src/tasks.rs                     # переписи как задачи
  src/http.rs                      # axum-роутер, токен, origins
  src/main.rs                      # vectre-mcp: --listen/--token/--no-token/--stdio
  tests/common/mod.rs              # поднять сервер на порту 0, клиент rmcp
  tests/mirror_test.rs             # ворота 1
  tests/concurrency_test.rs        # ворота 2, 3, «patch во время чтений»
  tests/tasks_test.rs              # ворота 4
  tests/security_test.rs           # токен, origin, не-loopback
  tests/stdio_test.rs
  tests/docs_test.rs               # docs/mcp.md ⇔ list_tools
docs/mcp.md                        # НОВЫЙ: как подключить
docs/superpowers/journals/2026-09-12-stage-f-journal.md
```

---

## Task 1: `vect-print` — принтеры общие для CLI и MCP

**Files:**
- Create: `crates/vect-print/Cargo.toml`, `crates/vect-print/src/lib.rs`
- Modify: `Cargo.toml` (workspace member + dep), `crates/vect-cli/Cargo.toml`, `crates/vect-cli/src/main.rs`, удалить `crates/vect-cli/src/render.rs`
- Modify: `crates/vect-cli/tests/real_image_test.rs` (тест `cfg_through_the_database_prints_what_the_direct_path_printed` зовёт `vect_print::cfg` вместо `render::render_cfg`)
- Create: `docs/superpowers/journals/2026-09-12-stage-f-journal.md`

**Interfaces:**
- Produces (все возвращают `String`, ровно то, что CLI печатал в stdout; ошибки CLI остаются в CLI):
  ```rust
  pub fn functions(path: &str, bits: u32, base: u64, found: &[u64]) -> String;
  pub fn cfg(addr: u64, cfg: &Cfg) -> String;                       // = бывший render::render_cfg
  pub fn vir(path: &str, bits: u32, block: &BasicBlock, src: &dyn CodeSource, dis: &Disassembler, lifter: &X86Lifter) -> String;
  pub fn ssa_header(path: &str, bits: u32, addr: u64, end: u64, blocks: usize, raw: bool) -> String;
  pub fn ssa_refusals(refused: &[Refusal]) -> String;               // строки «ОТКАЗ», которые ssa печатает перед bail
  pub use vect_db::render_ssa as ssa_body;
  pub fn census(path: &str, bits: u32, c: &Census, top: usize, intrinsics: bool) -> String;
  pub fn ssa_census(path: &str, bits: u32, c: &SsaCensus, elapsed: Option<Duration>) -> String; // None — без строки времени
  ```

- [ ] **Step 1: Прочитать текущие команды** — `crates/vect-cli/src/main.rs` функции `functions`, `cfg`, `vir`, `ssa`, `census`, `ssa_census` и `src/render.rs`. Каждая печатает `println!`; задача — перенести **тексты дословно** в функции, возвращающие `String` (`use std::fmt::Write`), а CLI оставить `print!("{}", …)` и свои `bail!`.

- [ ] **Step 2: Крейт**

`crates/vect-print/Cargo.toml`:
```toml
[package]
name = "vect-print"
version = "0.1.0"
edition = "2024"
rust-version = "1.98"

[dependencies]
vect-ir = { path = "../vect-ir" }
vect-db = { path = "../vect-db" }
vect-disasm = { path = "../vect-disasm" }
vect-lift = { path = "../vect-lift" }
vect-analysis = { path = "../vect-analysis" }
```
В корневом `Cargo.toml`: добавить в `members` и `vect-print = { path = "crates/vect-print" }` в `[workspace.dependencies]` (как остальные `vect-*`).

- [ ] **Step 3: Тест на извлечение (пишется первым)** — `crates/vect-cli/tests/real_image_test.rs`: существующий тест сравнения `render_cfg` меняется на `vect_print::cfg`; добавить тест, что `vect_print::ssa_census(path, bits, &c, None)` **не содержит** подстроки `"за "` (строка времени) и что с `Some(d)` содержит. Запустить: `cargo test -p vect-cli --test real_image_test` — FAIL (крейта нет).

- [ ] **Step 4: Реализация `vect-print/src/lib.rs`** — перенос текстов. Сигнатура `vir` берёт всё, что нужно для обхода блока, чтобы логика обхода (декод → лифт → печать) была в **одном** месте; CLI `vir` становится: открыть, взять `cfg`, `block`, собрать `src/dis/lifter`, `print!("{}", vect_print::vir(...))`. Для `ssa_census`: строка `"  … за {:.1} с"` (проверить точный формат в CLI) печатается только при `Some(elapsed)`.

Пример для `functions`:
```rust
pub fn functions(path: &str, bits: u32, base: u64, found: &[u64]) -> String {
    let mut s = format!("{path}: {bits}-bit, base {base:#x}, {} functions\n", found.len());
    for addr in found {
        let _ = writeln!(s, "  {addr:#018x}");
    }
    s
}
```

- [ ] **Step 5: CLI через `vect-print`** — `main.rs` без `println!` в этих шести командах (только `print!("{}", …)` и `bail!`); удалить `render.rs`; `vect-cli/Cargo.toml` += `vect-print`.

- [ ] **Step 6: Ворота** — `cargo fmt --all --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test -p vect-cli -p vect-print` — все CLI-тесты зелёные без правок ожиданий. Затем `cargo test --workspace`.

- [ ] **Step 7: Журнал** — создать `docs/superpowers/journals/2026-09-12-stage-f-journal.md` (шапка как у A4: спек, план, ветка, база) и `### Задача 1`.

- [ ] **Step 8: Commit** — `git commit -m "One printer for the CLI and the server: vect-print holds the text, vectre only prints it"`.

---

## Task 2: Новые запросы `vect-db`: `listing`, `direct_calls`/`call_graph`, `imports`, `strings`, `find_bytes`

**Files:**
- Create: `crates/vect-image/src/imports.rs`; Modify: `crates/vect-image/src/lib.rs` (`pub use imports::Import`)
- Modify: `crates/vect-analysis/src/discovery.rs` — `pub fn direct_call_targets` (сделать `pub`, добавить доккомментарий; логика не меняется); `crates/vect-analysis/src/lib.rs` — `pub use discovery::direct_call_targets`
- Create: `crates/vect-db/src/listing_query.rs`, `calls_query.rs`, `image_query.rs`, `find.rs`; Modify: `crates/vect-db/src/lib.rs` (модули, re-exports)
- Test: `crates/vect-db/tests/listing_test.rs`, `calls_test.rs`, `image_query_test.rs`, `find_test.rs`; `crates/vect-image/tests/imports_test.rs`

**Interfaces:**
- Produces:
  ```rust
  // vect-image
  pub struct Import { pub dll: String, pub name: Option<String>, pub ordinal: Option<u16>, pub iat_addr: u64 }
  impl Image { pub fn imports(&self) -> Vec<Import> }               // отсортировано по iat_addr
  // vect-db
  #[derive(Clone, Debug, PartialEq, Eq)] pub struct Insn { pub addr: u64, pub bytes: Vec<u8>, pub text: String }
  #[derive(Clone, Debug, PartialEq, Eq)] pub struct ListingBlock { pub start: u64, pub end: u64, pub insns: Vec<Insn>, pub succs: Vec<u64> }
  #[derive(Clone, Debug, PartialEq, Eq)] pub struct Listing { pub blocks: Vec<ListingBlock> }   // блоки по возрастанию start
  #[salsa::tracked(returns(ref))] pub fn listing<'db>(db, img, f: Function<'db>) -> Listing;
  #[salsa::tracked(returns(ref))] pub fn direct_calls<'db>(db, img, f: Function<'db>) -> Vec<u64>;  // отсортировано, без дублей
  #[derive(Clone, Debug, PartialEq, Eq, Default)] pub struct CallGraph { pub callees: BTreeMap<u64, Vec<u64>>, pub callers: BTreeMap<u64, Vec<u64>> }
  #[salsa::tracked(returns(ref))] pub fn call_graph(db, img) -> CallGraph;
  #[salsa::tracked(returns(ref))] pub fn imports(db, img) -> Vec<Import>;
  #[derive(Clone, Debug, PartialEq, Eq)] pub struct FoundString { pub addr: u64, pub kind: StringKind, pub text: String }
  #[derive(Clone, Copy, Debug, PartialEq, Eq)] pub enum StringKind { Ascii, Utf16 }
  #[salsa::tracked(returns(ref))] pub fn strings(db, img) -> Vec<FoundString>;   // min_len 4, по возрастанию addr
  pub fn find_bytes(db: &dyn Db, img: ImageInput, pattern: &Pattern) -> Vec<u64>;  // по исполняемым секциям
  pub struct Pattern(Vec<Option<u8>>); impl FromStr for Pattern { type Err = PatternError; }  // "48 8b ?? 05"
  ```

- [ ] **Step 1: Тесты первыми** (все — `cargo test -p vect-db --test <name>` FAIL «нет функции»):

`listing_test.rs`:
```rust
#[test]
fn the_listing_of_the_entry_function_matches_vir_addresses_and_text() {
    let file = std::fs::read(r"C:\Windows\System32\notepad.exe").unwrap();
    let (db, img) = vect_db::open(&file).unwrap();
    let entry = img.parsed(&db).entry_point().unwrap();
    let f = vect_db::queries::Function::new(&db, entry);
    let l = vect_db::listing(&db, img, f);
    let cfg = vect_db::queries::cfg(&db, img, f);
    assert_eq!(l.blocks.len(), cfg.blocks().len());
    // Первый блок: адреса и текст те же, что печатает `vectre vir` (ядро одно — Decoded::text).
    let first = &l.blocks[0];
    let vir = vect_print::vir(/* path */ "x", 64, cfg.block(cfg.entry().unwrap()), &vect_db::PageSource::new(&db, img), &vect_db::queries::disassembler(64), &vect_lift::X86Lifter::new(64));
    for insn in &first.insns {
        assert!(vir.contains(&format!("{:#018x}  {}", insn.addr, insn.text)), "{:#x} {}", insn.addr, insn.text);
    }
    // Байты — те же страницы.
    let src = vect_db::PageSource::new(&db, img);
    for insn in &first.insns {
        assert_eq!(src.bytes_at(insn.addr, insn.bytes.len()).unwrap(), &insn.bytes[..]);
    }
}
```
(`vect-db` получает `vect-print` и `vect-lift` как dev-dependency.)

`calls_test.rs`: `call_graph` симметричен и равен свёртке `direct_calls`:
```rust
let g = vect_db::call_graph(&db, img);
for (caller, callees) in &g.callees {
    for callee in callees { assert!(g.callers[callee].contains(caller)); }
    assert_eq!(callees, vect_db::direct_calls(&db, img, Function::new(&db, *caller)));
}
let edges: usize = g.callees.values().map(Vec::len).sum();
assert!(edges > 100, "notepad64 has hundreds of direct calls, got {edges}");
```
плюс тест инкрементальности (как `census_patch_test`): после `call_graph` и патча одного байта в теле функции `take_executed()` содержит `direct_calls` только для функций, чей `cfg` пересчитался, и `call_graph` ровно один раз.

`image_query_test.rs`: `imports` notepad64 содержит `Import { dll: "KERNEL32.dll", name: Some("GetProcAddress"), .. }` (регистр DLL — как в образе; сравнивать `eq_ignore_ascii_case`); `strings` notepad64 содержит `FoundString { kind: Utf16, text: "Notepad", .. }`-подобную (искать `text.contains("Notepad")` и `kind == Utf16`); все строки `len() >= 4`; адреса по возрастанию.

`find_test.rs`: `Pattern::from_str("48 8b ?? 05")` — 4 элемента, третий `None`; `"4g"` и `"48 8"` — `Err`; `find_bytes` по первым 4 байтам точки входа notepad64 находит адрес точки входа; поиск шаблона с `??` находит надмножество точного.

`crates/vect-image/tests/imports_test.rs`: notepad64 — `imports().iter().any(|i| i.dll.eq_ignore_ascii_case("KERNEL32.dll") && i.name.as_deref() == Some("GetProcAddress"))`; notepad32 — то же; `iat_addr` уникальны и внутри образа.

- [ ] **Step 2: `Image::imports`** — над `rdex::pe_imports::read_pe_imports(&self.pe)` (прочитать `../remu64/rdex/src/pe_imports.rs`: структуру `PeImport` и её поля; VA IAT = `base + rva`). Ошибка чтения импортов (нет директории) — пустой `Vec`, не ошибка: у образа без импортов список пуст.

- [ ] **Step 3: `listing`** — по `cfg(db, img, f)`: для каждого блока обход как в `vect_print::vir` (`PageSource::bytes_at(at, max_insn_len)` → `decode_at` → `next_addr`, обрыв при `at <= decoded.addr`), `Insn { addr, bytes: bytes[..len].to_vec(), text: decoded.text }`; `succs` — адреса начала блоков-преемников.

- [ ] **Step 4: `direct_calls`/`call_graph`** — `direct_calls` = `direct_call_targets(&PageSource, &disassembler(bits), cfg(db, img, f))`, отсортировать, `dedup`; `call_graph` — свёртка по `functions`: `callees[f] = direct_calls(f)` (только цели, которые есть в `functions` — иначе `callers` ссылался бы на не-функции; отфильтрованные цели считаются в журнал), `callers` — инверсия, векторы отсортированы.

- [ ] **Step 5: `imports`/`strings`** — `imports` = `img.parsed(db).imports()`; `strings` — по всем секциям (`parsed.sections()`, байты `parsed.bytes_at(start, end - start)`): ASCII — runs печатных `0x20..=0x7e` длиной ≥ 4 с терминатором `\0` **или** концом run; UTF-16LE — runs пар `(печатный, 0x00)` длиной ≥ 4. Обе — один проход; результат по возрастанию `addr`.

- [ ] **Step 6: `find_bytes`** — `Pattern: FromStr` (токены через пробел, `??` = любой байт, иначе ровно две hex-цифры). Поиск читает байты **страницами базы**, а не из `Image`: `db.pages().page_at(addr)` → `page.bytes(db)` (страница + нахлёст `HALO` — совпадения через границу страницы видны, если `pattern.len() ≤ HALO + 1`; длиннее — `PatternError::TooLong`), так патчи видны поиску. Не запрос: результат зависит от шаблона, а не только от входов. Тест «после `patch` новые байты находятся, старые — нет» обязателен.

- [ ] **Step 7: Ворота + журнал** — `cargo test -p vect-db -p vect-image` зелёные; полный набор; `### Задача 2` (число рёбер kernel32, число строк notepad64, отфильтрованные цели вызовов).

- [ ] **Step 8: Commit** — `git commit -m "Four more questions the database can answer: a listing, who calls whom, imports and strings"`.

---

## Task 3: Каркас `vect-mcp`: сервер, образы, `open`/`close`/`images`/`functions`, ворота 1 на `functions`

**Files:**
- Create: `crates/vect-mcp/Cargo.toml`, `src/lib.rs`, `src/workspace.rs`, `src/tools/mod.rs`, `src/tools/args.rs`, `src/http.rs`, `src/main.rs`, `tests/common/mod.rs`, `tests/mirror_test.rs`
- Modify: `Cargo.toml` (member, deps: `rmcp`, `tokio`, `axum`, `schemars`, `serde`, `serde_json`, `base64`, `tokio-util`, `tracing`, `tracing-subscriber`, `reqwest` только dev), `crates/vect-db/src/lib.rs` (`catch_cancelled`)

**Interfaces:**
- Produces:
  ```rust
  // vect-db
  pub fn catch_cancelled<T>(f: impl FnOnce() -> T) -> Option<T>;   // Some(v) | None если salsa::Cancelled
  // vect-mcp::workspace
  pub struct ImageId(pub String);                                    // "img1"…
  pub struct Workspace { … }
  impl Workspace {
      pub fn new() -> Self;
      pub fn open(&self, path: &Path) -> Result<(ImageId, Arc<ImageSlot>), OpenFailure>;   // тот же путь → тот же id
      pub fn close(&self, id: &ImageId) -> bool;
      pub fn get(&self, id: &ImageId) -> Option<Arc<ImageSlot>>;
      pub fn list(&self) -> Vec<(ImageId, Arc<ImageSlot>)>;
  }
  pub struct ImageSlot { pub path: String, … }
  impl ImageSlot {
      pub fn snapshot(&self) -> (Database, ImageInput);                       // короткий мьютекс + clone
      pub fn with_db<T: Send + 'static>(&self, ct: CancellationToken, f: impl Fn(&Database, ImageInput) -> T + Send + Sync + 'static) -> impl Future<Output = Result<T, ReadError>>;
          // spawn_blocking; повторяет f на новом снимке при Cancelled; ReadError::{Cancelled, Panicked}
      pub fn patch(&self, addr: u64, bytes: &[u8]) -> Result<PatchOutcome, PatchError>;   // под мьютексом; PatchOutcome { reexecuted_cfg, reexecuted_vir_ssa }
      pub fn patches(&self) -> Vec<AppliedPatch>;
      pub fn bits(&self) -> u32;
  }
  // vect-mcp
  pub struct VectServer { … }  impl VectServer { pub fn new(ws: Arc<Workspace>) -> Self; }
  pub fn router(server: VectServer, cfg: HttpConfig) -> axum::Router;          // http.rs; HttpConfig { token: Option<String>, port: u16 }
  ```
- Инструменты этой задачи: `open`, `close`, `images`, `functions` (без пагинации — курсор в задаче 4; `limit` игнорируется пока).

- [ ] **Step 1: `catch_cancelled` в `vect-db`** (единственное место, знающее salsa):
```rust
/// Выполнить `f`; если salsa отменила запрос (снимок пережил `patch` в
/// другом клоне базы), вернуть `None` — вызывающий берёт новый снимок и
/// повторяет. Настоящая паника проходит насквозь.
pub fn catch_cancelled<T>(f: impl FnOnce() -> T) -> Option<T> {
    salsa::Cancelled::catch(f).ok()
}
```
Тест в `crates/vect-db/tests/snapshot_test.rs`: снимок в потоке считает `ssa_census` kernel32 (долго), главный поток делает `patch` → поток получает `None` (или `Some`, если успел) — оба законны; главное: `patch` завершился, не завис. Проверить сигнатуру `Cancelled::catch` в исходниках salsa 0.28.2 (`src/cancelled.rs`).

- [ ] **Step 2: Крейт и зависимости**

`crates/vect-mcp/Cargo.toml`:
```toml
[package]
name = "vect-mcp"
version = "0.1.0"
edition = "2024"
rust-version = "1.98"

[[bin]]
name = "vectre-mcp"
path = "src/main.rs"

[dependencies]
vect-db = { path = "../vect-db" }
vect-print = { path = "../vect-print" }
vect-image = { path = "../vect-image" }
vect-disasm = { path = "../vect-disasm" }
vect-lift = { path = "../vect-lift" }
vect-analysis = { path = "../vect-analysis" }
vect-ir = { path = "../vect-ir" }
rmcp = { version = "3.3.0", features = ["server", "macros", "schemars", "transport-streamable-http-server", "transport-io"] }
tokio = { version = "1", features = ["rt-multi-thread", "macros", "net", "signal", "sync"] }
tokio-util = "0.7"
axum = "0.8"
schemars = "1"
serde = { version = "1", features = ["derive"] }
serde_json = "1"
base64 = "0.22"
clap = { workspace = true }
anyhow = { workspace = true }
thiserror = { workspace = true }
tracing = "0.1"
tracing-subscriber = { version = "0.3", features = ["env-filter"] }
rand = "0.9"          # токен

[dev-dependencies]
rmcp = { version = "3.3.0", features = ["client", "transport-streamable-http-client-reqwest", "transport-child-process"] }
```
Версии — `cargo add` подскажет актуальные; workspace-зависимости, которых нет (`tokio`, `axum`, …) — добавить в `[workspace.dependencies]` с той же записью.

- [ ] **Step 3: Тест-каркас** `tests/common/mod.rs`:
```rust
use rmcp::{ClientLifecycleMode, ClientServiceExt, model::*, service::RunningService, transport::StreamableHttpClientTransport, RoleClient};
pub struct Live { pub url: String, pub client: RunningService<RoleClient, ClientInfo>, _shutdown: tokio_util::sync::CancellationToken }
pub async fn start() -> Live {
    let ws = std::sync::Arc::new(vect_mcp::Workspace::new());
    let server = vect_mcp::VectServer::new(ws);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let ct = tokio_util::sync::CancellationToken::new();
    let app = vect_mcp::router(server, vect_mcp::HttpConfig { token: None, port });
    let ct2 = ct.clone();
    tokio::spawn(async move { axum::serve(listener, app).with_graceful_shutdown(async move { ct2.cancelled().await }).await.unwrap(); });
    let url = format!("http://127.0.0.1:{port}/mcp");
    let client = ClientInfo::new(ClientCapabilities::default(), Implementation::new("vect-mcp-test", "0"))
        .serve_with_lifecycle(StreamableHttpClientTransport::from_uri(url.clone()), ClientLifecycleMode::Auto { preferred_versions: vec![ProtocolVersion::V_2026_07_28], legacy_version: None })
        .await.unwrap();
    Live { url, client, _shutdown: ct }
}
pub async fn call(live: &Live, name: &'static str, args: serde_json::Value) -> CallToolResult {
    live.client.call_tool(CallToolRequestParams::new(name).with_arguments(args.as_object().cloned().unwrap_or_default())).await.unwrap()
}
pub fn text(r: &CallToolResult) -> String { /* первый ContentBlock::text */ }
pub fn vectre(args: &[&str]) -> String { /* std::process::Command::new(env!("CARGO_BIN_EXE_vectre"))… */ }
```
`CARGO_BIN_EXE_vectre` доступен, только если `vect-cli` — dev-dependency `vect-mcp` (добавить `vect-cli = { path = "../vect-cli" }` в dev-deps; бинарь называется `vectre`).

Первый тест `tests/mirror_test.rs`:
```rust
#[tokio::test(flavor = "multi_thread")]
async fn functions_through_mcp_prints_what_the_cli_prints() {
    let live = common::start().await;
    for path in common::SAMPLES {   // те же пять путей, что в vect-db/tests/incremental_gate.rs
        let opened = common::call(&live, "open", serde_json::json!({ "path": path })).await;
        let image = opened.structured_content.unwrap()["image"].as_str().unwrap().to_owned();
        let got = common::text(&common::call(&live, "functions", serde_json::json!({ "image": image })).await);
        assert_eq!(got, common::vectre(&["functions", path]), "{path}");
    }
}
```
Запустить — FAIL (крейта нет).

- [ ] **Step 4: `workspace.rs`** — по интерфейсу выше. `with_db`:
```rust
pub async fn with_db<T>(&self, ct: CancellationToken, f: impl Fn(&Database, ImageInput) -> T + Send + Sync + 'static) -> Result<T, ReadError>
where T: Send + 'static {
    let f = Arc::new(f);
    loop {
        if ct.is_cancelled() { return Err(ReadError::Cancelled); }
        let (db, img) = self.snapshot();
        let f = f.clone();
        let out = tokio::task::spawn_blocking(move || vect_db::catch_cancelled(|| f(&db, img)))
            .await.map_err(|_| ReadError::Panicked)?;
        if let Some(v) = out { return Ok(v); }
        // Патч отменил снимок — повторяем на новой версии.
    }
}
```
`patch`: `let mut g = self.db.lock(); vect_db::patch(&mut g.0, addr, bytes)?; let names = g.0.take_executed(); …` — счётчики по именам `cfg`/`vir_ssa` **после** первого последующего запроса? Нет: `take_executed` после патча пуст (запросов не было). Правильно: после `patch` сервер сам зовёт `vect_db::queries::functions` и `vir_ssa` затронутой функции? Тоже нет — лишняя работа. Решение: `PatchOutcome` содержит только `applied`; счётчик `reexecuted` собирается **лениво**: `ImageSlot::executed` накапливает `take_executed()` после каждого `with_db` (в конце замыкания, под мьютексом слота), а `patches()` отдаёт `AppliedPatch { addr, old, new, reexecuted_since: {cfg, vir_ssa} }` — что пересчиталось с момента патча. Ворота 3 читают это после `ssa` всех функций. Записать в доккомментарий: «число — с момента патча до вопроса, а не в момент патча».

- [ ] **Step 5: `lib.rs` + `tools/mod.rs`** — `VectServer { ws: Arc<Workspace>, tool_router: ToolRouter<Self> }`, `#[tool_handler(router = self.tool_router)] impl ServerHandler for VectServer { fn get_info(&self) -> ServerInfo { ServerInfo::new(ServerCapabilities::builder().enable_tools().build()).with_instructions("VectRE: …") } }`. Инструменты:
```rust
#[tool(name = "open", description = "Открыть PE-образ; возвращает идентификатор образа для остальных инструментов", output_schema = schema_for_type::<Opened>())]
async fn open(&self, Parameters(OpenArgs { path }): Parameters<OpenArgs>) -> Result<CallToolResult, McpError> {
    let (id, slot) = self.ws.open(Path::new(&path)).map_err(|e| McpError::invalid_params(e.to_string(), None))?;
    let out = Opened { image: id.0, path, bits: slot.bits(), base: …, entry: …, sections: … };
    Ok(both(format!("{}: {}-bit, {} sections", …), out))
}
```
где `both(text, value) -> CallToolResult` = `CallToolResult::structured(serde_json::to_value(value)?)` с заменой `content` на `vec![ContentBlock::text(text)]`. `functions`: `slot.with_db(ctx.ct, |db, img| { let found = vect_db::queries::functions(db, img).clone(); let image = img.parsed(db); (vect_print::functions(&path, image.bits(), image.base(), &found), found) })` → текст + `FunctionsOut { items: [{addr}], total }`. Доступ к `ctx.ct`: сигнатура инструмента может принимать `RequestContext<RoleServer>` как параметр (см. `examples/servers/src/common/counter.rs`, `Peer`/`RequestContext` в аргументах `#[tool]`).

- [ ] **Step 6: `http.rs` + `main.rs`** — `router(server, cfg)`: `StreamableHttpService::new(move || Ok(server.clone()), LocalSessionManager::default().into(), StreamableHttpServerConfig { json_response: true, allowed_origins: vec!["null".into(), format!("http://127.0.0.1:{port}"), format!("http://localhost:{port}")], ..Default::default() })` → `Router::new().nest_service("/mcp", svc)`; токен — задача 6 (`token: None` пока принимается, `Some` — `todo!` запрещён: вернуть ошибку «токен — задача 6» через `unimplemented!`? Нет: сделать сразу простой слой `axum::middleware::from_fn` с проверкой `Authorization: Bearer <token>` — 15 строк, тест в задаче 6). `main.rs`: `--listen` (default `127.0.0.1:7391`; парсить `SocketAddr`, `ip().is_loopback()` иначе `bail!`), `--token`, `--no-token`; `VectServer: Clone` (всё за `Arc`).

- [ ] **Step 7: Ворота** — `cargo test -p vect-mcp` зелёный; полный набор; журнал `### Задача 3`.

- [ ] **Step 8: Commit** — `git commit -m "A server that opens images and answers functions, printing exactly what the command line prints"`.

---

## Task 4: Все инструменты чтения, `Json` + текст, пагинация, ресурсы; ворота 1 целиком

**Files:**
- Modify: `crates/vect-mcp/src/tools/mod.rs`, `src/tools/args.rs`; Create: `src/tools/cursor.rs`, `src/resources.rs`
- Test: `crates/vect-mcp/tests/mirror_test.rs` (+ `tools_test.rs` для нетекстовых)

**Interfaces:**
- Consumes: запросы задачи 2, принтеры задачи 1, `ImageSlot::with_db`.
- Produces: инструменты `sections`, `entry`, `exports`, `imports`, `bytes`, `find_bytes`, `strings`, `functions` (с курсором), `function`, `disasm`, `callers`, `callees`, `cfg`, `vir`, `ssa`, `census`, `ssa_census` (пока обычный инструмент; задача — в задаче 5); ресурсы `vectre://{image}/function/{addr}`, `…/disasm/{addr}`, `…/ssa/{addr}`; `cursor::{encode, decode}`.

- [ ] **Step 1: Тесты-ворота 1 целиком** (`mirror_test.rs`): для каждого из пяти образов — `cfg`/`vir`/`ssa` точки входа (`entry` образа; для 32-битных образов `.pdata` нет — `functions` всё равно есть) равны `vectre cfg/vir/ssa <path> <addr>`; `census` равен `vectre census <path>`; `ssa_census` (`states: 2`, чтобы тест шёл минуты, не десятки) равен `vectre ssa-census <path> --states 2` **без строки времени** (у обоих отфильтровать строки, содержащие `" за "` — точный маркер взять из `vect_print::ssa_census`). Ошибка: `cfg` на адресе вне кода → `is_error == Some(true)`, текст содержит `is not executable code`.
`tools_test.rs`: `functions` с `limit: 100` — `next_cursor` есть, обход курсором собирает ровно `total` адресов без повторов; курсор после `patch` → ошибка `invalid_params` (патч — задача 5; здесь проверить курсор с чужой версией, собранный вручную); `disasm` точки входа: число блоков = `cfg`; `callers`/`callees` симметричны на 20 функциях; `bytes` точки входа = `PageSource`; `strings` содержит `Notepad`; `imports` содержит `GetProcAddress`; `find_bytes` по первым 4 байтам точки входа находит её; `sections`/`entry`/`exports` совпадают с `vect_image::Image`.

- [ ] **Step 2: `cursor.rs`** — `encode(offset: usize, version: u64) -> String` (`base64` от `"{offset}:{version}"`), `decode(&str) -> Result<(usize, u64), CursorError>`; версия списка функций = число патчей слота (`ImageSlot::patch_count()`), так курсор от прежней версии отвергается.

- [ ] **Step 3: Инструменты** — по таблице спека §4; каждый — `with_db` + `both(text, json)`. `vir` — `vect_print::vir` над блоком входа (как CLI); `ssa` — как CLI: отказы → `is_error` с текстом `ssa_refusals` + сообщение bail; ошибка построителя → `is_error` с тем же текстом, что `anyhow` печатает (`"{addr:#x}: SSA не построена\n\nCaused by:\n    …"` — сверить с `not_a_pe_test`/`ssa_real_image_test`, какой именно формат печатает `main`); успех — `ssa_header + ssa_body`.

- [ ] **Step 4: `resources.rs`** — `list_resources` (открытые образы как `vectre://{image}`), `list_resource_templates` (три шаблона), `read_resource` (парсит URI, зовёт тот же код, что инструмент; текст — тот же). Capability `enable_resources()`.

- [ ] **Step 5: Ворота + журнал** — `cargo test -p vect-mcp` (время — в журнал), полный набор; `### Задача 4`.

- [ ] **Step 6: Commit** — `git commit -m "Every query the database knows is a tool now, and prints what vectre prints"`.

---

## Task 5: Задачи, прогресс, отмена; `patch`/`patches`; ворота 2–4

**Files:**
- Create: `crates/vect-mcp/src/tasks.rs`; Modify: `src/lib.rs` (`call_tool` override как в `examples/servers/src/common/task_demo.rs`: `get_task`/`update_task`/`cancel_task`, `enable_tasks()`), `src/tools/mod.rs` (`patch`, `patches`), `src/workspace.rs`
- Test: `crates/vect-mcp/tests/concurrency_test.rs`, `tests/tasks_test.rs`

**Interfaces:**
- Produces: `patch(image, addr, hex) -> {applied}`; `patches(image) -> [{addr, old_hex, new_hex, reexecuted_since: {cfg, vir_ssa}}]`; `ssa_census` и `census` (на образах > 1000 функций) как `CallToolResponse::Task`, когда клиент объявил `tasks`.

- [ ] **Step 1: Тесты первыми**

`concurrency_test.rs`:
```rust
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn eight_readers_share_one_cache() {
    // kernel32; прогрев: functions. Восемь адресов — первые восемь из functions после точки входа.
    // Последовательно: 8 × call ssa, время t_seq; параллельно: join_all, время t_par.
    // assert!(t_par <= t_seq.mul_f64(0.75)); ответы равны.
}
#[tokio::test(flavor = "multi_thread")]
async fn a_patch_through_mcp_recomputes_one_function() {
    // notepad64: ssa всех функций (обойти functions; ошибки построения допустимы),
    // patch одного байта в теле функции (адрес — как в vect-db/tests/patch_test.rs, тот же подход: середина первого блока ≥ 4 байт),
    // затем ssa всех функций снова; patches()[0].reexecuted_since.vir_ssa <= 2;
    // ssa патченной функции == vectre ssa на базе, открытой из файла + vect_db::patch (в тесте, через vect_db напрямую).
}
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_patch_during_reads_lands_and_the_readers_answer() {
    // 8 параллельных ssa kernel32 (разные функции) + одновременно patch; всё завершается за < 60 с, все ответы без is_error.
}
```
`tasks_test.rs`: клиент с `ClientCapabilities` + `tasks` (см. `examples/clients` для объявления возможности задач и опроса `get_task`): `ssa_census` kernel32 → ответ-задача; через 200 мс `cancel_task`; опрос `get_task` до статуса `cancelled` — не дольше 500 мс; после — `functions` отвечает. Второй тест: без отмены задача завершается и `get_task` отдаёт результат, равный обычному вызову `ssa_census` (`states: 1`, чтобы быстро).

- [ ] **Step 2: `patch`** — аргумент `hex` («`90 90`» или «`9090`»), `slot.patch(addr, &bytes)`; ошибка ядра → `invalid_params`; после патча — `patch_count += 1` (курсоры инвалидируются), `AppliedPatch { addr, old, new, executed_at: executed.len() }`; `patches()` считает `reexecuted_since` по именам в `executed[executed_at..]`.

- [ ] **Step 3: Задачи** — `tasks.rs`: `spawn_census(slot, states, ct)`: `TaskManager::spawn(TaskOptions::default(), move |ctx| Box::pin(async move { tokio::select! { _ = ctx.cancelled() => Err(TaskExit::Cancelled), r = slot.with_db(ct, |db, img| vect_db::ssa_census(db, img, states).clone()) => Ok(both(vect_print::ssa_census(…, None), r)) } }))`. Отмена внутри вычисления: `with_db` получает `ct`, но само `ssa_census` — один запрос без точек проверки; поэтому для задач вычислять **по функциям**: `for f in functions { if ct.is_cancelled() { break } ssa_verdict(db, img, f, states) }` и в конце `ssa_census` (мемо — мгновенно). Прогресс — `ctx.progress`/`peer.notify_progress` (проверить API в `task_manager` и `progress_demo.rs`) раз в 100 функций.

- [ ] **Step 4: Ворота + журнал** — числа: t_seq/t_par, `reexecuted_since`, время отмены. `### Задача 5`.

- [ ] **Step 5: Commit** — `git commit -m "Eight readers, one writer, and a census you can cancel"`.

---

## Task 6: Безопасность, stdio, `docs/mcp.md`

**Files:**
- Modify: `crates/vect-mcp/src/http.rs`, `src/main.rs`; Create: `docs/mcp.md`
- Test: `crates/vect-mcp/tests/security_test.rs`, `tests/stdio_test.rs`, `tests/docs_test.rs`

- [ ] **Step 1: Тесты** — `security_test.rs`: сервер с `token: Some("t")`: запрос без заголовка → 401, с `Bearer t` → инструменты работают (клиент `rmcp` с кастомным заголовком — `transport-streamable-http-client-reqwest` позволяет `reqwest::Client` с `default_headers`); `Origin: http://evil.example` → 403 (проверить, какой код даёт SDK при `allowed_origins`); `vectre-mcp --listen 0.0.0.0:7391` → exit ≠ 0 и текст «только loopback». `stdio_test.rs`: `TokioChildProcess` на `CARGO_BIN_EXE_vectre-mcp --stdio --no-token` → `open` + `functions` notepad64 равен CLI. `docs_test.rs`: список инструментов из `list_tools` (имена + первая строка описания) **содержится** в `docs/mcp.md` как таблица; несовпадение — тест печатает нужный фрагмент markdown.

- [ ] **Step 2: Реализация** — токен: `--token` или `rand`-строка 32 символа, печатается при старте (`stderr`); `--no-token`; middleware; stdio: `server.serve(rmcp::transport::stdio()).await?.waiting().await?`; логи в stdio-режиме — только `stderr`.

- [ ] **Step 3: `docs/mcp.md`** — что это, как запустить, как подключить: Claude Code (`claude mcp add --transport http vectre http://127.0.0.1:7391/mcp --header "Authorization: Bearer <token>"`), MCP Inspector (`npx @modelcontextprotocol/inspector`), Cursor (`mcp.json`); таблица инструментов; памятка агенту (открыть → functions → disasm → ssa; переписи — задачи; patch — только код). Числа из журнала (память на образ).

- [ ] **Step 4: Ворота + журнал**; Commit — `git commit -m "A token at the door, stdio for the clients that want it, and a page that says how to connect"`.

---

## Task 7: Закрытие — живой прогон, журнал

- [ ] Живой прогон: запустить `vectre-mcp`, подключить Claude Code (`claude mcp add …`) и Inspector; сценарий спека §2.5 (`open → functions → disasm → patch → disasm`); записать в журнал, что ответил каждый (кратко) и сколько заняло.
- [ ] Раздел «## Что даёт F и чего в нём нет» в этот план: числа ворот, память, follow-ups (аннотации — D; `emulate` — H; подписки — E; второй писатель).
- [ ] Журнал `### Задача 7`, `## Итог`; ledger — при закрытии.
- [ ] Ворота; `git commit -m "Say what F promises: any agent, one cache, and tools that are the queries"`.

---

## Что даёт F и чего в нём нет

**Что есть.** Крейт `vect-mcp`, бинарь `vectre-mcp` (Streamable HTTP на loopback с
токеном, `--stdio` для клиентов, которые запускают процесс сами), 22 инструмента —
регистрации над запросами `vect-db` и принтерами `vect-print`, три шаблона ресурсов,
задачи MCP для переписей, `patch` в базу сервера. Логики анализа в сервере нет: новые
запросы (`listing`, `direct_calls`/`call_graph`, `imports`, `strings`) и функция
`find_bytes` живут в `vect-db` с тестами по ядрам, CLI печатает через тот же
`vect-print`, что и сервер.

**Числа ворот** (из журнала; тесты `vect-mcp/tests`, debug, 16 ядер):

| Ворота | Число |
|---|---|
| 1. Зеркало | `functions`/`cfg`/`vir`/`ssa`(и `--raw`)/`census`(и `--top 5 --intrinsics`)/`ssa_census --states 2` байт в байт с `vectre` на пяти образах (notepad64, kernel32, wintrust64, wintrust32, notepad32); `ssa_census` kernel32 через MCP 7.7 с |
| 2. Параллельность | восемь `ssa` kernel32 параллельно против подряд: 0.35× (восемь после входа, 19.7 мс / 55.5 мс), 0.41× (восемь самых больших по `.pdata`, 0.446 с / 1.079 с); порог 0.75 |
| 3. Инкрементальность | один байт в теле функции notepad64 после `ssa` всех 451: `reexecuted_since` — `cfg` 34, `vir_ssa` 1; `ssa` патченной функции равен базе из файла с `vect_db::patch` |
| 4. Отмена | `ssa_census` kernel32 задачей, `tasks/cancel` через 200 мс — `cancelled` через 5.3 мс, `functions` отвечает, патч следом ложится за 3.5 мс |
| Писатель под читателями | патч под восемью `ssa`: лёг на 243 мс, читатели доотвечают на новой ревизии за 729 мс, ответы равны эталону |
| TTL | задача, уроненная по TTL 5 с (финальная волна; было 10 с — на тихой машине обход укладывался в TTL), останавливает обход: статус `failed`, сообщение прогресса замирает, патч после — < 1 с; 5/5 прогонов |

**Память на образ** — ориентир A4 (`vectre incremental --patches 8`, release):
kernel32 после полного прогрева — 815 МиБ пик при двух базах в процессе, около 400
на прогретую базу; notepad64 — 248 МиБ. Измерено на живом сервере (финальная волна,
debug-бинарь на другом порту, `Get-Process WorkingSet64`): свежий сервер — 10 МиБ; после
`open` notepad64, `functions` и одного `disasm` — 20 МиБ (private 6 МиБ); `close`
возвращает к 19 МиБ. То есть память растёт с вопросами от единиц мегабайт, а не
резервируется на образ; полный прогрев kernel32 (`ssa_census`) поднял тот же процесс
до 281 МиБ, `close` — назад к 22 МиБ.

**Живой прогон** (задача 7 журнала). Сервер `--listen 127.0.0.1:7391 --token`;
MCP Inspector 2.6.0 в режиме `--cli` (Node 24): `tools/list` — 22; `open` notepad64
→ `img1`; `functions limit 5` — страница из 451; `disasm` входа — 22 блока; `patch`
одного байта (`sub rsp,28h` → `29h`) → `applied 1`; `disasm` снова — та же
единственная строка другая; `patches` — `28 -> 29  reexecuted cfg 1, vir_ssa 0`.
Время на стороне сервера (тот же сценарий `curl`-ом без сессий; у Inspector
сверху 1.7–10 с запуска `npx`): `functions` 0.50 с холодный, `disasm` 89 мс,
`patch` 70 мс, `disasm` после патча 2.7 мс. Claude Code: `claude mcp add --transport http … 
--header "Authorization: Bearer …"` и `claude mcp list` — `✓ Connected`; постоянная
stdio-регистрация пользователя тоже подключена. Inspector говорит протоколом
`2025-11-25`, SDK обслуживает его сессиями (`legacy_session_mode`) — риск §9
подтверждён живьём, состояние всё равно серверное.

**Чего нет и куда это идёт.**

- Аннотации, переименования, комментарии, undo — D; MCP отдаст их теми же
  инструментами над теми же запросами.
- `emulate(f, state)` — H; `Machine` есть, но это оракул, не продукт.
- Подписки (`resources/subscribe`) — E: нужен UI или второй писатель.
- `--allowed-dir` (белый список каталогов для `open`) и изоляция по клиенту
  (`get_task`/`cancel_task` не привязаны к создателю, рабочее пространство общее) —
  если появится второй домен доверия; сейчас один токен = один пользователь, и
  дверь — loopback, `Bearer`, `Origin`/`Host`.
- `for_each_instruction` — общий обходчик инструкций (A4 follow-up): обходчиков
  теперь три — `direct_call_targets`, `vect_print::vir_counted`, `listing`.
- `tools/mod.rs` — один файл на все 22 инструмента (1100+ строк). Разбить по
  семействам инструментов (`ToolRouter::Add` собирает роутер из нескольких `impl`):
  чтение образа, функции/графы, переписи, патч — отдельными модулями.
- Эвристика профиля тест-каркаса: `vectre_bin()` угадывает release по имени каталога
  сборки; надёжнее — спросить `cargo` через `--message-format=json` (Minor 14 обзора,
  не взят в эту волну).
- `strings` молча пропускает секцию, вылезшую за конец образа, — заклампить или
  прокомментировать.
- `calls_test`: сверка `names == ["call_graph"]` хрупка к порядку/составу имён —
  прокомментировать намерение.
- Переименования тестов под то, что они проверяют (`..._from_kernel32` →
  `..._get_proc_address` и т.п.).
- Остаток SDK: окно записи `status_message` после смерти будущего задачи (SDK,
  здесь не чинится); проверка `Host` в rmcp не смотрит на порт (`localhost:7391` —
  `200` при любом порте); сессии legacy-клиентов (Inspector CLI — по сессии на
  вызов, без `DELETE`) живут до `keep_alive` SDK — 5 минут простоя.
- Экспорты без ординала (`ExportedSymbol` его не хранит) — если понадобится, это
  правка `vect-image`, не сервера.

---

## Самопроверка плана по спеку

| Спек | Задача |
|---|---|
| §1 правило расширения; `rmcp 3.3` | 3 (Global Constraints) |
| §2 ворота 1 | 3 (`functions`), 4 (остальные) |
| §2 ворота 2–4 | 5 |
| §2 живой прогон | 7 |
| §4 инструменты, `Json`+текст, ресурсы, пагинация | 3, 4 |
| §5 `Workspace`, снимки, запись, задачи | 3, 5 |
| §6 новые запросы | 2 |
| §7 отмена, прогресс, ошибки | 4 (ошибки), 5 |
| §8 безопасность, stdio, `docs/mcp.md` | 3 (origins), 6 |
| §9 риски: дедлок, `Cancelled`, память, курсоры | 3, 5, 7 |
