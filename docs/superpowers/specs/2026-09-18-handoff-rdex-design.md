# Стадия handoff — rdex внутрь `vect-image`

Дата: 2026-09-18. Источник требований — `../remu64/docs/VECTRE-HANDOFF.md`
(remu64 `main`, 2026-09-18; «T7» — динамические таблицы функций — уже на `main`).
Cleanup закрыт в `master` (`a1b2dfa`). Архитектура §10.2 (remu64/rdex — живая path-зависимость,
никогда не пин), §6.5 (паника в `vect-image` — баг уровня CVE).

Граница, которую handoff проводит и которую эта стадия закрепляет: **PE/minidump/TEB/IAT
разбирает rdex; CPU — remu64; `vect-image` только адаптирует память под VIR.** Всё, что rdex
уже отдаёт с host-оракулом за спиной, VectRE больше не дублирует.

## 1. Что решает

1. Minidump открывается **без копии**: rdex отдаёт `VmMemory =
   Arc<dyn MemoryTrait + Send + Sync + 'static>` над mmap файла; `vect-image` больше не пишет
   дамп во временный файл, не делает `region.data.to_vec()` на каждый диапазон и не держит
   свою проверку пересечения диапазонов (loader отказывает сам).
2. Экспорты и `.pdata` PE-файла читает rdex (`read_pe_exports`,
   `read_pe_exception_directory`); наши парсеры этих директорий для файла удаляются.
3. `.pdata` модулей внутри дампа читает rdex (`read_pe_exception_directory_from_memory`).
4. Отказ rdex в директории **назван**, не проглочен: `Image::diagnostics()`.
5. `pdata_test`, красный на `master` из-за ужесточения rdex, приведён к новому контракту.

Не входит (§6): экспорты модулей дампа по памяти (rdex не отдаёт публично — остаётся наш
reader как временный), форвардеры как символы, delay-imports, `thread_names`/`exception`/
контекст падающего потока в UI, `FunctionExecutor` и шимы (H), unwinder (волна 5 rdex).

## 2. Ворота

- `git -C ../remu64 pull --ff-only`; `main...origin/main` без отставания. Затем по §5 handoff:
  `cargo test -p remu64 --lib` и `RDEX_REQUIRE_MINIDUMP_ORACLE=1 cargo test -p rdex --test
  minidump_host_oracle` зелёные на этой машине (x86-64 Windows с AVX).
- `cargo fmt --all --check && cargo clippy --workspace --all-targets -- -D warnings &&
  cargo test --workspace --no-fail-fast` — **0 failed** (включая `pdata_test`).
- `Image::open_path(dump)` на фикстуре `minidump_test` не создаёт файлов во `temp_dir()`
  (проверяется тестом: до и после открытия число `vect-image-*.dmp` в temp одинаково — ноль).
- `grep -rn "to_vec()" crates/vect-image/src/minidump.rs` пусто; `grep -rn "overlap"
  crates/vect-image/src` пусто (проверка ушла в rdex).
- `crates/vect-image/src/pdata.rs` удалён; `exports.rs` не содержит ветки для `Inner::Pe`.
- Оракулы 2/2′/3 и census не меняют чисел: `high_gate`, `oracle3_gate`, `corpus_gate`,
  `structure_gate` — те же результаты, что в журнале cleanup (1145 passed при том же наборе
  тестов ± добавленные здесь).

## 3. Память: `Image::open_path`

```rust
impl Image {
    /// Основной вход. `MDMP` → rdex `MinidumpLoader::load(path)` (mmap; `create_memory()`
    /// отдаёт `VmMemory`, которая держит mmap живым дольше loader'а). Иначе — PE:
    /// `std::fs::read` + `PeImage::load`, как сегодня.
    pub fn open_path(path: &Path) -> Result<Self, ImageError>;

    /// Как сегодня для PE (фикстуры и тесты собирают байты в памяти).
    /// Для байтов с сигнатурой `MDMP` — `Err(ImageError::NotAMinidump(
    /// "a minidump is opened by path (Image::open_path): rdex maps the file, it does not
    /// copy it"))`. Temp-файла больше нет.
    pub fn open(file: &[u8]) -> Result<Self, ImageError>;
    pub fn open_bytes(file: &[u8]) -> Result<Self, ImageError>; // алиас `open`, как сегодня
}
```

Ошибки ввода-вывода `open_path` не заводят нового варианта: сигнатура файла читается первой
(4 байта; нет файла / короче 4 байт → `NotAPe("reading {path}: {io}")`), дальше `MDMP` →
текст rdex в `NotAMinidump`, иначе `fs::read` целиком → `NotAPe("reading {path}: {io}")`
или текст `PeImage::load`. Путь в тексте — всегда: вызывающий (UI/MCP) показывает строку
как есть.

`DumpImage` становится:

```rust
pub(crate) struct DumpImage {
    memory: VmMemory,          // rdex::process_trait::VmMemory — Arc над mmap
    bits: u32,
    base: u64,
    end: u64,                  // max(end) по captured_ranges, как сегодня
    entry_point: Option<u64>,
}
```

- `bytes_at(addr, len)`: `memory.find_region(addr)` → `MemoryRegionRef { address, data, .. }`;
  ответ `Some(&data[off..off+len])` только если `addr + len <= address + data.len()`, иначе
  `None`. Семантика «дырка между страницами → `None`, не нули и не hang» сохраняется:
  регион `MinidumpMemory` — один захваченный диапазон дампа. Заём привязан к `&self` через
  `Arc` — `Image: Send + Sync + 'static`, как требует `ImageInput.parsed: Arc<Image>`.
- `sections`: по `loader.captured_ranges()` (пары `(start, end)`, `end` исключительный) —
  один `Section` на диапазон; `executable` = `memory.permissions(start)` содержит
  `Permission::EXEC`; имя — модуль, содержащий `start` (как сегодня).
- `modules`: `loader.list_modules()` — `(name, base, size)`. **Не** `find_module_for_address`:
  его третий элемент — offset, не size (handoff §1.1).
- Проверка пересечения диапазонов удаляется: `MinidumpLoader::load` отказывает сам с текстом
  `minidump's memory list is malformed: captured range … overlaps …`. `ImageError::NotAMinidump`
  несёт этот текст.
- `captured_len()` (потолок для reader'а экспортов дампа) = сумма длин `captured_ranges()`.
- `mapped_headers`/`mapped_data_directory`/`mapped_pe_bits`/`mapped_entry_point` остаются
  **только** для reader'а экспортов дампа и точки входа (§5); для `.pdata` они больше не нужны.

`vect-db`:

```rust
pub fn open_path(path: &Path) -> Result<(Database, ImageInput), OpenError>;
pub fn open_path_with_pdb(path: &Path, pdb: Option<&[u8]>) -> Result<(Database, ImageInput), OpenError>;
```

`open`/`open_with_pdb` по байтам остаются (тесты, фикстуры). Продакшн-вызовы переходят на
путь: `vect-cli/src/main.rs` (открытие по аргументу и по записи проекта), `vect-mcp/src/
workspace.rs` (`open` и переоткрытие по `rec.path`), `vect-ui/src/worker.rs`
(`load_functions`, `load_catalog`). `sample_probe.rs` читает только заголовок — не трогаем.

## 4. Экспорты и `.pdata` PE-файла — rdex

Оба читаются **один раз при открытии** и хранятся в `Image`; `Arc<Image>` в salsa —
полностью неизменяемые данные. Сигнатуры наружу не меняются (20+ вызовов в cli/db/mcp/ui):

```rust
pub fn exports(&self) -> Vec<ExportedSymbol>;      // клон хранимого
pub fn function_bounds(&self) -> Vec<FunctionBounds>;
/// Что rdex отказался читать при открытии: по одной строке на директорию, текст rdex как есть.
/// Пусто — всё прочитано. Не ошибка открытия: директория, которая коду не нужна, не должна
/// закрывать образ; но и молчать о ней нельзя (спек §6.5 — тотальность без вранья).
pub fn diagnostics(&self) -> &[String];
```

Отображение `rdex::PeExport → ExportedSymbol`:

| rdex | VectRE |
|---|---|
| `target: Address { rva }`, `rva != 0` | `addr = base + rva` (checked; переполнение → пропуск записи) |
| `target: Address { rva: 0 }` | пропускается: дыра в `AddressOfFunctions`, не функция (как сегодня `func_rva == 0`); фильтруем сами, на `object` не полагаемся |
| `name: Some(n)` | `name = n` |
| `name: None` | `name = format!("ord_{ordinal}")` (как сегодня; `search_name_test` ждёт `ord_1`) |
| `ordinal` | `ordinal` |
| `ForwardByName` / `ForwardByOrdinal` | пропускается (как сегодня; отдельный `forwarders()` — roadmap «позже») |

Порядок — по возрастанию `ordinal`, стабильно. (Сегодня: именованные в порядке Name Pointer
Table, затем безымянные; тесты, зависящие от порядка, правятся в этой стадии.)

`.pdata`: `read_pe_exception_directory(&pe)` → `FunctionBounds { start = base + begin,
end = base + end }` (checked; запись с переполнением пропускается). rdex гарантирует
кратность 12 и сортировку по `begin`, но **не** `end > begin` — этот фильтр
(`end <= begin → пропуск записи`) остаётся у нас, как сегодня.

Ошибки: `read_pe_exports` / `read_pe_exception_directory` → `Err(e)` ⇒ соответствующее
поле пустое, `diagnostics.push(format!("export directory: {e:#}"))` /
`format!("exception directory: {e:#}")`. Отказ `PeImage::load` (директория за `SizeOfImage`,
не-PE, .NET) — отказ `Image::open`, как сегодня (`ImageError::NotAPe(text rdex)`).

Файлы: новый `directories.rs` — типы `ExportedSymbol`, `FunctionBounds` и оба отображения
rdex → VectRE (`exports_of_pe`, `bounds_of_pe`, `bounds_of_dump_module`); `pdata.rs`
удаляется; `exports.rs` остаётся **только** reader'ом экспортов модулей дампа (§5) —
`entry()`, `read_c_string()`, `export_slot()` живут там; `PeView::cap` и `Image::pe_views()`
— только для дампа.

## 5. Модули внутри дампа

- `.pdata`: для каждого `Module`, у которого **захвачена заголовочная страница**
  (`bytes_at(m.base, 2) == Some(b"MZ")` — иначе модуль пропускается молча: `MiniDumpNormal`
  страниц модулей не пишет вовсе, и сотня строк «does not begin with MZ» была бы шумом, а
  не диагностикой) — `read_pe_exception_directory_from_memory(&*memory, m.base)`;
  `Ok(table)` → `FunctionBounds` с базой модуля (фильтр `end <= begin` — как для файла);
  `Err(e)` → `diagnostics.push(format!("exception directory of {name} at {base:#x}: {e:#}"))`.
  Так в diagnostics попадает только таблица, которая *есть* и отвергнута (не кратна 12,
  не отсортирована, уходит на незахваченные страницы) — это и есть сигнал.
- Экспорты: **временно** наш существующий mapped-reader (`exports_of(view)` по
  `mapped_data_directory`). Помечается в коде:
  `// Временно: rdex читает экспорты модуля из памяти только внутри PeSymbolizer (приватно).`
  `// Запрошено у remu64: read_pe_exports_from_memory(&dyn MemoryTrait, base) — после этого`
  `// этот reader удаляется вместе с mapped_headers/mapped_data_directory.`
  Запрос фиксируется в журнале стадии (раздел «Просьбы к remu64») — это ответ на handoff §4.
- `entry_point`: по-прежнему из заголовков первого модуля (`mapped_entry_point`).

## 6. Тесты

`vect-image/tests`:

| Файл | Что меняется |
|---|---|
| `pdata_test.rs` | forged-size → `Image::open` = `Err`, текст содержит `data directory 3` и `past SizeOfImage`; **новый**: таблица из двух записей с `begin` не по возрастанию → `function_bounds()` пусто, `diagnostics()[0]` содержит `not sorted by BeginAddress`; **новый**: размер не кратный 12 → пусто + diagnostics `not a multiple of the 12-byte`; существующие «читает границы» / «x86 без .pdata → пусто» остаются |
| `exports_test.rs` | ожидания те же, порядок — по ordinal; **новый**: форвардер (`AddressOfFunctions` указывает внутрь директории) пропущен, остальные экспорты на месте; **новый**: экспорт-директория меньше 40 байт → `exports()` пусто, diagnostics `smaller than IMAGE_EXPORT_DIRECTORY` |
| `minidump_test.rs` | фикстура пишется во временный файл **в тесте** (`std::env::temp_dir()`, имя с pid+nanos, удаляется в конце), открывается `open_path`; `open(bytes)` с `MDMP` → `Err`, текст содержит `open_path`; **новый**: два пересекающихся диапазона → `open_path` = `Err`, текст содержит `overlaps`; **новый**: после `open_path` в `temp_dir()` нет `vect-image-*.dmp`; `bytes_at` через край региона → `None` (уже есть) |
| `pe_fixture/mod.rs` | `with_exports(...)` дополняется форвардером (запись, чей RVA лежит внутри `.edata`), `with_pdata` — как есть |
| `never_panics.rs` | proptest по-прежнему на `Image::open(bytes)`; добавляется случай «`MDMP` + мусор → `Err`, не паника» (уже частично есть) |

`vect-db/tests`: `open_path` покрывается одним тестом на `cond-x64-Od.exe` — `functions`
совпадают с `open(bytes)` того же файла. `vect-cli`/`vect-mcp`/`vect-ui`: существующие
тесты; `mirror_test` / `tools_test` (`exports`) — если ловят порядок, правятся на порядок
по ordinal.

## 7. Просьбы к remu64 (ответ на handoff §4)

1. `pe_exports::read_pe_exports_from_memory(&dyn MemoryTrait, base) -> Result<Vec<PeExport>>` —
   то, что `PeSymbolizer` делает приватно; снимет последний собственный парсер директорий в
   `vect-image`.
2. Публичный доступ к `PeImage` **из mapped-памяти** (или `mapped_data_directory(memory, base,
   index)` рядом с `mapped_exception_directory`) — тогда уйдут и `mapped_headers`.

Не просим: unwinder (волна 5 по плану remu64), delay-imports (есть, не нужны в этой стадии).

## 8. Не входит

Форвардеры как `ExportedSymbol`/отдельный список; delay-load; `thread_names()`,
`unloaded_modules()`, `exception()`, контекст падающего потока в UI/MCP (H или отдельная
UI-стадия); `FunctionExecutor`/шимы (H); переписывание `imports()` (уже rdex); изменение
`Page`/`PageMap` (страницы по-прежнему копируются в salsa — патч требует владельца).
