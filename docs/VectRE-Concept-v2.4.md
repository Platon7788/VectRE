# Архитектурный концепт VectRE (v2.4 — 2026 Q3)

**VectRE** (Vector + Reverse Engineering) — статическая среда обратной
разработки Windows PE / minidump-образов x86-64 и x86 на Rust 2024. Ядро
опирается на дизассемблер `iced-x86`, свой лифтер VIR (в духе Ghidra p-code),
инкрементальный движок `salsa 2026`, файловый журнал проекта на `redb` и
egui-native GUI. AI-интеграция — через встроенный **MCP-сервер**, чьи
инструменты один-в-один зеркалят запросы `vect-db` и печатники
`vect-print`, так что оператор и модель видят одну и ту же правду.

Документ описывает актуальную реализацию (сентябрь 2026), а не будущий
дизайн. Устаревшие пункты v2.3 — `vectcore`, `vect-object`, `vect-storage`,
`vect-gui` на Dear ImGui, sled — заменены на фактические крейты
(`vect-image`, `vect-project` / redb, `vect-ui` / egui-native). Планы,
которые остаются, вынесены в §7 отдельно от того, что уже собрано.

> **Текущее состояние (2026-12-07).** Документ писался 2026-09-22; §1, §2,
> §5, §6 и §9 сверены с кодом на эту дату, §3, §4, §7 и §8 — история того
> времени. С тех пор: 20 крейтов (добавились `vect-cas` — кэш производного
> анализа — и `vect-sig` — база сигнатур `.vsig`); три бинарника (`vect-ui`,
> `vectre`, `vectre-mcp`); MCP в двух хостах — отдельный `vectre-mcp` и
> GUI-хост `vectre-gui` — с одним кодом инструментов
> ([mcp.md](mcp.md)); окно — `egui-host` (winit + `egui-wgpu`, DX12 → WARP),
> не `eframe`; файл-наблюдатель перечитывает overlay проекта сам
> (`Ctrl+R` — принудительно); rdex читается только через фасад
> `rdex::facts` (FACTS 53, `../remu64` `03e3f1d5`); выполнение одной
> функции PE (EMU-2) — в CLI, GUI и MCP ([emulate.md](emulate.md)).
> Очередь стадий и их состояние —
> [plans/2026-09-27-sequence.md](superpowers/plans/2026-09-27-sequence.md).

---

## 1. Стек и границы

- **Rust 2024**, edition 2024, канал `stable` (`rust-toolchain.toml`),
  MSRV 1.100 (`rust-version`, тот же пол, что у `remu64`).
- **Целевые бинарники:** PE32 / PE32+ и Windows minidump (`.dmp`). ELF /
  Mach-O не читаются в этой версии — работа над бэкендами для них
  вынесена за MVP.
- **Целевые архитектуры:** x86-64 и x86, оба режима (в том числе смена
  режима через `retf` под контролем оракула).
- **Внешние границы:**
  - `remu64` (path-dep `../remu64`, live main) — реальный эмулятор, к
    которому дифференциально прикладывается наш лифтер и на который
    ложится финальная валидация выполнения при MBA / opaque / VM
    (Stage G).
  - `rdex` (внутри `remu64`) — PE и минидамп, `.pdata`, папки дампа,
    карта функций, C++ EH, выполнение функции. Только через версионный
    фасад `rdex::facts` (`FACTS_VERSION`, тест
    `vect-image/tests/rdex_facade_only.rs`).
  - `egui-custom-mods` (path-dep `../egui-custom-mods`) — реюзабельные
    egui-виджеты (`egui-vtable`, `egui-vtree`, `egui-tabs`, `egui-window`,
    `egui-modal`, `egui-listing`, `egui-theme-kit` / `Night Rider`). Их
    интегрируем «как есть», обратная связь идёт через
    `../egui-custom-mods/docs/VECTRE-FEEDBACK.md`.

Никакой Java / Electron / Python в рантайме нет. Три бинарника из одного
workspace: GUI `vect-ui` (с MCP-хостом `vectre-gui` внутри), CLI `vectre` и
отдельный MCP-сервер `vectre-mcp`.

---

## 2. Крейты воркспейса

Двадцать крейтов, у каждого одна ответственность и явные тестовые
ворота. Заголовок таблицы (роль / ключевые входы) отражает, что и во
что превращает крейт.

| Крейт | Роль | Основные тесты |
|-------|------|----------------|
| `vect-image` | Читает PE / minidump, отдаёт секции, границы `.pdata`, права страниц | `image_query_test` |
| `vect-disasm` | Обёртка `iced-x86`: декодер, `plausible_code`, эвристика прологов | `pages_test`, unit |
| `vect-lift` | Лифтер x86 / x86-64 → VIR, оракул-проверенный | `oracle_mode32/64` |
| `vect-ir` | Типы VIR: `Op`, `OpCode`, `Varnode`, `Cfg` | unit |
| `vect-vir-interp` | Референсный интерпретатор для оракула | `ssa_run_test` |
| `vect-analysis` | Дискавери, восстановление CFG, SSA-построение, oracles 1 / 2 | `oracle2_test`, `passes_test` |
| `vect-decomp` | High-структура, C-print, реконструкция кадра, сигнатуры | `signature_test`, `frame_test` |
| `vect-deobf` | MBA / opaque / unflatten / VM (Stage G, WIP) | `deobf::…` |
| `vect-symbols` | PDB через `pdb2`, демангл, свёртка имён | unit |
| `vect-types` | Общие `Confidence`, `Rel`, `Diagnostic` | unit |
| `vect-db` | Salsa 2026 БД, tracked-запросы (`functions`, `signature`, `frame`, `call_graph`, `strings`, `abi_of`) | `corpus_gate`, `frame_gate`, `structure_gate`, `high_gate`, `oracle3_gate` |
| `vect-project` | `.vectre` на redb: образы, function index, журнал rename / comment | unit |
| `vect-cas` | Кэш производного анализа по содержимому: неизменяемые сегменты VSEG (CAS-1) | unit, `cache_gate`, `cache_versions` |
| `vect-sig` | База сигнатур функций `.vsig`: импорт sigpack, индексы, чтение (SIG-0) | unit, `sigdb_gate` |
| `vect-print` | Текстовые принтеры (общий вывод CLI и MCP) | unit |
| `vect-cli` | `vectre` CLI-подкоманды | unit |
| `vect-mcp` | Инструменты MCP обоих хостов (`vectre-mcp`, GUI-хост), менеджер задач | `mirror_test`, `tools_test`, `docs_test` |
| `vect-perf` | Отчёт о времени анализа (LOG-1): фазы, замер (стена, пауза, CPU потоков, пик памяти), строка человеку RU/EN и машинная `perf v=5`; каталог приложения, сторож памяти, правила записанных путей | unit |
| `vect-theme` | Палитра `Night Rider` + шрифты (Noto + system CJK fallback) | unit |
| `vect-ui` | egui-native shell: nav, listing, graph, hex, xrefs, project hub, MCP-хост, один экземпляр | unit, `app/tests`, `gui_mirror_test` |

Плюс `xtask/` — служебное: `check`, `gates`, `measure`, `shots`, `size`,
`split-verify`, `outdated`, `fuzz`, `corpus`, `compare-ghidra`,
`compare-ida`, `functions-audit` и др.

---

## 3. Файл проекта `.vectre`

Каждый проект — один redb-файл. Внутри четыре сущности:

- **`images`** — список образов проекта: id (стабильный по SHA-256 файла),
  путь, вид (PE / minidump), sha256, опциональный PDB.
- **`function_index`** — снимок дискавери (bits / base / entry + строки:
  rva, addr, name). Пишется в конце автоанализа (`Job::PersistFunctionIndex`)
  или явно по `Ctrl+S`.
- **`names`** — журнал переименований `(image_id, rva) → name`. Каждая
  правка — append-only op-запись; последняя выигрывает при чтении.
- **`comments`** — журнал комментариев той же формы.

Ключ `rva` у `names` / `comments` / `user_functions` — `VA − база` по
модулю 2^64 (`vect_project::annotation_key`, RV-H H3): у PE — обычный
RVA, у дампа (база — первый модуль) функция ниже базы получает свой
«завёрнутый» ключ. Запись для образа, которого нет в `images`, —
ошибка (`MissingPath`), сирот в файле не бывает.

Read-side: `Project::names()`, `Project::comments()`, `Project::images()`
и т.д. отдают текущее сложенное состояние. Write-side атомарен: одна
запись за одну транзакцию, journal-стиль (KIND_RENAME / KIND_COMMENT), с
`undo` через обратную op.

Смена overlay «извне» (MCP-инструмент в другом процессе) в UI подхватывается
watcher'ом файла или `Ctrl+R` / кнопкой «Reload from disk»: оба шлют
`Job::ReloadProjectOverlay` — тот перечитывает `names()` + `comments()`,
`ViewState::replace_overlay` / `replace_comments` применяют их к строкам и
листингу изменившихся образов. Всё, что показывает имена (снимки C / графа
/ hex, карта имён заданий, поиск, перекрёстки), ключуется версией имён
образа `ViewState::names_version` (RV-H H3) и перестраивается само.

---

## 4. Инкрементальность через Salsa 2026

`vect-db::Database` держит одноимённые tracked-запросы:

- `image_input.parsed(&db)` — заголовок PE, секции, `.pdata` (durability
  HIGH, редко меняется).
- `functions(db, image)` — итог дискавери + PDB-имена + rename overlay.
- `signature(db, image, addr)`, `frame(db, image, addr)`,
  `call_graph(db, image)`, `strings(db, image)`, `abi_of(…)`.

Правило R3 (см. учёные правила): field-сеттеры сохраняют durability
уровня поля через `unwrap_or(old)`, а не переустанавливают его. Иначе
маленький patch стал бы вызывать полную реэвалюацию.

Ворота, охраняющие инкрементальность, — `incremental_gate` и
`census_patch_test`: между реадерами число реэвалюаций считается и
падает, если добавили лишнюю работу.

---

## 5. GUI (`vect-ui`)

Оболочка — egui-native (egui 0.38 на общем хосте `egui-host`: winit +
`egui-wgpu`, DX12, без GPU — WARP; не `eframe`), окно
собрано из своих виджетов и модулей `egui-custom-mods`. Основные точки:

- **Проектный хаб** — коллекция открытых `.vectre`, «project ↔ working
  tabs» разделены (scratch-вкладки сессии живут отдельно от проектных).
- **Segments / Functions таблицы** — на `egui-vtable`, без сворачивания;
  сортируемые, с колонками `Name | Segment | Start | Length`.
- **Listing** — на `egui-listing`, поверх нашего адаптера
  `line_build`: адрес-байты-мнемоника + семантические токены
  (`symbol_ref`, `label_ref`, `address_ref`), header block функции
  (signature + preserved + XREF/CALL + FunctionHeader), баннер файла
  (`Analyzed by / Author / SHA / Format / Entry / Sections`).
- **Navigator (полоса под sample-tabs)** — свои `NavMap` + `MapStatus`:
  каждая колонка одного пикселя — «худший статус функций в ней».
  Статусы: `Empty`, `Ready`, `Loading`, `Unknown`, `Packed` (секции с
  именами упаковщиков), `Suspicious` (задел под vect-deobf),
  `Failed` (снимок упал). Высота полосы — 26 px, чтобы статусы читались
  как ленты. Клик на колонку → навигация на её адрес.
- **Консоль** — на `egui-vtable`, level-фильтры badges цветом ячейки
  (feedback в egui-vtable запросил настоящий `CellKind::Badge`).
- **Диалоги** — `egui-modal` / `egui-window`.
- **Тема** — палитра `Night Rider` через `egui-theme-kit`, шрифты Noto
  (Latin/Greek/Cyrillic/Arabic/Mono/SemiBold) плюс системные CJK / symbols
  / emoji как runtime fallback (Windows: Segoe UI Symbol / Emoji + Yu
  Gothic + MS YaHei; macOS / Linux — эквиваленты).

Хоткеи: `F2` rename, `F3` graph, `F4` hex, `F5` xrefs, `F6` C-view,
`Ctrl+F` search, `Ctrl+S` save now, `Ctrl+R` reload overlay from disk.

---

## 6. MCP-сервер (`vect-mcp`)

*Ниже — состояние 2026-09-22. Сейчас инструментов около семидесяти, хостов
два (отдельный `vectre-mcp`: HTTP на `127.0.0.1:7391` или `--stdio`; GUI-хост
`vectre-gui` на `127.0.0.1:7392`); полный список и правила —
[mcp.md](mcp.md), его таблицу с кодом сверяет `docs_test`.*

Отдельный бинарник `vectre-mcp`. Транспорты: STDIO по умолчанию, есть
HTTP-стенд (`vect-mcp::http`). Ключевое:

- **22 read-инструмента**, полностью зеркалящие текст `vectre` CLI:
  `open`, `sections`, `functions`, `disasm`, `ssa`, `high`, `vir`,
  `signature`, `frame`, `structure`, `decompile`, `xrefs`, `callers`,
  `callees`, `search`, `find_bytes`, `strings`, `types`, `census`,
  `ssa_census`, `imports`, `exports`. Каждый ответ содержит
  `structuredContent` + `text` (тот же вывод, что у CLI).
- **Write-инструменты**: `rename`, `set_comment`, `patch`. Пишут в
  `.vectre` (rename/set_comment) или в БД patches (patch, файл не
  трогается) и сразу видимы через read-инструменты.
- **Проект**: `project_open`, `project_save`, `images`, `close`.
- **Задачи**: длинные вызовы (`ssa_census`, `census` на больших образах)
  выполняются как MCP task с потоковым `statusMessage`; `tasks/cancel`
  снимает задачу без утечек.

Правило mirror: если CLI печатает `X`, MCP-инструмент `x` печатает
ровно `X`. Ворота `mirror_test` бегут на trap-корпусе и падают на
разночтении.

---

## 7. Дорожная карта — что уже собрано, что впереди

### Собрано (v0.1.0)

- Стадии A (лифтер + оракул), B (структура + сигнатуры + фрейм), C
  (IDA-parity дискавери), D (проект + журнал), E (autoanalyze + пул), F
  (MCP + IDA-parity UI). Все ворота зелёные, кроме одного `#[ignore]` в
  `mirror_test`, где искусственный «refuse» в trap-корпусе устранён
  правкой лифтера (Fnclex / Jmp ptr16:32 → intrinsic).
- Corpus-recall ≥ 99 % на 30+ бинарях (`recursion`, `strings`, `structs`,
  `switch`, `traps`, `packed-lua`).
- Ida-parity UI: сегменты, функции, листинг с header-block и XREF/CALL,
  строки, консоль, навигатор с семантическими статусами, save/reload.

### В работе (Stage G, ветка `g-deobf`)

- `vect-deobf`: MBA-паттерны, opaque-предикаты, unflatten,
  VM-диспетчеры. Оракул 3 на trap_opaque / trap_flatten / trap_vm.
- UI-сигналы Suspicious (навигатор ленты) выключены до появления
  producer'ов из `vect-deobf` — сам вариант `MapStatus::Suspicious` уже
  добавлен.

### После Stage G

- **UNWIND_INFO** — парс scope handler'ов даст плюс ≈10 пропущенных
  функций на stripped-бинарях (сейчас видны как «dangling data-pointer
  targets» в `xtask functions-audit`).
- **File watcher для MCP↔UI reactive sync** — сейчас overlay
  обновляется по `Ctrl+R`; live-watch через `notify`.
- **Bundled subset шрифта CJK** — пока рассчитываем на системные Yu
  Gothic / MS YaHei; для сборок без них нужен свой минимальный `.woff`.
- **Расширение MCP-сервера на write-стороне** — batch операции, undo,
  публикация подсказок (например, «функция похожа на X»).
- **ELF / Mach-O бэкенды** — за MVP.

---

## 8. Инварианты качества

- **`cargo fmt --check`** проходит workspace. `cargo fmt --all` НЕ
  запускается — он переписывает sources соседних path-deps.
- **`cargo clippy --workspace -- -D warnings`** — без варнингов на
  master.
- **Oracle-суiты** (лифтер vs remu64) — падают на любом расхождении.
- **Corpus-gate** — держит ≥ 99 % recall на каждом бинаре корпуса.
- **Mirror-тесты MCP** — CLI-текст и MCP-`text` совпадают, JSON-схема
  MCP валидна.
- **Salsa рулa R3** — durability сеттеров не понижается неявно.
- **Snapshot invariants** — `version()` инкрементируется при любом
  наблюдаемом изменении (rename, comment, patch, indices), не только
  при переключении вкладки.

---

## 9. Что осталось из v2.3 неверным (эта версия отменяет)

- Крейты `vectcore` / `vect-object` / `vect-storage` / `vect-gui` **не
  существуют** и не планируются. Функциональность разложена по
  `vect-image` / `vect-project` / `vect-ui` (см. §2).
- GUI **не** на Dear ImGui-rs / wgpu 30. Это egui 0.38 на `egui-host`
  (winit + `egui-wgpu`, DX12), с виджетами из `egui-custom-mods`.
- Storage-слой **не** sled и не абстрактный трейт. Это `redb` напрямую
  через `vect-project`; миграция «редь-фьолл-икс» не рассматривается.
- CoW-снимки памяти под VMP-девиртуализацию — не реализованы. Они
  придут через Stage G и `remu64` H2 (mode-switch оракул), а не через
  свой storage.
- `SimHash Engine` / `Taint-анализ` — задел, не реализованы.

---

*Документ актуален на 2026-09-22. Отражает то, что уже собрано на ветке
`master` (тег v0.1.0-pre) и что заявлено на Stage G и далее.*
