# Quality hardening — план исправлений (2026-09-23)

Источник: аудит 2026-09-23 (6 зон, ~147 находок). Ветка `stage-quality-hardening`.
ID находок — из отчёта аудита (UI-C, UI-V, PRJ, MCP, DB, DEC, DEOBF, IMG, ANA,
LIFT, IR, SYM, TYP, THM, ENG).

## Принципы

- Каждое исправление — с регресс-тестом, где тест осмыслен (логика, не пиксели).
- Не расширять объём сверх находки; обнаруженное попутно — в «Открытые вопросы».
- `../remu64`, `../egui-custom-mods` не трогаем. Что нужно от rdex — в
  `docs/handoff/2026-09-23-remu64-requests.md`.
- Гейты: `cargo test -p <crate>`, `cargo clippy --workspace -- -D warnings`,
  `cargo fmt --check` (никогда `--all`), профильные `*_gate.rs`.

## Приоритеты

- **P0** — порча / показ чужих данных, abort процесса, зависания.
- **P1** — молча неверный результат (деобфускация, структурирование), потеря правок.
- **P2** — производительность и отзывчивость на больших образах.
- **P3** — инфраструктура, качество кода, косметика.

## Потоки работ (параллельны по крейтам)

### Поток A — проект / MCP / БД (`vect-project`, `vect-mcp`, `vect-db`, `vect-print`, `vect-cli`)

| Шаг | Приоритет | ID | Суть |
|---|---|---|---|
| A1 | P0 | PRJ-1 | Каскадное удаление образа, монотонный `next_image_id` в META |
| A2 | P0 | PRJ-3 | `FunctionIndex` ключуется `sha256` + hash user-seeds; сброс в `set_user_function` |
| A3 | P0 | PRJ-5 | `SCHEMA_VERSION` 4 + миграция; неизвестный op kind — понятная ошибка |
| A4 | P0 | PRJ-4 | `Error::Locked` / `Error::Io` вместо `NotAVectre` |
| A5 | P0 | MCP-2 | MCP открывает `Project` на время операции; повтор на `Locked` |
| A6 | P0 | MCP-1 | `is_share_or_device` для путей из `.vectre`; `base` из слота |
| A7 | P0 | MCP-4 | Отказ шаблона из одних `??`; предел находок |
| A8 | P0 | MCP-3, MCP-15 | overlay вне async-исполнителя, кэш overlay, один захват замка |
| A9 | P1 | MCP-13, MCP-14, PRJ-2, MCP-8, MCP-10, DB-6 | Ошибки не глотать; пустой rename = remove; канонизация путей; TTL; `PropagatedPanic`; единый источник байт поиска |
| A10 | P2 | MCP-5, MCP-17 | `pdb_names`/`export_names` — salsa-запросы в vect-db, дубль CLI/MCP убрать |
| A11 | P2 | DB-1, MCP-6 | Телеметрия исполнений — по флагу / счётчики |
| A12 | P2 | DB-4 | `lru` на тяжёлых per-function запросах |
| A13 | P2 | DB-5, MCP-9, MCP-11, MCP-7, PRJ-6, PRJ-7 | Срезы вместо клонов, clamp `states`, дешёвый порог задач, `range`, потоковый SHA |
| A14 | P2 | DB-2, DB-3 | Страницы copy-on-write, `expect`→ошибка; `is_function` вместо `functions` в `call_purges` (с замером) |
| A15 | P3 | MCP-12, MCP-16, ENG-8(db) | `checked_add`; лимит глубины печати; политика отравленных мьютексов |

### Поток B — UI (`vect-ui`)

| Шаг | Приоритет | ID | Суть |
|---|---|---|---|
| B1 | P0 | UI-V-1 | Единая `forget_image(id)` для ViewState и App; все пути закрытия/смены проекта через неё |
| B2 | P0 | UI-C-1 | Watcher после `forget_project_state` + тест |
| B3 | P0 | UI-C-2 | Один владелец `.vectre` в воркере (project-writer), повтор на `Locked` |
| B4 | P0 | UI-C-3, UI-C-4, UI-C-7 | Выход при `ui_poisoned`; RAII heartbeat; хук паники: `floor_char_boundary`, окно только для фатальных |
| B5 | P1 | UI-V-2, UI-V-3, UI-V-8/UI-C-8, UI-C-9, UI-C-25 | Полный reload overlay; поколение документа; `nav_status` не чистить; фильтр своего эха; max-delay watcher |
| B6 | P1 | UI-C-10, UI-C-11/ENG-7, UI-C-12, UI-V-9, UI-V-10, UI-C-21, UI-C-22 | dirty по Ok; shutdown пула; seeds-ошибка; утечки флагов; refresh после P; open_gen; path в ошибке |
| B7 | P1 | UI-C-13, UI-C-14 | xrefs до discovery; отмена задач закрытого образа |
| B8 | P2 | UI-V-4, UI-V-5, UI-V-6, UI-V-7, UI-C-5, UI-V-12, UI-V-13, UI-V-14 | Кэши фильтров, ListingDoc O(log), executable, навигатор по версии образа, дельта partial, Arc комментариев, индекс строки, кэш стрелок |
| B9 | P2 | UI-C-6, UI-C-15, UI-C-16, UI-C-18, UI-C-19, UI-C-20, UI-C-23, UI-C-24, UI-V-11, UI-V-16..19, UI-V-22 | Idle/occluded, консоль, sync IO вне UI, мелкие O(n) |
| B10 | P3 | UI-C-17, UI-V-15, UI-V-20, UI-V-21, ENG-8(ui), ENG-14 | Настройки, адрес x64 в CFG, i18n, saturating, мьютексы, проглоченные ошибки |

### Поток C — декомпилятор / деобфускатор (`vect-decomp`, `vect-deobf`, `vect-print`-печать)

| Шаг | Приоритет | ID | Суть |
|---|---|---|---|
| C1 | P0 | DEC-1 | Лимит глубины свёртки в `decide_fold`; обходы выражений итеративно/с guard |
| C2 | P0 | DEC-2, DEOBF-1, DEOBF-2, DEC-22 | Общий `high_util` (peel/linear/expr_eq) с мемоизацией, лимитом, тратой Meter; лимит ANF |
| C3 | P0 | DEC-7, DEC-13, DEC-3 | Итеративный DFS; fuel в eval; итеративный Seq + честная диагностика |
| C4 | P1 | DEOBF-3, DEOBF-4, DEOBF-5, DEOBF-6, DEOBF-7, DEOBF-8 | Никакой переписи без доказательства; барьеры памяти; верные правила; синтетические адреса |
| C5 | P1 | DEC-4, DEC-16, DEC-17, DEC-19, DEC-11 | Косвенные вызовы как Leaf; `Const 1`; границы jump-table; знаковые смещения; Meter по стадиям |
| C6 | P2 | DEC-5, DEC-6, DEC-8, DEC-9, DEC-12, DEC-14, DEC-15, DEC-21, DEC-10 | Индексы defs/блоков/меток, контекст сигнатуры, мемо регионов, RPO |
| C7 | P3 | DEC-18, DEC-20, DEOBF-9, ENG-10 | checked-арифметика, OpCode без строк, вид диагностики, `panic!`→`Err` |

### Поток D — образ / лифтер / анализ (`vect-image`, `vect-analysis`, `vect-disasm`, `vect-lift`, `vect-ir`, `vect-symbols`, `vect-types`, `vect-theme`, `vect-vir-interp`)

| Шаг | Приоритет | ID | Суть |
|---|---|---|---|
| D1 | P0 | IMG-1 | Экспорты дампа через `rdex::read_pe_exports_from_memory`; дубль парсера удалить |
| D2 | P0 | ANA-4, ANA-6, THM-1, IMG-8, IMG-12 | SSA без рекурсии; φ в процессе; проверка шрифта; без `expect`; лимит размера файла |
| D3 | P1 | ANA-5, IMG-3, TYP-1, SYM-1, IMG-4, IMG-7, IMG-9, ANA-10, IMG-6 | Контракт семян; delay-imports; детерминизм типов; checked; dedup семян; диагностика; `downcast_ref::<PeLoadError>` |
| D4 | P2 | ANA-1, IMG-2, ANA-2, ANA-9, ANA-3, ANA-7, ANA-8, LIFT-1 | Индексы bounds/секций; `decode_fast` без текста; `Flow::Trap`; одиночное декодирование |
| D5 | P2 | IMG-5, IMG-10, IMG-11, SYM-2, IR-1, THM-2, LIFT-2 | Кэш директорий, сортировки, срезы, PDB один раз, шрифты лениво, `Result` в `X86Lifter::new` |

Гейты потока D: `corpus_gate` (число функций не падает), `oracle_mode64/32`.

### Поток E — инфраструктура (после A–D, чтобы fmt не конфликтовал)

| Шаг | Приоритет | ID | Суть |
|---|---|---|---|
| E1 | P3 | ENG-2 | `cargo fmt -p` по членам воркспейса |
| E2 | P3 | ENG-1 | `.github/workflows/ci.yml` (Windows, три репо рядом) |
| E3 | P3 | ENG-3 | `crates/vect-image/fuzz` (`image_open`, minidump) |
| E4 | P3 | ENG-4, ENG-5, ENG-6 | `overflow-checks`, `profile.dist` (lto, cgu=1), `target-cpu` из общего конфига |
| E5 | P3 | ENG-11, ENG-12, ENG-13 | panic-hook/tracing в `vectre`/`vectre-mcp`; `[workspace.lints]`; `cargo deny` |
| E6 | P3 | ENG-9, ENG-15 | Тесты: UI (вынос логики из app.rs), контракт MCP-инструментов, golden deobf |

### Поток F — архитектурный разбор (только чтение)

Отдельный отчёт `docs/architecture/2026-09-23-architecture-review.md`: домены,
зоны ответственности, слабости, целевая модель и путь миграции.

## Открытые вопросы

Заполняется по ходу работы исполнителями.

### Поток A

- **MCP-10 отклонён.** salsa отдаёт `Cancelled::PropagatedPanic` ждущему
  потоку и тогда, когда владельца запроса *отменил патч* (отмена — тоже
  `resume_unwind`). Считать его паникой — ронять читателей под патчами
  (`workspace_test` это ловит). Настоящая паника приходит паникой на
  повторе: мемо нет, запрос исполняет уже этот поток. Объяснение — у
  `vect_db::catch_cancelled`.
- **DB-3 отложен.** `is_function(target)` вместо `functions` в
  `call_purges` не убирает главной цены: сам `is_function` зависит от
  `functions`, а `functions` — от всех страниц, так что discovery всё равно
  перезапускается на первом же чтении после патча. `incremental_gate`
  зелёный и показывает `ssa 1–9 из N` на патч (свёртка по дате работает).
  Настоящее решение — инкрементальный discovery по регионам страниц в
  `vect-analysis` (поток D), отдельной задачей.
- **TTL задач (MCP-8).** В `rmcp` 3.3 TTL считается от создания задачи и
  ходом не продлевается; по умолчанию теперь 1 ч. Продление по прогрессу —
  запрос к `rmcp`, не к нам.
- **Ворота `ssa_census`** (`vect-cli/tests/ssa_census_test`,
  `vect-mcp/tests/mirror_test::ssa_census_mirrors_the_cli…`) на
  `kernel32.dll` показывают 10–15 расхождений Low/SSA («память … SSA не
  записано», «ran out of fuel»). Страницы тут ни при чём
  (`pages_test::page_source_agrees_with_the_image…` зелёный); подозрение —
  `0f7d154` (SSA без рекурсии, ANA-4/6) или `a08d161` (image map по кускам,
  IMG-8) потока D.
- **UI (поток B):** `Database::set_telemetry(false)` при открытии образа в
  воркере — буфер телеметрии и так ограничен (`TELEMETRY_CAP`), но UI его
  не читает. `Project::set_function_index` теперь требует образ в проекте
  и файл на диске; `function_index` сверяет штамп (sha256, размер/mtime,
  seed'ы).

### Поток C

- **DEC-9 отложен.** Структурирование одного блока по нескольким путям
  (повторные `structure_from` без мемо и `stop.clone()`) — перепись
  алгоритма построителя с риском для золотых форм `structure_gate`;
  нужен отдельный шаг с замером. Предел вложенности теперь назван
  диагностикой, а цепочки идут батутом.
- **Печать `region_text` в `vect-print`** (поток A) рекурсивна по дереву
  регионов; цепочка `Seq[leaf, Seq[…]]` любой длины теперь строится без
  предела (DEC-3), поэтому длинная цепочка там — глубокая рекурсия. Нужен
  тот же приём, что у `c_print::emit_region`: хвостовой `Seq` — в том же
  кадре.
- **Имена IAT в косвенных вызовах (DEC-4)**: во входах `vect-decomp` нет
  имён импорта, вызов печатается как `((void (*)())(*(uint64_t *)(slot)))`.
  Имя по слоту — через карту `names` (её строит CLI/MCP) или отдельный вход.
- **`vect-ir/src/ssa.rs:365` `panic!`** (ENG-10) — не наш крейт.
- **Проверка перепись CFF/VM через `eval_high` на выборке** (DEOBF-3) не
  сделана: доказательство — таблица переходов в образе. Таблица в
  записываемой секции могла бы меняться в рантайме; `CodeSource` не
  отдаёт права секций.
