# VectRE — архитектурный разбор и целевая модель (2026-09-23)

Поток F плана `docs/superpowers/plans/2026-09-23-quality-hardening.md`.
Только чтение кода; ссылки `файл:строка` — по состоянию ветки
`stage-quality-hardening` на момент чтения (другие агенты правят её
параллельно, номера строк могут уехать на десятки). Там, где находка аудита
уже закрыта в потоках A–E, это отмечено как **«закрыто»** или **«частично»** —
архитектурный разбор смотрит, закрыта ли *причина*, а не симптом.

Источники: `README.md`, `AGENTS.md`, `docs/VectRE-Concept-v2.4.md`,
`docs/audit-2026-09-23-bottlenecks-and-conflicts.md`,
`docs/rdex-flirt-and-types-boundary.md`,
`docs/handoff/2026-09-23-remu64-sigdb-format.md`, манифесты всех 17 крейтов,
`cargo tree`, выборочное чтение `vect-ui`, `vect-mcp`, `vect-db`,
`vect-project`, `vect-analysis`, `vect-decomp`, `vect-deobf`, `vect-image`,
`../remu64/rdex/src`.

---

## 1. Резюме

**Одной фразой.** Аналитическое ядро VectRE (лифтер → SSA → High → структура →
C) спроектировано хорошо: чистые функции от явных входов, оракулы и ворота,
salsa изолирована в одном крейте. Слабое место — **всё, что выше ядра**. Нет
слоя «сессии», который владел бы проектом, образами, заданиями, отменой и
изменениями. Поэтому каждый фронтенд (UI, MCP, CLI) собрал свою сессию сам, и
все системные дефекты аудита — блокировки redb, переиспользованные id, «чужие
данные в новом проекте», неостановленные потоки, дубли свёртки имён —
вырастают из этой пустоты.

| Измерение | Оценка | Коротко |
|---|---|---|
| Модульность | **6/10** | Ядро разрезано честно (17 крейтов, salsa только в `vect-db`), но есть инверсии (`vect-image → vect-analysis`, `vect-print → vect-db`), а в `vect-ui` лежит 32 тыс. строк, из них в `app.rs` — 7,5 тыс. |
| Границы доменов | **5/10** | Граница ядра чистая. «Проект/сессия/команды» живут внутри фронтендов, по копии на каждый. Граница с rdex декларирована, но размыта: `FunctionMap` в rdex не используется, discovery и свёртка имён — свои. |
| Модель конкурентности | **4/10** | Правила записаны прозой в doc-комментариях (снимок vs `patch`, `spawn_blocking`), в типах их нет. Отмена — thread-local флаг плюс синтетический `salsa::Cancelled`. Пул, писатель проекта и heartbeat — три разных самодельных механизма. |
| Персистентность | **4/10** | Формат журнала хороший (append-only op, undo, схема v4). Модель владения плохая: эксклюзивный замок redb делится между процессами «по времени» (`HOLD_MAX = 250 мс`, повторы до 5 с). Overlay не является входом salsa. |
| Модель ошибок | **5/10** | Ядро отвечает частичным результатом (`Partial<T>` + `Diagnostic/Refusal`) — это правильно. Между ядром и UI ошибки превращаются в `String` (23 `Result<_, String>` в `worker.rs`). Переполнение стека в рекурсивных обходах — это `abort`, и никакой `catch_unwind` его не поймает. |
| Расширяемость | **4/10** | Жёстко зашиты x86 (iced течёт в `vect-db`, `vect-mcp`) и PE (`.pdata` в запросах `vect-db`). Одна `Database` на один образ, поэтому кросс-модульный анализ дампа невозможен. Нет точек расширения: источников имён, семян, проходов, форматов. |
| Тестопригодность | **6/10** | Ядро: 8/10 (оракулы против remu64, gate-сьюты, инкрементальный оракул). Фронтенды: 3/10. Логика UI выполняется внутри `App` и `worker.rs`, у MCP 17 тестов. CI не используется по решению владельца (сборка только локальная); проверки — `cargo xtask check` / `cargo xtask gates`. |

**Главный вывод.** Нужен не очередной раунд точечных исправлений, а новый
крейт `vect-session`: единственный владелец жизненного цикла
проекта/образов/заданий/изменений, которого UI, MCP и CLI используют как
клиенты. Поток A/B уже на полпути: `project_writer.rs`, эпохи вкладок,
`forget_image`, `Workspace` в MCP, `fold_names` в `vect-db`. Эти куски нужно
**поднять на один слой вниз и объединить**, а не шлифовать в трёх местах
отдельно.

---

## 2. Текущая карта

### 2.1 Крейты и зависимости (фактические, по `Cargo.toml`)

```mermaid
graph TD
  subgraph ext[внешние path-deps]
    RDEX[rdex]
    REMU[remu64]
    EGUI[egui-custom-mods]
  end
  subgraph front[фронтенды]
    UI[vect-ui 32k]
    MCP[vect-mcp 7.4k]
    CLI[vect-cli 2k]
  end
  PRINT[vect-print]
  PROJ[vect-project redb]
  DB[vect-db salsa]
  DEC[vect-decomp]
  DEOBF[vect-deobf]
  ANA[vect-analysis]
  LIFT[vect-lift]
  DIS[vect-disasm]
  INT[vect-vir-interp]
  IR[vect-ir]
  IMG[vect-image]
  SYM[vect-symbols]
  TYP[vect-types]
  THM[vect-theme]

  UI --> DB & PRINT & PROJ & IMG & DEC & DIS & TYP & SYM & THM & EGUI
  UI -. напрямую .-> RDEX
  MCP --> DB & PRINT & PROJ & SYM & DEC & IMG & LIFT
  CLI --> DB & PRINT & PROJ & SYM & IMG & ANA & LIFT & IR
  PRINT --> DB
  PRINT --> IR & DIS & LIFT & ANA & DEC & TYP
  DB --> IMG & ANA & DIS & IR & LIFT & INT & DEC & DEOBF & TYP
  DB -. iced-x86 .-> DIS
  DEOBF --> DEC & IR & ANA
  DEC --> IR & INT & ANA & TYP
  ANA --> DIS & IR & LIFT & INT
  IMG --> RDEX & REMU
  IMG == инверсия ==> ANA
  IMG == инверсия ==> INT
  LIFT --> IR
  INT --> IR
  TYP --> SYM
```

Какие направления неправильные:

- **`vect-image → vect-analysis, vect-vir-interp`.** Слой формата зависит от
  слоя анализа, чтобы реализовать чужой трейт:
  `vect-image/src/pe.rs:543` `impl vect_analysis::CodeSource for Image` и
  `pe.rs:591` `From<&Image> for vect_analysis::oracle2::ImageMap`. Трейт
  `CodeSource` объявлен в `vect-analysis/src/code_source.rs:7`, хотя ему место
  ниже обоих.
- **`vect-print → vect-db`.** Принтер тянет весь движок (salsa, decomp, deobf),
  чтобы взять пару типов и `fold_names`/`render_ssa`. Из-за этого печать
  нельзя переиспользовать без базы, а `vect-db` не может звать печать (цикл
  упомянут в `vect-db/src/lib.rs:73-75`).
- **`iced_x86` за пределами `vect-disasm`/`vect-lift`:**
  `vect-db/src/census_query.rs:22`, `vect-mcp/src/tools/args.rs`. Это
  архитектурно-зависимый код в архитектурно-нейтральных слоях.
- **`vect-ui → rdex` напрямую:** `worker.rs`, `sample_probe.rs`
  (`PeInspect`), `debug_pane.rs` (`CrashSummary`, `Frame`). Фронтенд обходит
  `vect-image`.
- **Фронтенды зависят от ядра напрямую** (`vect-cli → vect-analysis,
  vect-lift, vect-ir`; `vect-mcp → vect-lift, vect-decomp`; `vect-ui →
  vect-decomp, vect-disasm`). Слоя, который отделял бы ядро от фронтенда,
  нет.

### 2.2 Слои «как есть»

| Слой | Крейты | Состояние |
|---|---|---|
| Формат | `vect-image` (+ rdex) | PE/minidump; семена из `rdex::pe_seeds`; кэш директорий |
| Архитектура | `vect-disasm`, `vect-lift`, `vect-ir`, `vect-vir-interp` | Только x86, но VIR нейтрален |
| Ядро анализа | `vect-analysis`, `vect-decomp`, `vect-deobf`, `vect-types`, `vect-symbols` | Чистые функции, `Budget/Meter` (`vect-decomp/src/budget.rs:108`) |
| Движок | `vect-db` | salsa; **одна `Database` на один образ** (`vect-db/src/lib.rs:185-194`: «ключом по ImageInput она станет в стадии D» — так и не стала) |
| Хранилище | `vect-project` | redb, журнал op, undo, схема v4 |
| **Сессия** | **нет** | Три независимые реализации: `vect-ui/src/worker.rs` (`Opened`, `:483`) + `project_writer.rs`; `vect-mcp/src/workspace.rs` (`Workspace`, `ImageSlot`, `:180`, `:524`); `vect-cli/src/main.rs` (`open_path_with_pdb` + `Project::open` на каждую команду, `:324`, `:357`) |
| Представление | `vect-print` (текст), внутри `vect-ui` — `line_build`, `listing_doc`, `catalog_rows` | Модели представления UI заперты в бинарном крейте |
| Фронтенды | `vect-ui`, `vect-mcp`, `vect-cli` | Каждый — со своей сессией |

### 2.3 Поток данных

```
файл ─► vect_image::Image::open_path ─► vect_db::open_path_with_pdb
         (rdex: PE/minidump, семена)     ├─ ImageInput{parsed HIGH, pdb HIGH, user_seeds MEDIUM}
                                         └─ PageMap (страницы MEDIUM, COW-патчи)
  functions(img)  ── discovery (thread-local cancel/progress) ──► Vec<u64>
  cfg(f) ► vir_low(f) ► vir_ssa_raw(f) ◄─ call_purges(f) ◄─ stack_purge(g)
        ► vir_ssa(f) ► frame(f) ► signature(f) [цикл, fixpoint ≤32]
        ► high(f) [build_high + egg simplify + vect_deobf::deobf]
        ► structure(f) ► decompile(f) / decompile_with_names(f, names)
  names: export_names(img), pdb_names(img)  [salsa]  + overlay (НЕ salsa)
         └ vect_db::fold_names(db, img, found, overlay)  — CLI и MCP
         └ FunctionRow::folded + свой pdb_names() — UI (worker.rs:3124, :3203)
overlay (.vectre): names / comments / user_functions / function_index
         ─ UI: project_writer → Msg → ViewState (+ invalidate_all_snapshots)
         ─ MCP: Project::open на операцию (workspace.rs:425-438) → overlay_for
         ─ CLI: Project::open на команду
```

Главная асимметрия: **байты и семена — входы salsa, а имена и комментарии —
нет**. Имена подаются в запрос параметром (`decompile_with_names`,
`vect-db/src/decomp_query.rs:333`), и после переименования инвалидацию делает
каждый фронтенд сам. UI делает это грубо: `ViewState::invalidate_all_snapshots`
(`view.rs:541`) сбрасывает всё.

### 2.4 Кто чем владеет (фактически)

| Ресурс | Владелец сегодня | Проблема |
|---|---|---|
| `.vectre` (redb, эксклюзивный замок) | UI: поток `project_writer` (держит ≤250 мс подряд); MCP: `Project::open` на операцию; CLI: на команду | Замок делят «по времени» с повторами до `LOCK_WAIT = 5 с` (`project_writer.rs:23-27`). Это не модель владения, а договор о вежливости. |
| Id образа | проект: `u64`, монотонный `next_image_id` (схема v4, **закрыто**); UI: тот же `u64` или `digest \| SCRATCH_ID_BASE` (`view.rs:65`); MCP: `ImageId(String)` `"imgN"` на время жизни сервера (`workspace.rs:39`) | Три пространства id, типы не различают. Scratch определяется битовым флагом. |
| salsa `Database` | по одной на образ: UI `Opened{db,img}`; MCP `Arc<Mutex<(Database, ImageInput)>>` | Две разные обёртки одного и того же, разные правила снимков и патча. |
| Состояние образа в UI | ~20 карт в `App` (`app.rs:165-336`, 77 полей) + `ViewState` | Инвариант держится на комментарии: «Новое поле “на образ” в `App` обязано чиститься здесь» (`app.rs:4016`). |
| Задания | UI: `Worker` (`worker.rs:905`, есть `shutdown` `:965` — **закрыто**); MCP: tokio `spawn_blocking` + `tasks.rs`; CLI: синхронно | Три планировщика; приоритеты, эпохи и отмена — только в UI. |
| Отмена | discovery: `with_discovery_cancel` (`vect-db/src/queries.rs:137`, thread-local, **частично**); MCP: `CancellationToken` в инструментах; decomp: только `Budget` | Нет сквозного `CancelToken`, который доходил бы до ядра. |
| Имена | overlay > export > pdb > `sub_*`: `vect_db::fold_names` (CLI/MCP, **закрыто**); UI — своя сборка | FLIRT/sigdb добавят ещё источник, а точки расширения нет. |

---

## 3. Слабости

Серьёзность: **К** — критично (порча или смешение данных, abort, тупик),
**В** — высокая (системно порождает баги, блокирует развитие), **С** — средняя,
**Н** — низкая.

| ID | Сер. | Где | Проблема | Последствия | Направление решения |
|---|---|---|---|---|---|
| ARCH-1 | К | Нет крейта; `vect-ui/src/worker.rs:483` `Opened`, `vect-mcp/src/workspace.rs:180,524` `ImageSlot`/`Workspace`, `vect-cli/src/main.rs:324,357` | **Нет слоя сессии.** Жизненный цикл «проект → образы → задания → изменения» реализован трижды, по-разному. | Любая политика (замок, id, отмена, свёртка имён, PDB, патч) правится в трёх местах и расходится. Отсюда классы PRJ/MCP/UI-C аудита. | Крейт `vect-session` с `Session` (§4). Фронтенды — тонкие адаптеры. |
| ARCH-2 | К | `vect-ui/src/project_writer.rs:1-27` (`HOLD_MAX`, `LOCK_WAIT`); `vect-mcp/src/workspace.rs:425-438` | **Межпроцессный доступ к `.vectre` через «вежливое» разделение эксклюзивного замка redb.** UI держит файл пачками по ≤250 мс, MCP открывает на операцию с повтором. | Под нагрузкой (автоанализ пишет индекс, агент пишет rename) — задержки до 5 с и отказы `Locked`. Живой совместной работы нет. Эхо своих записей гасится отпечатком `(len, mtime)` (`project_writer.rs:29-48`), и это эвристика. | **Один процесс-владелец проекта** (аренда `.vectre.lease` с эндпоинтом). Остальные процессы — клиенты владельца по MCP/JSON-RPC. Внутри владельца — один актор-писатель. |
| ARCH-3 | К | `app.rs:165-336` (77 полей), `app.rs:4017-4058` `forget_image`, `app.rs:4063-4092` `forget_project_state`, `view.rs:805` | **Состояние образа в UI размазано по ~20 картам `App` и по `ViewState`.** Полнота очистки держится на ручном списке. | Сегодня **закрыто** (`forget_image`, эпохи `image_epoch` `app.rs:270`). Но следующее поле «на образ» снова даст «новый проект показывает данные старого»: инвариант не выражен типом. | `ImageState` — единственный контейнер: `IndexMap<ImageId, ImageState>`. Закрытие = `remove` = `Drop`. Отдельный `ChromeState` для не-образных полей. |
| ARCH-4 | В | `vect-mcp/src/workspace.rs:39`; `vect-ui/src/view.rs:65`; `vect-project` `u64` | **Три нетипизированных пространства id образа** (`u64` проекта, `u64` с битом scratch, `String "imgN"`). | Ответ от прошлого открытия путается с новым (D2-B3 аудита), MCP и UI не могут ссылаться на один образ, в журнале нет общей идентичности. | `vect-core::ImageId(NonZeroU64)` из проекта; `ImageKey::{Project(ImageId), Scratch(u32)}`; `Epoch` — отдельный тип. В MCP `img<N>` — только отображение `ImageId`. |
| ARCH-5 | В | `vect-db/src/decomp_query.rs:333` `decompile_with_names`; `vect-ui/src/view.rs:541` | **Overlay (имена, комментарии, типы пользователя) не вход salsa.** Имена передаются параметром запроса. | Переименование не инвалидирует ничего точечно: UI сбрасывает все снимки, MCP перечитывает overlay (кэш `ProjectCache`). IP-распространение типов и sigdb невозможно выразить запросами, зависящими от имён. | `OverlayInput` на образ (`names`, `comments`, `user_types`, `user_seeds`) с длительностью меняющихся входов (`CHANGING` = MEDIUM, RV-C 5). `resolved_names(img)` как запрос с провенансом. `decompile(f)` без параметра имён. |
| ARCH-6 | В | `vect-db/src/lib.rs:185-194,206-220` | **Одна `Database` на один образ; `PageMap` — поле базы, а не ключ по образу.** | Нельзя спросить «кто импортирует эту функцию из соседнего модуля дампа». Минидамп с сотней модулей — это сотня баз. Для межмодульных xref, API-моделей и распространения типов нужен общий граф. | Одна `Database` на проект (сессию). `PageMap` ключуется `ImageInput`. Запросы, уже принимающие `img`, менять не нужно. |
| ARCH-7 | В | `vect-analysis/src/discovery.rs:537-553` (thread-local `DISCOVERY_PROGRESS`), `vect-db/src/queries.rs:120-160` (thread-local cancel → `resume_unwind(Cancelled::Local)`) | **Ambient-контекст через thread-local:** прогресс и отмена discovery. | Работает, только пока запрос выполняется на том же потоке, где установлен флаг. Если salsa вычисляет общий memo для другого ожидающего потока, отмена одного клиента отменяет результат для всех. Невидимая зависимость, в сигнатурах её нет. | Явный `Ctx { cancel: CancelToken, budget: Budget, progress: &dyn Progress }` в ядре. В salsa — через `db.cancel()` (ревизия) или вход `CancelEpoch`. Прогресс — событием сессии. |
| ARCH-8 | В | `vect-ui/src/worker.rs:66` (`Job`, 20 вариантов), `:251` (`Msg`, ~38), `app.rs:3313-3735` `handle_msg` (~420 строк) | **Команды домена (`RenameFunction`, `SetComment`, `MakeFunction`, `PersistFunctionIndex`) смешаны с заданиями представления (`ListingChunk`, `Snapshot`) в enum бинарного крейта UI.** | MCP реализует те же команды заново (`workspace.rs:735-790`). Undo, журнал и события — у каждого свои. `handle_msg` — сердце god-object. | Разделить: `session::Command` (домен) и `ui::Effect` (представление). `Msg` UI — производная от `session::Event` плюс ответы view-запросов. |
| ARCH-9 | В | `vect-ui/src/app.rs` 7467 строк, 217 методов; `worker.rs` 5287; логика в `ui()` | **God-object `App`** — это одновременно состояние, редьюсер, планировщик автоанализа, адаптер проекта и рендер. | Тесты UI (375 `#[test]`, 68 в `app.rs`) проверяют в основном `ViewState`/утилиты. Переходы состояний `App` почти не тестируются, потому что без окна их не построить. | MVU: `AppState` (данные) + `update(&mut AppState, UiMsg) -> Vec<Effect>` (чистый, тестируемый) + `view(&AppState, &mut Ui) -> Vec<UiMsg>`. `worker.rs` уходит в `vect-session` и `vect-viewmodel`. |
| ARCH-10 | В | `vect-image/src/pe.rs:543,591`; `vect-analysis/src/code_source.rs:7` | **Инверсия слоёв формат → анализ.** | ELF/Mach-O-загрузчик тоже должен будет зависеть от анализа. Фаззинг `vect-image` тянет анализ. | Трейты `CodeSource`, `MemoryMap` — в `vect-core`. `ImageMap` для оракула строится в `vect-db`/`vect-analysis` из `&dyn MemoryMap`. |
| ARCH-11 | В | `vect-print/Cargo.toml` → `vect-db`; `vect-db/src/lib.rs:73-75` | **Принтер зависит от движка.** Правило mirror (CLI-текст == MCP-текст) держится на том, что оба фронтенда вызывают одинаковую последовательность «запрос → печать» вручную. | Mirror-тест ловит расхождения постфактум. UI печатает свой текст (`line_build.rs`), и ему mirror не гарантирован. | `vect-print` зависит только от DTO (`vect-ir`, `vect-decomp` типы, `vect-core`). Пара «запрос + печать» — метод `Session::query::<Q>()` → `Q::Output: Render`. Mirror становится свойством по построению. |
| ARCH-12 | В | `vect-decomp/src/structure_build.rs:2332-2386` (`peel_expr`, `expr_eq*`) vs `vect-deobf/src/high_util.rs:243,386,469` (`peel_at`, `expr_eq_at`, `linear`); `vect-deobf/src/opaque.rs:482` | **Нет общего слоя алгебры выражений High.** Внутри `vect-deobf` копии сведены в `high_util` (**частично**), но `vect-decomp` держит свои. Рекурсивные обходы — предмет C1–C3. | Разные бюджеты, разная семантика равенства. Исправление переполнения стека в одной копии не лечит другие. | Крейт или модуль `vect-expr`: итеративный `Walker` с явным стеком, `Memo<ExprId>`, `EqBudget`, `peel/linear/expr_eq` — одна реализация. Clippy-правило или тест «глубина 10⁶» как ворота. |
| ARCH-13 | В | `vect-deobf/src/{unflatten,opaque,vm,mba}.rs`; `vect-db` `high` зовёт `vect_deobf::deobf` безусловно | **Деобфускация переписывает CFG/High по эвристике без доказательства** (DEOBF-3..8). | Молча неверный C на необфусцированном коде. Для RE-инструмента это худший класс ошибок. | Контракт `Rewrite { before, after, proof: Proof }`, где `Proof ∈ {Algebraic(egg), Interp(oracle states), Assumed}`. `Assumed` применяется только как аннотация или по флагу пользователя. Ворота — golden-корпус (E6). |
| ARCH-14 | С | `vect-db/src/lib.rs:185-194`, `queries.rs` (`function_bounds`/`.pdata`), `census_query.rs:22` | **PE и x86 зашиты в движок**: `.pdata` в запросах, iced в `vect-db`. | ARM64 и ELF потребуют правок в `vect-db`, `vect-analysis`, `vect-print`, `vect-mcp`. | `ArchBackend` (decode/lift/abi/printer) и `ImageFormat` (sections/seeds/bounds/exports) как трейты в `vect-core`. Реализации — `vect-arch-x86` и `vect-image-pe`. |
| ARCH-15 | С | `vect-ui/src/worker.rs:3124,3203` (свой `pdb_names`, разбирает PDB мимо salsa) | **Свёртка имён в UI не совпадает с CLI/MCP** (`vect_db::fold_names`, **закрыто для CLI/MCP**). | UI и агент видят разные имена при одинаковом проекте. PDB разбирается повторно. | Один `resolved_names(img)` в движке с `NameSource`. UI читает его же. |
| ARCH-16 | С | `docs/rdex-flirt-and-types-boundary.md`; `../remu64/rdex/src/function_map.rs` (2807 строк; не используется в VectRE) | **Граница с rdex декларирована, но не исполнена.** В rdex уже есть `FunctionMap` с `Evidence` и ранжированием `Name`. VectRE держит своё ранжирование и свой сбор семян. | Два ранжирования имён. FLIRT и sigdb придут в rdex-модели, а VectRE их не сможет принять без переделки. | Источник фактов об образе — `rdex::FunctionMap`/`Evidence`. VectRE добавляет только межпроцедурные выводы и overlay пользователя (§6). |
| ARCH-17 | С | `vect-db/src/lib.rs:206-220` (`executed`, `iterations`) | Телеметрия исполнений в `Mutex<Vec<String>>` и `format!` на каждое исполнение запроса. **Частично закрыто:** UI открывает базы с выключенной телеметрией (`92edc17`). | Утечка памяти в долгих сессиях там, где флаг забыли. | Телеметрия — опция `Database::builder().telemetry(Counter)`, по умолчанию выключена. Оракулы включают её явно. |
| ARCH-18 | С | `vect-ui/src/worker.rs` (23 `Result<_, String>`), `Msg::*Failed(String)` | **Ошибки инфраструктуры — строки.** | UI не отличит `Locked` от `Corrupt` от `Cancelled`. Нет политики повтора и политики тоста. | `SessionError` (thiserror) с `kind(): Transient \| User \| Corrupt \| Cancelled \| Bug`. UI решает по `kind`. |
| ARCH-19 | С | `vect-ui/src/worker.rs:710` `catch_unwind`; `event_loop.rs:457`; рекурсии в decomp | **Паника считается восстановимой ошибкой, но переполнение стека — не паника.** | Одна глубокая цепочка выражений роняет весь процесс вместе с несохранённым состоянием. | Инвариант ядра I6 (без неограниченной рекурсии) плюс большие стеки у рабочих потоков (`Builder::stack_size`) как страховка. Проект пишется журналом сразу, поэтому потерь при падении нет. |
| ARCH-20 | С | `vect-ui/src/{line_build,listing_doc,catalog_rows}.rs` | **Модели представления (листинг, каталоги) заперты в бинарном крейте UI.** | MCP не может отдать «листинг как в UI», headless-скриншот листинга невозможен, тестировать неудобно. | `vect-viewmodel` (без egui): документ листинга, строки каталогов, навигатор. UI рисует, MCP сериализует. |
| ARCH-21 | Н | `AGENTS.md:5` («`eframe` + wgpu-glow») vs `Cargo.toml` («свой цикл winit + egui-wgpu, не eframe»); `VectRE-Concept-v2.4.md` §2 (`vect-types` = «Confidence, Rel, Diagnostic», а фактически `TypeStore`), §3 («watcher — v0.2», а он реализован `53839ca`); `vect-ui` bin называется `vect-ui`, AGENTS говорит «`vectre` (GUI + CLI)» | **Документация расходится с кодом.** | Новые агенты принимают решения по неверной карте. | Обновить концепт по итогам миграции. Добавить `xtask arch-lint`, чтобы карта крейтов генерировалась. |
| ARCH-22 | Н | ворота запускались по отдельности вручную | **Нет единой локальной проверки** (CI не используется — решение владельца). | Регрессии архитектурных инвариантов (слои, mirror, инкрементальность) пропускаются, если не запустить нужный gate. | `cargo xtask check` / `cargo xtask gates`, `xtask arch-lint` внутри `check`. |

Исправления потоков A–E, которые **закрывают симптом, но не причину**:
PRJ-1 (монотонный id — закрыт в хранилище, ARCH-4 остаётся);
UI-C-2 (`project_writer` — закрыт внутри процесса, ARCH-2 между процессами
остаётся); UI-V-1 (`forget_image` — закрыт вручную, ARCH-3 остаётся); MCP-5 и
A10 (`fold_names` — закрыт для CLI/MCP, ARCH-15 в UI остаётся); UI-C-14
(отмена discovery — закрыта thread-local механизмом, ARCH-7 остаётся); DB-4
(`lru = 1024` на `decomp_query.rs:121,184,228,326` — **закрыто**); DB-2
(COW-страницы — **закрыто**).

---

## 4. Целевая архитектура — «формула»

### 4.1 Формула

> **Факты ← Ядро ← Движок ← Сессия ⇐ Фронтенды.**
> Одна сессия на проект, один процесс-владелец, один писатель.
> Всё, что меняет мир, — `Command`; всё, что его читает, — `Query`; всё, что
> изменилось, — `Event` с ревизией. Фронтенд — это проекция событий и
> источник команд, больше ничего.

### 4.2 Слои

```mermaid
graph TD
  subgraph L5[L5 Фронтенды — адаптеры]
    UI[vect-ui<br/>MVU: AppState/update/view]
    MCP[vect-mcp<br/>tools = Command/Query]
    CLI[vect-cli<br/>headless, batch]
  end
  subgraph L4[L4 Представление — чистое]
    VM[vect-viewmodel<br/>listing doc, catalogs, nav]
    PRINT[vect-print<br/>Render for DTO]
  end
  subgraph L3[L3 Сессия — владелец]
    SES[vect-session<br/>Session, Command, Query, Event,<br/>Scheduler, ProjectActor, Lease]
    STORE[vect-project<br/>ProjectStore: redb journal]
  end
  subgraph L2[L2 Движок — инкрементальность]
    ENG[vect-db → vect-engine<br/>одна salsa-база на проект,<br/>Overlay-входы, resolved_names]
  end
  subgraph L1[L1 Ядро — чистые функции]
    ANA[vect-analysis]
    DEC[vect-decomp]
    EXPR[vect-expr]
    DEOBF[vect-deobf<br/>Rewrite+Proof]
    INT[vect-vir-interp]
    TYP[vect-types]
  end
  subgraph L0[L0 Факты и основания]
    CORE[vect-core<br/>ids, Ctx, Budget, CancelToken,<br/>Diagnostic, NameSource, traits]
    IR[vect-ir]
    ARCH[vect-arch-x86<br/>= disasm+lift]
    IMG[vect-image<br/>ImageFormat: PE, dump]
    SYM[vect-symbols]
    RDEX[(rdex / vsig)]
  end
  UI --> VM & SES
  MCP --> PRINT & SES
  CLI --> PRINT & SES
  VM --> SES
  PRINT --> CORE & IR & DEC
  SES --> ENG & STORE & CORE
  ENG --> ANA & DEC & DEOBF & IMG & ARCH & TYP
  DEOBF --> EXPR & DEC
  DEC --> EXPR & ANA & INT
  ANA --> IR & CORE
  ARCH --> IR & CORE
  IMG --> CORE & RDEX
  SYM --> CORE
```

Правило направления: стрелки только вниз. Фронтенд видит **только** L3/L4
(и `vect-core` для типов). `xtask arch-lint` проверяет это по `cargo metadata`
и падает в `cargo xtask check` (CI не используется — сборка только локальная).

### 4.3 Новые, объединяемые и разделяемые крейты

| Действие | Крейт | Содержание |
|---|---|---|
| **Новый** | `vect-core` | `ImageId(NonZeroU64)`, `ImageKey`, `ProjectId`, `Epoch`, `Revision`, `Va`/`Rva` (newtype, `Rva::to_va(base)`), `Arch`, `Ctx { cancel: CancelToken, budget: Budget, progress: ProgressSink }`, `Budget/Meter/Exhausted` (перенос из `vect-decomp/src/budget.rs`), `Diagnostic/Refusal/Partial<T>`, `NameSource`, `Provenance`, `Confidence`; трейты `CodeSource`, `MemoryMap`. Без зависимостей, кроме `thiserror`/`smallvec`. |
| **Новый** | `vect-session` | `Session`, `Command`, `Query`, `Event`, `Scheduler`, `ProjectActor`, `Lease`, `SessionError`. Поглощает `vect-mcp/src/workspace.rs`, `vect-ui/src/worker.rs` (доменная часть), `vect-ui/src/project_writer.rs`, `vect-ui/src/watcher.rs`. |
| **Новый** | `vect-viewmodel` | `ListingDoc`, `line_build`, `catalog_rows`, навигатор (`NavMap/MapStatus`). Из `vect-ui` без egui. |
| **Новый** | `vect-expr` (или модуль `vect-decomp::expr`) | Итеративные обходы High, `peel/linear/expr_eq` с memo и бюджетом — одна копия. |
| **Слияние** | `vect-disasm` + `vect-lift` → `vect-arch-x86` | `impl ArchBackend for X86`. `iced_x86` виден только здесь. |
| **Переименование и роль** | `vect-db` → `vect-engine` (или оставить имя, сменить роль) | Одна база на сессию; `OverlayInput`; `resolved_names`; `Query`-реализации. Без телеметрии по умолчанию. |
| **Сужение** | `vect-print` | Зависит от DTO, не от движка. `trait Render { fn render(&self, out: &mut String) }`. |
| **Сужение** | `vect-project` | Только `ProjectStore` (журнал, схема, миграции). Открывает его только `ProjectActor`. |
| **Сужение** | `vect-ui` | Шелл, виджеты, MVU-редьюсер. Цель: `app.rs` < 1500 строк. |

### 4.4 Ключевые типы и трейты (эскиз)

```rust
// vect-core
pub struct ImageId(NonZeroU64);            // выдаёт ProjectStore, никогда не переиспользуется
pub enum ImageKey { Project(ImageId), Scratch(u32) }
pub struct Epoch(u64);                     // поколение открытия ImageKey в сессии
pub struct Revision(u64);                  // монотонная ревизия сессии
pub struct Ctx<'a> { pub cancel: &'a CancelToken, pub budget: Budget, pub progress: &'a dyn ProgressSink }
pub trait CodeSource { fn bytes_at(&self, va: Va, len: usize) -> Option<&[u8]>; fn is_executable(&self, va: Va) -> bool; }
pub trait ImageFormat: CodeSource + Send + Sync {
    fn arch(&self) -> Arch; fn base(&self) -> Va; fn sections(&self) -> &[Section];
    fn seeds(&self) -> &[Seed]; fn bounds(&self) -> &[(Va, Va)]; fn exports(&self) -> &[Export];
}
pub trait ArchBackend: Send + Sync {
    fn decode(&self, src: &dyn CodeSource, va: Va) -> Result<Insn, DecodeError>;
    fn lift(&self, insn: &Insn, out: &mut vect_ir::BlockIr) -> Result<(), Refusal>;
    fn abi(&self) -> &Abi;
}

// vect-session
pub enum Command {
    OpenProject(PathBuf), CloseProject, AddImage { path: PathBuf, pdb: Option<PathBuf> },
    RemoveImage(ImageId), OpenScratch(PathBuf), CloseImage(ImageKey),
    Rename { image: ImageKey, va: Va, name: Option<String> }, SetComment { .. },
    MakeFunction { .. }, Patch { .. }, Undo, Redo, Save, Analyze { image: ImageKey, scope: Scope },
}
pub enum Event {
    ProjectOpened { rev: Revision, .. }, ProjectClosed, ImageOpened { key: ImageKey, epoch: Epoch, meta: ImageMeta },
    ImageClosed { key: ImageKey, epoch: Epoch }, OverlayChanged { key: ImageKey, rev: Revision, what: OverlayDelta },
    FunctionsChanged { key: ImageKey, epoch: Epoch, rev: Revision, partial: bool },
    Progress { task: TaskId, phase: Phase, frac: Option<f32> }, TaskFinished { task: TaskId, outcome: Outcome },
    ExternalChange { rev: Revision },       // запись другого клиента владельца
}
pub trait Query: Send + 'static { type Output: Send + Clone + Render; fn run(&self, db: &Engine, ctx: &Ctx) -> Partial<Self::Output>; }
pub struct Session { /* engine: Engine, store: ProjectActorHandle, sched: Scheduler, bus: EventBus */ }
impl Session {
    pub fn execute(&self, cmd: Command) -> Result<CommandReceipt, SessionError>;          // синхронно применяет к модели + журналу
    pub fn query<Q: Query>(&self, key: ImageKey, q: Q, prio: Priority) -> TaskHandle<Q::Output>; // отменяемо
    pub fn subscribe(&self) -> EventStream;                                                // crossbeam / tokio broadcast
}
```

### 4.5 Правила владения

1. **O1 — процесс.** У каждого `.vectre` в каждый момент ровно один
   процесс-владелец. Он держит `.vectre.lease` (pid, эндпоинт
   `127.0.0.1:port`/named pipe, токен). Второй `vectre`/`vectre-mcp`, увидев
   живую аренду, становится **клиентом** владельца по тому же MCP/JSON-RPC.
   Разделения замка redb «по времени» больше нет.
2. **O2 — писатель.** Внутри владельца `redb::Database` открыт один раз и
   принадлежит `ProjectActor` (поток плюс канал). Никто больше не вызывает
   `Project::open`. CLI без аренды открывает сессию сам (headless-владелец).
3. **O3 — база.** Одна salsa-`Database` на сессию. Снимки берёт только
   `Scheduler` и отпускает до применения `Command`, который мутирует входы.
   Правило «снимок не ждёт мьютекса» становится свойством планировщика, а
   не комментарием.
4. **O4 — состояние образа.** Каждый потребитель держит состояние образа в
   одном контейнере, ключ — `(ImageKey, Epoch)`. Событие `ImageClosed`
   означает `remove`. Ответ с чужой эпохой отбрасывается на входе
   (`Scheduler`), до фронтенда он не доходит.
5. **O5 — имена.** Итоговое имя адреса — только `Engine::resolved_names(img)`
   → `ResolvedName { text, source: NameSource, provenance }`. Приоритет
   один: `User > Pdb > Export > Signature(vsig/FLIRT) > Rdex(FunctionMap) >
   Discovered`. Это порядок из sigdb-документа §8
   (`Overlay > Pdb > Export > Signature > Discovered`) с одной добавкой:
   производные имена rdex (`ImportThunk`, `VtableSlot`) стоят перед `sub_*`.
6. **O6 — ядро.** L0–L1 не делают IO, не порождают потоков, не видят salsa и
   не держат глобального или thread-local состояния.

### 4.6 Инварианты

| # | Инвариант | Как проверяется |
|---|---|---|
| I1 | Мутация мира = `Command` → op журнала → сеттер salsa → `Event` с `Revision+1`, строго в этом порядке и атомарно для наблюдателей | Юнит-тесты `Session`, property-тест «журнал воспроизводит модель» |
| I2 | Фронтенды не хранят производных данных без ключа `(ImageKey, Epoch, Revision)` | Ревью + тип `Cached<T>{key}` в viewmodel |
| I3 | `ImageId` выдаётся хранилищем, монотонно, без переиспользования; scratch — отдельный вариант enum | Тест хранилища (есть, PRJ-1), типы |
| I4 | Любая операция длиннее ~10 мс принимает `&Ctx`; отмена наблюдается не реже раза в N итераций (N из `Budget`) | Тест «отмена < 100 мс» для discovery, SSA-census, decompile |
| I5 | Ни одной неограниченной рекурсии в L1 по данным входа | Тест «цепочка глубиной 10⁶» на каждом обходчике; `clippy::recursion`-lint, где возможно |
| I6 | Deobf-переписывание без `Proof::{Algebraic, Interp}` не меняет High/CFG — только аннотирует | Golden-корпус «необфусцированный код не меняется» |
| I7 | Текст CLI и MCP — один `Render` одного `Query::Output` | Mirror по построению; mirror-тест остаётся как страховка |
| I8 | Направление зависимостей L5→L0, без обратных рёбер; `iced_x86` — только в `vect-arch-x86`; `rdex` — только в `vect-image`/`vect-symbols` | `xtask arch-lint` в `cargo xtask check` |
| I9 | Ошибки через границы крейтов — типизированные enum. `String` — только в конечном отображении | `grep`-ворота в `cargo xtask check`: `Result<_, String>` в pub API запрещён |
| I10 | Длительности salsa выставляются только при создании входа (правило R3) | Существующие `incremental_gate`/`census_patch_test` |

### 4.7 Модель конкурентности (целевая)

```
UI-поток (winit/egui) ──Command/Query──► Session (Send+Sync, Arc)
      ▲                                   ├─ ProjectActor (1 поток, redb)
      │ Event (crossbeam, drain per frame)├─ Scheduler (N рабочих потоков, приоритеты,
      │                                   │   эпохи, CancelToken на задачу, stack_size 16 МБ)
      └───────────────────────────────────┤─ Engine (salsa; снимки только внутри Scheduler)
MCP tokio ──spawn_blocking→Session.query  └─ LeaseServer (для внешних клиентов, опционально)
CLI ──────── Session::headless()
```

- tokio живёт **только** в адаптере MCP. `Session` синхронная; асинхронному
  клиенту она отдаёт `TaskHandle` с `impl Future`.
- Отмена сквозная: `CancelToken` задачи → `Ctx` → ядро. Закрытие образа
  отменяет все его задачи (`Scheduler::cancel_image(key)`).
- Прогресс — `Event::Progress`, без thread-local.

### 4.8 Модель персистентности (целевая)

- `.vectre` = журнал `Op` (он же сериализованный `Command` после валидации)
  плюс материализованные таблицы для быстрого открытия (`names`, `comments`,
  `function_index`, `user_types`). Undo/redo — по журналу (уже есть).
- Совместная работа (v2): журнал `Op` с `(actor, lamport)` → синхронизация
  op-логов между владельцами (Lumina-подобный сервер). Формат op уже
  append-only, так что это расширение, а не переделка.
- sigdb (`vsig`) живёт **отдельно** от `.vectre`: mmap, много читателей, один
  писатель-импортёр, манифест с `generation`
  (`docs/handoff/2026-09-23-remu64-sigdb-format.md` §2). В движок она
  входит как `SigDbInput { generation }`, при `refresh` → новая
  `generation` → пересчёт `signature_matches(img)`. Пользовательский экспорт
  имён (`user-*.vsig`) — это `Command::ExportNames`, а не прямая запись.

### 4.9 Модель ошибок (целевая)

| Слой | Форма |
|---|---|
| L0–L1 ядро | `Partial<T> { value, diagnostics: Vec<Diagnostic>, done }`; отказ — `Refusal`, не `Err` и не паника |
| L2 движок | запросы возвращают `Partial`; `EngineError` только для открытия и патча |
| L3 сессия | `SessionError { kind: ErrorKind, source }`, `ErrorKind ∈ {Transient, User, Corrupt, Cancelled, Bug}` |
| L5 фронтенды | UI: `kind` → тост/диалог/повтор; MCP: `User`/`Corrupt` → `isError`, `Bug` → `internal_error`; CLI: код выхода по `kind` |

Паника в L0–L3 — это **баг** (`ErrorKind::Bug`). `catch_unwind` остаётся
только на границе задачи `Scheduler`. Переполнение стека исключается
инвариантом I5.

### 4.10 Расширяемость

| Направление | Точка расширения в целевой модели |
|---|---|
| ARM64 | `impl ArchBackend for Arm64` в `vect-arch-arm64`; VIR, SSA, decomp не меняются. Для оракула нужен эмулятор ARM (к remu64 или внешний). |
| ELF / Mach-O | `impl ImageFormat` (через rdex или `object`). `function_bounds` берётся из `ImageFormat::bounds` (eh_frame вместо `.pdata`). |
| Распространение типов | Запрос `propagated_signatures(img)` поверх `call_graph` + `TypeSeed` из rdex; `OverlayInput.user_types` выигрывает (O5-аналог для типов). |
| FLIRT / sigdb | `NameProvider`-реестр в движке: `Signature(vsig)` и `SeedKind::SignatureMatch` из `Matcher::match_image(funcs, cancel)`. Отмену `vsig` связать с `CancelToken`. |
| Совместная работа | Op-журнал с lamport; владелец-сервер; клиенты по MCP (O1). |
| Плагины/скриптинг | **Внешние** — MCP/JSON-RPC к владельцу (уже работает для агентов) плюс Python/JS-клиенты. **Встроенные** — статические `trait AnalysisPlugin { seeds, names, passes }` за cargo-фичами. Без dylib ABI: Rust ABI нестабилен, а изоляции у dylib нет. Скриптинг внутри процесса (Rhai) — только поверх `Command/Query`, без доступа к движку. |
| Headless batch | `vectre batch script.json` → `Session::headless()`; тот же `Command/Query`, тот же `Render`. |

---

## 5. Путь миграции

Каждый этап оставляет систему рабочей и зелёной по воротам. Трудоёмкость:
S ≤ 2 дня, M ≤ 1 нед., L ≤ 3 нед. (один исполнитель-агент с ревью).

| Этап | Суть | Оценка | Риски | Параллельно с quality-hardening? |
|---|---|---|---|---|
| **M0. Ограждения** | `xtask arch-lint` (правила I8, пока в режиме allowlist текущих нарушений); `cargo xtask check` запускает его, `cargo xtask gates` — ворота (локально); `Stack_size` рабочих потоков UI | S | Нет | **Да**, сразу. Совместить с E2/E5. |
| **M1. `vect-core`** | Перенести `CodeSource`, `Budget/Meter`, `Diagnostic/Partial`, ввести `ImageId/ImageKey/Epoch/Va/Rva`. Разорвать `vect-image → vect-analysis/vect-vir-interp` (ARCH-10). Пока реэкспорты из старых мест. | M | Широкий, но механический diff; конфликтует с потоком D по `vect-image` | После потока D (D1–D5). Типы id можно завести раньше, без использования. |
| **M2. `ImageState` в UI** | Собрать ~20 карт `App` в `ImageState` и `IndexMap<ImageKey, ImageState>`; `forget_image` = `remove` (ARCH-3). Чистый рефакторинг без смены поведения. | M | Конфликты с потоком B в `app.rs` | После B1–B7; до B8–B10 или вместе с ними |
| **M3. `vect-expr` и доказательства deobf** | Одна копия обходов и равенства (ARCH-12); `Rewrite+Proof` (ARCH-13) | M | Регрессии на `structure_gate`/`high_gate`/`oracle3_gate` | Это продолжение C1–C4; делать **в** потоке C, а не после |
| **M4. `vect-session` v0 (MCP-first)** | Перенести `vect-mcp/src/workspace.rs` в `vect-session` почти как есть; `Command`/`Query` для MCP-инструментов; `vect-print` отвязать от `vect-db` (ARCH-11). CLI переходит на `Session::headless()`. | L | mirror-тест и контракт MCP (`698c0c0`) — сетка безопасности | После A1–A15 |
| **M5. Движок: overlay как вход и одна база на сессию** | `OverlayInput`, `resolved_names` (ARCH-5, ARCH-15); `PageMap` по `ImageInput` (ARCH-6); `Ctx`/`CancelToken` вместо thread-local (ARCH-7); телеметрия-опция (ARCH-17) | L | Инкрементальные ворота (`incremental_gate`); память на больших дампах | После M4 |
| **M6. UI как клиент сессии** | `worker.rs` → `Scheduler` сессии + `vect-viewmodel` (ARCH-8, ARCH-20); `project_writer`/`watcher` уходят в `ProjectActor`; `Msg` строится из `Event`; `update()` чистый и тестируемый (ARCH-9) | L | Самый рискованный этап: отзывчивость листинга, автоанализ, приоритеты | Только после всего потока B |
| **M7. Аренда и один владелец** | `.vectre.lease`; второй процесс подключается к владельцу как клиент; встроенный MCP-эндпоинт в `vectre` (ARCH-2) | M | Windows named pipe/портовые права; зависшие аренды (нужен heartbeat и TTL) | После M6 |
| **M8. `ArchBackend`/`ImageFormat` и реестр плагинов** | Слить `vect-disasm+vect-lift` → `vect-arch-x86`; `NameProvider`/`SeedProvider`; подключение `vsig`, когда remu64 его выпустит (ARCH-14, ARCH-16) | M | Производительность горячего декодера (не терять `opt-level=2` из профиля) | Независимо от M6/M7 после M5 |

Критический путь: **M4 → M5 → M6 → M7**. Если ресурсов мало, M4 + M5 уже
дают 70 % пользы: одна логика для MCP и CLI, имена и overlay в движке,
честная отмена. UI может ещё какое-то время жить на своём воркере, читая
новые запросы.

Что **не** делать в потоках A–E, чтобы не копать против миграции:

- не развивать дальше межпроцессный протокол `HOLD_MAX`/отпечатков: это
  временная мера до M7;
- не добавлять новые `Job`-варианты с доменной семантикой (rename-подобные) в
  `vect-ui/src/worker.rs`, а если придётся, помечать их `// → session::Command`;
- новые источники имён (FLIRT/sigdb) подключать не в UI, а в
  `vect_db::fold_names`/`names_query.rs`, откуда их заберёт `resolved_names`.

---

## 6. Что передать в rdex / remu64

Принцип тот же: **rdex — «что это за байты и чем доказано», VectRE — «что из
этого следует для программы» и «что сказал пользователь»**.

1. **Факты о функциях из образа.** VectRE должен потреблять
   `rdex::function_map::FunctionMap` (начала, границы, `Evidence`, `Name` с
   рангом), а не собирать семена и имена сам из `pe_seeds`/`pe_exports`/
   `pointer_tables`. Со стороны rdex нужна стабильная форма `FunctionMap`,
   пригодная как вход salsa (`Arc`, `Eq`, дешёвое сравнение). Discovery
   VectRE остаётся нашей (рекурсивный обход с CFG), но **семена и именные
   факты — оттуда**.
2. **`vsig` (sigdb) и сопоставление сигнатур** — по
   `docs/handoff/2026-09-23-remu64-sigdb-format.md`: формат `.vsig`,
   `SigDb`, `Matcher::match_image(funcs, cancel)`, нормализатор `native`,
   импорт Ghidra FID и FLIRT. VectRE даёт тела функций (CFG из discovery),
   `RelocOracle` из образа, провенанс в UI и `NameSource::Signature`.
   Просьба: принимать отмену как `&dyn Fn() -> bool` или совместимый токен,
   чтобы связать его с `CancelToken` сессии.
3. **Семена типов (`TypeSeed`)**: прототипы Windows API (vcruntime, ntdll,
   kernel32), MSVC/Itanium RTTI (`rdex::rtti`), .NET-метаданные
   (`clr_metadata`), соглашение о вызовах из unwind/пролога. VectRE делает
   межпроцедурный fixpoint.
4. **UNWIND_INFO, SEH, C++ EH** (`pe_exception`, `pe_seh`, `pe_cxx_eh`) —
   единственный источник границ и funclet'ов. Свой разбор `.pdata` у VectRE
   держать не нужно (см. `docs/rdex-requests-unwind-info.md`).
5. **Минидамп**: экспорты модулей из памяти
   (`read_pe_exports_from_memory`, IMG-1/D1), список модулей, скрытые модули
   (`HiddenEvidence`) и адресное пространство (`address_space`) — это готовая
   реализация `MemoryMap`/`CodeSource` для `vect-core`. Свои копии парсеров в
   `vect-image` удалить.
6. **Демангл** (`rdex::demangle`) — один на обе стороны; в `vect-symbols`
   оставить только PDB-процедуры, а если rdex закроет PDB через `pdb2`, то и
   их.
7. **Стабильный фасад rdex для VectRE**: сейчас `vect-image` использует ~15
   модулей rdex напрямую, а `vect-ui` — ещё 3. Просьба к rdex: модуль
   `rdex::facts` (или `prelude`) с версионируемым набором типов, чтобы
   ломающие правки ловились в одном месте.
8. **Оракул выполнения** (remu64) — без изменений: остаётся эталоном для
   лифтера, `Proof::Interp` в деобфускаторе и будущего оракула ARM64 (если
   remu64 получит ARM-бэкенд; иначе внешняя альтернатива).

Что **не** передавать: discovery-обход и CFG, SSA, распространение типов,
структурирование, overlay пользователя, журнал проекта, UI-провенанс имён.

---

## 7. Метрики успеха

| Метрика | Сейчас | Цель |
|---|---|---|
| Нарушений `xtask arch-lint` (обратные рёбра, `iced_x86`/`rdex` вне своих крейтов) | ≥ 6 (ARCH-10, ARCH-11, ARCH-14, `vect-ui → rdex`, фронтенды → ядро) | 0 |
| Мест с `Project::open`/`Project::create` вне `ProjectActor` (без тестов) | CLI 7 (`main.rs:357-461`), MCP 3 (`workspace.rs:430,438,850`), UI 2 (`project_writer.rs:178`, `worker.rs:2829`) | 0 (плюс CLI `Session::headless`) |
| Реализаций «открытого образа» (`Opened`, `ImageSlot`, CLI) | 3 | 1 (`vect-session`) |
| Пространств id образа | 3 | 1 (`ImageKey`) |
| Мест, где нужно чистить при добавлении поля «на образ» в UI | 2+ ручных списка | 0 (`Drop` у `ImageState`) |
| `vect-ui/src/app.rs`, строк | 7467 | < 1500; `update()` покрыт тестами переходов ≥ 80 % вариантов `UiMsg` |
| Thread-local/глобальное изменяемое состояние в L0–L2 | 3 (`discovery.rs:537,730`, cancel) | 0 |
| Задержка отмены (закрытие вкладки → поток свободен), p95 | discovery ≈ ок, decompile — до конца бюджета | < 100 мс для любых задач |
| Рекурсивные обходы по данным в L1 | десятки (DEC-1/7, ANA-4) | 0; тест «глубина 10⁶» на каждый обходчик |
| Копий `peel/expr_eq/linear` | 2 (decomp, deobf) | 1 |
| `Result<_, String>` в pub/межмодульных API | 23 только в `worker.rs` | 0 |
| Задержка видимости записи MCP в UI | watcher + debounce + полный reload overlay | < 100 мс, точечная инвалидация (`Event::OverlayChanged`) |
| Отказы `Locked` при одновременной работе UI и MCP | возможны (повторы до 5 с) | 0 (один владелец) |
| Mirror CLI == MCP | тест | по построению (один `Render`) и тест |
| Локальные проверки | ворота по отдельности | `cargo xtask check` (fmt/clippy/arch-lint/unit) + `cargo xtask gates` (corpus, oracle, structure, high, frame, …); CI не используется |
| Фаззинг | цели есть (`e72d93c`) | ≥ 1 ч/ночь на `vect-image` и `vect-expr` без находок |
