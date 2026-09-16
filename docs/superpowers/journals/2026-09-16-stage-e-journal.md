# Журнал стадии E — GUI: одно окно, overlay `(image_id, rva)` первым

Спек: `docs/superpowers/specs/2026-09-16-stage-e-ui-design.md`.
План: `docs/superpowers/plans/2026-09-16-stage-e-ui.md`.
Ветка: `stage-e-ui`, в основном чекауте. База: 1e8cb0e.

Цель E: одно окно по макету. Сначала overlay `(image_id, rva)`, потом оболочка.
Salsa не в UI-потоке и не в redb. remu64 не править. leftover High не трогать.

## Задачи

### Задача 1 — overlay `(image_id, rva)`

`vect-project` schema **2**. Ключ overlay — `(image_id, rva) → name`; имя —
value, не часть ключа. `rename_function(image_id, rva, name)`,
`name_of(image_id, rva)`, `names_of_image`. Журнал `ops` несёт `image_id`.
salsa overlay не видит.

Schema 1: один образ — старые `addr → name` (и ops) переносятся на его id;
два и больше образов при непустом overlay/ops — `NotAVectre`, не гадать;
пустой overlay при нескольких образах — только bump схемы.

TDD: RED `two_images_same_rva_keep_distinct_names_after_reopen`. GREEN —
два minidump, RVA `0x1000`, имена `alpha`/`beta` после drop/open; плюс
migrate schema 1 (id=7) и отказ гадать при двух образах. Undo одной записи
не снимает имя другого образа.

CLI `project rename` принимает `image_id`; `functions`/`decompile --project`
берут overlay того образа, чей путь совпал. MCP `overlay_table(path)` — то же.

Ворота: `cargo fmt --all --check`, `clippy --workspace --all-targets -D
warnings`, `cargo test -p vect-project` (13 ok), focused CLI/MCP project
tests. remu64 не правили. Окно UI — не эта задача.

Отклонение: CLI/MCP по-прежнему кладут в ключ тот адрес, который дал
пользователь (в pin-тесте — VA из PDB), без перевода VA→RVA. Свёртка имён
смотрит тот же номер. UI стадии E должен передавать RVA, либо CLI начнёт
вычитать base.

### Задача 2 — `vect-ui`: одно окно, Functions текущего образа

Крейт `vect-ui`: egui / egui-winit / egui-wgpu **0.36.2**, winit 0.30.13,
wgpu 30.0.1, egui_tiles 0.17.1. Не eframe. Цикл по образцу E-NxT
`event_loop.rs`: одно HWND, сплэш 480×360, затем рост до 1200×800.
Плотный фон, без Mica, без кастомного хрома (нативные декорации).

Три колонки: библиотека проекта | Functions **текущего** образа (имя + RVA)
| вкладки = образы. Плитки listing / graph / C / hex через `egui_tiles`
сетку. Клик по функции задаёт current RVA; listing и C — текстовые снимки
(C — `vect_print::decompile_text`; listing — формат как у MCP `disasm`;
граф — заглушка). salsa только на потоке `vect-ui-worker`; UI показывает
«считается», пока канал не принёс снимок.

Overlay: `names_of_image`, ключ **RVA** (`addr - image_base`), не PDB VA.

Тесты `ViewState` без окна/GPU: две вкладки, список Functions scoped к
текущему табу, клик меняет RVA, overlay `alpha`/`beta` на одном RVA разных
`image_id`. `cargo test -p vect-ui` окно не открывает.

Ворота: `cargo fmt --all --check`, `clippy --workspace --all-targets -D
warnings`, `cargo test -p vect-ui` (7 ok), `cargo test -p vect-project`
(13 ok). remu64 не правили.

Отклонение: CLI/MCP по-прежнему могут класть VA в overlay; UI ищет по
настоящему RVA — чужие имена, записанные как VA, он не увидит.

### Задача 2 — fix-loop: wake parked Wait; open не на UI-потоке

Worker после каждой `Msg` зовёт `wake` → `UserEvent::Repaint(Duration::ZERO)`
(E-NxT). `try_recv` только в `App::ui` больше не оставляет «считается» на
`ControlFlow::Wait` без ввода.

`App::new(wake)` не вызывает `Project::open` и не читает PE. `queue_open`
только `send(Job::Open)`. Magic — первые 4 байта на рабочем потоке.

TDD без окна: `job_completion_wakes_parked_loop` (wake ≥ 1),
`new_does_not_open_on_the_ui_thread`, `queue_open_error_arrives_via_worker`.

Ворота: `cargo fmt --all --check`, `clippy --workspace --all-targets -D
warnings`, `cargo test -p vect-ui` (11 ok), `cargo test -p vect-project`
(13 ok). remu64 не правили. leftover High не трогали.

### Задача 3 — listing + C, синхрон по `Decompiled.spans`

Снимок функции хранит `Decompiled.spans` (линия C 1-based в теле + `addrs`).
`decompile_text` по-прежнему только текст; UI больше не отбрасывает спаны.
Клик по строке C → подсветка listing-адресов из `span.addrs`. Клик по строке
листинга (VA) → подсветка C-строк, чьи спаны содержат этот адрес. Пустые
`addrs` — без выдуманной карты: обе плитки видны, синхрона нет.

Listing — `egui_extras::TableBuilder` 0.36.2 (ADDR / BYTES / TEXT), клик по
строке. C — построчный вид; заголовок `decompile_text` (`c_header_lines`) не
входит в спаны. Граф — заглушка. Overlay по-прежнему RVA. salsa только на
`vect-ui-worker`.

TDD без окна: `select_c_line(3)` даёт listing addrs; `select_listing(0x140001244)`
даёт C-линии; пустые `addrs` не маппятся.

Ворота: `cargo fmt --all --check`, `clippy --workspace --all-targets -D
warnings`, `cargo test -p vect-ui` (15 ok), `cargo test -p vect-project`
(13 ok). remu64 не правили. leftover High не трогали.

### Задача 3 — fix-loop: клик по C/listing доходит до `select_*`

Default `Label` при `selectable_labels` берёт `Sense::click_and_drag`. C-плитка
клала `Label` поверх `allocate_exact_size(Sense::click())` — глифы крали клик,
`resp.clicked()` на скрытом rect молчал. Listing: `ui.label` внутри ячейки
`TableBuilder` крал глифы у `row.response()`. Functions — тот же `put(Label)`.

Фикс (egui 0.36.2, сигнатуры из pinned source):
`Label::new(...).sense(Sense::click()).selectable(false)`. `select_c_line` /
`select_listing` / `select_function` с Label/`row` response, не с rect под
текстом. Пустые `addrs` по-прежнему без выдуманной карты. Overlay RVA. salsa
не на UI-потоке.

TDD без окна/GPU: headless `Context` pointer-click по C line 3 →
`select_c_line(3)`; `displayed_to_body_line` пропускает заголовок.

Ворота: `cargo fmt --all --check`, `clippy --workspace --all-targets -D
warnings`, `cargo test -p vect-ui` (17 ok), `cargo test -p vect-project`
(13 ok). remu64 не правили. leftover High не трогали.

### Закрытие фазы E

HEAD `18b28bb` на `stage-e-ui`. Задачи 1–3 Approved. Whole-branch **Ready**.
Ворота фазы: fmt, clippy `-D warnings`, `vect-ui`, `vect-project`, workspace
exclude vect-db, `vect-db --release` — OK 2026-09-17T00:03:21.

Одно окно: библиотека | Functions | вкладки сэмплов | listing/C по спанам.
salsa на worker. Overlay `(image_id, rva)`. Не eframe. remu64 не правили.

Долги: CLI/MCP VA как rva; граф-заглушка; hex не TableBuilder; прыжок импорта
во вкладку; пустые printer addrs; splash ≠ §8.8.

## Merge

`stage-e-ui` → `master`. Запуск: `cargo run -p vect-ui -- <образ>`.
