# Журнал стадии D — проект redb, overlay имён, undo

Спек: `docs/superpowers/specs/2026-09-16-stage-d-project-design.md`.
План: `docs/superpowers/plans/2026-09-16-stage-d-project.md`.
Ветка: `stage-d-project`, в основном чекауте. База: 8a42e6a.

Цель D: файл `*.vectre` на redb 4.2 — только входы (пути, PDB, аннотации).
Salsa в БД не пишется. GUI нет. remu64 не править.

## Задачи

### Задача 1 — пустой проект create/open

Новый крейт `vect-project` (salsa нет). `Project::create` / `open` держат
`redb::Database`. `create` — `create_new`, не overwrite; в транзакции пишет
`meta.schema_version = 1` и `meta.created`. `open` проверяет таблицу `meta`.
Усечённый или мусорный файл — `Error::NotAVectre`, не паника и не перезапись.

TDD: RED `a_created_vectre_can_be_reopened` (stub `not implemented`). GREEN —
create, drop, open; `a_truncated_vectre_is_an_error_not_a_panic` (половина
байтов и `b"not a vectre"`).

`redb` в workspace приколочен `=4.2.0` (архитектура §11). Caret `4.2` с
crates.io брал 4.3.

Ворота: `cargo fmt --all --check`, `cargo clippy --workspace --all-targets
-- -D warnings`, `cargo test -p vect-project`. Образы, rename, undo, MCP,
remu64 — не эта задача.

### Задача 2 — список образов

`Project::add_image(path, pdb)` пишет таблицу `images` (id, path, kind
`pe`|`minidump`, optional pdb, sha256 байтов файла). `images()` читает её
после reopen. Kind — sniff `MZ`/`MDMP`, без `vect-image`/remu64. Нет файла
на диске — `Error::MissingPath`, запись не добавляется и уже лежащие не
стираются. Пропавший после persist путь остаётся в таблице.

TDD: RED `added_image_survives_reopen` (stub `not implemented`). GREEN —
`cond-x64-Od.exe` + pdb, sha256 совпадает с `sha2` по байтам; плюс missing
path и minidump kind.

Ворота: fmt, clippy workspace `-D warnings`, `cargo test -p vect-project`.
Rename, undo, MCP, remu64 — не эта задача. salsa в redb нет.

### Задача 3 — overlay имён функций

`Project::rename_function(addr, name)` пишет таблицу `overlay` (addr → имя)
одной write-транзакцией. `name_of(addr)` читает её и возвращает
`Option<String>` (имя из redb, не `&str`). Нет записи или нет таблицы —
`None`, не `sub_*` / экспорт / PDB: свёртка с символами — задача 5.
Reopen сохраняет имя. Ops/undo нет.

TDD: RED `rename_survives_reopen` (stub `not implemented`). GREEN —
`0x140001000` → `parse_header` после drop/open; чужой addr остаётся `None`.

Ворота: fmt, clippy workspace `-D warnings`, `cargo test -p vect-project`.
Undo, MCP, remu64 — не эта задача. salsa в redb нет.

### Задача 4 — undo по append-only журналу ops

`rename_function` в одной write-транзакции пишет `ops` `{seq, kind, addr,
old, new}` и обновляет overlay. `undo()` применяет inverse последней op
(для rename: вернуть `old` или снять ключ) и снимает её с вершины стека.
Пустой журнал / нет таблицы `ops` — `Error::NothingToUndo`, не паника.
Reopen сохраняет журнал: второе undo после open снимает первое имя.
salsa-free; MCP нет (задача 5). schema_version остаётся 1.

TDD: RED `undo_rename_restores_old_name` (stub `not implemented`). GREEN —
`parse_header` → `read_header` → undo → `parse_header`; плюс пустой журнал.

Ворота: fmt, clippy workspace `-D warnings`, `cargo test -p vect-project`.
MCP, remu64 — не эта задача. salsa в redb нет.

### Задача 5 — CLI + MCP

`vectre project new|open|add` плюс `rename`/`undo` той же подкоманды.
`--project` у `functions`/`decompile`. MCP `project_open` / `project_save`
(инструменты 30). Открытый проект в workspace: `open` регистрирует путь,
`functions`/`decompile` складывают имя `overlay ?? export ?? pdb ?? sub_*`.
Карта имён в `emit_c` как аргумент, не вход salsa. Pin: rename `sign` →
`parse_header` видно в тексте обеих команд.

TDD: RED `docs_test` 30 и overlay в functions/decompile. GREEN — CLI и MCP.

Ворота: fmt, clippy workspace `-D warnings`, docs_test 30, focused MCP/CLI,
`cargo test -p vect-project`. remu64 не править. Не `cargo build -p vect-mcp
--release`. salsa в redb нет.

### Закрытие фазы D

HEAD `01652dc` на `stage-d-project`, база `master` `d4bb900`. Задачи 1–5
Approved (Critical 0 / Important 0). Whole-branch: Ready.

Ворота фазы (`phase-gates.log` на `01652dc`): `fmt --all --check`,
clippy `--workspace --all-targets -D warnings`, `cargo test --workspace
--exclude vect-db`, `cargo test -p vect-db --release` — OK 2026-09-16T06:11:14.

MCP **30** (`project_open` / `project_save`). salsa не в redb. Overlay —
печать, не salsa value. remu64 не правили. GUI (E) не открывали.

| Метрика | Число |
|---|---|
| MCP | **30** |
| schema | 1 |
| redb | `=4.2.0` |

Долги D (именованные, не потолок): addr-only overlay; нет comments/redo;
нет MCP rename/undo; `project_save` = open+register, не save-as; байты
образа не встроены. leftover High 11 / named 2″ 4 / switch-* oracle 3 skip
/ lua Goto 104 — не эта стадия.

## Merge

`stage-d-project` → `master`. Дальше по дорожной карте: E (UI) пропускаем;
следующая логика — **G** (MBA, unflatten, opaque, VM-диспетчер корпуса).
