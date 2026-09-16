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
