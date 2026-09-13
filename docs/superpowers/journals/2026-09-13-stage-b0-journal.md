# Журнал стадии B0 — фундамент декомпилятора

Спек: `docs/superpowers/specs/2026-09-13-stage-b-decompiler-design.md`.
План: `docs/superpowers/plans/2026-09-13-stage-b0-foundation.md`.
Ветка: `stage-b`, в основном чекауте. База: 9777849.

## Задачи

### Задача 1 — `vect-decomp`: типы устойчивости, и журнал

Стадия B строит декомпилятор; B0 — его фундамент. Первая задача заводит крейт
`vect-decomp` — ядро, на которое обопрутся все стадии B1–B4 (`signature`,
`frame`, `high`, `structure`). Крейт базу (`vect-db`, salsa) не видит: он несёт
только чистые типы устойчивости.

Что появилось:

- `Budget`/`Profile`/`Meter`/`Exhausted` (`src/budget.rs`) — единственное место
  с лимитами. `Budget` держит потолки операций, итераций, узлов e-графа и
  стенных часов; `Profile::{Fast, Default, Thorough}` даёт три упорядоченных
  набора (200k/8/2k/200ms, 2M/32/20k/2s, 20M/128/200k/20s). `Meter` считает
  расход: `spend_ops` и `tick` проверяют и свой лимит, и стенные часы (от
  `Instant` в момент `Meter::new`), а раз упёршись — остаются исчерпанными.
  `Exhausted` называет упёршийся лимит и несёт его значение.
- `Diagnostic`/`DiagnosticKind` (`src/diagnostic.rs`) — то, что стадия не смогла
  сделать или сочла подозрительным. Оба типа выводят `serde::Serialize` и
  `schemars::JsonSchema`: MCP-сервер (F) отдаёт диагностику как JSON.
- `Partial<T>` (`src/lib.rs`) — форма ответа каждой стадии (спек §5.1,
  тотальность): запрос всегда отвечает, а несделанное названо в `diagnostics`,
  не проглочено. `complete` ручается за ответ целиком; `partial` несёт причину.

Тест написан первым (`tests/budget_test.rs`): бюджет операций кончается ровно на
лимите, `tick` считает итерации, профили упорядочены, частичный результат несёт
свою причину.

Ворота: `cargo fmt --all --check`, `cargo clippy --workspace --all-targets -- -D
warnings`, `cargo test -p vect-decomp`, `cargo test --workspace --exclude
vect-db`.
