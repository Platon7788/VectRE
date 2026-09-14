# Журнал стадии B2 — VIR-High: деревья, упрощение, оракул 2′

Спек: `docs/superpowers/specs/2026-09-13-stage-b-decompiler-design.md`.
План: `docs/superpowers/plans/2026-09-14-stage-b2-high.md`.
Ветка: `stage-b2`, в основном чекауте. База: cea208c.

Цель B2: запрос `high(f)` — VIR-High: деревья выражений из SSA, переменные
из кадра и живых выходов, вызовы по `signature`, упрощение `egg` в бюджете —
и оракул 2′: High на той же `Machine` совпадает с SSA по `live_out` на 32
состояниях, 0 расхождений на корпусе.

Метрики, которые задачи B2 кладут сюда по мере измерения:

1. Оракул 2′ — 0 расхождений High vs SSA на 32 состояниях по всем функциям
   корпуса, у которых SSA построена.
2. Время `high` всех функций `lua-x64-O2` и `kernel32` (release, Default и
   Fast) — в журнал, ворота скорости — B4.
3. Доля функций, где e-graph упёрся в `egraph_nodes` — число, не ворота.
4. Число подставленных значений / оставшихся линейных операций — в журнал
   задачи 2.

## Задачи

### Задача 1 — типы High и пустой `HighFunc`

Завёл `crates/vect-decomp/src/high.rs` — типы VIR-High без построения и без
упрощения. Арена выражений (`ExprKind` по `ExprId`), переменные (`Var` по
`VarId`, имена детерминированы: `a0` / `v3` / `slot_-40`), операторы блока
(`Stmt`: присваивание, запись, вызов, переход, возврат), блоки с теми же
`BlockId`, что у SSA. Класс псевдонима адреса — слот кадра / глобал /
неизвестно; `TypeHint` — размер и то, что B2 умеет сказать без стадии C
(знаковость, «указатель, потому что разыменовали»).

`HighFunc::empty` — все поля пустые, `entry: None`: ответ при отказе
лифтера или построителя SSA (спек §5.1, тотальность). `expr` читает арену
по `ExprId` и паникует на чужом идентификаторе — как `SsaFunc::block`.
`ExprId`/`VarId` несут `index()`, как `BlockId`/`ValueId`. Крейт базу
по-прежнему не видит: `pub mod high` в `lib.rs`, типы реэкспортированы рядом
с `Frame` и `Signature`. `build_high`, `eval`, `egg` и CLI — не эта задача.

Тест написан первым (`tests/high_test.rs`): без `high.rs` не компилируется
(`unresolved import vect_decomp::high`); после типов
`an_empty_high_has_no_blocks_and_equals_another_empty` зелёный — два пустых
`HighFunc` равны, блоков и переменных нет.

Ворота: `cargo fmt --all --check`, `cargo clippy -p vect-decomp --all-targets
-- -D warnings`, `cargo test -p vect-decomp --test high_test`,
`cargo test -p vect-decomp`, `cargo test --workspace --exclude vect-db`.
Метрик по разделу «Порядок и измерение» эта задача не даёт — она кладёт
только типы, которыми будут пользоваться построение (задача 2) и оракул 2′
(задача 6).
