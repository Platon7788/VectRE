# Журнал стадии B3 — структурирование: регионы, оракул 2″

Спек: `docs/superpowers/specs/2026-09-14-stage-b3-structure-design.md`.
План: `docs/superpowers/plans/2026-09-14-stage-b3-structure.md`.
Ветка: `stage-b3`, в основном чекауте. База: 1093934.

Цель B3: запрос `structure(f)` — исполняемое дерево регионов из VIR-High
(`If`/`While`/`DoWhile`/`For`/`Switch`/`Goto`/`Opaque`) и оракул 2″: дерево
на той же `Machine` совпадает с High по `live_out`; на `cond`/`loops`/`switch`
нет `Goto` и вид региона золотой; lua — именной остаток, не фальшивый ноль.

Метрики, которые задачи B3 кладут сюда по мере измерения:

1. Оракул 2″ — 0 безымянных на Compared/Same.
2. 0 `Goto` на конструкторах + золотой вид.
3. `goto`/1000 на lua по формуле спека и именной список с классом.
4. Время `structure` lua-x64-O2 и kernel32 Default — число, не ворота скорости.

## Задачи

### Задача 1 — типы `Region` / `Structured` и пустое дерево

Завёл `crates/vect-decomp/src/structure.rs` — типы дерева регионов без
построения и без интерпретатора. Арена регионов (`Region` по `RegionId`),
метки `Goto` (`Label` → `RegionId` в `FxHashMap`), руки `switch`
(`Dense` / `Range` / `Cluster`). Листья — `BlockId` блоков High, не копия
`HighFunc`. `If`/`While`/`DoWhile`/`For`/`Switch` несут `ExprId` High;
`Opaque` несёт причину `DiagnosticKind`. `RegionId` — `pub(crate) u32` с
`index()`, как `ExprId`; `Label` — `pub u32`.

`Structured::empty` — регионы пусты, `root: None`, меток нет: ответ при
отказе High (спек §5.1, тотальность). `intern` кладёт регион в арену, как
`HighFunc::intern`. `region` читает арену по `RegionId` и паникует на чужом
идентификаторе — как `HighFunc::expr`. Крейт базу по-прежнему не видит:
`pub mod structure` в `lib.rs`, типы реэкспортированы рядом с High.
`eval_structure`, `build_structure` и CLI — не эта задача.

Тест написан первым (`tests/structure_test.rs`): без `structure.rs` не
компилируется (`unresolved import vect_decomp::Structured`); после типов
`an_empty_structured_has_no_regions_and_equals_another_empty` зелёный —
два пустых `Structured` равны, регионов, корня и меток нет.

Ворота: `cargo fmt --all --check`, `cargo clippy --workspace --all-targets
-- -D warnings`, `cargo test -p vect-decomp --test structure_test`,
`cargo test -p vect-decomp`, `cargo test --workspace --exclude vect-db`,
`cargo test -p vect-db --release`. Метрик по разделу «Порядок и измерение»
эта задача не даёт — она кладёт только типы, которыми будут пользоваться
интерпретатор (задача 2) и построитель (задачи 3–7).
