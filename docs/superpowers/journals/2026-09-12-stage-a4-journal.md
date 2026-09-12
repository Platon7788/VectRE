# Журнал стадии A4 — движок запросов

Спек: `docs/superpowers/specs/2026-09-12-stage-a4-query-engine-design.md`.
План: `docs/superpowers/plans/2026-09-12-stage-a4-query-engine.md`.
Ветка: `stage-a4`, в основном чекауте. База: 367a34b.

## Задачи

### Задача 1 — крейт `vect-db`: база, страницы, `PageSource`

Появился `crates/vect-db` — единственный крейт, которому виден salsa
(`salsa = "0.28.2"` в `[workspace.dependencies]`). В нём два входа —
`ImageInput { parsed: Arc<Image> }` и `Page { start, end, bytes }`, — база
`Database` (`#[salsa::db]`, `Clone`, карта страниц `Arc<PageMap>` и буфер
`executed`), трейт `Db: salsa::Database { fn pages() }`, `open(file)` и
`PageSource<'db>: CodeSource` над страницами. Запросов пока нет — они в задаче 2.

Страницы режутся по исполняемым секциям (`Section::executable`): `start..end`,
`end = min(start + PAGE, конец секции)`; на notepad — 40 страниц (`.text`
0x27000 байт = 39, `fothk` 0x1000 = 1). `page_at` — `partition_point` по
`starts` плюс проверка `addr < ends[idx]`: страница владеет ровно своим
`start..end`, нахлёст хранит, но адресами не владеет.

**Отклонение от брифа, и почему.** Бриф велел хранить в `Page.end` конец
*секции* и отказывать на `addr + len > end` — «чтобы совпасть с
`Image::bytes_at`, который через секцию не читает». Это не так: `Image::bytes_at`
(`crates/vect-image/src/pe.rs`) читает из целиком отображённого образа и
отказывает только за концом образа. Проверено на notepad: `bytes_at(s.end - 1, 2)`
даёт `Some` для `.text` (за ней `fothk`) и для `fothk` (за ней `.rdata`), `None`
только у `.reloc` — последней секции. Правило брифа роняло бы его же тест
эквивалентности на последних 15 байтах каждой исполняемой секции. Код важнее
записки: нахлёст страницы тянется за `end` на `HALO` байт, сколько их есть в
образе (`(0..=HALO).rev().find_map(|h| image.bytes_at(start, core + h))`), и
`bytes_at` источника отказывает только по трём причинам — `len > HALO + 1`,
`addr` не в коде, байты кончились. `Page.end` — конец *страницы*, не секции.
Для задачи 3 это значит: патч в первые `HALO` байт страницы обновляет и
нахлёст предыдущей — в том числе через границу двух смежных исполняемых секций
(`.text` → `fothk` в notepad); проще всего искать все страницы, чьи `bytes`
покрывают `addr`, — их не больше двух.

Формы salsa 0.28.2, которые сработали:

- длительность при создании — builder: `ImageInput::builder(image)
  .parsed_durability(Durability::HIGH).new(&db)` и `Page::builder(start, end,
  bytes).start_durability(HIGH).end_durability(HIGH).bytes_durability(HIGH).new(&db)`
  (форма из `tests/input_field_durability.rs`). Все три поля страницы — `HIGH`,
  чтобы запрос, читавший только страницы, не зависел ни от одного `LOW`-входа;
  `PageSource::bytes_at` читает из базы только `page.bytes(db)`, смещение и
  границы берёт из `PageMap`;
- события — `Storage::new(Some(Box::new(move |event: salsa::Event| …)))`,
  фильтр `EventKind::WillExecute { database_key }`;
- имя запроса — `format!("{database_key:?}")` печатает `имя(Id(n))`:
  `DatabaseKeyIndex: Debug` через `with_attached_database` берёт
  `fmt_index` ингредиента, а `setup_tracked_fn` оборачивает исполнение в
  `$zalsa::attach(db, …)`, так что во время `WillExecute` база подключена.
  Юнит-тест в `lib.rs` (`parsed_bits` — tracked-заглушка) подтверждает:
  `take_executed()` отдаёт `["parsed_bits(Id(0))"]`, повторный вызов — из
  кэша, буфер пуст. `ingredient_debug_name` не понадобился;
- tracked-функция в 0.28 по умолчанию возвращает `&T`; для `u32` —
  `#[salsa::tracked(returns(copy))]`.

Тесты: `crates/vect-db/tests/pages_test.rs` — 5 (покрытие страницами, полная
эквивалентность с `Image` по `addr × len ≤ 16`, отказ на `HALO + 2`, адрес вне
кода, не-PE), плюс 1 юнит-тест в `lib.rs`. Перебор эквивалентности —
2 621 440 пар `(addr, len)` по обеим секциям notepad за 1.0–1.5 с в debug;
выборка не понадобилась. Весь набор: 416 зелёных.

В `Cargo.toml` крейта — только то, что задача 1 использует: `salsa`,
`vect-image`, `vect-analysis`, `thiserror`. Остальное из списка брифа
(`vect-disasm`, `vect-lift`, `vect-ir`, `vect-vir-interp`, `rustc-hash`)
добавит задача 2, когда появятся запросы, которым это нужно.

### Задача 2 — запросы

`crates/vect-db/src/queries.rs`: интернированная `Function { entry: u64 }` и
пять запросов — `function_bounds`, `functions`, `cfg`, `vir_low`, `vir_ssa`,
все `#[salsa::tracked(returns(ref))]`, по строчке на ядро над `PageSource`.
`disassembler(bits)` — обычная функция с `expect`: `bits` берётся у разобранного
образа, а `Image::bits` отдаёт только 32 и 64. Семена `functions` — адреса
экспортов плюс точка входа, как в `vect-cli`; предел `cfg` — конец функции по
`.pdata`, если она там есть (у 32-битного образа `.pdata` нет, список пуст).

Правки ядер — только `derive`: `PartialEq, Eq` у `Cfg`, `BasicBlock`, `FuncIr`,
`SsaBlock`, `SsaFunc`, `RegisterLayout`; `Debug, PartialEq, Eq` у `Refusal` и
`LiftedFunc` (`Debug` — чтобы `assert_eq!` мог их напечатать). `Eq` вывелся
везде: `FxHashMap<u64, BlockId>` в `Cfg` — `Eq`, `LiftError` и `SsaBuildError`
уже были `PartialEq, Eq`, `BlockIr`, `Op`, `Def`, `Phi`, `SsaOp` — тоже.

Формы salsa 0.28.2, которые сработали:

- интернированная структура по умолчанию несёт `'db`: `Function<'db>`, и
  запросы по ней пишутся `fn cfg<'db>(db: &'db dyn Db, img: ImageInput,
  f: Function<'db>) -> Cfg` (форма из `tests/tracked_fn_on_interned.rs`).
  Ручка живёт, пока жив заём базы; в новой ревизии её создают заново;
- поле интернированной структуры по умолчанию отдаётся по ссылке — `f.entry(db)`
  давал `&u64`; `#[returns(copy)]` на поле, как в `tests/tracked_fn_interned_lifetime.rs`;
- `#[salsa::interned(debug)]` — иначе у ручки нет `Debug`, и `assert_eq!` по
  двум ручкам не компилируется;
- `returns(ref)` на `Result<SsaFunc, SsaBuildError>` работает как на любом
  типе: запрос отдаёт `&Result<…>`, `Err` — законный результат, а не сбой.
  `?` внутри тела tracked-функции — обычный `?`;
- многоаргументные запросы (`cfg`, `vir_low`, `vir_ssa`: `img` + `f`) salsa
  интернирует по кортежу аргументов — ничего дополнительного писать не нужно;
- значение, интернированное вне запроса, получает `Durability::MAX` и никогда
  не освобождается (`src/interned.rs`: `unwrap_or((Durability::MAX, …))`);
  внутри запроса — наследует его длительность и при `LOW` может быть
  освобождено через `revisions = 3` неиспользования. Для задач 3–5 это
  значит: `Function::new` из тестов и CLI — навсегда; `Function::new` внутри
  `census` после патча страницы — с оглядкой.

Тесты: `crates/vect-db/tests/queries_test.rs` — 4, на обоих notepad
(System32 — 64 бита, SysWOW64 — 32): `function_bounds`/`functions` равны
ядрам напрямую; для первых 50 функций `cfg`, `vir_low`, `vir_ssa` равны
`recover_cfg`/`lift_function`/`build_ssa + run_passes` по `PartialEq` (все 50
на обоих образах дали `Ok` SSA); второй `vir_ssa` не исполняется
(`take_executed()` пуст); `Function::new` дважды — одна ручка, `entry + 1` —
другая. Мутация «без `run_passes` в `vir_ssa`» роняет тест равенства.
Время: 50 функций × 3 анализа × 2 стороны — 0.55 с (64) и 0.48 с (32) в
debug. Весь набор: 420 зелёных.

В `Cargo.toml` добавлены `vect-disasm`, `vect-ir`, `vect-lift`;
`vect-vir-interp` и `rustc-hash` из списка брифа не понадобились.
