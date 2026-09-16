# Журнал стадии C — типы, PDB, ординалы, minidump

Спек: `docs/superpowers/specs/2026-09-16-stage-c-types-design.md`.
План: `docs/superpowers/plans/2026-09-16-stage-c-types.md`.
Ветка: `stage-c-types`, в основном чекауте. База: 2c944aa.

Цель C: PDB TPI и вывод типов в `emit_c`; ординалы экспорта — затравки
функций; minidump — read-only `Image` через rdex. GUI нет. remu64 не
править.

## Задачи

### Задача 1 — ординалы экспорта в тип и в затравки

`ExportedSymbol { name, addr, ordinal: u16 }`. `exports()` читает
`NumberOfFunctions` / AddressOfFunctions, не только Name Pointer Table:
слот без имени становится `ord_{ordinal}` (`ordinal = Base + index`).
Форвардеры и нулевые RVA по-прежнему не код. Именованные алиасы — как
раньше, по одному на имя; безымянные слоты дописываются после.

x86-затравка не менялась в `discover_functions`: вызывающий и так сеет
`exports().addr`. Пока безымянный слот терялся в `exports()`, спускать
было нечего.

TDD: фикстура PE с пустым `Export.name` пишет `NumberOfNames = 0`,
`NumberOfFunctions = 1`. RED — `an_ordinal_only_export_is_a_function_seed`
(`pipeline_test`, x86, `xor eax,eax; ret` сразу за `ret` точки входа):
`exports().len() == 0`. GREEN — слот в `exports()` с `ordinal == 1`,
имя `ord_1`, `discover_functions` его находит.

Ворота: `cargo fmt --all --check`, `cargo clippy --workspace --all-targets
-- -D warnings`, `cargo test -p vect-image` (в т.ч. новый тест и
`never_panics`), `cargo test -p vect-analysis` (discovery). Minidump,
типы, MCP, remu64 — не эта задача.

Отклонение от таблицы спека §1: там `ordinal: Option<u16>`, в брифе и
плане — `u16`. Поле обязательное: у каждого слота AddressOfFunctions есть
`Base + index`. MCP `exports` ординал по-прежнему не отдаёт — задача 6.
