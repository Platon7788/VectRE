# Журнал стадии B4 — печать C, спаны, оракул 3

Спек: `docs/superpowers/specs/2026-09-15-stage-b4-c-print-design.md`.
План: `docs/superpowers/plans/2026-09-15-stage-b4-c-print.md`.
Ветка: `stage-b4`, в основном чекауте. База: 9713809.

Цель B4: `decompile(f)` печатает компилируемое подмножество C из
`Structured`, со спанами; оракул 3 = `cl /Od /c` → COFF `.text` в
`remu64::Engine` vs оригинал; на конструкторах компиляция и 3 = 0.

Метрики, которые задачи B4 кладут сюда по мере измерения:

1. Конструкторы: `cl` принимает текст и оракул 3 = 0.
2. lua: доля «скомпилировалось» и «3 совпал», наш `goto`/1000.
3. Ловушки: 100 % `decompile` в бюджет; flatten/vm — цикл+`switch`.

## Задачи

### Задача 1 — `emit_c`: золотой `if` и спаны

Завёл `crates/vect-decomp/src/c_print.rs` — `Span`, `Decompiled`, `emit_c`.
Ядро по-прежнему не видит salsa и не зависит от `vect-print`. Пустой
`Structured` (нет корня) — `#include <stdint.h>` и `/* empty */`. Имя
функции — `sub_{addr:X}`. Типы — `uintN_t` / `intN_t` / `void *` из
`TypeHint`. Параметры — `a0`… по `VarOrigin::Param` и `Signature`.
Печатаются только `If` / `Return` / `Seq`; While/Switch/Goto/Opaque/Leaf
пропускаются (задача 2). `bits` в подписи есть, на этом подмножестве не
влияет.

Тест написан первым (`tests/c_print_test.rs`): без модуля не компилируется
(`unresolved import vect_decomp::emit_c`). Ручной If как
`structure_print_test`, v0 param unsigned 8 бит, return v1/v2: текст
совпал с золотом спека (`uint8_t sub_140001000(uint8_t a0)`, `if (a0)`,
оба `return`, без `then:`). Спаны на `if` и обоих `return`, `line >= 1`;
колонки — полуинтервал `[col_start, col_end)` в байтах UTF-8.

Ворота: `cargo fmt --all --check`, `cargo clippy --workspace --all-targets
-- -D warnings`, `cargo test -p vect-decomp` (135, в том числе
`leftover_sf` и structure). While/Switch/касты/оракул 3/MCP — не эта задача.

### Задача 2 — все `Region` и касты размера

`emit_c` печатает While / DoWhile / For / Switch / Break / Continue / Goto /
Leaf / Opaque. `switch` не вставляет `break` сам: fall — соседние руки с
одним телом (`case 0: case 1:`), как в дереве. Goto — `goto L_n;` и метка
`L_n:` по `Structured.labels` (n = `Label.0`). Opaque — прототип
`void __opaque_0xADDR(void);` на уровне файла (ADDR = start первого High-блока)
и вызов `__opaque_0xADDR();`. Листья — Assign / Store / Call, терминаторы
Branch/Return в листе пропускаются (они уже в дереве).

Арифметика размера 1: `(uint8_t)(a0 + (uint8_t)1)` — каст результата и
константного операнда, без `uint8_t a0 + 1`. Золотой `if` не изменился.

TDD: сначала RED (`while`/`do`/`switch` без break / `goto L_0` / `__opaque_` /
каст add печатали пустое тело или `return 0`), потом печать.

Ворота: `cargo fmt --all --check`, `cargo clippy --workspace --all-targets
-- -D warnings`, `cargo test -p vect-decomp` (141, было 135 + 6). Запрос,
CLI, MCP, оракул 3, remu — не эта задача.

### Задача 3 — запрос, CLI, MCP 26→27

`pub fn decompile(db, img, f) -> Partial<Decompiled>` в `vect-db`: не цикличный,
читает `structure`/`high`/`signature`. Отказ Low/SSA — `Decompiled::empty()` +
`Refusal`. Иначе `vect_decomp::emit_c(&high.value, &st.value, &sig.value, addr, bits)`.
`vect-print` не зовётся (цикл `vect-print` → `vect-db`). Диагностики дерева
(уже со слитыми High) и печати сливаются; `done` ложен, если High или дерево
частичны.

Печать `vect_print::decompile_text(path, bits, addr, &Partial<Decompiled>)`:
заголовок CLI (`decompile of {addr} (complete|partial)`), затем C, затем
диагностики. Спаны в stdout не валятся. Золотой `if` в заголовке — C с
`if (` и `#include <stdint.h>`, без `then:`.

CLI `vectre decompile <path> <addr>` — копия `high`: пустой CFG →
`bail!("{addr:#x} is not executable code in {path}")`; иначе печать при
`done == false`, код 0. MCP инструмент `decompile`,
`DecompileOut { addr, done, diagnostics, span_count }`, `both`. Отказ /
неполнота не `is_error`; адрес не код — `is_error`. Инструментов **27**.

CLI smoke: `cond-x64-Od` / `sign` из PDB — текст содержит `if (` и
`#include <stdint.h>`, нет `then:`. `mirror_test` точки входа пяти образов
зеркалит CLI.

Ворота: `cargo fmt --all --check`, `clippy --workspace --all-targets -- -D warnings`,
`cargo test --workspace --exclude vect-db` (exit 0, 295 с), focused vect-mcp:
`docs_test` 2, `stdio_test` 2 (tools 27), `tools_test` 9, `mirror_test` 8.
`cargo test -p vect-db --release --test decomp_query_test` — 16 passed, в том
числе `decompile_of_sign_on_cond_x64_od_is_c_with_if`. Оракул 3, remu, DLL —
не эта задача.
