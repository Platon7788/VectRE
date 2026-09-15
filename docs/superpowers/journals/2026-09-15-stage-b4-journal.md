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
