# Журнал — jump-table dest bodies

Спек: `docs/superpowers/specs/2026-09-16-switch-bodies-design.md`.
План: `docs/superpowers/plans/2026-09-16-switch-bodies.md`.
Ветка: `stage-switch-bodies`. База: `ec3e54b`. remu64 не правили. UI нет.

## Задача 1 — dest High-блоки как руки jump-table

`emit_table_arm`: если `dest` есть в High (`block_at`) и это constructor
dest (return / unique succ — Return-эпилог / цепочка fall-through туда),
рука — `arm(dest)`, не `Return dest` (тот `Left` адреса слота). Lua dest,
который прыгает на диспетчер или в multi-succ join, остаётся dummy.

TDD: RED `table_dest_in_high_is_case_body_not_return_dest` — рука `return 10`,
не dest VA. GREEN — то же.

oracle3 (`cl` есть):

| | x64 Od | x86 Od | x64 O1/O2 | x86 O1/O2 |
|---|---|---|---|---|
| dense | 0 | 0 | 0 | 0 |
| sparse | 0 | 0 | 0 | 0 |
| fall | 0 | 0 | skip 5 (φ `r`) | skip 5 |
| ranges | 0 | skip (two-level) | 0 | O1=0, O2 skip |
| chained | 0 | 0 | 0 | 0 |

Именной skip: `SWITCH_FALL_OPT_WHY` (fall O1/O2), `SWITCH_X86_RANGES_WHY`
(ranges x86 Od/O2). Dump-backed. Od dense/sparse/fall/chained + x64 ranges = 0.

leftover High **11**. named 2″ length **4**. flatten/vm oracle3 **0**.
lua Goto unnamed **0**.

### 2″ unnamed — закрыто

`Region::Switch.dispatch: Option<BlockId>` — High-блок таблицы. Eval:
Assigns (lea rcx=ImageBase), затем `Return dest` / dest_succ как High
(lua two-level: слоты dest-table 1:1, High прыгает на загруженный dest).
Печать игнорирует `dispatch` — C только dest-тело, PE-absolute load нет.

Dummy-рука больше не seq `Leaf(table)`: Assigns на `dispatch`, не в C.

`structure_gate` unnamed 2″ **0**. named 2″ length **4**. leftover High **11**.
oracle3 switch Od dense/sparse/fall/chained + x64 ranges **0**; flatten/vm **0**.

Ворота: `fmt --all --check`, clippy `-D warnings`, `cargo test -p vect-decomp`,
leftover_sf, `structure_gate` unnamed 0, `oracle3_gate` switch Od.

### Закрытие

HEAD `518b674`. Whole-branch **Ready**. Parked: eval dest_succ vs printed
dest-body (lua two-level 2″). Focused gates OK 2026-09-16T21:54:44.

## Merge

`stage-switch-bodies` → `master`. Дальше **E UI**.
