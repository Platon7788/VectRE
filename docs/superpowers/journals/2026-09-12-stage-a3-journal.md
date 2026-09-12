# Журнал стадии A3 — SSA поверх регистровых слотов

Спек: `docs/superpowers/specs/2026-09-12-stage-a3-ssa-design.md`.
План: `docs/superpowers/plans/2026-09-12-stage-a3-ssa.md`.
Ветка: `stage-a3`, в основном чекауте. База: 3becb81.

## Задачи

### Задача 1 — `RegisterLayout`, блоки в `FuncIr`, `X86Lifter::layout()`

`vect-ir` получил `RegisterLayout` (слоты, `slot_of`/`is_flag`/`slots`, паника на
перекрытии слотов или флаге вне слотов) и блоки `FuncIr`: `BlockIr { id, ops }`,
`FuncIr::add_block`/`blocks()` с паникой на выходе за арену или разрыве порядка.
`X86Lifter::layout()` собирает раскладку из `regfile.rs`: шестнадцать общих
слотов по 8, семь флагов, `RIP`, две базы сегментов, шестнадцать xmm — тест по
всем регистрам `iced_x86::Register::values()` подтверждает, что всё, что знает
`varnode_of`, лежит целиком в одном слоте. Тестов после задачи: 12 в
`regfile_test.rs` (было 11), 5 в новом `layout_test.rs`, 1 в новом
`func_ir_blocks_test.rs`; весь набор — зелёный.

### Задача 2 — `lift_function`

`vect-analysis::lift_function` поднимает функцию по CFG блок за блоком, по
возрастанию `start`; отказ записывается в `Refusal`, а не останавливает
обход. По ruling R1 сквозной тест на `notepad.exe` уехал в
`crates/vect-cli/tests/ssa_real_image_test.rs`, в `vect-analysis/tests`
остались два синтетических.

Частичный подъём — не гипотеза: `add_register_terms` (`vect-lift/src/x86/operand.rs`)
пишет `Copy` для базы адреса и только потом может отказать на индексном
регистре вне модели. Добавлен `FuncIr::truncate(len)`; `lift_function`
откатывает арену к длине до вызова `lift_bytes` при любом отказе.

### Задача 3 — `SsaFunc`: типы, инварианты, печать

`vect-ir` получил `crates/vect-ir/src/ssa.rs`: `ValueId`/`Operand`/`SsaOp`/`Phi`/
`SsaBlock`/`Location`/`Origin`/`Def`/`SsaFunc`, ровно по брифу — операции лежат
в блоках (`Vec<SsaOp>`), а не в общей арене, ради проходов. По рулингу R2
`SsaBlock` несёт `live_out_candidates: Vec<(Varnode, ValueId)>` для будущего
DCE; `replace_uses` обновляет и его. `validate()` проверяет все пять
инвариантов §5.3 и возвращает `Err(String)` с указанием, что именно сломано.
12 тестов в новом `ssa_test.rs` (зелёный сценарий с φ на обратном ребре цикла,
три сломанных на каждый нетривиальный инвариант, `Display`, `replace_uses`,
`uses_of`, паника `add_block`) — весь набор зелёный.
