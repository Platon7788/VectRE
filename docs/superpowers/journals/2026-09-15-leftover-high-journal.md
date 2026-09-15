# Журнал leftover High — Piece/ZExt, xmm, SP-temp, OutOfFuel

План: `docs/superpowers/plans/2026-09-15-leftover-high.md`.
Ветка: `after-b3`. База: `7d5c242`.

Цель: снять именной список `high_gate::is_named_leftover` (22 lua + `luaS_init`).
High vs SSA по `live_out`, unnamed 0. Затем пересчёт 14 named 2″ — задача 4.

## Задача 1 — Piece / IntZExt пишет LiveOut

Синтетика `movzx eax, cl; ret` и `mov al, cl; ret` уже совпадала с SSA на 8
состояниях: выходной слот в `live_out_candidates`, Assign был. Dump
`lua_pushnumber` Od (`0x140003720`): `xmm0` High `0x4080c1014181c80` vs SSA
`0x20406080a0c0e20` — не GPR Piece/ZExt (задача 2).

`build_high`: свёрнутый `Piece` / `IntZExt` / `SubPiece` в слот GPR (`offset
< 128`) оставляет Assign, как свёрнутый `Copy` в GPR/xmm. Флаги не пишем
(`leftover_sf`). xmm Piece/ZExt не трогали. `live_out_candidates` после DCE
неполон — без Assign eval не запишет регистр, даже если значение свёрнуто
в единственное использование.

Синтетика: `or al, 0x40; add rbx, rax; mov eax, 1; ret` — Piece не live_out
(слот перезаписан), Assign остаётся. `leftover_sf` зелёный.

`two` (calls-x64-Od): свёрнутый IntZExt в EAX даёт лишний Assign —
подстановки 17→16, Assign 3→4, stmts 6→7.

Оракул 2′ release, 32 состояния:

| | |
|---|---|
| Функций PDB корпуса | **4339** |
| Compared/Same | **3215** |
| Пропуск | **1124** |
| Расхождений | **23** |
| Именных | **23** |
| Безымянных | **0** |
| Снято имён | **0** |
| egraph exhausted | **0** |

Список `is_named_leftover` не менялся. GPR-расхождения, у которых IntZExt
уже был Assign (`lua_getfield` rax `0xd`/`0xc`, `luaX_token2str` r8 со
старшей половиной, `getfield`), и xmm / память / OutOfFuel — не этот класс.

## Задача 2 — xmm LiveOut и SP-temp write-through

Dump `lua_pushnumber` Od: High xmm0 `0x4080c1014181c80` (rdx / seed(2)) vs
SSA `0x20406080a0c0e20` (xmm1 / seed(1)). Сигнатура param 1 — `xmm1 float:8`,
но `eval_high` читал Param только из `int_args` (rdx). Spill `movsd [rsp+…]
,xmm1` писал rdx, reload `IntZExt` в xmm0 подхватывал чужой слот.

`build_high`: hint регистрового Param — ширина слота машины (xmm 16 байт);
значение в `live_out_candidates` GPR/xmm классифицируется LiveOut, даже
если `Location` Scratch (SP-temp). Свёрнутый Piece/ZExt/SubPiece в xmm —
как Copy, оставляет Assign. Флаги не пишем (`leftover_sf`).

`eval_high`: Param с размером ≥ 16 читает `float_args` (16 байт слота).

Синтетика: `movaps`/`movsd xmm0, xmm1; ret` уже совпадала (Copy LiveOut).
RED: spill xmm1 на стек + `movsd xmm0, [rsp+…]` при сигнатуре `(rcx, xmm1)`
— High xmm0 ≠ SSA, пока Param шёл в rdx. `lea rax, [rsp+8]; ret` и lea+store
уже зелёные (Copy в rax). `leftover_sf` зелёный.

Оракул 2′ release, 32 состояния:

| | |
|---|---|
| Функций PDB корпуса | **4339** |
| Compared/Same | **3215** |
| Пропуск | **1124** |
| Расхождений | **15** |
| Именных | **15** |
| Безымянных | **0** |
| Снято имён | **8** |
| egraph exhausted | **0** |

Снято: lua-x64-O2 `lua_pushnumber`, `luaL_optnumber`, `numarith`; lua-x64-Od
`lua_pushnumber`, `luaL_checkversion_`, `luaL_optnumber`, `dumpNumber`,
`numarith`. Остаток: GPR (`lua_getfield` rax, `luaX_token2str` r8, `getfield`),
память (`lua_setfield`, `luaopen_io`), строки, `luaL_checknumber` xmm0 (не
spill параметра), OutOfFuel (`swapexps`, `luaX_next`, `recfield`, `luaS_init`).
