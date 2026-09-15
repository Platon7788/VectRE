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

## Задача 3 — OutOfFuel / счётчик цикла

Dump 15 имён: Od `swapexps`/`luaX_next`/`recfield` и x86-O2 `luaS_init` —
High `OutOfFuel` 5000, SSA `Left`. Это `rep movsb`/`stos`: CBranch проверки
rcx не последний в блоке, latch `rcx -= 1` после него. `eval_high` брал
CBranch как терминатор и не исполнял latch — φ читала старое rcx.

Синтетика `xor ecx,ecx; L: inc ecx; cmp ecx,n; jl L; ret` уже совпадала
(jl — терминатор, отдельные блоки). RED: `and rcx,15; lea rdi,[rsp-0x40];
xor eax,eax; rep stosb; ret` — CBranch не последний, без fall-through
High OutOfFuel. FUEL не поднимали.

`eval_high` / `run_opaque`: не взятый CBranch в середине блока продолжает
операторы (latch пишет LiveOut rcx). `leftover_sf` зелёный.

Оракул 2′ release, 32 состояния:

| | |
|---|---|
| Функций PDB корпуса | **4339** |
| Compared/Same | **3215** |
| Пропуск | **1124** |
| Расхождений | **11** |
| Именных | **11** |
| Безымянных | **0** |
| Снято имён | **4** |
| egraph exhausted | **0** |

Снято: lua-x64-Od `swapexps`, `luaX_next`, `recfield`; lua-x86-O2 `luaS_init`.
Остаток lua-x64-O2, не счётчик цикла: `lua_getfield` rax 0xd/0xc; строки
`lua_pushfstring`/`lua_pushlstring`/`lua_pushvfstring` rax; `lua_setfield`
память не записана; `luaL_checknumber` xmm0; `luaL_newstate` rax;
`luaC_freeallobjects` rbx; `luaopen_io` память 0xf/0x12; `luaX_token2str` r8
старшая половина; `getfield` rax. Why у пары в `is_named_leftover`, не потолок.

## Задача 4 — пересчёт 14 named 2″

После High write-through все 14 ещё расходились. Ядро дерева, не High.

`eval_structure`: ключ `Dense(-1)` (sign_ext 4-байт 0xffffffff) не попадал
в unsigned `Load`/`EAX` — `k as u64` = 2⁶⁴−1. `pushmode` oldmode==−1 шёл
в default. Совпадение по ширине + signed, если ключ отрицательный.

`emit_switch` jump-table: join/ipdom dest-тел и `arm_stop` на dest опустошали
then default (`match_class` / `luaB_collectgarbage` B4). Руки таблицы —
`Return` dest, dest не в stop. `enclosing_goto`: side-exit уже в дереве
(utf8_decode B5→B6) — `Goto` на него, не на `after` заголовка.

Оракул 2″ release, 32 состояния:

| | |
|---|---|
| Функций PDB корпуса | **4339** |
| Compared | **3192** |
| Пропуск | **1147** |
| leftover B2 | **23** |
| Расхождений | **4** |
| Именных 2″ | **4** |
| Безымянных 2″ | **0** |
| Снято имён | **10** |
| lua Goto unnamed | **0** (список 104 не трогали) |

Снято: `pushmode` x64/x86; `luaB_collectgarbage` x64/x86; `match_class`
x64/x86; `singlevaraux`; `utf8_decode`; `findsetreg`; `llex`. Остаток:
`changedline` r8, `forstat` память, `luaE_resetthread` память, `runargs` rax
— why+игла. Конструкторы и ловушки зелёные. `leftover_sf` зелёный.
