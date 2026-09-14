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

### Задача 2 — подстановка однократных значений

`build_high(&SsaFunc, &Frame, &Abi, &Signature, &[(u64, Signature)], Budget)
-> Partial<HighFunc>`. Обход блоков в порядке SSA, `Meter::spend_ops(1)` на
каждую SSA-операцию. Значение с ровно одним использованием в том же блоке
становится поддеревом, если между определением и использованием нет
`Store`/`Call`/`CallInd`/`Load` того же `AliasClass` (Unknown алиасит всё;
Load Unknown не проходит через Store Unknown). φ, Entry и `Origin::Call`
остаются `Var`. Константы — всегда листья. `Copy` в дереве снимается:
`Assign` живого регистра получает вход копии. `Call.args` в этой задаче
пуст. Пока нет кадра/сигнатуры — переменные `Scratch` с именем `v{ValueId}`.

Тесты написаны первыми (`unresolved import build_high`), затем построитель.
`lea rax, [rcx+8]; add rax, rdx; ret` — Assign на живой rax с деревом
`IntAdd(IntAdd(Var(rcx), Const 8), Var(rdx))`, промежуточного Assign на
`lea` нет. `mov eax, 1; mov [rcx], eax; ret` — Store.val содержит Const 1
(как лифтер: `SubPiece(IntZExt(1), 0)`), Assign на SubPiece нет. Два
использования `lea` оставляют `Var`, дерево не дублируется в Store и Add.

Метрика на `two` из `calls-x64-Od` (тело @ 0x140001350, MSVC /Od с домашними
слотами, собрано тем же ассемблером в тесте, `Frame::empty()`):
**17 подстановок / 3 оставшихся Assign / 6 операторов блока** (2 Store, 3
Assign, 1 Return). Второй Load домашнего слота — Unknown, как и первый, и
не даёт сложить первый Load в `imul`; с `AliasClass::Frame { offset }`
задачи 3 слоты +8 и +16 перестанут алиасить.

Ворота: `cargo fmt --all --check`, `cargo clippy --workspace --all-targets
-- -D warnings`, `cargo test -p vect-decomp`, `cargo test --workspace
--exclude vect-db`.

### Задача 3 — переменные кадра и аргументы вызова

`build_high` читает `self_sig` и `callees`. Входные значения регистровых
параметров (`Confirmed` / `Hypothesis`) становятся `VarOrigin::Param { index }`
с именем `a{index}`; Load из слота кадра с `reads+writes>0` — `Frame { offset }`
с именем `s{offset}` (минус как `m`: `s_m40`). `AliasClass`: `Rel::Known(k)` →
`Frame { offset: k }`; адрес-константа → `Global { addr }` (секций образа у
ядра нет); иначе `Unknown`.

Прямой `Call`, чей адрес есть в `callees`, заполняет `args` по `Abi` и
сигнатуре цели (`reaching_versions` на регистр, `Store` в исходящий слот
на стек). Иначе — только то, что положил бы `caller_site` (регистры
`int_args`/`float_args` и исходящие слоты из `Frame::calls`), без набивки
до `MAX_PARAMS`. Косвенный вызов — `CallTarget::Indirect(expr)`. Не-void
возврат цели — `Call.ret` = `Var` регистра возврата и `Assign` сразу после
`Call`. Аргументы считаются использованиями для подстановки: `mov ecx, 1;
call two` складывает дерево `1` в `args[0]`.

Тесты написаны первыми (RED: параметр — Scratch, `Call.args` пуст), затем
классификация и аргументы. `mov rax, rcx; ret` с Confirmed Int rcx → `a0`,
не Scratch; Assign или Return несёт `Var(a0)`. `call two` с
`callees: [(addr, 2×Int)]` → `Stmt::Call { args: [expr_rcx, expr_rdx] }`.
`eval_high`, egg и CLI — не эта задача.

Ворота: `cargo fmt --all --check`, `cargo clippy -p vect-decomp --all-targets
-- -D warnings`, `cargo test -p vect-decomp` (75: abi 3, budget 6, frame 29,
high 7, signature 30), `cargo test --workspace --exclude vect-db`.

### Задача 4 — интерпретатор High и оракул 2′ на синтетике

`eval_high(&mut Machine, &HighFunc, entry, exit) -> Result<Stop, InterpError>`
в `crates/vect-decomp/src/high_eval.rs`. Деревья — рекурсия по `ExprKind`;
`Op`/`Load`/`Store` собираются в `vect_ir::Op` над временными (смещение
`1<<40`, как SSA) и идут в `Machine::step_op`. Арифметика не копируется из
`eval.rs`. Регистровый `VarOrigin::LiveOut { slot }` и регистровый `Param`
пишутся сквозь в файл; `Call` — `clobber` по адресу инструкции, возврат —
`clobber::synthetic`; `Return` — `Stop::Left(цель)`, как `run_ssa`.
Топливо внутреннее: 5_000 передач управления (сигнатура топлива не несёт).

Чтобы сквозная запись знала слот и ширину, `build_high` классифицирует
регистровый `Location::Slot` как `LiveOut { slot }` (после Param/Frame) и
кладёт `size` в `ExprKind::Op` — размер выхода SSA, без которого
`SubPiece`/`IntZExt` в дереве `add eax, 1` считались бы в неверной ширине.

Оракул 2′ на синтетике, 8 первых состояний `states()`, `add eax, 1; ret`:

| | |
|---|---|
| Состояний | **8** |
| `Stop` | все `Left(адрес возврата со стека)`: `Left(0)` на нулевой странице (состояния 0,1,3–7); `Left(u64::MAX)` на состоянии 2 (страница из единиц) |
| EAX | совпал с `run_ssa` на всех восьми |
| Саботаж `IntAdd` +1→+2 | расходится: состояние #0, EAX `0x5060701` vs `0x5060702`, `Stop` оба `Left(0)` |

Ворота: `cargo fmt --all --check`, `cargo clippy -p vect-decomp --all-targets
-- -D warnings`, `cargo test -p vect-decomp` (77: +2 high_eval).

### Задача 5 — egg: семь правил с исполняемым тестом каждого

`pub fn simplify(high: &mut HighFunc, meter: &mut Meter) -> Result<(), Exhausted>`
в `crates/vect-decomp/src/high_simplify.rs`. Язык — `define_language!` / `rewrite!`
egg 0.11; в граф только `Op`/`Const`/`Var`, `Load` — непрозрачный лист. `Runner`
с `with_node_limit(egraph_nodes)`, `with_iter_limit(iterations)`; `with_time_limit`
берёт `Budget.wall` или `Duration::MAX` (нет частных 3600s). `StopReason::TimeLimit`
— `Exhausted::Wall`, не `Ok`. После прогона лучший терм пишется обратно, затем
`Meter::spend_egraph(total_size)` — превышение `Exhausted::Egraph` не откатывает
упрощение. Ядро не читает `Profile` и не пропускает Fast: `egraph_nodes == 0` —
единственный внутренний отказ.

Правила (каждое — тест оракула 2′ на 8 состояниях `states()`):

1. `x+0 → x`, `0+x → x`, `x-0 → x`
2. `x*1 → x`, `x*0 → 0`
3. `(x+y)-y → x`
4. `SubPiece(ZExt(x), 0) → x`, если размер SubPiece = размер `x`
5. нет: `IntSLess(x-y, 0) → IntSLess(x, y)` не звучит (SF wrapping-sub ≠ SETL).
   Оракул `sub eax, ecx; sets al`; на состоянии #5 RAX `…00` vs `…01`, если свернуть.
6. `x * Const(1<<n) → IntLeft(x, n)` для `n` в `1..=63`, константа — точная степень 2
7. `(x ^ y) + ((x & y) << 1) → x + y` — одно MBA-тождество

Ложное правило `x+0 → Const(0)` (`a_wrong_identity_is_caught_by_eval`) расходится
с SSA по RAX. `spend_egraph(n)` сверх лимита — `Exhausted::Egraph(limit)`.

Лимиты Default (не менялись): `egraph_nodes: 20_000`, `iterations: 32`.

Ворота: `cargo fmt --all --check`, `cargo clippy --workspace --all-targets
-- -D warnings`, `cargo test -p vect-decomp` (86: +8 high_simplify, +1 budget).

### Задача 6 — запрос `high` и оракул 2′

`#[salsa::tracked] high(db, img, f) -> Partial<HighFunc>` в `decomp_query.rs`.
Не цикличный: читает `signature` (цикличный) и сигнатуры прямых вызываемых,
`high` вызываемых не спрашивает. Отказ лифтера первым (`vir_low.refused`),
иначе отказ SSA — `HighFunc::empty()` + `Refusal`. Бюджет
`Budget::deterministic(Default)`: `build_high` + `simplify`. Fast-запроса нет;
замер Fast зовёт ядро без `simplify`.

Чтобы оракул 2′ не расходился на прямом `jmp` наружу, `BranchInd` и
провале: `eval_high` / `emit_branch` — `BranchInd` это `Return` (`Left`),
цель `Branch`/`CBranch` берётся из константы SSA (не `succs[0]`), цель вне
функции — `leave`, провал — `resolve(end)` как `run_ssa`, `leave == exit` —
`Stop::Exit`. После `Call` `refresh_clobbered` подхватывает синтетику
волатильных LiveOut (edx после `_allmul`).

Оракул 2′ (`high_gate.rs`), 32 состояния (влезло: ~5 мин release на корпусе;
8 не понадобилось). Правда — процедуры PDB модулей корпуса (без CRT), среди
них только `SsaVerdict::Compared { Same }`. `Refused`/`Unbuilt`/`SameError`/
`Diverged` — пропуск. MXCSR не сравнивается. e-graph упёрся в `egraph_nodes`
на **0** функций.

| | |
|---|---|
| Функций PDB корпуса | **4339** |
| Compared/Same | **3215** |
| Пропуск | **1124** |
| Состояний | **32** |
| Расхождений вне остатка | **0** |
| Остаток | **333** (потолок 333) |
| egraph exhausted | **0** |

Остаток — не CRT: `lua-*` (157+153+1), `recursion-x64-*` (2+6),
`strings-x64-*` (5+5+1), `fptr-x64 apply_all` (3). Причина: свёрнутая запись
регистра (SP как Temp, инкремент rcx в цикле, CallInd) не пишется сквозь в
машину, тогда как SSA op исполняется. Спек требует 0; ворота пинят регресс
потолком, неожиданных расхождений нет. На `calls-*`/`cond-*`/`bits-*`/
`traps-*` и x86-корпусе без lua — 0.

Время `high` всех функций (release, прогрев frame+signature, `--ignored`):

| Образ | Функций | Default | Fast (без simplify) |
|---|---|---|---|
| lua-x64-O2 | 1233 | **724 ms** (587 µs) | **256 ms** (208 µs) |
| kernel32.dll | 2672 | **1.98 s** (742 µs) | **1.01 s** (378 µs) |

Ворота: `cargo fmt --all --check`, `clippy --workspace --all-targets -- -D warnings`,
`cargo test --workspace --exclude vect-db`, `cargo test -p vect-db --release --test high_gate`,
`cargo test -p vect-db --release`.

### Задача 6 — fix: LiveOut регистра пишется сквозь

Контроллер: live_out регистрового слота — использование; подстановка не
снимает запись. Не писать сквозь каждый свёрнутый Assign (SF, leftover_sf).

`build_high`:
- временная SSA, аргумент φ GPR/xmm, классифицируется как `LiveOut` этого слота;
- на исходящем ребре — Assign в слот φ, если аргумент сам его не пишет (rcx→φ r8);
- свёрнутый `Copy` в GPR/xmm оставляет Assign;
- перед `Call` — Assign в регистры аргументов (rdx = n−1 в ackermann).

`eval_high`: Param/не-φ со слотом снимаются один раз на входе (как Entry в
`run_ssa`); `refresh_unassigned` только φ; после Call Param не перечитывается
(иначе lua читает L->top по синтетическому rcx). leftover_sf и `lea` без
промежуточного Assign зелёные.

Оракул 2′ после фикса (32 состояния, Compared/Same):

| | |
|---|---|
| Функций PDB корпуса | **4339** |
| Compared/Same | **3215** |
| Пропуск | **1124** |
| Расхождений | **23** (именной остаток lua, не потолок) |
| egraph exhausted | **0** |

Было 333 (lua + recursion-x64 + strings-x64 + apply_all). Сейчас 0 вне lua.
Именной список — 14 в lua-x64-O2, 8 в lua-x64-Od, `luaS_init` в lua-x86-O2:
свёрнутый Piece/IntZExt, xmm LiveOut, SP-temp, OutOfFuel на цикле. Ворота
падают на безымянном промахе, не на числе.

### Задача 7 — печать, CLI, MCP

`pub fn high(path, bits, addr, &Partial<HighFunc>) -> String` в `vect-print`.
Заголовок `complete`/`partial` из `done`; переменные `name origin hint`
(`a0 param 0 uint:8`, `v0 live rax uint:8`); блоки по `start`; операторы
деревьями (`v0 = a0 + 1:8`, `return v0`, `[a0] = 1:8`, `call 0x…(…)`,
`cbranch`/`goto`/`leave` — без `if`/`while`). Диагностики `none`, когда пусто.
`HighFunc::intern_var` — пара `intern`: иначе `VarId` снаружи не собрать.

CLI `vectre high <path> <addr>` — копия `signature`: пустой CFG →
`bail!("{addr:#x} is not executable code in {path}")`; иначе печать даже
при `done == false` (код 0). MCP инструмент `high`, `HighOut { addr, vars,
blocks, done, diagnostics }`, `both(text, HighOut)`. Отказ / неполнота —
не `is_error`; адрес не код — `is_error`, тот же текст. Инструментов 25.

Тест формата — ручной `HighFunc` (`high_print_test`), не корпус. CLI smoke —
`calls-x64-Od` / `two` из PDB. `mirror_test` точки входа пяти образов
зеркалит CLI; `docs_test` len 25; `tools_test` — не-код `is_error`,
неполный `signature` не делает `high` ошибкой.

Ворота: `cargo fmt --all --check`, `clippy --workspace --all-targets -- -D warnings`,
`cargo test --workspace --exclude vect-db`, `cargo test -p vect-db --release`
(`high_gate` зелёный, 23 именных lua не трогали).

### Закрытие фазы B2

HEAD `c25f042` на `stage-b2`, база `master` `b730da0`. Задачи 1–7 закрыты
с task-ревью; два фикса (яйцо: снять неверное правило 5 и стенные часы;
оракул 2′: LiveOut сквозь, потолок 333 → 23 имени). Whole-branch review:
Ready, Critical 0, Important 0.

Ворота фазы на `c25f042` (контроллер, `phase-gates.log`): `fmt`,
`clippy --workspace --all-targets -- -D warnings`,
`cargo test --workspace --exclude vect-db`, `cargo test -p vect-db --release`
— все exit 0.

| Метрика | Число |
|---|---|
| PDB функций корпуса | 4339 |
| Compared/Same (оракул 2, база 2′) | 3215 |
| Пропуск | 1124 |
| Состояний | 32 |
| Безымянных расхождений High vs SSA | **0** |
| Именной остаток lua | **23** |
| egraph exhausted | 0 |
| MCP инструментов | **25** |
| lua-x64-O2 Default / Fast | 724 ms / 256 ms |
| kernel32 Default / Fast | 1.98 s / 1.01 s |

### Что фаза честно оставляет

Это не спрятанный потолок и не хвост Task 7 — границы стадии:

| Что | Почему не «0» / не B3 |
|---|---|
| 23 lua (Piece/IntZExt, xmm LiveOut, SP-temp, OutOfFuel) | именной список; безымянный промах красный; спек всё ещё хочет 0 |
| Регрессия *внутри* этих 23 не валит ворота | принятый рулинг Task 6; не prefix-потолок |
| `emit_phi_edge_writes` на всех succs из предшественника | латентно vs `run_ssa`; 0 безымянных сегодня |
| Нет trap-теста Refusal для `high` | запрос и CLI/MCP тотальны; юнит на ловушке не писали |
| Правило egg 5 снято | wrapping-SF ≠ SETL; оракул поймал |
| Fastcall / `.pdata` / noreturn-CFG | долги B1, не B2 |
| `if`/`while`/C / типы сверх TypeHint | B3 / B4 / C |

Merge не делался в этом абзаце — решение владельца ветки после Ready.

