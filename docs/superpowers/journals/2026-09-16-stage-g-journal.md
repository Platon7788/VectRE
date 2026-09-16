# Журнал стадии G — деобф: MBA, opaque, unflatten, VM корпуса

Спек: `docs/superpowers/specs/2026-09-16-stage-g-deobf-design.md`.
План: `docs/superpowers/plans/2026-09-16-stage-g-deobf.md`.
Ветка: `stage-g-deobf`, в основном чекауте. База: 4727539 (D в master).

Цель G: пробить корпус ловушек в том же конвейере High → C. GUI нет.
remu64 не править. leftover High 11 / named 2″ 4 не расширять.

## Задачи

### Задача 1 — крейт `vect-deobf` + MBA-пакет + вызов из `high`

Новый крейт `vect-deobf` (salsa нет, rayon нет, remu64 нет). `deobf(&mut HighFunc,
&SsaFunc, Option<&dyn CodeSource>, &mut Meter) -> Vec<Diagnostic>`. Opaque /
unflatten / vm — no-op. `high()` после `simplify` зовёт `deobf` с `PageSource`.

MBA (спек §4), без переноса B2 `mba` / `mul-pow2` из `high_simplify`:

- `mba-add-andor`: `(x&y)+(x|y) → x+y` (+ коммутации And/Or/Add)
- `mba-xor-orand`: `(x|y)-(x&y) → x^y` (+ коммутации And/Or)
- `mba-neg`: `~x+1` / `1+~x` → `IntNegate(x)`

Смотрит сквозь единственный не-φ Assign, чтобы деревья High с временными
Var тоже сворачивались. `Meter::spend_egraph` — размер арены. Исчерпание —
`BudgetExhausted`, уже сделанное не откатывается.

TDD: RED `mba_and_or_folds_to_add_and_matches_ssa`. GREEN — 5 тестов
`vect-deobf`: and-or, xor-orand, neg, коммутация And, саботаж
`(x&y)+(x|y)→x` расходится с SSA. leftover High списки не трогали.
`leftover_sf` зелёный.

Ворота: `cargo fmt --all --check`, `clippy --workspace --all-targets -D
warnings`, `cargo test -p vect-deobf` (5 ok), `cargo test -p vect-decomp`
(в т.ч. leftover_sf). `high_gate` не гоняли: MBA-тождества на корпусе
конструкторов маловероятны; список leftover не меняли.

Отклонение от egg: пакет — структурный matcher, не второй `HighLang`.
B2 e-graph в `high_simplify` не трогали; Or там всё равно `Other`.

### Задача 2 — opaque predicates; `trap_opaque` → `x+5`, oracle3 = 0

`opaque.rs` после MBA в том же `deobf()`. Алгебра по модулю 2, без z3:
LSB как АНФ; `x*(x+1)` чётно. `% 2` — `IntSRem`/`IntRem`, MSVC x64
`cdq`/`and 1`/`xor`/`sub`, MSVC x86 `and 0x80000001` + `jns` +
`((t-1)|-2)+1` и φ. Доказанный `Branch` → безусловный на живую руку,
мёртвая рука недостижима. Недоказанная ветка остаётся веткой.

Диагностика `OpaquePredicate` message содержит `recovered`. `high.done`
остаётся true (не BudgetExhausted). `structure()` больше не ставит
`done=false` только из-за непустых диагностик High: recovered не делает
дерево частичным. CFG-тест `trap_opaque_both_arms_*` не трогали.

TDD: RED `trap_opaque_decompile_is_x_plus_5` (else жив, 23130 в C).
GREEN: C без `5A5A`/`23130`, есть `+5`, `done=true`, recovered.
Синтетика `vect-deobf`: consecutive product складывает junk; `x&1`
остаётся веткой. leftover High / named 2″ не расширяли. `leftover_sf`
зелёный.

oracle3 `trap_opaque` × `traps-{x64,x86}-Od.exe` = 0 (cl есть).
x86 C ещё содержит `If` идиомы `% 2` (`jns`), не мёртвый `else` с
`^ 0x5A5A`. x64 — линейный Seq.

Ворота: `fmt --all --check`, `clippy --workspace --all-targets -D
warnings`, `cargo test -p vect-deobf` (7 ok), focused
`trap_opaque_decompile_is_x_plus_5`, oracle3 trap_opaque ×2,
`structure_gate` trap_*, leftover_sf.

Фаза G не закрыта: unflatten / vm / jump-table / CLI+MCP 31 впереди.

### Задача 3 — jump-table successors, overlap путь, `trap_indirect`

`recover_cfg` проводит рёбра от `Flow::IndirectJump`, если селектор —
индекс в таблицу в образе: те же `jump_table` / `rva_table`, что у
discovery (слоты внутри функции, `Owner` без `.pdata` — `entry`+`limit`).
Discovery-семена не ломали. `trap_flatten` CFG: ≥6 succs у диспетчера.
`trap_vm`: хендлеры в CFG.

Havlak после рёбер видит цикл на диспетчере; `structure_from` на заголовке
с `discover_switch` не уходит в `structure_loop` (иначе While+If без
Switch). Руки таблицы по-прежнему dummy Return (BranchInd = Return в High);
unflatten — задача 4.

`trap_overlap`: живой `jmp +3` → C `x+1`, не hang. oracle3 = 0 × x64/x86 Od.

`trap_indirect`: `CallInd` `tbl[x & 3]` → каскад Eq + прямые `Call` на
четыре слота (база таблицы часто в слоте кадра; unique Store const).
C содержит `sub_<addr>` четырёх целей, не один `__opaque`. oracle3 —
именной skip: C зовёт чужие функции, obj без их тел.

leftover High 11 / named 2″ 4 / lua Goto не расширяли. remu64 не трогали.
switch-* skip 3 не снимали.

Ворота: `fmt --all --check`, `clippy --workspace --all-targets -D warnings`,
`cargo test -p vect-analysis`, `cargo test -p vect-deobf` (8 ok),
`structure_gate` trap_*, leftover_sf, oracle3 trap_overlap = 0,
trap_indirect named skip.

Фаза G не закрыта: unflatten / vm / CLI+MCP 31 впереди.

### Задача 4 — unflatten `trap_flatten` → `3x+1`, oracle3 = 0

High моделировал `BranchInd` как `Return`; CFG Task 3 уже дал ≥6 succs
диспетчеру. `unflatten.rs` после indirect в `deobf()`:

- диспетчер = `Return` с ≥3 succs (`BranchInd` в SSA, если блок есть);
- слот состояния — Frame, куда case пишут **только** малые константы
  (≥3 различных), без mixed computed stores;
- init из pre-loop store; таблица jump-table из Return-выражения
  (RVA/abs) или порядок адресов case;
- сшивка `0→3→2→5→1→4`: entry → case 0, case→case по `state = const`,
  выходной case на эпилог; недостижимый диспетчер/заголовок/latch
  опустошаются (иначе leftover `structure_from` снова видит Switch).
- Не доказали все переходы — диспетчер жив, без `recovered`.
- `trap_vm` не тронут: нет слота состояния.

Диагностика `Flattening` message содержит `recovered`. `done: true`.
C без `switch`/`while`/`for`. structure — линейная арифметика
(`is_linear_arith`).

TDD: RED `trap_flatten_decompile_is_3x_plus_1`. GREEN — синтетика
`vect-deobf` 3 теста (сшивка 0-3-2-5-1-4; дырявый next не recovered;
обычный Return не тронут). B3-тест инвертирован. leftover High 11 /
named 2″ 4 не расширяли. remu64 не трогали. VM не реализовывали.

oracle3 `trap_flatten` × `traps-{x64,x86}-Od.exe` = 0 (cl есть).

Ворота: `fmt --all --check`, `clippy --workspace --all-targets -D
warnings`, `cargo test -p vect-deobf` (11 ok), `structure_gate`
flatten, oracle3 flatten ×2, leftover_sf.

Фаза G не закрыта: vm / CLI+MCP 31 впереди.

### Задача 5 — VM корпуса `trap_vm` → `(x+2)*3`, oracle3 = 0

`vm.rs` после unflatten в `deobf()`. Диспетчер = `Return` с ≥3 succs
(`BranchInd` в SSA, если блок есть), как у flatten, но селектор —
байтовая выборка `code[pc]` из образа, не слот состояния. Хендлеры
классифицируются по деревьям High: PUSH (load 1 байта из образа),
ADD/MUL/SUB (бинарная операция двух stack-load), DUP (копия слота),
RET (переход на Return). Байткод читается по 1 байту через
`CodeSource` (лимит `PageSource` HALO+1); нет байт — диспетчер жив,
без `recovered`. Интерпретатор символический: стек `[x]`, ISA
PUSH/ADD/MUL/SUB/DUP/RET, результат — выражение High. x64: param 0;
x86: Param в High нет (кадр), заводим `VarOrigin::Param { index: 0 }`,
иначе C печатало `v42=0`. Piece/subpiece x86 — peel на младшую
половину. Rewrite: entry = Assign live_out + Return `(x+2)*3`,
недостижимый диспетчер опустошается.

Диагностика `VmDispatcher` message содержит `recovered`. `done: true`.
C без `switch`/`while`/`for`. structure — линейная арифметика.

TDD: RED `trap_vm_decompile_is_x_plus_2_times_3`. GREEN — синтетика
`vect-deobf` 3 теста (сшивка PUSH 2 ADD PUSH 3 MUL RET; дырка в
страницах не recovered; обычный Return не тронут). B3-тест
инвертирован. leftover High 11 / named 2″ 4 не расширяли. remu64 не
трогали. CLI/MCP не делали.

oracle3 `trap_vm` × `traps-{x64,x86}-Od.exe` = 0 (cl есть).

Ворота: `fmt --all --check`, `clippy --workspace --all-targets -D
warnings`, `cargo test -p vect-deobf` (14 ok), `structure_gate` vm,
oracle3 vm ×2, leftover_sf.

Фаза G не закрыта: CLI+MCP 31 впереди.

### Задача 6 — CLI + MCP 31 + тотальность ловушек

Явный запрос, не кнопка «включить G»: `high()` уже зовёт `deobf`,
`decompile` уже пробивает. Текст — в `vect-print::deobf_text` (диагностики
recovered, затем краткий C), CLI и MCP слово в слово.

`vectre deobf <image> <addr>` — код выхода 0 даже при `done: false`, как
`decompile`. Не-код — ошибка. MCP инструмент `deobf` (31): `DeobfOut`
`{addr, done, diagnostics, recovered}`. Нет `--project`. Нет отдельного
salsa-запроса. Не `cargo build -p vect-mcp --release`. remu64 не трогали.
unused High locals после recovered flatten/vm не DCE.

TDD: RED `docs_test` `assert_eq!(expected.len(), 31)` при живых 30.
GREEN: CLI `trap_flatten` печатает `Flattening` / `recovered`; MCP таблица
31 (`docs/mcp.md`, `stdio_test`, `list_tools`).

Тотальность `every_trap_function_decompiles_without_panicking`: x64 10 /
x86 9, 0 паник. `trap_seh` — `done=false` (ExceptionFlow). oracle3
opaque/flatten/vm = 0 не гоняли в этой задаче (пин Tasks 2/4/5).

Именные leftover (не этот коммит, не расширяли):

- unused High locals после recovered flatten/vm
- нет пина 2′ live_out на `trap_vm` (семантика — oracle3)
- `trap_indirect` oracle3 named skip (нет тел callee в obj)
- MBA без egg (`HighLang` Other для `IntOr`)
- leftover High **11** / named 2″ **4** / lua Goto 104 / switch-* skip 3
  (`SWITCH_B3_WHY`: case body is dispatcher, not return 10)

Ворота: `fmt --all --check`, `clippy --workspace --all-targets -D
warnings`, `docs_test` 31, focused MCP/CLI, totality ловушек.

Фаза G не закрыта merge: leftover High / named 2″ / lua Goto / switch-*
skip / unused High locals остаются именными.

## Quality closeout (перед merge)

Коммит `fix(deobf,analysis): DCE recovered locals, live_out 2′, bind jump-table to jmp`.
Не merge. Не push. leftover High **11** / named 2″ **4** / lua Goto / NAMED_GOTO_OPT
не трогали. remu64 не правили. UI нет.

### 1. DCE recovered locals

После unflatten/vm `rewrite` — `HighFunc::keep_reachable_vars()`: Vars, не
достижимые из оставшихся stmts (деревья выражений), плюс Param. Печать:
`emit_locals` / `collect_slots` только по дереву регионов (не арена, не
Opaque). SP/FP не бросаем, если имя печатается как значение. Пин:
`trap_flatten` / `trap_vm` decompile без неиспользуемых имён кадра
диспетчера (`pc`/`idx` сняты в синтетике). oracle3 flatten/vm = 0.

### 2. 2′ live_out

`trap_flatten` и `trap_vm` × x64/x86 Od, 8 `states()`, EAX/RAX слот 0.
`eval_high` recovered = замкнутая форма от rcx/ecx (`3x+1` / `(x+2)*3`).
x86 flatten — cdecl `x` в кадре, не ecx: формула только x64 и `trap_vm`.
`run_ssa` на оригинале всё ещё `Left` на `BranchInd` (φ без предшественника
— комментарий `ssa_run.rs`); EAX диспетчера не 3x+1. Полный GPR не
сравнивали (эпилог).

### 3. Jump-table к этому IndirectJump

`table_targets` берёт `mem_ref` / `indexed_disp` инструкций блока jmp
(`[block_start, jmp_addr]`), ImageBase — по всей функции. Две таблицы в
одной функции не смешивают преемников (`two_x86_jump_tables_do_not_mix_successors`).
Одиночные x86/x64 тесты зелёные.

### 4. switch-* skip — измерено

`oracle3_constructor("switch-x64-Od.exe", "dense")`: cl ок, **9** расхождений
на 32 (unmapped read `0x1400010ec` vs PE EAX). 3 ≠ 0. `SWITCH_B3_WHY`
оставлен на всех switch-* (Od/O1/O2 × x64/x86). Не красили в зелёный.

### Ворота

`cargo fmt --all --check`; `clippy --workspace --all-targets -- -D warnings`;
`cargo test -p vect-deobf` (15 ok); `cargo test -p vect-analysis`;
`leftover_sf`; focused flatten/vm decompile + 2′ + oracle3 = 0 × x64/x86 Od.

Именные leftover после closeout: High 11 / named 2″ 4 / lua Goto /
switch-* skip 3 / trap_indirect skip / `run_ssa` BranchInd=Left.

## Strengthening — BranchInd follows CFG edges

Коммит `fix(interp): BranchInd follows CFG successors; Left only with no edge`.
Не merge. Не push. remu64 не правили. leftover High **11** / named 2″ **4** /
lua Goto / NAMED_GOTO_OPT / `SWITCH_B3_WHY` не трогали.

`run` и `run_ssa` больше не уходят `Left` по опкоду `BranchInd`/`Return`.
Правило: цель — **начало** преемника текущего блока → переход (SSA: φ с
этого предшественника); иначе `Left(цель)` (kernel32 таблица без ребра,
настоящий `ret`, вызов). `Call`/`CallInd` по-прежнему возврат, не CFG.
`is_indirect` остался классификатором.

`BlockIr.succs` — копия CFG при `lift_function`. Без дуги в синтетике
оба исполнителя по-прежнему `Left` (пин kernel32). С дугой — `Exit`.

`trap_flatten` × x64 Od, 8 `states()`: `run_ssa` доходит (`Left` на `ret`
со стека, не на диспетчере), EAX = `3x+1`, `eval_high` recovered = SSA EAX.
Замкнутую форму не снимали, добавили пин SSA.

Ворота: `fmt --all --check`; `clippy --workspace --all-targets -D warnings`;
`cargo test -p vect-vir-interp`; `oracle2_test`; `leftover_sf`; focused
`trap_flatten_eval_high` 2′ vs SSA.

## Strengthening — High BranchInd Return follows CFG successor starts

Коммит `fix(high): BranchInd Return follows CFG successor starts`.
Не merge. Не push. 17ee54a не откатывали. remu64 не правили. leftover High
**11** / named 2″ **4** не расширяли.

`eval_high` (`run` и `run_opaque`) на `Stmt::Return`: dest = `start`
преемника текущего блока → переход (φ уже на ребре); иначе `Left(dest)`
(настоящий `ret`). `Call` не следует. `emit_branch` по-прежнему эмитит
Return для BranchInd (печать; тела switch — позже).

TDD: два блока, `Return { Const(succ.start) }` + дуга → Exit и Assign
преемника; без дуги → `Left`. RED был Left(succ.start).

`high_gate --release --test-threads=1`: unnamed **0**, named **11**.
Без dest-follow lua/switch/traps давали unnamed 70. Recovered unflatten/vm
ломает полный GPR (rcx диспетчера / Stop = значение, не dest). 2′ на
Flattening/VmDispatcher recovered сравнивает High до unflatten/vm
(`build_high`+`simplify`); recovered EAX по-прежнему пин
`trap_flatten`/`trap_vm` eval_high. `getunopr` (lua-x86-Od) ложно
восстанавливался как VM `return a0` — interpret-identity не rewrite.

Ворота: `fmt --all`; `clippy --workspace --all-targets -D warnings`;
`cargo test -p vect-decomp` (в т.ч. leftover_sf); `cargo test -p vect-deobf`;
`high_gate --release --test-threads=1` unnamed 0 / named 11.

## Strengthening — structure Return follows CFG successor starts

Коммит `fix(structure): Return follows CFG successor starts like eval_high`.
Не merge. Не push. remu64 не правили. leftover High **11** не расширяли.
В `named_2pp` имена не добавляли.

`eval_structure` `Region::Return`: dest = `start` преемника блока с этим
Return (Leaf с терминатором Return, иначе уникальный Return-блок High) —
`Eval::continue_from` как `eval_high`; иначе `Left(dest)`. Голый Return
без Leaf (dummy arm таблицы) больше не смотрит `succs` диспетчера/latch.

Цикл, чей заголовок — Switch, но не BranchInd-`Return` (fptr `apply_all`):
`structure_loop`, не голый Switch. Break/Fall руки Switch внутри цикла при
единственном преемнике Leaf — тоже `continue_from` (latch).

TDD: два блока `Return { Const(succ.start) }` + дуга → Stop/EAX как High;
без Leaf в дереве — то же; без дуги — `Left`.

`structure_gate --release --test-threads=1`: unnamed **2**, named **3**,
lua Goto unnamed **0**. Switch-* 2″ зелёные. `runargs` больше не расходится
(был named). Остаток unnamed — `lua-x86-O2` `markmt` (rax) и
`traverseLclosure` (память): extra header leaf, как named leftover, не
BranchInd-Left. Имена в `named_2pp` не добавляли.

Ворота: `fmt --all`; `clippy --workspace --all-targets -D warnings`;
`cargo test -p vect-decomp` (leftover_sf); structure_gate unnamed 2.

## Strengthening — extra header leaf vs eval_high

Коммит `fix(structure): do not execute extra header leaf vs eval_high`.
Не merge. Не push. remu64 не правили. leftover High **11** не расширяли.
В `named_2pp` имена не добавляли.

`emit_switch`: default, который уже в `stop` и внутри цикла (latch /
join родителя, не header/after/выход), не инлайнится — `None`, fall в
Seq после Switch. Иначе Leaf защёлки в default **и** в finish_ctrl:
High на `ja`/`jmp` latch один раз, дерево — два (`markmt` rax,
`traverseLclosure` память). Header → Continue, after → Break, выход
из цикла → Goto; без `in_loop` `g_read`/`match` жгли топливо.

TDD: do-while + Switch default=latch, EAX как High на 8 состояниях.

`structure_gate --release --test-threads=1`: unnamed **0**, named **3**,
lua Goto unnamed **0**. Switch-* 2″ зелёные. `runargs` по-прежнему
зелёный (в списке). Именной остаток: `changedline` r8, `forstat` память,
`luaE_resetthread` память.

Ворота: `fmt --all --check`; `clippy --workspace --all-targets -D warnings`;
`leftover_sf`; structure_gold/eval/test; structure_gate unnamed 0.

## Strengthening — lua-x86-Od FrameUnbalanced 47 > 46

Коммит `fix(frame): lua-x86-Od FrameUnbalanced after jump-table CFG edges`.
Не merge. Не push. remu64 не правили. leftover High **11** / named 2″ **3**
не расширяли. `check_frame` не трогали.

Не слепой потолок. Сверка с CFG без рёбер таблицы: было 46, стало 47.
`luaV_execute` и `loadConstants` больше не «нет выхода» — руки таблицы
дают `Return`. Три новые `FrameUnbalanced` — та же причина 2 (вызываемый
не возвращается), впервые видимая, потому что `switch` теперь в CFG:
`read_string` (`lexerror`, две таблицы), `simpleexp` (`check_condition`
на `...`), `luaT_trybinTM` (`luaG_opinterror`). Выход у всех трёх
сбалансирован (`balanced == true`); Lost — φ по SP с путём ошибки.
`read_long_string` сменила «нет выхода» на Lost. Лишняя относительно
старого потолка — `read_string`. Потолок 46 → 47, 48-я краснеет.
Другие потолки не поднимали.

Ворота: `cargo test -p vect-db --release --test frame_gate -- --test-threads=1`;
`leftover_sf`.

## Strengthening — signature_gate lua floors after jump-table CFG edges

Коммит `fix(signature): lua floors after jump-table CFG edges`.
Не merge. Не push. remu64 не правили. leftover High **11** / named 2″ **3**
не расширяли. Вывод соглашения не меняли.

Не слепой потолок. Сверка с CFG без рёбер таблицы: false-fastcall на
x86-O2/Od **85 / 231** как без рёбер (не ecx-scratch → новый Fastcall).
Пять красных клеток — замер минус 0.01:

- x86-O2/Od: +10 отказов `FrameUnbalanced` на switch, чьи руки зовут
  noreturn (`read_string` / `simpleexp` / `luaT_trybinTM` / `luaV_equalobj`
  / `luaK_posfix` / … — та же причина, что потолок кадра). Отказ — промах
  во всех колонках, отсюда conv/count/noreturn.
- x64-Od strict: case-scratch `r8`/`r9` завышает confirmed
  (`luaV_execute` 4 vs 2, `statement` 4 vs 1). Игнор table-arm регистров
  ломает настоящие параметры, живые только в case (`intarith` v1/v2).

Остальные строки `FLOORS` не трогали.

Ворота: `cargo test -p vect-db --release --test signature_gate -- --test-threads=1`.

## Strengthening — patch_test jump-table page reads

Коммит `fix(db): patch invalidation includes jump-table page reads`.
Не merge. Не push. remu64 не правили. leftover High **11** / named 2″ **3**
не расширяли.

`patch_test` notepad: `cfg re-executed off the page: [140010108]`. Дамп:
патч `0x14000100a` в `0x140001008`, страница `0x140001000..0x140002000`.
Блоки `140010108` — `0x140010108..0x1400104a6`, не на странице. `recover_cfg`
читал `0x140001260+2` дважды: IndirectJump, `value_ref` на адрес в `.text`,
проба ImageBase (`MZ`). Не таблица переходов.

`is_image_base`: только неисполняемый адрес (заголовок PE). Проба `MZ` в
`.text` больше не создаёт зависимость `cfg` от чужой страницы. `affected`
в тесте — блоки на странице **или** `bytes_at` `recover_cfg` (таблица в
`.text`). Пин: не все функции, случайная вне страницы не пересчитывается.

Ворота: `cargo test -p vect-db --release --test patch_test -- --test-threads=1`
(5 ok; 525 функций, 50 на странице, cfg 50, vir_ssa 1). `queries_test`,
`snapshot_test` ok.

### Закрытие фазы G

HEAD `60ea71e` на `stage-g-deobf`. Задачи 1–6 Approved. Quality closeout,
SSA/High/structure BranchInd, header-leaf, frame ceiling, signature floors,
patch MZ-probe — Approved. Whole-branch Ready. Ворота фазы на `60ea71e`:
`fmt --all --check`, clippy `--workspace --all-targets -D warnings`,
`cargo test --workspace --exclude vect-db`, `cargo test -p vect-db --release`
— OK 2026-09-16T18:10:55.

MCP **31** (`deobf`). `high()` зовёт `vect_deobf`. trap_opaque / flatten / vm
oracle3 = 0. 2′ unnamed **0**, 2″ unnamed **0**. remu64 не правили. GUI (E)
не открывали.

| Метрика | Число |
|---|---|
| MCP | **31** |
| leftover High named | **11** |
| named 2″ | **3** (`runargs` сошёлся) |
| lua Goto unnamed | **0** |
| lua-x86-Od FrameUnbalanced ceiling | **47** (`read_string`) |

Долги (именованные, не потолок unnamed): unused High locals DCE landed;
MBA без egg; C `return dest` на неразвёрнутом BranchInd; switch-* oracle3
skip (тела case); Win64 `r8`/`r9` scratch в case как args; overlay всё ещё
addr-only (D); Fastcall/.pdata; comments/redo; коммерческий VMP / H.

## Merge

`stage-g-deobf` → `master`. Дальше: E (UI по макету) или H — по решению
владельца. Overlay `(image_id, rva)` — до мульти-вкладок.

