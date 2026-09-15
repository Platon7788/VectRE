# Журнал стадии B3 — структурирование: регионы, оракул 2″

Спек: `docs/superpowers/specs/2026-09-14-stage-b3-structure-design.md`.
План: `docs/superpowers/plans/2026-09-14-stage-b3-structure.md`.
Ветка: `stage-b3`, в основном чекауте. База: 1093934.

Цель B3: запрос `structure(f)` — исполняемое дерево регионов из VIR-High
(`If`/`While`/`DoWhile`/`For`/`Switch`/`Goto`/`Opaque`) и оракул 2″: дерево
на той же `Machine` совпадает с High по `live_out`; на `cond`/`loops`/`switch`
нет `Goto` и вид региона золотой; lua — именной остаток, не фальшивый ноль.

Метрики, которые задачи B3 кладут сюда по мере измерения:

1. Оракул 2″ — 0 безымянных на Compared/Same.
2. 0 `Goto` на конструкторах + золотой вид.
3. `goto`/1000 на lua по формуле спека и именной список с классом.
4. Время `structure` lua-x64-O2 и kernel32 Default — число, не ворота скорости.

## Задачи

### Задача 1 — типы `Region` / `Structured` и пустое дерево

Завёл `crates/vect-decomp/src/structure.rs` — типы дерева регионов без
построения и без интерпретатора. Арена регионов (`Region` по `RegionId`),
метки `Goto` (`Label` → `RegionId` в `FxHashMap`), руки `switch`
(`Dense` / `Range` / `Cluster`). Листья — `BlockId` блоков High, не копия
`HighFunc`. `If`/`While`/`DoWhile`/`For`/`Switch` несут `ExprId` High;
`Opaque` несёт причину `DiagnosticKind`. `RegionId` — `pub(crate) u32` с
`index()`, как `ExprId`; `Label` — `pub u32`.

`Structured::empty` — регионы пусты, `root: None`, меток нет: ответ при
отказе High (спек §5.1, тотальность). `intern` кладёт регион в арену, как
`HighFunc::intern`. `region` читает арену по `RegionId` и паникует на чужом
идентификаторе — как `HighFunc::expr`. Крейт базу по-прежнему не видит:
`pub mod structure` в `lib.rs`, типы реэкспортированы рядом с High.
`eval_structure`, `build_structure` и CLI — не эта задача.

Тест написан первым (`tests/structure_test.rs`): без `structure.rs` не
компилируется (`unresolved import vect_decomp::Structured`); после типов
`an_empty_structured_has_no_regions_and_equals_another_empty` зелёный —
два пустых `Structured` равны, регионов, корня и меток нет.

Ворота: `cargo fmt --all --check`, `cargo clippy --workspace --all-targets
-- -D warnings`, `cargo test -p vect-decomp --test structure_test`,
`cargo test -p vect-decomp`, `cargo test --workspace --exclude vect-db`,
`cargo test -p vect-db --release`. Метрик по разделу «Порядок и измерение»
эта задача не даёт — она кладёт только типы, которыми будут пользоваться
интерпретатор (задача 2) и построитель (задачи 3–7).

### Задача 2 — `eval_structure` и синтетический оракул 2″

Завёл `crates/vect-decomp/src/structure_eval.rs` — исполнение дерева регионов
на той же `Machine`, что `eval_high`. Лист: операторы блока High кроме
терминатора `Branch`/`Return` (они уже в дереве). `If`/`While`/`DoWhile`/
`For`/`Switch`/`Break`/`Continue`/`Goto`/`Return`/`Opaque` — семантика
спека §5. Арифметика не копируется: `Eval` в `high_eval.rs` стал `pub(crate)`
(`eval_expr`, `exec_leaf`, `seed_slots`, `burn`, `run_opaque`) и зовёт тот
же `Machine::step_op`. Топливо 5000 передач. φ не пишется на невзятом
преемнике: исполняется выбранная ветка, write-through как High. `leave` →
`Stop::Left` (как High: `Exit`, если адрес совпал с `exit`). `Goto` внутрь
исполняемого `Seq` продолжает с этого элемента; синтетические тесты меток
не содержат.

Тест написан первым (`tests/structure_eval_test.rs`): без `eval_structure`
не компилируется (`unresolved import vect_decomp::eval_structure`). Ручной
High+дерево `if (eax==0) eax=1 else eax=2; ret`: два блока (`then`/`els`)
плюс `Stmt::Branch { cond, taken, fall, leave: None }`; дерево
`Seq([If { then: Leaf(t), els: Some(Leaf(e)) }, Return])`; cond — тот же
узел `ExprKind::Op` `IntEqual` с нулём, что в High.

8 состояний `states()`: EAX совпал с `eval_high`, Stop каждой — `Left(0)`.
Саботаж: `then`/`els` переставлены — состояние #0, EAX High `0x2` vs
дерево `0x1`.

Ворота: `cargo fmt --all --check`, `cargo clippy --workspace --all-targets
-- -D warnings`, `cargo test -p vect-decomp`, `cargo test --workspace
--exclude vect-db`, `cargo test -p vect-db --release`. Метрика оракула 2″
на корпусе — не эта задача: здесь синтетика, 8 состояний, саботаж пойман.

### Задача 3 — `build_structure`: покрытие Stmt и наивные If/Goto

Завёл `crates/vect-decomp/src/structure_build.rs` — наивный построитель
дерева регионов из High, без Havlak, без таблиц `switch`, без `petgraph`.
Пустой High (`blocks.is_empty()`) — `Partial::complete(Structured::empty())`.
`Meter::tick` и `spend_ops(1)` на блок; исчерпание — `Opaque` +
`BudgetExhausted`, не паника. Сигнатура как в плане: `ssa: Option<&SsaFunc>`,
`code: Option<&dyn vect_analysis::CodeSource>` (в этой задаче оба `None`;
`vect-analysis` — обычная зависимость `vect-decomp`, цикла нет).

Схема: блок без `Branch` — `Leaf` + `Return`, если возврат есть; условный
`Branch { cond: Some, taken, fall: Some, leave: None }` — `Leaf` тела +
`If { then: taken, els: fall }`; безусловный без `leave` — схлоп в `Seq`
по единственному преемнику (общий join разделяет `RegionId`); обратное
ребро — `Goto` на метку блока. `stmt_coverage`: каждый не-терминальный
`Stmt` High ровно один раз в арене (в `Leaf`, либо в `cond`/`val`/`init`/`step`,
если листа нет).

Тесты написаны первыми (`tests/structure_test.rs`): без модуля не
компилируется (`unresolved import vect_decomp::build_structure`).
`add eax,1; ret` — 0 `Goto`, покрытие полное. `cmp eax,0; jz t; mov eax,2;
jmp e; t: mov eax,1; e: ret` — в дереве есть `If`, не два `Goto`.

Оракул 2″, 8 состояний `states()`, EAX совпал с `eval_high` на обоих
сниппетах. Stop: `Left(0)` на нулевой странице (состояния 0,1,3–7);
`Left(u64::MAX)` на состоянии 2 (страница 0xFF) — как у High. Саботаж
покрытия: `Leaf` с `Assign` заменён на пустой `Seq` —
`stmt_coverage` вернул Err.

Ворота: `cargo fmt --all --check`, `cargo clippy --workspace --all-targets
-- -D warnings`, `cargo test -p vect-decomp` (98), `cargo test --workspace
--exclude vect-db`, `cargo test -p vect-db --release` (`high_agrees` 324.80s;
два time-теста ignored). Havlak / switch / золото конструкторов — не эта задача.

### Задача 4 — конструкторы cond/loops: 0 Goto и золотой вид

Deopt jump-thread (пустой блок / константный `cbranch`) и отказ схлопывать
два одинаковых `Return` в общий хвост. Доминаторы — `petgraph 0.8.3`
`simple_fast` (+ `Reversed` для постдоминаторов). Циклы — свой Havlak
(в petgraph нет API). Неприводимый цикл (несколько входов) — `Goto`/`Opaque`,
не `While`. Схемы: `While` / `DoWhile` / `Break` / `Continue`. `For` не
эмитим: `eval_for` считает `init`/`step` как `ExprId` без записи; золото
`product` допускает `For`|`While`. `&&`/`||` — вложенные `If` (High занят,
новые `BoolAnd`/`BoolOr` не интернируем).

Золото asm (`structure_gold_test`): `sign`-цепочка → `If`; counted loop →
`While`; тело+`jg` назад → `DoWhile`; `for` с защёлкой `inc` → `While`;
`jmp` на `inc` → `Continue`, 0 `Goto`. Каждый deopt — 2′ на 8 состояниях,
EAX совпал. Неприводимый двухвходовый цикл — `Goto`, не `While`.

Корпус (`structure_ctor_test`), PDB без `_`:

- `cond-x64-Od`: `sign`, `classify`, `nested`, `in_range`, `either`,
  `both_or_neither` — `If`, 0 `Goto`.
- `loops-x64-Od`: `sum_to` — `While`; `count_down` — `DoWhile`; `product` —
  `While`; `first_over`, `sum_odd`, `grid`, `collatz` — цикл, 0 `Goto`.
- дым: `cond-x64-O2` / `sign` — `If`; `loops-x86-Od` / `sum_to` — `While`,
  `count_down` — `DoWhile`, `product` — `While`.

Ворота: `cargo fmt --all --check`, `cargo clippy --workspace --all-targets
-- -D warnings`, `cargo test -p vect-decomp`, `cargo test --workspace
--exclude vect-db`, `cargo test -p vect-db --release --test structure_ctor_test`.
Полный `vect-db --release` не гоняли (время). Switch / salsa `structure` —
не эта задача.

### Задача 5 — Switch из таблицы и дерева cmp

`build_structure` читает `ssa` и `code`: `Region::Switch` собирается **до**
каскада `If`. Три входа: (1) дерево `cmp`/`je` с общим значением (≥2
равенства); (2) цепочка `sub`/`je` MSVC /O2 — смещения копятся в env по
`Assign`; (3) таблица x64 `lea ImageBase; movsxd; load RVA; add; jmp` и
двухуровневая (байт-индекс + RVA), слоты по 4 байта через `bytes_at`
(у `PageSource` потолок 16 байт). `default` нет — fall в следующий `Seq`.
Соседние `case` без `Break` — последовательные руки; 2″ уже исполняет fall.
`deopt_cmp_tree` — тождество High (ветвление High двоичное); 2′ на 8
состояниях, EAX совпал. `val` — сырой операнд сравнения (4-байтовый
`SubPiece`), не полный `rax`.

Золото asm: плотный 0..3+default → `Switch`, EAX 10/21/32/43/−1; fall 0→1→2
(0→7, 1→6, 2→4); sparse 1/100/1000 → `Switch`, не лестница `If`. 0 `Goto`,
2″ vs High на 8 состояниях.

Корпус, PDB без `_`:

- `switch-x64-Od`: `dense`/`ranges` — таблица RVA от ImageBase
  (`lea rcx,[rip+__ImageBase]; mov eax,[rcx+rax*4+disp]; add rax,rcx; jmp rax`).
  CFG `recover_cfg` за `BranchInd` не идёт: у `dense` в High 3 блока
  (bounds, таблица как `Return`, default); тела `case` в дереве — пустые
  `Break`. `sparse`/`fall`/`chained` — каскад `cmp`/`je`, тела в High.
  Все пять — `Switch`, 0 `Goto`.
- `switch-x64-O2`: `dense`/`ranges` — та же таблица (`ranges` — байтовая
  таблица индексов + RVA). `sparse`/`fall` — дерево `sub`/`je` (1, 100=1+99,
  1000=100+900, …; fall — `test`/`je` затем `sub $1`). `chained` — короткий
  каскад. Все пять — `Switch`, 0 `Goto`.

Ворота: `cargo fmt --all --check`, `cargo clippy --workspace --all-targets
-- -D warnings`, `cargo test -p vect-decomp`, `cargo test --workspace
--exclude vect-db`, `cargo test -p vect-db --release --test structure_ctor_test`.
Полный `vect-db --release` не гоняли. salsa `structure` — задача 8.

### Задача 6 — оракул 2″ на корпусе, золото конструкторов, lua leftover

Ворота `structure_gate.rs` через `high` + `build_structure` (`Some(ssa)` +
`PageSource`). Запроса `structure` нет (задача 8). 23 leftover B2 скопированы
байт в байт из `high_gate`; в счётчик 2″ не входят. 32 состояния, live_out как
у 2′ (GPR, xmm, страница, оверлей; не флаги/MXCSR). Сравнение —
`eval_structure` vs `eval_high`.

Ядро: `expr_offset` снимает `Piece` до младшей половины — x86 `sub`/`je` через
`Piece`/`SubPiece` слота EAX собирается в `Switch`. Выход из вложенного цикла
на внешний `after` (`goto done`) — `Goto` на метку, тело `found=…` строится
(блок снимается из `stop`). Глубина `structure_from` > 512 — `Opaque`, не
переполнение стека на lua-x86. Тест 2″ гоняет корпус в потоке с 64 МиБ стека.

Конструкторы, все 18 бинарей `cond`/`loops`/`switch` × arch × Od/O1/O2: 0
`Goto` + золотой вид. `count_down` на O1/O2 — замкнутая форма MSVC (1 блок
High, нет цикла); вид `DoWhile` только если High имеет обратное ребро.
`sum_to`/`collatz` допускают `While|DoWhile` (O1/O2 повёрнутый while).
`product`/`first_over`/`sum_odd`/`grid` — `For|While|DoWhile`.

`goto.c` все 6: 2″ = 0 на Compared/Same. `with_cleanup` ≤ 2 Goto и есть `If`;
`find_pair` ≤ 1; `retry` ≤ 1. `find_pair` Od/O1 не Compared/Same — 2″ не
считает (как 2′).

Lua `goto`/1000: **10.06** (321 `Goto` / 31924 denom). Именной leftover —
**134** пары `(bin, func)` с классом `SourceGoto` (исходный `goto` в lua 5.4.7:
`luaD_pretailcall`, `str_format`, `match`, `lua_resume`) или `Irreducible`.
Безымянный — fail. Числового потолка нет. `HighIncomplete` = 23 B2, в 2″ и
в leftover не входят.

| | |
|---|---|
| Функций PDB корпуса | **4339** |
| Compared/Same минус 23 | **3192** |
| leftover B2 (пропуск) | **23** |
| Состояний | **32** |
| 2″ unnamed | **163** (ещё не ноль) |
| lua leftover | **134** |
| lua goto/1000 | **10.06** |

2″ unnamed 163: `collatz`/`first_over` — дерево `OutOfFuel`, High `Left`
(While(true) жжёт топливо иначе); `switch` table — rcx не тот (тела case нет
в High, `Return dest` пишет не тот слот); lua — `Left(0)` vs `Exit`, регистры
и память. Это долг ядра, не потолок leftover.

Время `structure` lua-x64-O2 / kernel32 — не замерили (2″ unnamed ещё красный).

Ворота: `cargo fmt --all --check`, `clippy --workspace --all-targets -- -D warnings`,
`cargo test -p vect-decomp`, `cargo test -p vect-db --release --test structure_gate`
(конструкторы и `goto.c` зелёные; оракул 2″ — 163 unnamed). salsa `structure` —
задача 8. `cargo build -p vect-mcp --release` не гоняли.

### Задача 6 fix — unnamed 2″ 163 → 78

Ядро:

- `eval_structure`: `While(true)` / `DoWhile(true)` не жжёт топливо (обёртка
  вокруг настоящего `If`); `Continue` не жжёт (защёлка уже в цикле). `collatz`
  / `first_over` все arch/opt: дерево доигрывает, когда High даёт `Left`.
- Таблица `switch`: лист блока `jmp [table]` не перед `Switch` (иначе default
  пишет rcx). Руки — `Leaf` таблицы + `Return` dest/выражение High, не тела
  case (CFG не следует за `BranchInd`). Default `ja` не разделяет руку таблицы.
- Cmp-дерево: префиксы chain-блоков в руках (High исполняет `sub`/`cmp` только
  по взятому пути). Default cmp-дерева оставляем, даже если это уже case.
- `arm`: reuse терминального уже построенного региона; на `stop` с `Return` /
  `leave` — тот же `Return`/`leave_region`, не пустой `Seq` (иначе `Exit`).
- Не добавлять немой `Return { None }` на голый `Leaf`: High без `Stmt::Return`
  даёт `Exit` (fall-off), не `Left(0)`.

| | |
|---|---|
| 2″ unnamed | **78** (было 163) |
| lua leftover | **134** (без изменений списка) |
| lua goto/1000 | **8.98** (317 / 35320) |
| lua unnamed Goto | **0** |
| loops collatz/first_over | **0** |
| switch-*-Od | **0** |
| switch-x86-O1/O2 | **0** |

Остаток 78: lua `Left` vs `Exit` и live_out (`luaB_setmetatable`, `freeregs`,
`changedline`, …); `parse_int` x86 O1/O2 rax; `switch-x64-O1` fall/ranges rcx;
`switch-x64-O2` fall rcx. Конструкторы kind + 0 Goto и `goto.c` зелёные.

### Задача 6 fix2 — unnamed 2″ 78 → 56 (switch rcx, parse_int, lua Stop)

Ядро:

- Cmp-`switch` `sub`/`je`: eval исполняет одну руку; fall-through тел
  запекается в matched arm, иначе последующие префиксы `sub` портят rcx
  (`fall` O1/O2). Не сливать в `Range` значения с разным idx префикса
  (`ranges` O1: `Range{0,3}` гонял все `sub` на x=0).
- Default, который падает в тело case (lua type-switch: typeerror → общая
  продолжение), запекает ту руку — иначе `stop` даёт пустой `Seq` / `Exit`.
- Cond-only блок (`cbranch` без Assign) всё равно `Leaf`: eval снимает φ
  на входе, как High. `parse_int` x86: `*s s< '0'` видит ecx после загрузки.

| | |
|---|---|
| 2″ unnamed | **56** (было 78) |
| lua leftover | **134** |
| lua goto/1000 | **9.20** (345 / 37507) |
| lua unnamed Goto | **0** |
| конструкторы cond/loops/switch | **0** |
| parse_int x86 O1/O2 | **0** |
| switch-x64-O1 fall/ranges rcx | **0** |
| switch-x64-O2 fall rcx | **0** |

Остаток 56 — lua: `Left` vs `Exit` (`markmt`, `codepoint`, `l_str2int`, …),
live_out (`changedline` r8, `luaB_collectgarbage` rax, `match_class`), x86
`Left(addr)` vs `Left(other)` (`funcnamefromcall`, `luaH_get`, …). Не skip-list.
Конструкторы kind + 0 Goto и `goto.c` зелёные.

### Задача 6 fix3 — lua Left vs Exit / table dest (unnamed 56 → 0)

Ядро:

- `Return`/`leave` до enclosing `Goto`: рука на stop больше не отдаёт
  голый `Goto` на Leaf (eval `Exit`, High `Left`). `structure_from` на stop
  тоже эмитит терминатор, не пустой `Seq`.
- Таблица: dest вне `[entry,end)` не обрывает чтение слотов — missing arm
  (`funcnamefromcall` 14→61 рук). Нечитаемый слот — `break`, не `None`.
- Join цикла = заголовок → `Continue`, не рекурсивный `Goto`.
- `eval_structure`: Leaf с `Return` / безусловным `leave` даёт тот же Stop,
  что High (`leave` addr==exit → `Exit`, иначе `Left`).

| | |
|---|---|
| 2″ unnamed | **0** (было 56) |
| 2″ named | **14** (live_out: wrong arm / extra header leaf / store) |
| lua leftover Goto | **104** named, unnamed **0** |
| lua goto/1000 | **4.30** (164 / 38119) |
| конструкторы | **0** |
| goto.c | **0** extra Goto |

Именной 2″: `changedline`, `forstat`, `luaB_collectgarbage`, `pushmode`,
`match_class`, `singlevaraux`, `utf8_decode`, `findsetreg`, `llex`,
`luaE_resetthread`, `runargs`. Не потолок — безымянный красный.

### Задача 6 fix4 — why, gold kinds, leaf terminators, lua class

- Именной 2″: 14 пар, у каждой свой dump-backed why и игла `what`
  (`changedline` r8, `forstat` память, `luaB_collectgarbage` rax,
  `pushmode` rcx, `match_class` rax, `singlevaraux` rax, `utf8_decode` rcx,
  `findsetreg` xmm0, `llex` rax, `luaE_resetthread` память, `runargs` rax).
  Смена регистра/поля — безымянный fail. До нуля не довели.
- Золото конструкторов: спек §2.2 (`While` / `For|While`). Вид — skip-seq
  корень, не любой `While` в дереве. Повёрнутый latch-cond + skip
  preheader — `While`, не `DoWhile`. Kind пропускается только без цикла
  High (`count_down` O1/O2).
- Лист не исполняет `Return`/`leave`: Stop из `Region::Return` /
  `leave_region`. Рука таблицы — High `Return` val, не const слота
  (`markbeingfnz` Left(addr) vs Left(0)).
- Lua leftover: 104 пары, класс на каждой. Список сужен до факта прогона.

| | |
|---|---|
| 2″ unnamed | **0** |
| 2″ named | **14** (dump-backed why) |
| lua leftover Goto | **104** named, unnamed **0** |
| lua goto/1000 | **4.26** (164 / 38471) |
| конструкторы | **0** Goto, spec kinds |
| leftover B2 | **23** |
| states | **32** |

### Задача 7 — ловушки: Flattening / VmDispatcher, тотальность

Диагностики `build_structure` (не G: дерево остаётся цикл+`Switch`, не
линейный `x*3+1` / `(x+2)*3`). Конкретное исполнение косвенных на Default
нет. salsa `structure` — задача 8.

Распознавание диспетчера: `switch` **в цикле** (Havlak) или таблица, все
руки которой выходят из функции (`Return`/`Goto`/`Opaque` — CFG без
обратного ребра, `recover_cfg` не идёт за `BranchInd`). Тогда: селектор,
в который пишут константы — `Flattening`; байткод `code[pc]` (байт из
статического массива, база — адрес образа) — `VmDispatcher`. Не каждый
MSVC jump table: `luaB_collectgarbage` / `runargs` (`argv[i][1]`) больше
не `VmDispatcher`. `While(true)` только при `arms_stop`, иначе `Break`
жжёт топливо (lua `subexpr`).

`CallInd` без табличных целей — `Opaque` + `IndirectUnresolved` (не hang).
Запись по адресу 0 — `Opaque` + `ExceptionFlow`. Покрытие: `Opaque` считает
stmt, если блока нет в `Leaf`.

Диагностики на `trap_*` (оба `traps-*-Od.exe`):

| функция | x64 | x86 |
|---|---|---|
| `trap_flatten` | `Flattening`, While+Switch | `Flattening`, While+Switch |
| `trap_vm` | `VmDispatcher`, While+Switch | `VmDispatcher`, While+Switch |
| `trap_indirect` | `Opaque`+`IndirectUnresolved` | то же |
| `trap_seh` | `Opaque`+`ExceptionFlow` | то же |
| `trap_opaque` | If, без диагностики | то же |
| `trap_overlap` / `junk` / `pushret` / `callpop` / `trap_seh$filt$0` | без ловушечной диагностики | то же |

Тотальность: 10/10 x64 и 9/9 x86 `trap_*` — `Partial<Structured>` без паники,
в бюджет. 2″ на Compared/Same: traps-x64 15 и traps-x86 14, diverged 0.

2″ корпус: unnamed **0**, named **14** (тот же список), leftover B2 **23**,
lua leftover **104** named / unnamed 0. lua goto/1000 **3.81** (165 / 43307).

Fix review: x86 `trap_flatten` — `Piece(high, low)` вёл на старшую половину
регистра (другой слот); low half доходит до `state = 0`. Тест на обоих
`traps-*-Od.exe`. `structure_of` конструкторов снова только
`IndirectUnresolved`.

Ворота: `cargo fmt --all --check`, `clippy -p vect-decomp --all-targets --
-D warnings`, `cargo test -p vect-decomp --test structure_gold_test`,
`cargo test -p vect-db --release --test structure_gate trap_`,
`structure_ctor_test`, 2″ corpus. salsa `structure` нет.
`cargo build -p vect-mcp --release` не гоняли.

### Задача 8 — запрос, печать, CLI, MCP 25→26

`pub fn structure(db, img, f) -> Partial<Structured>` в `vect-db`: не цикличный,
читает `high`. Отказ Low/SSA — `Structured::empty()` + `Refusal`. Иначе
`build_structure(&h.value, Some(ssa), Some(&PageSource), Budget::deterministic(Default))`.
Диагностики High и дерева сливаются; `done` ложен, если любой из двух partial.

Печать `vect_print::structure(path, bits, addr, &Partial<Structured>, &HighFunc)`:
золото спека (`if v0` / `then: return v1` / `else: return v2`), слова дерева,
не C (`{` / `}` / `int ` нет). Пятый аргумент — High: `ExprId` живёт в его арене.

CLI `vectre structure <path> <addr>` — копия `high`: пустой CFG →
`bail!("{addr:#x} is not executable code in {path}")`; иначе печать при
`done == false`, код 0. MCP инструмент `structure`,
`StructureOut { addr, regions, done, diagnostics }`, `both`. Отказ / неполнота
не `is_error`; адрес не код — `is_error`. Инструментов **26**.

`structure_gate` зовёт `structure(db, img, f)` вместо прямого `build_structure`.
CLI smoke: `cond-x64-Od` / `sign` из PDB — текст содержит `if`, без `{`/`}`/`int `.
`mirror_test` точки входа пяти образов зеркалит CLI.

Ворота: `cargo fmt --all --check`, `clippy --workspace --all-targets -- -D warnings`,
`cargo test --workspace --exclude vect-db`, `cargo test -p vect-db --release --test structure_gate`
(9 passed, 2 ignored). Полный `vect-db --release` не гоняли (время).
`cargo build -p vect-mcp --release` не гоняли.

### Закрытие фазы B3

HEAD `6c1f30d` на `stage-b3`, база `master` `d5bbc87`. Задачи 1–8 закрыты
с task-ревью. Whole-branch review: Ready, Critical 0, Important 0.

Ворота фазы на `6c1f30d` (контроллер, `phase-gates.log`): `fmt`,
`clippy --workspace --all-targets -- -D warnings`,
`cargo test --workspace --exclude vect-db`, `cargo test -p vect-db --release`
— все exit 0.

| Метрика | Число |
|---|---|
| 2″ unnamed | **0** |
| 2″ named lua live_out | **14** (why + иголка поля) |
| leftover High B2 | **23** (не в 2″) |
| lua Goto leftover | **104** named, unnamed **0** |
| lua goto/1000 | **3.81** (165 / 43307) |
| конструкторы Goto | **0** + золотой вид §2.2 |
| MCP инструментов | **26** |
| trap_flatten / trap_vm | Flattening / VmDispatcher, оба бита |

### Что фаза честно оставляет

| Что | Почему не «0» / не B4 |
|---|---|
| 14 lua 2″ live_out | именной список с иголкой; безымянный промах красный |
| 104 lua Goto | SourceGoto / Irreducible; спек не требует 0 goto на lua |
| 23 leftover High | долг B2 |
| `Region::For` не строится | золото допускает `While`; eval For не пишет init/step |
| нет тел кейсов BranchInd в CFG | arm = High Return dest; 2″ согласен |
| печать C / оракул 3 | B4 |
| типы сверх TypeHint | C |
| разворот trap_vm в `(x+2)*3` | G |

Merge не делался в этом абзаце — решение владельца ветки после Ready.
