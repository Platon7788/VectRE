# Стадия B3 — структурирование: от VIR-High к исполняемому дереву регионов

Дата: 2026-09-14. Предшественники: [зонтик B](2026-09-13-stage-b-decompiler-design.md) §3.4, §5.2–5.3, §6.2, §9; [план B2](../plans/2026-09-14-stage-b2-high.md) (VIR-High, оракул 2′, 23 именных leftover lua). Архитектурный спек: [§12](2026-09-10-vectre-architecture-design.md) (структурирование — самая тяжёлая часть).

Это **спек подстадии**, не план. План пишется после утверждения этого документа (`writing-plans`). Код ядра до утверждения не пишется.

## 1. Что стадия решает

B2 даёт линейные блоки деревьев (`cbranch` / `goto` / `leave`). Человек видит CFG, не `if`/`while`/`switch`. B3 строит **исполняемое** дерево регионов `Structured` из `HighFunc` и доказывает, что оно не врёт: оракул 2″ на той же `Machine`, что High.

Печать C, спаны, оракул 3 — **B4**. Типы сверх `TypeHint` — **C**. `devirtualize` — **G**. Долги B1 (Fastcall / `.pdata` / `noreturn` в CFG) и 23 именных leftover High — **не чинить здесь**.

Чем это отличается от Ghidra/DREAM: красивый `if`, который меняет `live_out`, — красный тест. DREAM гарантирует 0 `goto` ценой искажения графа (SAILR, USENIX 2024: средний GED 45.99 при 0 goto). Цель B3 — **тот же смысл**, и `goto` только там, где он законен или CFG неприводим после бюджета.

## 2. Замороженные ворота

Судья — тесты и оракул, не «похоже на исходник».

### 2.1 Оракул 2″ = 0 (семантика, без дыр)

На каждой функции, где High **полный** (`Partial.done` и SSA-вердикт `Compared { Same }`, **кроме** 23 именных leftover B2), `eval_structure` и `eval_high` совпадают по `live_out` оракула 2 (GPR + xmm + страница/оверлеи; не флаги; MXCSR нет в High — не сравнивать) на 32 состояниях `states()`.

В том числе lua, recursion, strings, `fptr`/`apply_all`. 23 leftover B2 в счётчик 2″ **не входят** (это дырки High, не структуры); безымянный промах 2″ — красный тест.

### 2.2 `goto`/1000 = 0 на конструкторах

Бинарные `cond-*` и `loops-*` и `switch-*` × `{x64,x86}` × `{/Od,/O1,/O2}`: в дереве **нет** `Region::Goto`. Появился `goto` вместо `if`/`while`/`switch` — дыра функционала, красный тест.

`goto.c` — **не** в этом нуле: исходник сам содержит `goto` (очистка, выход из двух циклов, retry). Ворота: 2″ = 0; `Region::Goto` только на рёбрах, соответствующих этим переходам (или их MSVC-эквиваленту). `if (a < 0) goto fail` не должен стать лишним `goto` вокруг уже выделенного `If`.

### 2.3 lua — покрытие, не фантазия «0 goto»

Считаем `goto`/1000 на `lua-{x64,x86}-{Od,O2}` (в корпусе нет `/O1` для lua). Число — в журнал, рядом с Ghidra (B0: lua-x64-O2 у Ghidra **9,22** / 183 goto в первых 500). Остаток — **поимённо** `(bin, func, class)`:

| class | Когда законно |
|---|---|
| `SourceGoto` | в исходнике lua был `goto` (`lgc.c`, `ldo.c`, `llex.c`, …) |
| `Irreducible` | неприводимый CFG после исчерпания бюджета структурирования |
| `VmDispatcher` | диспетчер VM (`luaV_execute`: на MSVC это `switch`, `LUA_USE_JUMPTABLE==0`) |
| `HighIncomplete` | функция из списка leftover B2 |

Безымянный новый `goto` — красный тест. Числового потолка, который прячет подмену имени, нет.

На MSVC lua — не computed-goto. `luaV_execute` — гигантский `switch`: это нагрузка восстановления `switch`, не повод выкинуть lua из покрытия.

Версия корпуса — **Lua 5.4.7** (снимок B0). 5.5.1 — другой язык; отдельная строка корпуса, не этот спек.

### 2.4 Ловушки

100 % функций `traps-*` завершают `structure` в бюджет (тотальность). 2″ — там, где High полный. `trap_flatten` / `trap_vm` — дерево «цикл + `switch`» плюс диагностика `Flattening` / `VmDispatcher`, **не** разворот в линейный `x*3+1` / `(x+2)*3` (это G). Неразрешённый косвенный переход — `Region::Opaque` + `IndirectUnresolved`, не паника.

### 2.5 Что воротами не является

- Сходство с исходником по GED / «как Ghidra».
- 0 `goto` на lua и на `goto.c`.
- Печать C и `cl /c` (B4).
- Починка 23 leftover High.

## 3. Типы

Ядро в `vect-decomp` (salsa не видит). Запрос — одна строка в `vect-db`.

```text
Structured {
    root: Region,
    labels: Map<Label, RegionId>,  // цели Goto
    high: /* не копия HighFunc: листья ссылаются BlockId */
}

Region ∈ {
    Seq(Vec<RegionId>),
    If     { cond: ExprId, then: RegionId, els: Option<RegionId> },
    While  { cond: ExprId, body: RegionId },      // проверка в начале
    DoWhile{ cond: ExprId, body: RegionId },      // проверка в конце
    For    { init: Option<ExprId>, cond: ExprId, step: Option<ExprId>, body: RegionId },
    Switch { val: ExprId, cases: Vec<(SwitchArm, RegionId)>, default: Option<RegionId> },
    Break, Continue,
    Return { val: Option<ExprId> },
    Goto(Label),
    Leaf(BlockId),                                 // операторы High блока без терминатора CFG
    Opaque { blocks: Vec<BlockId>, reason: DiagnosticKind },
}

SwitchArm = Dense(i64) | Range { lo, hi } | Cluster(Vec<i64>)
```

- `If` без `els` — только `then`; fall-through — следующий элемент `Seq`.
- `Break`/`Continue` относятся к ближайшему объемлющему циклу/`switch`; иначе это ошибка построения (не `goto` молча).
- `Opaque` — честный остаток: блоки исполняются как High (`eval_high` на этом подграфе), с диагностикой.
- Пустой `HighFunc` (отказ SSA/High) → `Structured` с пустым `root: Seq([])` и той же `Refusal`.

`petgraph` — только доминаторы / постдоминаторы / циклы над CFG блоков High (архитектурный §4.5). Дерево регионов — плоская арена индексов `u32`, как High.

## 4. Алгоритм (обязательства, не код)

Порядок жёсткий. Каждое правило **уменьшает меру** (число рёбер CFG после deopt **или** число неструктурированных блоков). `Meter::tick` на итерацию; исчерпание — `Partial` с `BudgetExhausted` и `Goto`/`Opaque` на остатке, не паника.

### 4.1 Deopt (SAILR-идея, MSVC-факт)

Сначала сделать граф структурируемым, потом нарезать регионы. Не копировать GCC-проходы angr слепо: `LoweredSwitchSimplifier` в angr помечен «не для MSVC».

Обязательные deopt на `/O1`/`/O2` MSVC:

1. **Jump threading.** Пустой блок / безусловный `Branch` без `leave` схлопывается; `cbranch` с константным условием (после High/`egg`) становится ребром. Мера: −рёбра.
2. **Хвостовое слияние.** Дубликаты одинакового `Return`/`leave` не обязаны схлопываться, если схлопывание вводит неприводимость. Предпочесть два `Return` одному `goto` в общий хвост (обратное cross-jump). Мера: −`Goto`, не ценой 2″.
3. **Короткие `&&`/`||`.** Цепочка `cbranch` с одним живым эффектом в середине — `If` с составным `cond` (`IntAnd`/`IntOr` / короткое не-исполнение правой части). Семантика короткого замыкания обязана совпасть с High: правая часть не исполняется, если левая решила. Тесты: `cond.c` `in_range` / `either` / `both_or_neither`.
4. **Развёрнутый `switch`.** Дерево `cmp`/`jcc` MSVC и таблицы `jmp [table+idx]` / `lea r,[rip]; movsxd; add; jmp` собираются в один `Switch` **до** нарезки if-каскада, иначе получим лестницу `If` и нулевой `goto` ценой потери `switch`. Тесты: `switch.c` dense/sparse/fall/ranges; нагрузка: `luaV_execute`.

Каждый deopt — с исполняемым тестом: High до/после deopt даёт тот же 2′ на 8 состояниях (deopt не меняет смысл, только рёбра/группировку). Правило без такого теста не принимается (как egg в B2).

### 4.2 Регионы

После deopt:

1. Доминаторы и постдоминаторы (`petgraph`).
2. Циклы Havlak (включая неприводимые — они не паника).
3. SESE / Program Tree Structure (как Ouroboros `program_tree_structure.rs` / rev.ng combing) — нарезка вложенных регионов.
4. Схема: `Seq`, `If`/`IfElse`, `While`/`DoWhile`/`For`, `Switch`, `Break`/`Continue`.
5. Остаток после бюджета: `Goto(label)` или `Opaque`.

Ouroboros — чертёж PTS, не код: cdecl-only, `todo!` на неприводимых, нет `switch`/`for`, нет оракула. Не копировать.

`For` распознаётся, если заголовок цикла — `Assign` + условие + шаг на той же LiveOut-переменной. Иначе оставить `While`. 2″ исполняет `For` как `init; While`.

### 4.3 `switch`

Три формы MSVC, все обязательны:

| Форма | Как выглядит | Тест |
|---|---|---|
| Таблица | `jmp [table + idx*scale]`, x64 RVA + `lea`/`movsxd`/`add`/`jmp rax` | `switch.c` `dense`; `trap_vm` /Od |
| Дерево сравнений | каскад `cmp`/`jcc` с общим значением | `switch.c` `sparse` /O2 |
| Диапазон | `sub`/`cmp` на `[lo, hi]` + таблица или дерево | `switch.c` `ranges` |

Проваливание (`switch.c` `fall`): соседние `case` без `Break` — один `Region` на несколько `SwitchArm`, либо явный fall в 2″ (исполнить тело и перейти к следующему arm). Семантика C: нет `break` — вход в следующий arm. 2″ это исполняет.

`default` отсутствует → fall-through из `Switch` в следующий `Seq` (как C).

### 4.4 Терминация

Мера строго убывает: `(неструктурированные блоки, рёбра, число Goto)`. Цикл `tick`; лимит — `Budget.iterations` (Default 32). Не нашли схему — `Goto`/`Opaque`, не новый проход «ещё чуть-чуть». Запрещён бесконечный поиск идеала.

## 5. Оракул 2″

`eval_structure(machine, structured, entry, exit) -> Result<Stop, InterpError>`:

- Лист: те же `Stmt`, что `eval_high` на этом `BlockId`, без терминатора (терминатор уже в дереве).
- `If`: посчитать `cond`; взять `then` или `els`; нет `els` и cond ложь — к следующему в `Seq`.
- `While`: как C `while` (cond, тело, cond, …).
- `DoWhile`: тело, затем cond.
- `For`: `init`, затем `While`.
- `Switch`: сравнить `val` с arms (знаковое/беззнаковое — как `TypeHint` значения); fall-through как в §4.3.
- `Break`/`Continue`: выход / новая итерация ближайшего цикла или `switch`.
- `Goto`: переход к метке (как `eval_high` на `Branch` без cond).
- `Opaque`: `eval_high` на перечисленных блоках до выхода из множества.
- `Return`: `Stop::Left`, как High.

Топливо — те же 5000 передач, что `eval_high`. Арифметика — `Machine::step_op`, не второй вычислитель. Сравнение — тот же `live_out`, что `high_gate`.

Саботаж: сломанный `If` (ветки переставлены) обязан разойтись с High хотя бы на одном из 8 синтетических состояний.

## 6. CFG под ловушками (§5.2) — граница B3

B0 уже строит CFG без паник. B3 **не** переписывает лифтер оптом. Добавляется только то, без чего регионы врут на ловушках:

- Косвенный `jmp reg`/`jmp [mem]`: если High уже дал `Branch { leave }` / `BranchInd` — `Opaque` + `IndirectUnresolved`, либо, если цели наблюдены в SSA как таблица, — `Switch`. Новое конкретное исполнение от входа функции — **только** если целей нет и бюджет Thorough; Default не запускает SMT (`easy-smt`). Не наблюдено — не «висит».
- Overlap / junk / push-ret / call-pop: адресная точность CFG уже есть; структура не обязана «починить» хвост, который SSA видит как отдельный блок. Диагностика как в §5.3, 2″ на полном High.
- SEH: ребро к обработчику — `Opaque` + `ExceptionFlow`, не `If`.
- Непрозрачный предикат: если High/`egg` уже свернул cond в константу — deopt §4.1 (1) снимает мёртвую ветку. Иначе обе ветки остаются (честно).

Развернуть flattening в исходный линейный порядок — **не** B3 (диагностика `Flattening` + цикл/`switch`).

## 7. Запрос, печать, CLI, MCP

- `structure(db, img, f) -> Partial<Structured>` в `vect-db`. **Не** цикличный. Читает `high`. `Budget::deterministic(Default)`. Ядро не читает `Profile`, только лимиты: Fast сам упрётся в `iterations: 8` / меньший `ops`. Конкретное исполнение косвенных `jmp` — только если `Budget.iterations` в диапазоне Thorough (128); Default/Fast его не запускают и SMT не зовут.
- Отказ High → пустой `Structured` + `Refusal`. Исчерпание → то дерево, что успели, + `BudgetExhausted`.
- Печать — `vect_print::structure`, деревья регионов (`if`/`while`/`switch` **как слова дерева**, не компилируемый C). Нет типов, нет `{` с точками с запятой как у `cl`. Это не B4.
- CLI `vectre structure <path> <addr>` — копия тотальности `high`/`signature`.
- MCP инструмент `structure`, `StructureOut { addr, regions, done, diagnostics }`, `both(text, StructureOut)`. Отказ не `is_error`; адрес не код — `is_error`. Инструментов **25 → 26**. `docs/mcp.md` + `docs_test` + `stdio_test` + `mirror_test`.
- Не `cargo build -p vect-mcp --release`.

## 8. Тотальность и бюджет

Паника в ядре — красный тест. Любая функция корпуса и ловушек получает `Partial<Structured>`. Лимиты — только `vect_decomp::Budget`. Запросы — `deterministic` (R12, без стены). Свои пороги в ядре не заводить (кроме топлива интерпретатора 5000 — как у High, тот же оракул 2).

Новые `DiagnosticKind` не плодить без нужды: `Flattening`, `VmDispatcher`, `IndirectUnresolved`, `ExceptionFlow`, `OpaquePredicate`, `BudgetExhausted`, `Refusal` уже есть. Остаточный `Goto` — это `Region::Goto`, не обязательная диагностика; в журнал 2.3 он попадает через класс leftover.

## 9. Что сознательно не входит

| Тема | Куда |
|---|---|
| Печать компилируемого C, спаны, оракул 3 | B4 |
| `TypeHint` → настоящие типы, структуры по указателю | C |
| Девиртуализация VMProtect / разворот `trap_vm` в `(x+2)*3` | G |
| 23 leftover High (Piece/IntZExt, xmm, SP-temp, OutOfFuel) | долг B2 |
| Fastcall / `.pdata` / `noreturn` режет CFG | долг B1/B0 |
| Lua 5.5.1 | отдельный корпус, не B3 |
| Прицельный `oracle_mode32` | post-B1, не блокер |

## 10. Риски

- **MSVC ≠ GCC.** SAILR измеряли на GCC; switch-lowering angr на MSVC выключен. Наши тесты — `switch.c` под `cl`, не «как в paper».
- **DREAM-соблазн (0 goto любой ценой).** Запрещён §2. Ломает `goto.c` и lua с исходным `goto`.
- **2″ на lua упрётся в leftover High.** Спек исключает 23 имени; не раздувать список без класса.
- **`luaV_execute`.** Гигантский `switch`: бюджет Default может не хватить на полное схлопывание — тогда `VmDispatcher` + частичный `Switch`, 2″ на том, что есть, если High полный.
- **Параллельные implementer’ы.** Одно дерево, worktree запрещены, ядро одно (`high.rs` / новый `structure.rs` / `eval_structure`). Реализация — SDD по одному. Параллель — только ресёрч и золотые тесты в отдельных файлах.
- **CFG-эмулятор косвенных.** Легко съесть бюджет и недетерминизм. Default без SMT; Thorough — явно.

## 11. Набросок плана (не план)

После утверждения спека `writing-plans` режет примерно так (числа задач — ориентир):

1. Типы `Region`/`Structured`, пустое дерево, отказ → empty.
2. `eval_structure` + синтетический 2″ (саботаж `If`).
3. Deopt 1–3 + конструкторы `cond`/`loops` (`goto`/1000 = 0).
4. `switch` (таблица, дерево, диапазон, fall) + `switch.c`.
5. Havlak + SESE + `For`/`Break`/`Continue`.
6. Законный `goto.c`; именной leftover lua; 2″ на Compared/Same.
7. Ловушки: flatten/vm диагностика, тотальность, Opaque на unresolved.
8. Запрос / печать / CLI / MCP 25→26.

Каждая задача — TDD, ворота fmt/clippy/`-D warnings`/workspace/`vect-db --release`, одно ревью, один коммит.

## 12. Покрытие зонтика B

| § зонтика | Этот спек |
|---|---|
| 3.4 `structure(f)`, SAILR/DREAM, SESE, switch, терминация | §3–§4 |
| 6.2 оракул 2″ | §5, ворота §2.1 |
| 5.1 тотальность | §8 |
| 5.2 CFG-эмулятор | §6 (узко) |
| 5.3 диагностика ловушек | §2.4, §6 |
| 9 ворота B3 | §2 (уточнены: конструкторы vs lua) |
| 3.5 C / 6.3 оракул 3 | не покрыто (B4) |
