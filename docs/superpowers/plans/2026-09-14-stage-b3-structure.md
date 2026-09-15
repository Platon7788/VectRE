# Стадия B3 — структурирование: регионы, оракул 2″, конструкторы без Goto

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Запрос `structure(f)` — исполняемое дерево регионов из VIR-High (`If`/`While`/`DoWhile`/`For`/`Switch`/`Goto`/`Opaque`) и оракул 2″: дерево на той же `Machine` совпадает с High по `live_out`; на `cond`/`loops`/`switch` нет `Goto` и вид региона золотой; lua — именной остаток, не фальшивый ноль.

**Architecture:** Ядро в `vect-decomp` (`structure`: типы, построение, интерпретатор). Базу не видит: вход — `&HighFunc`, опционально `&SsaFunc` и `&dyn CodeSource` (таблицы `switch` в образе), `Budget`. Deopt MSVC (не GCC/SAILR) → Havlak/SESE → схемы. `eval_structure` зовёт те же `Stmt`, что `eval_high` (`Machine::step_op`). Запрос — одна строка в `vect-db`, не цикличный, читает `high`. Печать — слова дерева, не C (B4).

**Tech Stack:** Rust stable 1.98, edition 2024; salsa 0.28.2 (только `vect-db`); `petgraph 0.8.3` (только доминаторы/циклы в `vect-decomp`); iced `code_asm` в тестах.

**Spec:** `docs/superpowers/specs/2026-09-14-stage-b3-structure-design.md`

## Global Constraints

- **Rust stable только.** `rust-version = "1.98"`, `edition = "2024"`; воркспейсные `.workspace = true`.
- **salsa виден только в `vect-db`.** `vect-decomp` принимает `&HighFunc`, `Option<&SsaFunc>`, `Option<&dyn CodeSource>`, `Budget`. `rayon` — нигде.
- **Тотальность (§5.1).** `structure` отвечает на любую функцию корпуса и ловушек. Паника = красный тест. Отказ High — `Partial` с `Refusal` и `Structured::empty()`. Исчерпание бюджета — `Partial` с `BudgetExhausted` и тем деревом, что успели.
- **Бюджет — только `vect_decomp::Budget`.** Запросы — `Budget::deterministic(Default)` (без стенных часов, R12). Ядро не читает `Profile`. Конкретное исполнение косвенных `jmp` — только при `iterations` Thorough (128). SMT не звать.
- **Каждый deopt — с исполняемым тестом 2′** (High до/после deopt на 8 состояниях). Правило без теста не принимается.
- **Побайтовое зеркало F.** CLI и MCP печатают `vect-print::structure`. Инструментов станет 26. `cargo build -p vect-mcp --release` не запускать.
- **Существующие ворота остаются зелёными** без правок ожиданий: оракулы 1–2, 2′, кадр, сигнатуры, F. Список leftover B2 (23 lua) не трогать.
- **Числа — в журнал** `docs/superpowers/journals/2026-09-14-stage-b3-journal.md`.
- **Каждая задача заканчивается** `cargo fmt --all --check && cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace --exclude vect-db` (debug) и `cargo test -p vect-db --release`.
- **Ветка `stage-b3` от текущего `master`.** Коммиты по задаче.
- **Код в плане — справочный.** Судья — тесты и оракул 2″. `petgraph 0.8.3` — по исходникам крейта (`algo::dominators`), не по памяти.
- **Не в этой стадии:** печать C / оракул 3 (B4), типы сверх `TypeHint` (C), `devirtualize` (G), Lua 5.5.1, Fastcall / `.pdata` / `noreturn` в CFG, починка 23 leftover High, DREAM reaching-conditions, MCP `diagnostics` отдельным инструментом.

## Что B3 даёт и чего в нём нет

Даёт: `Structured` как значение запроса; `if`/`while`/`switch` как узлы дерева; оракул 2″ = 0 на полном High (вселенная `high_gate` минус 23); 0 `Goto` и золотой вид на `cond`/`loops`/`switch`; именной остаток lua; тотальность на ловушках; `vectre structure`, MCP `structure`.

Нет: компилируемого C; обещания 0 `goto` на lua и `goto.c`; разворота `trap_vm` в `(x+2)*3`.

## Порядок и измерение

Метрики в журнал: (1) 2″ — 0 безымянных на Compared/Same; (2) 0 `Goto` на конструкторах + золотой вид; (3) `goto`/1000 на lua по формуле спека и именной список с классом; (4) время `structure` lua-x64-O2 и kernel32 Default — число, не ворота скорости.

## Структура файлов

```
Cargo.toml                                      # petgraph = "0.8.3"
crates/vect-decomp/Cargo.toml                   # petgraph.workspace = true
crates/vect-decomp/src/lib.rs                   # pub mod structure; eval_structure; build_structure
crates/vect-decomp/src/structure.rs             # типы Region / Structured
crates/vect-decomp/src/structure_build.rs       # deopt + Havlak/SESE + схемы
crates/vect-decomp/src/structure_eval.rs        # eval_structure
crates/vect-decomp/tests/structure_test.rs
crates/vect-decomp/tests/structure_eval_test.rs
crates/vect-decomp/tests/structure_gold_test.rs # вид If/While/DoWhile/Switch на asm
crates/vect-db/src/decomp_query.rs              # structure(f)
crates/vect-db/src/lib.rs                       # pub use structure
crates/vect-db/tests/structure_gate.rs          # 2″, конструкторы, lua leftover, ловушки
crates/vect-db/tests/decomp_query_test.rs       # structure of two / sign
crates/vect-print/src/lib.rs                    # structure(...)
crates/vect-print/tests/structure_print_test.rs
crates/vect-cli/src/main.rs                     # vectre structure
crates/vect-cli/tests/decomp_cli_test.rs
crates/vect-mcp/src/tools/{mod.rs,args.rs}, docs/mcp.md, tests
docs/superpowers/journals/2026-09-14-stage-b3-journal.md
```

`petgraph` — **только** `structure_build` (доминаторы/циклы). IR по-прежнему плоские арены.

---

### Task 1: Типы `Region` / `Structured` и пустое дерево

**Files:**
- Create: `crates/vect-decomp/src/structure.rs`
- Modify: `crates/vect-decomp/src/lib.rs`
- Create: `crates/vect-decomp/tests/structure_test.rs`
- Create: `docs/superpowers/journals/2026-09-14-stage-b3-journal.md`

**Interfaces:**
- Consumes: `vect_ir::BlockId`, `ExprId`, `DiagnosticKind`, `Partial`.
- Produces:
  ```rust
  #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
  pub struct RegionId(pub(crate) u32);
  #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
  pub struct Label(pub u32);

  #[derive(Clone, Debug, PartialEq, Eq)]
  pub enum SwitchArm {
      Dense(i64),
      Range { lo: i64, hi: i64 },
      Cluster(Vec<i64>),
  }

  #[derive(Clone, Debug, PartialEq, Eq)]
  pub enum Region {
      Seq(Vec<RegionId>),
      If { cond: ExprId, then: RegionId, els: Option<RegionId> },
      While { cond: ExprId, body: RegionId },
      DoWhile { cond: ExprId, body: RegionId },
      For { init: Option<ExprId>, cond: ExprId, step: Option<ExprId>, body: RegionId },
      Switch { val: ExprId, cases: Vec<(SwitchArm, RegionId)>, default: Option<RegionId> },
      Break,
      Continue,
      Return { val: Option<ExprId> },
      Goto(Label),
      Leaf(BlockId),
      Opaque { blocks: Vec<BlockId>, reason: DiagnosticKind },
  }

  #[derive(Clone, Debug, PartialEq, Eq)]
  pub struct Structured {
      pub regions: Vec<Region>,
      pub root: Option<RegionId>,
      pub labels: rustc_hash::FxHashMap<Label, RegionId>,
  }

  impl Structured {
      pub fn empty() -> Self { /* regions пусты, root None, labels пусты */ }
      pub fn intern(&mut self, r: Region) -> RegionId { /* как HighFunc::intern */ }
      pub fn region(&self, id: RegionId) -> &Region { /* panic если чужой id */ }
  }
  ```

- [ ] **Step 1: Тест пустого дерева.**

```rust
#[test]
fn an_empty_structured_has_no_regions_and_equals_another_empty() {
    let a = Structured::empty();
    let b = Structured::empty();
    assert!(a.regions.is_empty());
    assert!(a.root.is_none());
    assert!(a.labels.is_empty());
    assert_eq!(a, b);
}
```

- [ ] **Step 2: RED** — `cargo test -p vect-decomp --test structure_test an_empty_structured` → не компилируется (`Structured` нет).

- [ ] **Step 3: Типы в `structure.rs`, `pub mod structure` + `pub use` в `lib.rs`.** `RegionId::index` как у `ExprId`. Документ модуля: ядро не видит базу; листья — `BlockId` High, не копия `HighFunc`.

- [ ] **Step 4: GREEN** + fmt/clippy/`-D warnings` + `cargo test -p vect-decomp`.

- [ ] **Step 5: Журнал `### Задача 1`.** Коммит: `feat(decomp): Structured — регионы и пустое дерево`

---

### Task 2: `eval_structure` и синтетический оракул 2″

**Files:**
- Create: `crates/vect-decomp/src/structure_eval.rs`
- Modify: `crates/vect-decomp/src/lib.rs` (`pub use structure_eval::eval_structure`)
- Create: `crates/vect-decomp/tests/structure_eval_test.rs`

**Interfaces:**
- Consumes: `eval_high` (листья), `Structured`, `HighFunc`, `Machine`.
- Produces:
  ```rust
  pub fn eval_structure(
      machine: &mut Machine,
      st: &Structured,
      high: &HighFunc,
      entry: u64,
      exit: u64,
  ) -> Result<Stop, InterpError>;
  ```
  Топливо **5000**, как `eval_high`. Лист: операторы блока High **кроме** терминатора `Branch`/`Return` (они уже в дереве). `If`/`While`/`DoWhile`/`For`/`Switch`/`Break`/`Continue`/`Goto`/`Return`/`Opaque` — семантика спека §5. `Goto` внутрь `Seq` продолжает с этого элемента. φ: не писать слот на невзятом преемнике; write-through как `eval_high`. `leave` → `Stop::Left`.

- [ ] **Step 1: Собрать руками High+дерево `if (eax==0) eax=1 else eax=2; ret` и тест 8 состояний vs `eval_high`.** Саботаж: `then`/`els` переставить — обязан разойтись.

Скелет (имена вольны, смысл нет):

```rust
#[test]
fn a_hand_built_if_matches_eval_high_on_eight_states() { /* EAX после If */ }

#[test]
fn a_swapped_if_diverges_from_high() { /* хотя бы одно из 8 */ }
```

Ручной High: два блока + `Stmt::Branch { cond, taken, fall, leave: None }`. Дерево: `Seq([If { then: Leaf(t), els: Some(Leaf(e)) }, Return])`. Cond — `ExprKind::Op` сравнение с нулём (тот же узел, что в High).

- [ ] **Step 2: RED** — нет `eval_structure`.

- [ ] **Step 3: Реализация.** Лист зовёт ту же логику, что `eval_high` на `Assign`/`Store`/`Call` (не копировать 300 строк: вынести общее в `high_eval` `pub(crate)` **только если** иначе дублируется вычислитель; иначе тонкий вызов существующих частных функций через `pub(crate)` в `high_eval.rs`). Второй `step_op` не писать.

- [ ] **Step 4: GREEN** + ворота задачи. Журнал: 8 состояний, саботаж пойман. Коммит: `feat(decomp): eval_structure — дерево на той же Machine, что High`

---

### Task 3: `build_structure` — покрытие Stmt и наивные `If`/`Goto`

**Files:**
- Create: `crates/vect-decomp/src/structure_build.rs`
- Modify: `lib.rs` (`pub fn build_structure`)
- Modify: `crates/vect-decomp/Cargo.toml` + корневой `Cargo.toml` (`petgraph = "0.8.3"`) — можно отложить до задачи 4, если в этой задаче граф не нужен. **В этой задаче petgraph не подключать.**
- Modify: `tests/structure_test.rs`

**Interfaces:**
- Produces:
  ```rust
  pub fn build_structure(
      high: &HighFunc,
      ssa: Option<&SsaFunc>,
      code: Option<&dyn vect_analysis::CodeSource>,
      budget: Budget,
  ) -> Partial<Structured>;

  /// Каждый не-терминальный Stmt High ровно один раз в дереве.
  pub fn stmt_coverage(high: &HighFunc, st: &Structured) -> Result<(), String>;
  ```
  Пустой High → `complete(Structured::empty())` если без диагностик High; если вызывающий уже несёт Refusal — это запрос (задача 8). Здесь: `high.blocks.is_empty()` → empty, `done: true`.
  Наивная схема: блок без `Branch` → `Leaf` + `Return` если есть; `Branch { cond: Some, taken, fall: Some, leave: None }` → `Leaf` (тело) + `If { then: регион taken, els: регион fall }`; безусловный `Branch` без `leave` → `Goto` или схлоп в `Seq`, если один преемник; `leave: Some` — `Return` или `Goto` внешней метки (спек). `Meter::tick` / `spend_ops(1)` на блок.

- [ ] **Step 1: Тест покрытия и наивного if.**

```rust
#[test]
fn add_eax_1_ret_is_a_leaf_then_return_and_covers_every_stmt() {
    let high = /* from_ssa add eax,1; ret */;
    let p = build_structure(&high, None, None, Budget::deterministic(Profile::Default));
    assert!(p.done, "{:?}", p.diagnostics);
    stmt_coverage(&high, &p.value).unwrap();
    assert_eq!(count_kind(&p.value, |r| matches!(r, Region::Goto(_))), 0);
}

#[test]
fn cmp_jz_is_an_if_not_two_gotos() {
    // cmp eax, 0; jz t; mov eax, 2; jmp e; t: mov eax, 1; e: ret
    let high = /* from_ssa */;
    let p = build_structure(&high, None, None, budget());
    stmt_coverage(&high, &p.value).unwrap();
    assert!(has_kind(&p.value, |r| matches!(r, Region::If { .. })), "{:?}", p.value);
}
```

- [ ] **Step 2: RED.**

- [ ] **Step 3: Наивный построитель.** Не Havlak. Не switch-таблицы. 2″: `eval_structure` vs `eval_high` на `add eax,1` и на `cmp/jz` — 8 состояний, EAX.

- [ ] **Step 4: GREEN** + ворота. Журнал: покрытие ловит дыру (саботаж: выкинуть один `Assign` из Leaf — `stmt_coverage` err). Коммит: `feat(decomp): build_structure — покрытие Stmt и наивный If`

---

### Task 4: Конструкторы `cond`/`loops` — 0 Goto и золотой вид

**Files:**
- Modify: `structure_build.rs` (deopt jump-thread / `&&`/`||` / защёлка continue; `While`/`DoWhile`/`For`/`Break`/`Continue`)
- Create: `crates/vect-decomp/tests/structure_gold_test.rs`
- Create: `crates/vect-db/tests/structure_ctor_test.rs` (корпус `cond-*`/`loops-*`)

**Interfaces:**
- Consumes: Task 3 `build_structure`.
- Produces: схемы циклов. `For` — только если init+cond+step на одной LiveOut; иначе `While`. `continue` как `jmp` на защёлку → `Continue`, не `Goto`. `DoWhile` для `count_down`. Константно-истинный cond → `While` (`for (;;)`).
- Deopt 1–2 (спек §4.1): пустой блок / константный `cbranch` / безусловный `Branch` без `leave`; два одинаковых `Return` **не** схлопывать в `Goto` на общий хвост, если это вводит неприводимость (предпочесть два `Return`). Тест 2′: High до/после deopt, 8 состояний. `petgraph 0.8.3` здесь: доминаторы + **свой** Havlak (в petgraph нет Havlak — не выдумывать API). Неприводимый цикл (несколько входов) — `Goto` на заголовок или `Opaque`, не притворный `While`. API доминаторов — по `~/.cargo/registry/src/*/petgraph-0.8.3/src/algo/dominators.rs`.

Золотой вид (спек §2.2), обёртка `Seq` допускается. Помощник:

```rust
fn skip_seq<'a>(st: &'a Structured, id: RegionId) -> &'a Region {
    match st.region(id) {
        Region::Seq(xs) if xs.len() == 1 => skip_seq(st, xs[0]),
        r => r,
    }
}
```

На asm (не корпус) минимум:

| asm | вид |
|---|---|
| `cmp`/`jg`/`jle` цепочка как `sign` | `If` |
| `xor ecx,ecx; L: cmp ecx,n; jge E; add; inc; jmp L; E:` | `While` |
| тело затем `cmp`/`jg` назад | `DoWhile` |
| `for` с `inc` на защёлке + `cmp` | `For` или `While` |
| `jmp` из середины на inc | `Continue` внутри цикла, 0 `Goto` |

- [ ] **Step 1: RED золото на asm.**

- [ ] **Step 2: Реализация схем + deopt.** Каждый deopt — отдельный тест 2′ (8 состояний).

- [ ] **Step 3: Корпус.** `structure_ctor_test.rs`: открыть `cond-x64-Od.exe`, `loops-x64-Od.exe` (и хотя бы `cond-x64-O2`, `loops-x86-Od`). PDB-имя без `_`. `build_structure(&high(db,img,f).value, Some(ssa), Some(&PageSource), budget)`. Assert: 0 `Goto`; вид по таблице спека (`sign`→`If`, `count_down`→`DoWhile`, `sum_to`→`While`, `product`→`For`|`While`). Полная матрица Od/O1/O2 × x64/x86 — в задаче 6 воротах, здесь дым.

- [ ] **Step 4: GREEN** + ворота. Журнал: какие функции золотые на Od. Коммит: `feat(decomp): structure — If/While/DoWhile на конструкторах cond/loops`

---

### Task 5: `Switch` — таблица, дерево, диапазон, fall

**Files:**
- Modify: `structure_build.rs`
- Modify: `structure_eval.rs` (fall-through arms)
- Modify: `structure_gold_test.rs`
- Modify: `structure_ctor_test.rs` (`switch-x64-Od` / `O2`)

**Interfaces:**
- Таблица: смотреть `ssa` + `code.bytes_at` (спек: High часто уже `BranchInd`). Образцы MSVC: `jmp [table+idx*4/8]`, x64 `lea`/`movsxd`/`add`/`jmp`. Дерево `cmp`/`jcc` с общим `val` → один `Switch` **до** каскада `If`. `ranges` — `Range { lo, hi }`. `fall` — один регион на несколько `SwitchArm` без `Break` между ними; 2″ исполняет fall как C.
- `default` нет → выход в следующий `Seq`.

- [ ] **Step 1: RED.** Asm плотного `switch` 0..3 + default; тест `has_kind(Switch)` и 0 `Goto`; 2″ vs High на 8 состояниях (EAX = 10/21/32/43/-1 как в `dense` урезанно). Второй тест: fall 0→1→2. Третий: sparse 1/100/1000 не обязан быть таблицей, но обязан быть `Switch`, не лестница `If`.

- [ ] **Step 2: Реализация.** Deopt 4 со своим 2′-тестом (High до/после схлопывания дерева cmp).

- [ ] **Step 3: Корпус `dense`/`sparse`/`fall`/`ranges`/`chained` на `switch-x64-Od` и `switch-x64-O2`.** Вид `Switch`. 0 `Goto`.

- [ ] **Step 4: GREEN.** Журнал: Od таблица / O2 дерево — что увидели. Коммит: `feat(decomp): structure — Switch из таблицы и дерева cmp`

---

### Task 6: Запрос ещё нет — ворота 2″, `goto.c`, lua

Сначала ворота ядра на корпусе через `high` + `build_structure` (запрос — задача 8). Так 2″ не ждёт MCP.

**Files:**
- Create: `crates/vect-db/tests/structure_gate.rs`
- Modify: `decomp_query_test.rs` — `structure` ещё не экспорт; этот файл трогать для `sign` через `build_structure` если не сделано в 4.

**Interfaces:**
- Вселенная как `high_gate`: PDB-процедуры, только `Compared { Same }`, минус `is_named_leftover` B2 (скопировать 23 пары **байт в байт** из `high_gate.rs`, не «похожий» список).
- 32 состояния, тот же `live_out` (GPR, xmm, страница, оверлей; не флаги/MXCSR). Сравнивать `eval_structure` с `eval_high`, не с `run_ssa` (2″ = структура vs High; 2′ уже держит High vs SSA).
- Конструкторы `cond-*`/`loops-*`/`switch-*` все 18 бинарей: 0 `Goto` + золотой вид на функциях таблицы спека (x86: имя с `_` снимать).
- `goto.c` все 6 бинарей: 2″ = 0; `with_cleanup` ≤ 2 `Goto`, `find_pair` ≤ 1, `retry` ≤ 1.
- lua: посчитать `goto`/1000 по формуле спека; **первый прогон** собирает `(bin, func)` с `Goto`; занести в именной список с классом (`SourceGoto`/`Irreducible`/`VmDispatcher`/`HighIncomplete`). Безымянный — fail. Не ставить числовой потолок. `HighIncomplete` = пересечение с 23 B2 (их 2″ не считает вовсе).

- [ ] **Step 1: Тест `structure_agrees_with_high_on_every_complete_corpus_function` — RED** (нет `build_structure` на корпусе / 2″ расходится).

- [ ] **Step 2: Довести ядро** пока unnamed 2″ = 0 и конструкторы зелёные. Lua список — из факта прогона, с классом в комментарии у каждой пары.

- [ ] **Step 3: `--ignored` замер времени lua-x64-O2 и kernel32, Default, release.** В журнал. Не ворота.

- [ ] **Step 4: GREEN** `cargo test -p vect-db --release --test structure_gate`. Журнал §2 числа. Коммит: `test(db): structure — оракул 2″ на корпусе и золото конструкторов`

Если 2″ на kernel32 не влезает в разумное время release — сузить STATES на kernel32/notepad **только** с измеренной причиной в журнале (как B2 имел право на 8, но влезло 32). Конструкторы всегда 32.

---

### Task 7: Ловушки — тотальность, flatten/vm, Opaque

**Files:**
- Modify: `structure_build.rs` (диагностики `Flattening` / `VmDispatcher` / `IndirectUnresolved` / `ExceptionFlow`)
- Modify: `structure_gate.rs` или `decomp_query_test.rs`

**Interfaces:**
- 100 % функций `traps-*` (оба exe) получают `Partial<Structured>` без паники, в бюджет.
- `trap_flatten`: есть цикл + `Switch`, диагностика `Flattening`; **не** линейный `x*3+1`.
- `trap_vm`: цикл + `Switch`, `VmDispatcher`; не `(x+2)*3`.
- `trap_indirect` без табличных целей: `Opaque` + `IndirectUnresolved` или `Goto` leave — не hang.
- 2″ там, где High `done` и SSA Same (если High не полный — пропуск, как 2′).

- [ ] **Step 1: RED** `trap_flatten_is_a_loop_and_switch_with_flattening_diagnostic` на `traps-x64.exe`.

- [ ] **Step 2: Распознать диспетчер** (переменная состояния / `switch` в цикле; выборка байткода). Не G.

- [ ] **Step 3: Тотальность всех `trap_*`.** GREEN. Журнал: какие диагностики на каких ловушках. Коммит: `feat(decomp): structure — Flattening/VmDispatcher и тотальность ловушек`

Конкретное исполнение косвенных на Default **не** включать. Thorough — не в запросе этой стадии.

---

### Task 8: Запрос, печать, CLI, MCP 25→26

**Files:**
- Modify: `crates/vect-db/src/decomp_query.rs`, `lib.rs`
- Create: `crates/vect-print/tests/structure_print_test.rs`
- Modify: `crates/vect-print/src/lib.rs`
- Modify: `crates/vect-cli/src/main.rs`, `tests/decomp_cli_test.rs`
- Modify: `crates/vect-mcp/src/tools/{mod.rs,args.rs}`, `docs/mcp.md`, `docs_test` (25→26), `stdio_test`, `mirror_test`, `tools_test`
- Modify: `structure_gate.rs` — звать `structure(db,img,f)` вместо прямого `build_structure`, чтобы ворота шли через запрос.

**Interfaces:**
- Produces:
  ```rust
  #[salsa::tracked(returns(ref))]
  pub fn structure<'db>(db: &'db dyn Db, img: ImageInput, f: Function<'db>) -> Partial<Structured>;
  pub fn structure(path: &str, bits: u32, addr: u64, s: &Partial<Structured>) -> String;
  ```
  Запрос **не** цикличный. Отказ Low/SSA как `high` → empty + `Refusal`. Иначе `high` → `build_structure(&h.value, Some(ssa), Some(&PageSource), Budget::deterministic(Default))`. Слить диагностики High и structure. `done` false, если любой из двух partial.
  Печать — золото спека:

```
a.exe: 64-bit, structure of 0x140001000 (complete)
  if v0
    then: return v1
    else: return v2
  diagnostics: none
```

  CLI копирует `high`: пустой CFG → `bail!("{addr:#x} is not executable code in {path}")`; иначе печать при `done == false`, код 0.
  MCP: `StructureOut { addr, regions, done, diagnostics }`, `both`. Не-код `is_error`; Refusal не `is_error`.
  Памятка `docs/mcp.md`: `structure` после `high` — дерево регионов, не C.

- [ ] **Step 1: RED** print test + `docs_test` len 26.

- [ ] **Step 2: Запрос + принтер + CLI + MCP.** `mirror_test` entry пяти образов. CLI smoke: `cond-x64-Od` / `sign` через PDB; текст содержит `if`, не содержит `while (` как C-блок с `;` — достаточно `assert!(!text.contains("if ("))` **нет**: слова дерева **содержат** `if`. Проверка «не C»: нет `{` / `}` / `int ` в выводе конструктора.

- [ ] **Step 3: `structure_gate` через запрос.** GREEN полные ворота. Журнал `### Задача 8`. Коммит: `feat(cli,mcp): structure — печать, подкоманда, инструмент`

---

## Покрытие спека

| § спека B3 | Задача |
|---|---|
| 2.1 оракул 2″, вселенная high_gate | 2 (синтетика), 6 (корпус) |
| 2.2 0 Goto + золотой вид cond/loops/switch | 4, 5, 6 |
| 2.3 lua goto/1000, именной класс | 6 |
| 2.4 ловушки | 7 |
| 3 типы, empty, покрытие Stmt, leave, irreducible | 1, 3 |
| 4.1 deopt 1–5, не DREAM refinement | 4, 5 |
| 4.2 Havlak/SESE, For, While(true) | 4 |
| 4.3 switch три формы + fall | 5 |
| 4.4 терминация / Budget.iterations | 3–5 (`tick`) |
| 5 eval_structure, метка в Seq, не phi на невзятом | 2 |
| 6 CFG-ловушки узко, без SMT Default | 7 |
| 7 запрос / печать / CLI / MCP 26 | 8 |
| 8 тотальность | 3, 6, 7, 8 |
| 9 не-цели | ни одна задача |

Не покрыто намеренно: B4 C/оракул 3, C-типы, G, Lua 5.5.1, 23 leftover High.

**Заглушек нет:** каждая задача содержит тесты с утверждениями; Havlak пишем сами; `petgraph` — только доминаторы.

## Что после B3 (не в этой стадии)

- План B4 (принтер C, спаны, оракул 3, столбец `goto`/1000 vs Ghidra в отчёте).
- Добивка 23 leftover High.
- Отдельный MCP `diagnostics`.
- Lua 5.5.1 как вторая строка корпуса.
