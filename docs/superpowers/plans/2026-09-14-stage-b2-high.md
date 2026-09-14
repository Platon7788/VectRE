# Стадия B2 — VIR-High: деревья, упрощение, оракул 2′

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Запрос `high(f)` — VIR-High: деревья выражений из SSA, переменные из кадра и живых выходов, вызовы по `signature`, упрощение `egg` в бюджете — и оракул 2′: High на той же `Machine` совпадает с SSA по `live_out` на 32 состояниях, 0 расхождений на корпусе.

**Architecture:** Ядро — в `vect-decomp` (`high`: типы, построение, упрощение; интерпретатор High зовёт `Machine::step_op`, как SSA). Базу не видит: вход — `&SsaFunc`, `&Frame`, `&Signature` (своя и вызываемых), `Budget`. Запрос — одна строка в `vect-db`. Подстановка — однократные значения без разделяющего побочного эффекта (Load/Store/Call), с классами псевдонимов «слот кадра / глобал / неизвестно». `egg` — на деревьях выражений, не на целой функции; профиль `Fast` e-graph не строит. Исчерпание `egraph_nodes` — прекратить упрощение, вернуть уже построенный High с `BudgetExhausted`.

**Tech Stack:** Rust stable 1.98, edition 2024; salsa 0.28.2 (только `vect-db`); `egg 0.11` (только `vect-decomp`, не в `vect-db`); iced `code_asm` в тестах.

**Spec:** `docs/superpowers/specs/2026-09-13-stage-b-decompiler-design.md` (§3.3, §3.6, §4, §5.1, §6.1, §8 egg, §9 строка B2)

## Global Constraints

- **Rust stable только.** `rust-version = "1.98"`, `edition = "2024"`; воркспейсные `.workspace = true`.
- **salsa виден только в `vect-db`.** `vect-decomp` принимает `&SsaFunc`, `&Frame`, `&Abi`, `&Signature`, срезы сигнатур вызываемых, `Budget`. `rayon` — нигде.
- **Тотальность (§5.1).** `high` отвечает на любую функцию корпуса и ловушек. Паника = красный тест. Отказ лифтера / SSA — `Partial` с `Refusal` и пустым `HighFunc`. Исчерпание бюджета — `Partial` с `BudgetExhausted` и тем High, что успели.
- **Бюджет — только `vect_decomp::Budget`.** Запросы — `Budget::deterministic(Default)` (без стенных часов, рулинг R12). Профиль `Fast` — без e-graph. Свои пороги в ядре не заводить.
- **Каждое правило `egg` — с исполняемым тестом оракула 2′.** Правило без теста не принимается (§6.1).
- **Побайтовое зеркало F.** CLI и MCP печатают `vect-print::high`. Инструментов станет 25. `cargo build -p vect-mcp --release` не запускать.
- **Существующие ворота остаются зелёными** без правок ожиданий: оракулы 1–2, кадр, сигнатуры, F.
- **Числа — в журнал** `docs/superpowers/journals/2026-09-14-stage-b2-journal.md`.
- **Каждая задача заканчивается** `cargo fmt --all --check && cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace --exclude vect-db` (debug) и `cargo test -p vect-db --release`.
- **Ветка `stage-b2` от текущего `master`.** Коммиты по задаче.
- **Код в плане — справочный.** Судья — тесты и оракул 2′. API `egg 0.11` — по исходникам в `~/.cargo/registry/src/*/egg-0.11*/`, не по памяти.
- **Не в этой стадии:** структурирование (B3), печать C (B4), типы сверх `TypeHint` (C), `devirtualize` (G), прицельные `oracle_mode32` из «после B1», долги Fastcall / `.pdata` / `noreturn` в CFG.

## Что B2 даёт и чего в нём нет

Даёт: High как значение запроса; деревья вместо линейной SSA там, где подстановка законна; переменные с именами слотов кадра и входов сигнатуры; вызовы с аргументами из регистров/стека; упрощение в бюджете; `vectre high`, MCP `high`; оракул 2′ = 0 на корпусе.

Нет: `if`/`while`/`switch` (B3); текста C (B4); знаковости как полноценного типа (C: `TypeHint` — размер, `Signed`/`Unsigned`/`Unknown`, `Pointer` если был Load/Store); MBA-пакета G (в B2 — три тождества, каждое с оракулом).

## Порядок и измерение

Метрики в журнал: (1) оракул 2′ — 0 расхождений High vs SSA на 32 состояниях по всем функциям корпуса, у которых SSA построена; (2) время `high` всех функций `lua-x64-O2` и `kernel32` (release, Default и Fast) — в журнал, ворота скорости — B4; (3) доля функций, где e-graph упёрся в `egraph_nodes` — число, не ворота; (4) число подставленных значений / оставшихся линейных операций — в журнал задачи 2.

## Структура файлов

```
crates/vect-decomp/Cargo.toml            # + egg 0.11 (workspace)
crates/vect-decomp/src/lib.rs            # pub mod high; Meter::spend_egraph; Exhausted::Egraph
crates/vect-decomp/src/high.rs           # HighFunc/Expr/Stmt/Var/AliasClass, build_high
crates/vect-decomp/src/high_eval.rs      # eval_high на &mut Machine
crates/vect-decomp/src/high_simplify.rs  # egg: Language, правила, Runner в бюджете
crates/vect-decomp/src/budget.rs         # Exhausted::Egraph, Meter::spend_egraph
crates/vect-decomp/tests/high_test.rs
crates/vect-decomp/tests/high_eval_test.rs
crates/vect-decomp/tests/high_simplify_test.rs
crates/vect-decomp/tests/common/mod.rs   # уже есть: build(bits, asm) -> SsaFunc
crates/vect-db/src/decomp_query.rs       # high(f)
crates/vect-db/tests/high_gate.rs        # оракул 2′ на корпусе
crates/vect-print/src/lib.rs             # high(...)
crates/vect-cli/src/main.rs              # vectre high <path> <addr>
crates/vect-mcp/src/tools/{mod.rs,args.rs}, docs/mcp.md, tests
docs/superpowers/journals/2026-09-14-stage-b2-journal.md
Cargo.toml                               # egg = "0.11"
```

---

### Task 1: Типы High и пустой `HighFunc`

**Files:**
- Create: `crates/vect-decomp/src/high.rs`
- Modify: `crates/vect-decomp/src/lib.rs`
- Create: `crates/vect-decomp/tests/high_test.rs`
- Create: `docs/superpowers/journals/2026-09-14-stage-b2-journal.md`

**Interfaces:**
- Consumes: `vect_ir::{BlockId, OpCode, ValueId}`, `Budget`/`Partial`/`Diagnostic`.
- Produces:
  ```rust
  #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
  pub struct ExprId(u32);
  #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
  pub struct VarId(u32);

  #[derive(Clone, Copy, Debug, PartialEq, Eq)]
  pub enum AliasClass {
      Frame { offset: i64 },
      Global { addr: u64 },
      Unknown,
  }

  #[derive(Clone, Copy, Debug, PartialEq, Eq)]
  pub enum TypeHint { Unsigned { size: u16 }, Signed { size: u16 }, Pointer { size: u16 }, Unknown { size: u16 } }

  #[derive(Clone, Debug, PartialEq, Eq)]
  pub struct Var {
      pub id: VarId,
      pub name: String,           // "a0", "v3", "slot_-40" — детерминированно
      pub hint: TypeHint,
      pub origin: VarOrigin,
  }
  #[derive(Clone, Copy, Debug, PartialEq, Eq)]
  pub enum VarOrigin { Param { index: usize }, Frame { offset: i64 }, LiveOut { slot: u64 }, Scratch }

  #[derive(Clone, Debug, PartialEq, Eq)]
  pub enum ExprKind {
      Const { value: u64, size: u16 },
      Var(VarId),
      Op { code: OpCode, args: smallvec::SmallVec<[ExprId; 2]> },
      Load { addr: ExprId, size: u16, class: AliasClass },
  }

  #[derive(Clone, Debug, PartialEq, Eq)]
  pub enum Stmt {
      Assign { dst: VarId, src: ExprId, addr: u64 },
      Store { addr: ExprId, val: ExprId, size: u16, class: AliasClass, addr_insn: u64 },
      Call { target: CallTarget, args: Vec<ExprId>, ret: Option<VarId>, addr: u64 },
      Branch { cond: Option<ExprId>, taken: BlockId, fall: Option<BlockId>, addr: u64 },
      Return { val: Option<ExprId>, addr: u64 },
  }
  #[derive(Clone, Debug, PartialEq, Eq)]
  pub enum CallTarget { Direct(u64), Indirect(ExprId) }

  #[derive(Clone, Debug, PartialEq, Eq)]
  pub struct HighBlock {
      pub id: BlockId,
      pub start: u64,
      pub end: u64,
      pub succs: Vec<BlockId>,
      pub preds: Vec<BlockId>,
      pub stmts: Vec<Stmt>,
  }

  #[derive(Clone, Debug, PartialEq, Eq)]
  pub struct HighFunc {
      pub exprs: Vec<ExprKind>,
      pub vars: Vec<Var>,
      pub blocks: Vec<HighBlock>,
      pub entry: Option<BlockId>,
  }
  impl HighFunc {
      pub fn empty() -> Self;
      pub fn expr(&self, id: ExprId) -> &ExprKind;
  }
  ```

- [ ] **Step 1: Тест на пустой High и PartialEq**

```rust
#[test]
fn an_empty_high_has_no_blocks_and_equals_another_empty() {
    let a = HighFunc::empty();
    let b = HighFunc::empty();
    assert_eq!(a, b);
    assert!(a.blocks.is_empty());
    assert!(a.vars.is_empty());
}
```

- [ ] **Step 2: Запустить — не компилируется** (`cargo test -p vect-decomp --test high_test`)

- [ ] **Step 3: Типы в `high.rs`, `pub mod high` в `lib.rs`.** `HighFunc::empty` — все поля пустые, `entry: None`.

- [ ] **Step 4: Тест зелёный**

- [ ] **Step 5: Журнал `### Задача 1`, коммит** `feat(decomp): HighFunc — деревья, переменные, пустая функция`

---

### Task 2: Построение деревьев — подстановка однократных значений

**Files:**
- Modify: `crates/vect-decomp/src/high.rs` (`build_high`)
- Modify: `crates/vect-decomp/tests/high_test.rs`, `crates/vect-decomp/tests/common/mod.rs` (если `build` ещё не отдаёт SSA после проходов — он уже отдаёт)

**Interfaces:**
- Consumes: `&SsaFunc`, `&Frame`, `&Abi`, `&Signature` (своя; вызываемые — пустой срез в этой задаче), `Budget`.
- Produces: `pub fn build_high(ssa: &SsaFunc, frame: &Frame, abi: &Abi, self_sig: &Signature, callees: &[(u64, Signature)], budget: Budget) -> Partial<HighFunc>`
- Правило подстановки: значение с ровно одним использованием, между определением и использованием в том же блоке нет `Store`/`Call`/`CallInd`/`Load` того же `AliasClass`. Load из `Unknown` не подставляется через Store `Unknown`. Константы всегда листья. φ не подставляются (остаются `Var`).
- Пока нет кадра/сигнатуры в тесте — `Frame` с `balanced: true` и пустыми слотами, `Signature::bottom(&abi)`: переменные — `Scratch` по `ValueId`.
- `Meter::spend_ops(1)` на каждую SSA-операцию.

- [ ] **Step 1: Тест — `lea` + `add` однократный складывается в дерево**

Собрать SSA через `common::build(64, |a| { a.lea(rax, ptr(rcx + 8))?; a.add(rax, rdx)?; a.ret() })`. `build_high` с пустым кадром. В блоке входа — `Assign` на живой `rax`, `src` — `Op { IntAdd, [Op { IntAdd, [Var(rcx), Const 8] }, Var(rdx)] }` (или `lea` как IntAdd — как лифтер). `Return`. Промежуточного `Assign` на результат `lea` нет.

- [ ] **Step 2: Тест — Store между определением и использованием запрещает подстановку**

`mov [rsp], rax; add rbx, rax` — два использования `rax` или Store: значение `rax` остаётся `Var`, не вшивается в адрес Store и в Add одновременно как одно дерево с общим узлом, если uses>1. Если uses=1 и это только Store — адрес/данные могут быть деревом определения.

Конкретно: `mov eax, 1; mov [rcx], eax; ret` — Store.val это `Const 1`, отдельного Assign на eax нет, если eax больше не жив.

- [ ] **Step 3: RED, затем `build_high`:** подсчёт uses; обход блоков в порядке SSA; для каждой SsaOp — либо Stmt, либо узел Expr. Call в этой задаче — `Stmt::Call` с `args: vec![]` (задача 3 заполнит).

- [ ] **Step 4: Зелёные тесты + ворота задачи, журнал `### Задача 2` с числом подстановок на `calls-x64-Od` функции `two` (вручную или тестом).**

- [ ] **Step 5: Коммит** `feat(decomp): high — подстановка однократных значений без разделяющего эффекта`

---

### Task 3: Переменные кадра и аргументы вызова

**Files:**
- Modify: `crates/vect-decomp/src/high.rs`
- Modify: `crates/vect-decomp/tests/high_test.rs`

**Interfaces:**
- Load `[sp+k]` / `[slot]` с `Rel::Known(k)` на адресе → `AliasClass::Frame { offset: k }`; абсолютный адрес в образе (константа в диапазоне секции) → `Global { addr }`; иначе `Unknown`.
- Параметры сигнатуры (`Confirmed` или `Hypothesis`) на входе — `VarOrigin::Param { index }`, имя `a{index}`.
- Слот кадра с `reads+writes>0` — `VarOrigin::Frame { offset }`, имя `s{offset}` (минус как `m`: `s_m40`).
- `Call` прямой: аргументы по `Abi` + `signature(callee)` если адрес есть в `callees`, иначе по `Abi` своей битности с `MAX_PARAMS` не заполнять — только те, что `caller_site` положил бы: регистры `int_args`/`float_args` и слоты `Outgoing`/`Arg` в окне вызова из `Frame::calls`.
- Результат вызова: если callee.ret не void — `Var` из регистра возврата, `Assign` после Call.
- `IndirectUnresolved` не ставится здесь (это CFG); косвенный вызов — `CallTarget::Indirect(expr)`.

- [ ] **Step 1: Тест — параметр `rcx` становится `a0`, не `Scratch`**

Функция `mov rax, rcx; ret`. `Signature` с одним Confirmed Int rcx. High: `Assign { dst: live rax, src: Var(a0) }` или Return val = Var(a0).

- [ ] **Step 2: Тест — вызов `two` кладёт два int-аргумента из rcx/rdx**

Как в корпусе `calls`: `call two`. Передать `callees: &[(addr_two, sig_two)]` с 2× Int. `Stmt::Call { args: [expr_rcx, expr_rdx], .. }`.

- [ ] **Step 3: RED → реализация классификации и аргументов.**

- [ ] **Step 4: Ворота, журнал `### Задача 3`, коммит** `feat(decomp): high — параметры кадра и аргументы вызова по сигнатуре`

---

### Task 4: Интерпретатор High и оракул 2′ на синтетике

**Files:**
- Create: `crates/vect-decomp/src/high_eval.rs`
- Modify: `crates/vect-decomp/src/lib.rs`
- Create: `crates/vect-decomp/tests/high_eval_test.rs`
- Modify: `crates/vect-decomp/Cargo.toml` (dev: `vect-vir-interp` уже есть)

**Interfaces:**
- `pub fn eval_high(machine: &mut Machine, high: &HighFunc, entry: u64, exit: u64) -> Result<Stop, InterpError>`
- Деревья: рекурсия по `ExprKind`; `Op` → собрать `vect_ir::Op` во временные варноды и `machine.step_op` — **та же семантика, что SSA**, не вторая редакция арифметики.
- `Var` — таблица `VarId → u64` плюс запись сквозь в регистр, если `VarOrigin` имеет слот.
- `Load`/`Store` — `Machine` память, как Low.
- `Call` — `clobber` по `addr`, как `run_ssa`; возвращаемое значение — синтетика по адресу (тот же `clobber`/call origin).
- Переходы — по `Stmt::Branch` / провалу в succs[0]; `Return` — `Left(addr)` как SSA.
- Сравнить с `run_ssa` на 8 состояниях `states()`: после Stop регистры live_out (слоты из `Abi` ненулевые volatile+ret, или все GPRs) совпадают.

- [ ] **Step 1: Тест — `add eax, 1; ret` High и SSA дают один EAX на 8 состояниях**

- [ ] **Step 2: Тест — расхождение ловится: сломать eval IntAdd (+2 вместо +1) → RED**

- [ ] **Step 3: `eval_high`. Не копировать `eval.rs` — только сборка `Op` и `step_op`.**

- [ ] **Step 4: Оба теста зелёные. Журнал: сколько состояний, какой `Stop`.**

- [ ] **Step 5: Коммит** `feat(decomp): eval_high — деревья на той же Machine, что SSA`

---

### Task 5: `egg` — правила с оракулом, бюджет e-graph

**Files:**
- Modify: `crates/vect-decomp/src/budget.rs` (`Exhausted::Egraph(u32)`, `Meter::spend_egraph(n)` — если `egraph_nodes` превышен)
- Create: `crates/vect-decomp/src/high_simplify.rs`
- Modify: `Cargo.toml` workspace `egg = "0.11"`, `vect-decomp/Cargo.toml`
- Create: `crates/vect-decomp/tests/high_simplify_test.rs`

**Interfaces:**
- `pub fn simplify(high: &mut HighFunc, meter: &mut Meter) -> Result<(), Exhausted>`
- Профиль приходит с бюджетом: если `budget.egraph_nodes == Budget::for_profile(Fast).egraph_nodes` **и** вызывающий передал Fast — проще: `simplify` вызывается только если `meter` построен не из Fast. Запрос Default/Thorough зовёт `simplify`; Fast — нет. Ядро не читает `Profile`, только лимиты: **если `egraph_nodes == 0`, не упрощать.** Тогда Fast ставит `egraph_nodes: 0`? Нет: не ломать существующие числа профилей. Параметр `simplify: bool` в `build_high` / отдельный вызов из запроса: `if profile != Fast { simplify }`. Запрос знает профиль. Ядро: `simplify` всегда можно позвать; Fast-запрос не зовёт.
- Правила (каждое — отдельный тест: построить High, упростить, `eval_high` == SSA на 8 состояниях):
  1. `x+0 → x`, `0+x → x`, `x-0 → x`
  2. `x*1 → x`, `x*0 → 0`
  3. `(x+y)-y → x`
  4. `SubPiece(ZExt(x), 0) → x`, если размер SubPiece = размер `x`
  5. `IntSLess(x-y, 0) → IntSLess(x, y)` (знаковое; ширина та же)
  6. `x * Const(1<<n) → IntLeft(x, n)` для `n` в `1..63`, константа точная степень 2
  7. `(x ^ y) + ((x & y) << 1) → x + y` — одно MBA-тождество
- `Runner` с `with_node_limit(budget.egraph_nodes as usize)`, `with_iter_limit(budget.iterations as usize)`. После прогона `Meter::spend_egraph(egraph.total_size())`; превышение — `Err(Exhausted::Egraph)` **после** извлечения лучшего терма (частичное упрощение).
- `egg` 0.11: `define_language!` / `rewrite!` по исходникам крейта, не по этому абзацу. Конвертация `ExprKind ↔ RecExpr` — в `high_simplify.rs`. Узлы `Load`/`Call` в e-graph **не входят** (только чистые `Op`/`Const`/`Var`).

- [ ] **Step 1: Тест правила 1** — SSA `add rax, 0; ret`, после simplify дерево Return = Var(rax_in), eval совпадает.

- [ ] **Step 2: Тест правила 7** — MBA, eval совпадает с SSA.

- [ ] **Step 3: Тест — лживое правило не пройдёт:** если вынуть правило 1 и заменить на `x+0 → Const(0)`, eval разойдётся. Этот тест живёт как комментарий в журнале? Нет: тест `a_wrong_identity_is_caught_by_eval` включает локальный rewrite в `#[cfg(test)]` модуля simplify и ждёт расхождение. Так оракул 2′ на правиле — не декларация.

- [ ] **Step 4: `Exhausted::Egraph`, `Meter::spend_egraph`.** Существующие матчи по `Exhausted` — добавить ветку (clippy `-D warnings`).

- [ ] **Step 5: Ворота, журнал (какие правила, лимиты Default), коммит** `feat(decomp): egg — семь правил с исполняемым тестом каждого`

---

### Task 6: Запрос `high`, оракул 2′ на корпусе

**Files:**
- Modify: `crates/vect-db/src/decomp_query.rs`, `crates/vect-db/src/lib.rs`
- Create: `crates/vect-db/tests/high_gate.rs`
- Modify: `crates/vect-db/tests/common/` (корпус уже есть)

**Interfaces:**
```rust
#[salsa::tracked(returns(ref))]
pub fn high<'db>(db: &'db dyn Db, img: ImageInput, f: Function<'db>) -> Partial<HighFunc> {
    // vir_ssa / frame / signature / callees по call_graph, как signature
    // Budget::deterministic(Default)
    // build_high + simplify
}
```
- Отказ SSA — `Partial::partial(HighFunc::empty(), Refusal)`.
- Не цикличный.
- Ворота: для каждой функции каждого бинаря корпуса, у которой `ssa_verdict` — согласие (не Incomplete), 32 состояния (или 8, если 32 не влезет в время — замер в журнал, порог 8 минимум как кадр): `eval_high` vs `run_ssa`, регистры GPRs + MXCSR не сравнивать если High его не моделирует — **сравнивать те же live_out, что оракул 2**: всё кроме флагов, как `oracle2`. 0 расхождений. Incomplete SSA — пропуск счётчика, не ошибка.
- Имя теста: `high_agrees_with_ssa_on_every_complete_corpus_function`.
- Release: `cargo test -p vect-db --release --test high_gate`.

- [ ] **Step 1: Тест запроса на `calls-x64-Od` / `two` — High не пустой, `done` true.**

- [ ] **Step 2: Ворота корпуса — сначала RED (запроса нет), затем реализация.**

- [ ] **Step 3: Замер времени lua-x64-O2 и kernel32 (release, `--ignored`) в журнал, без ворот.**

- [ ] **Step 4: Коммит** `feat(db): high — запрос и оракул 2′ на корпусе`

---

### Task 7: Печать, CLI, MCP

**Files:**
- Modify: `crates/vect-print/src/lib.rs`, `crates/vect-print/Cargo.toml` (уже зависит от decomp)
- Create: `crates/vect-print/tests/high_print_test.rs`
- Modify: `crates/vect-cli/src/main.rs`, `crates/vect-cli/tests/decomp_cli_test.rs`
- Modify: `crates/vect-mcp/src/tools/{mod.rs,args.rs}`, `docs/mcp.md`, tests `docs_test` (24→25), `mirror_test`, `tools_test`

**Interfaces:**
- `pub fn high(path: &str, bits: u32, addr: u64, h: &Partial<HighFunc>) -> String`
- Формат:
  ```
  <path>: 64-bit, high of 0x140001000 (complete)
    vars: 3
      a0 param 0 uint:8
      v0 live rax uint:8
    0x140001000:
      v0 = a0 + 1:8
      return v0
    diagnostics: none
  ```
- Отказ — `done: false`, код выхода CLI 0, MCP без `is_error`. Адрес не код — ошибка, как `signature`.
- MCP: инструмент `high`, `HighOut { addr, vars, blocks, done, diagnostics }`.
- Памятка агенту в `docs/mcp.md`: `high` после `signature`/`ssa` — деревья, не линейная SSA.

- [ ] **Step 1: Юнит-тест формата по ручному `HighFunc`.**

- [ ] **Step 2: CLI smoke на `calls-x64-Od` / `two` (адрес из PDB).**

- [ ] **Step 3: MCP зеркало + `docs_test` len 25 + tools_test отказ не-код / Refusal не is_error.**

- [ ] **Step 4: Ворота, журнал `### Задача 7`, коммит** `feat(cli,mcp): high — печать, подкоманда, инструмент`

---

## Покрытие спека

| § | Требование | Задача |
|---|---|---|
| 3.3 деревья, однократные версии, memory SSA lite | 2 |
| 3.3 переменные из frame / глобалов / live-out | 3 |
| 3.3 вызовы по signature | 3 |
| 3.3 egg, бюджет, правило с тестом | 5 |
| 3.3 TypeHint | 1 (поле), 3 (заполнение) |
| 3.6 ядро в decomp, запрос в db, print/CLI/MCP | 6, 7 |
| 4 Budget e-graph, Fast без egg | 5, 6 |
| 5.1 тотальность | 2, 6, 7 |
| 6.1 оракул 2′ | 4 (синтетика), 6 (корпус) |
| 8 egg на kernel32 | 6 замер; Fast без графа |
| 9 строка B2 | все |

Не покрыто намеренно: §3.4 structure, §3.5 C, §6.2/6.3, §5.2 CFG-эмулятор (B0/B3), G `devirtualize`.

**Заглушек нет:** каждая задача содержит тесты с утверждениями; API `egg` сверяется по исходникам крейта при реализации.

## Что после B2 (не в этой стадии)

- План и спек B3 (структурирование).
- Прицельные `oracle_mode32` из «после B1» — отдельно, не блокируют High.
- Долги B1 (Fastcall, `.pdata`, `noreturn` в CFG) — не чинить здесь.
