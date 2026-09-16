# Стадия G — vect-deobf, opaque, unflatten, VM корпуса

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Пробить корпус ловушек: opaque → `x+5`, flatten → `3x+1`, vm → `(x+2)*3`; MBA-пакет; jump-table/indirect как рёбра, не обрыв. GUI нет. remu64 не править.

**Architecture:** `vect-deobf` — чистые функции, salsa нет. `high()` после `simplify` зовёт `deobf`. Тот же `Budget`/`Meter`. Оракул 3 на ловушках /Od x64+x86.

**Tech Stack:** egg 0.11 (уже workspace), vect-vir-interp, vect-decomp High, CodeSource страниц образа.

**Spec:** `docs/superpowers/specs/2026-09-16-stage-g-deobf-design.md`

## Global Constraints

- salsa только в `vect-db`. `vect-deobf` без salsa. rayon нигде.
- Не править remu64. Не копировать `Engine` в High. Не `cargo build -p vect-mcp --release`.
- Не UI. Не H (hash-IAT live, процесс, вызов из dmp, коммерческий VMP).
- leftover High 11 / named 2″ 4 / lua Goto **не расширять** и не «нулить».
- Правила B2 в `high_simplify` не переносить.
- `easy-smt`/z3 не ворота и не обязательный dep.
- Ветка `stage-g-deobf`. Коммит на задачу. Один implementer, без sibling worktree.
- Ворота: `fmt --all --check`, clippy `--workspace --all-targets -D warnings`, focused tests, `cargo test -p vect-decomp` (в т.ч. leftover), `cargo test -p vect-deobf`. Задачи с корпусом: `structure_gate` / `oracle3_gate` / `vect-db --release` по необходимости. Нет `cl` — oracle3 skip+журнал, не зелёная матрица.

---

### Task 1: крейт `vect-deobf` + MBA-пакет + вызов из `high`

**Files:**
- Create: `crates/vect-deobf/Cargo.toml`, `crates/vect-deobf/src/lib.rs`, `crates/vect-deobf/src/mba.rs`, `crates/vect-deobf/tests/mba_test.rs`
- Modify: workspace `Cargo.toml` (`vect-deobf = { path = "crates/vect-deobf" }`), `crates/vect-db/Cargo.toml` + `decomp_query.rs` (`high` после `simplify`)

**Interfaces:**
```rust
pub fn deobf(
    high: &mut vect_decomp::HighFunc,
    ssa: &vect_ir::SsaFunc,
    code: Option<&dyn vect_analysis::CodeSource>,
    meter: &mut vect_decomp::Meter,
) -> Vec<vect_decomp::Diagnostic>;
```
Task 1 реализует MBA внутри `deobf` (opaque/unflatten/vm — no-op). `high()`:

```rust
let mut meter = Meter::new(budget);
if let Err(e) = simplify(&mut p.value, &mut meter) { /* как сейчас */ }
let pages = PageSource::new(db, img);
p.diagnostics.extend(vect_deobf::deobf(&mut p.value, ssa, Some(&pages), &mut meter));
```

MBA (спек §4), **не** дублировать B2 `mba` / `mul-pow2`:

- `(x & y) + (x | y) → x + y` (+ коммутации)
- `(x | y) - (x & y) → x ^ y` (+ коммутации)

Каждое — eval vs SSA на 8 `states()`, саботаж ломает. `Meter::spend_egraph`. Не переносить `high_simplify::rules`.

- [ ] **Step 1: RED** `mba_and_or_folds_to_add_and_matches_ssa` — крейта нет, не компилируется.
- [ ] **Step 2: GREEN.** `high()` зовёт `deobf`. leftover High списки не трогать.
- [ ] **Step 3: Commit** `feat(deobf): crate + MBA package; high() calls deobf`

Ворота: fmt, clippy `-D warnings`, `cargo test -p vect-deobf`, `cargo test -p vect-decomp` (leftover_sf), `cargo test -p vect-db --test high_gate` если тронут запрос.

---

### Task 2: opaque — `trap_opaque` → `x+5`, oracle3 = 0

**Files:** `crates/vect-deobf/src/opaque.rs`, tests; `crates/vect-db/tests/oracle3_gate.rs` (pin ловушки); `structure_gate.rs` если есть assert «обе руки живы».

**Interfaces:** внутри `deobf` после MBA. Алгебра: `x*(x+1)` чётно → `% 2 == 0` истинно на int. Мёртвую руку `Branch`/`If` удалить. Без z3.

TDD: синтетика `if ((x*(x+1))%2==0) return x+5; else return junk` → High без junk-константы `0x5A5A`. Корпус: `traps-{x64,x86}-Od.exe` `trap_opaque` — `decompile` не содержит `5A5A` / `0x5a5a`; oracle3 = 0 (EAX) на 8 состояниях.

После успеха: `done: true`; диагностика `OpaquePredicate` с message содержащим `recovered`.

- [ ] **Step 1: RED** `trap_opaque_decompile_is_x_plus_5` (сейчас else жив).
- [ ] **Step 2: GREEN.** oracle3 `trap_opaque` × x64/x86 Od = 0 если `cl`.
- [ ] **Step 3: Commit** `feat(deobf): opaque predicates; trap_opaque oracle3=0`

Ворота: fmt, clippy, `vect-deobf`, focused oracle3/structure. leftover списки не трогать.

---

### Task 3: jump-table successors, overlap путь, `trap_indirect`

**Files:** CFG и/или High: `crates/vect-analysis/src/cfg_recovery.rs` и/или `vect-deobf` чтение таблицы через `CodeSource`; `crates/vect-analysis/tests/*`; `vect-deobf` indirect; `structure_gate.rs` `trap_indirect`.

**Поведение (спек §6, §9):**

1. `BranchInd` / селектор-индекс в таблицу в образе: слоты, чей адрес **внутри той же функции**, — преемники блока (CFG рёбра и руки, которые High/`Switch` уже ждут). Discovery `jump_table`/`rva_table` не ломать.
2. `trap_overlap`: исполняемый `jmp` на `+3` даёт семантику `x+1`; не hang; oracle3 = 0 если компилируется.
3. `trap_indirect`: таблица четырёх указателей → C с четырьмя целями (`ind_a`… или `sub_<addr>`), не единственный `__opaque`. oracle3 = 0 или именной skip с why в `named_oracle3_skip_3`.

Не обещать 3 = 0 на всех `switch-*`. Если skip снимается — журнал. lua Goto не нулить.

- [ ] **Step 1: RED** `trap_indirect_decompile_names_the_four_targets`; CFG/High `trap_flatten` видит шесть case (pin, если уже есть — тест закрепляет).
- [ ] **Step 2: GREEN.** overlap не hang; indirect не `__opaque` один.
- [ ] **Step 3: Commit** `feat(deobf,analysis): jump-table edges, overlap path, indirect table`

Ворота: fmt, clippy, `vect-analysis`, `vect-deobf`, `structure_gate` ловушки. leftover не расширять.

---

### Task 4: unflatten — `trap_flatten` → `3x+1`, oracle3 = 0

**Files:** `crates/vect-deobf/src/unflatten.rs`; `structure_gate.rs` (`trap_flatten_is_a_loop_and_switch_with_flattening_diagnostic` — инвертировать: recovered C / нет диспетчера как единственного смысла); `oracle3_gate.rs`.

Детектор B3 (`Flattening`, цикл+Switch+state const) — вход. Сшить `0→3→2→5→1→4`. High без диспетчерского цикла. `eval_high` = SSA на 8 состояниях. `decompile` компилируется; 3 = 0 vs `traps-*-Od.exe` `trap_flatten`.

Диагностика `Flattening` + `recovered`. `done: true`. Не доказали — диспетчер остаётся, `done: false`, без лжи «развернули».

- [ ] **Step 1: RED** `trap_flatten_decompile_is_3x_plus_1` (сейчас switch-диспетчер).
- [ ] **Step 2: GREEN.** oracle3 × x64/x86 Od = 0. Обновить B3-тест.
- [ ] **Step 3: Commit** `feat(deobf): unflatten trap_flatten; oracle3=0`

Ворота: fmt, clippy, `vect-deobf`, `structure_gate`, `oracle3_gate` flatten. leftover не трогать.

---

### Task 5: VM корпуса — `trap_vm` → `(x+2)*3`, oracle3 = 0

**Files:** `crates/vect-deobf/src/vm.rs`; `structure_gate.rs` vm-тест; `oracle3_gate.rs`.

Интерпретация байткода `code[]` конкретным прогоном хендлеров / `vect-vir-interp`, бюджет `Meter`, память = образ + стек VM. Не remu `Engine`. Не коммерческий VMP.

Результат High: выражение эквивалента `(x+2)*3`. 2′ на live_out. oracle3 = 0 × x64/x86 Od. Диагностика `VmDispatcher` + `recovered`. Нет байткода в страницах (dmp дырка) — `Partial`, диспетчер остаётся.

- [ ] **Step 1: RED** `trap_vm_decompile_is_x_plus_2_times_3`.
- [ ] **Step 2: GREEN.** oracle3 = 0. Обновить B3-тест «не развернули».
- [ ] **Step 3: Commit** `feat(deobf): recover trap_vm bytecode; oracle3=0`

Ворота: fmt, clippy, `vect-deobf`, `structure_gate`, `oracle3_gate` vm.

---

### Task 6: CLI + MCP 31 + тотальность ловушек

**Files:** `crates/vect-cli/src/main.rs`, CLI tests; `crates/vect-mcp` tools + `docs/mcp.md` + `docs_test` 30→31; journal.

`vectre deobf <image> <addr>` — текст диагностик (recovered) и краткий C/`high`; MCP `deobf` зеркало. `decompile` уже идёт через `high()` — отдельной кнопки «включить G» нет.

Тотальность: все `trap_*` `decompile` в Default, 0 паник (как B4 Task 6, плюс 3=0 на opaque/flatten/vm).

Журнал: oracle3 ловушки; switch-* skip снят или нет; leftover High 11 / 2″ 4 не изменились.

- [ ] **Step 1: RED** `docs_test` 31.
- [ ] **Step 2: GREEN.** CLI+MCP. Не `cargo build -p vect-mcp --release`.
- [ ] **Step 3: Commit** `feat(cli,mcp): deobf query; MCP 31`

Ворота: fmt, clippy workspace `-D warnings`, `docs_test` 31, focused MCP/CLI, `decomp_query_test` ловушки.

## Не в плане

E UI, H, коммерческий VMP, z3, Fastcall/.pdata, comments/redo, lua 5.5.1, перенос B2 egg-правил.
