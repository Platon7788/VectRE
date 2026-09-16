# Стадия B4 — печать C, спаны, оракул 3 (Engine + .text)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `decompile(f)` печатает компилируемое подмножество C из `Structured`, со спанами; оракул 3 = `cl /Od /c` → COFF `.text` в `remu64::Engine` vs оригинал; на конструкторах компиляция и 3 = 0.

**Architecture:** Ядро текста — `vect_decomp::emit_c` (нет salsa, нет цикла с `vect-print`). `vect-print::decompile` — заголовок CLI. Запрос в `vect-db` зовёт `emit_c`. Оракул 3 — тесты/`xtask`, не запрос (R12). Remu **не** DLL: `.obj` → `.text` → `Engine`. rdex не нужен.

**Tech Stack:** Rust 1.98, edition 2024; `cl /Od /TC`; `object` для COFF; `remu64` path, тот же `iced-x86 1.21`.

**Spec:** `docs/superpowers/specs/2026-09-15-stage-b4-c-print-design.md`

## Global Constraints

- salsa только в `vect-db`. `emit_c` в `vect-decomp`. rayon нигде.
- Не `cargo build -p vect-mcp --release`. Не копипаста remu. Не DLL/rdex (H).
- Наш C всегда `cl /c /Od /TC`. Касты размера на каждой арифметике (`(uint8_t)(a0 + 1)`).
- Не чинить leftover High 11 и named 2″ 4; копировать списки в skip оракула 3.
- Не DREAM 0-goto. Не struct/float (C). Не UI. Не G.
- Ветка `stage-b4`. Коммит на задачу.
- Ворота: `fmt`, clippy workspace `-D warnings`, `cargo test -p vect-decomp`, workspace exclude vect-db, `vect-db --release` (на задачах с corpus). Нет `cl` — oracle3 `#[ignore]` + журнал; конструкторы с `cl` — fail.

## Файлы

```
crates/vect-decomp/src/c_print.rs          # Span, Decompiled, emit_c
crates/vect-decomp/src/lib.rs
crates/vect-decomp/tests/c_print_test.rs
crates/vect-print/src/lib.rs               # decompile() заголовок + text
crates/vect-print/tests/c_print_header_test.rs
crates/vect-db/src/decomp_query.rs         # decompile query
crates/vect-db/src/lib.rs
crates/vect-cli/src/main.rs
crates/vect-mcp/src/tools/{mod.rs,args.rs}, docs/mcp.md, tests
crates/vect-db/tests/oracle3_gate.rs
crates/vect-db/Cargo.toml                  # dev-dep remu64, object
xtask/src/roundtrip.rs                    # optional CLI wrapper
xtask/src/ghidra.rs                       # наш goto/1000
docs/superpowers/journals/2026-09-15-stage-b4-journal.md
```

Цикл `vect-print` → `vect-db` не трогать: запрос **не** зовёт `vect-print`.

---

### Task 1: `emit_c` — золотой `if` и спаны

**Files:**
- Create: `crates/vect-decomp/src/c_print.rs`
- Modify: `crates/vect-decomp/src/lib.rs` (`pub mod c_print; pub use c_print::{Decompiled, Span, emit_c}`)
- Create: `crates/vect-decomp/tests/c_print_test.rs`
- Create: journal

**Interfaces:**
```rust
pub struct Span { pub line: u32, pub col_start: u32, pub col_end: u32, pub addrs: Vec<u64>, pub expr: Option<ExprId> }
pub struct Decompiled { pub text: String, pub spans: Vec<Span>, pub diagnostics: Vec<Diagnostic> }
pub fn emit_c(high: &HighFunc, st: &Structured, sig: &Signature, addr: u64, bits: u32) -> Decompiled
```
Пустой `Structured` → `/* empty */` + `#include <stdint.h>`. Имена `sub_{addr:X}`. Типы `uintN_t` из `TypeHint`. Параметры из `sig` + `VarOrigin::Param`.

Золото (ручной If как `structure_print_test`, v0 param a0 unsigned 8, return v1/v2):

```c
#include <stdint.h>
uint8_t sub_140001000(uint8_t a0) {
    uint8_t v1;
    uint8_t v2;
    if (a0) {
        return v1;
    } else {
        return v2;
    }
}
```

(точные пробелы — как в тесте; `\n`.) У `if` и обоих `return` есть Span, `line >= 1`. Нет `{` без `if`.

- [ ] **Step 1: RED** `an_if_emits_the_spec_gold_c` + `an_if_has_spans_for_if_and_returns`.
- [ ] **Step 2:** типы + `emit_c` только If/Return/Seq.
- [ ] **Step 3: GREEN** + fmt/clippy/`vect-decomp`. Журнал §1. Коммит: `feat(decomp): emit_c — золотой if и спаны`

---

### Task 2: все `Region` и касты размера

**Files:** `c_print.rs`, `c_print_test.rs`

**Interfaces:** While, DoWhile, For, Switch (fall = нет `break`), Break, Continue, Goto+метка `L_n`, Opaque → `void __opaque_0xADDR(void);` + вызов. Арифметика: `(uint8_t)(a0 + (uint8_t)1)` если op size 1. `!text.contains("uint8_t a0 + 1")` без каста.

- [ ] **Step 1: RED** тесты: while, do, switch fall, goto, opaque, `uint8_t add` с кастом.
- [ ] **Step 2: GREEN.** Коммит: `feat(decomp): emit_c — циклы, switch, goto, касты`

---

### Task 3: запрос, CLI, MCP 26→27

**Files:** `decomp_query.rs`, `lib.rs`, `vect-print`, CLI, MCP, `docs/mcp.md`, tests stdio/docs/mirror, `decomp_cli_test.rs`

**Interfaces:**
```rust
#[salsa::tracked(returns(ref))]
pub fn decompile<'db>(db: &'db dyn Db, img: ImageInput, f: Function<'db>) -> Partial<Decompiled>;
pub fn decompile_text(path: &str, bits: u32, addr: u64, d: &Partial<Decompiled>) -> String;
```
Запрос: как `structure` — отказ Low → empty + Refusal; иначе `emit_c(&high.value, &st.value, &sig.value, addr, bits)`, слить diagnostics, `done` = оба done.

CLI копирует `high`: не-код `bail!`; иначе `print!("{}", decompile_text(...))`.

MCP `decompile`, `DecompileOut { addr, done, diagnostics, span_count }`, `both`. Tools 27.

- [ ] **Step 1: RED** docs_test len 27 + print header test.
- [ ] **Step 2:** запрос + CLI smoke `cond-x64-Od` `sign` содержит `if (` и `#include <stdint.h>`, нет `then:`.
- [ ] **Step 3: GREEN** workspace exclude vect-db + `vect-db --release --test decomp_query_test` если добавите. Коммит: `feat(cli,mcp): decompile — печать C, подкоманда, инструмент`

---

### Task 4: оракул 3 — `.obj` → `.text` → Engine + контроль ABI

**Files:**
- Create: `crates/vect-db/tests/oracle3/mod.rs` (cl, COFF, remu)
- Create: `crates/vect-db/tests/oracle3_gate.rs`
- Modify: `crates/vect-db/Cargo.toml` — `object`, `remu64` **dev-dependencies**
- Modify: workspace `Cargo.toml` — `object = "0.36"` если ещё нет

**Interfaces:**
```rust
fn cl_od_obj(src: &str, bits: u32) -> Result<Vec<u8>, String>; // .text bytes
fn run_text(text: &[u8], bits: u32, seed: &State) -> Result<(u64, Vec<u8>), String>; // ret + DATA page
```
CODE = `0x1_0000` как lift oracle. DATA/PAGE как `vect_vir_interp::states`. x64: RSP 16-aligned, shadow 0x20. Seed RCX = a0 для одного uint-аргумента.

COFF: мапить **все** секции (`.text`, `.rdata`, `.data`, `.bss`), применить relocs, VirtualSize > raw → нули. Без `.rdata`+reloc `switch` в 3 не взлетит. Виртуализированные секции VMP оригинала — не мапить в obj; skip.

**Контроль шима:** исходник `corpus/src/cond.c` функции `sign` скомпилировать `/Od` (извлечь только `sign` — или весь TU с `static` остальными? Проще: временный `.c` только с телом `sign` из исходника). Прогнать vs `cond-x64-Od.exe` `sign` на 8 состояниях: EAX совпадает. Если нет — чинить обвязку, не принтер.

Саботаж: C с переставленным `if` → diverge.

Нет `cl`: `#[ignore]` + eprintln. Искать cl как `xtask corpus`.

- [ ] **Step 1: RED** `original_sign_c_matches_cond_x64_od_exe_on_eight_states`.
- [ ] **Step 2:** cl + object + remu. **Не DLL.**
- [ ] **Step 3: GREEN.** Журнал: путь cl, контроль ABI 0. Коммит: `test(db): oracle3 — Engine+.text и контроль ABI на sign`

---

### Task 5: конструкторы — компиляция и 3 = 0

**Files:** `oracle3_gate.rs`, journal

Для каждой золотой функции B3 на `cond`/`loops`/`switch` × хотя бы `x64-Od` и `x64-O2` (полная матрица 18 бинарей — в том же тесте, x86 если контроль ABI x86 готов): `decompile` → `cl /Od` ok → 3 vs оригинал 32 состояния, EAX+DATA, 0 diverge. Текст содержит `if`/`while`/`do`/`switch` по таблице B3. `goto.c`: 3 = 0, `goto` только где дерево Goto.

Skip: leftover High 11, named 2″ 4, `done == false` (на конструкторах не должны срабатывать).

- [ ] **Step 1: RED** `sign_on_cond_x64_od_compiles_and_oracle3_is_zero`.
- [ ] **Step 2:** довести `emit_c` пока 3 зелёный. Саботаж принтера ловится.
- [ ] **Step 3:** матрица. Журнал числа. Коммит: `test(db): oracle3 — конструкторы cl и 3=0`

---

### Task 6: lua журнал, compare-ghidra, ловушки

**Files:** `oracle3_gate.rs` (lua доля `#[ignore]` или отдельный тест), `xtask/src/ghidra.rs`, trap smoke `decomp_query_test` / gate, journal

- lua: посчитать compiled / oracle3-same / uncompiled; журнал; **не** fail на ненуле uncompiled.
- `compare-ghidra`: столбец наш `goto`/1000 по `emit_c` на первых N.
- Все `trap_*`: `decompile` без паники; flatten/vm текст содержит `switch` и не является линейным `return n * 3 + 1` единственным телом.

- [ ] **Step 1–3.** Коммит: `feat(xtask): compare-ghidra наш goto/1000; oracle3 lua+traps журнал`

## Покрытие спека

| § | Задача |
|---|---|
| 2.1 конструкторы | 5 |
| 2.2 тотальность / skip lists | 3, 5, 6 |
| 2.3 lua + goto/1000 | 6 |
| 3 emit_c / имена / касты / opaque | 1–2 |
| 4 спаны | 1 |
| 5 Engine+.text / /Od / контроль ABI | 4 |
| 6 CLI/MCP 27 | 3 |
| 8 не-цели | ни одна |

## Не в этом плане

H/rdex DLL, типы C, UI, G, починка 11+4 leftover, Lua 5.5.1.
