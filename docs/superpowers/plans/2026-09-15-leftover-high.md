# Горизонт 0A — leftover High: Piece/ZExt, xmm, SP-temp, OutOfFuel

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Снять именной список `high_gate::is_named_leftover` (22 lua): High vs SSA по `live_out` unnamed 0. Затем пересчитать 14 named 2″ — это задача 4, не смешивать с ядром High.

**Architecture:** Дырки B2: свёрнутый `Piece`/`IntZExt` не пишет слот; xmm LiveOut не write-through; SP-temp свёрнут; цикл без записи счётчика — `OutOfFuel`. Чинить `build_high` / `eval_high`. Не трогать structure, пока список High не стабилен. `leftover_sf` не ломать (не писать сквозь каждый свёрнутый Assign).

**Tech Stack:** Rust 1.98, edition 2024; тесты `high_eval_test` / `high_test` + `high_gate` release.

**Spec:** B2 журнал (задача 6 fix), `docs/superpowers/plans/2026-09-15-after-b3.md`.

## Global Constraints

- salsa только в `vect-db`. rayon нигде.
- Не `cargo build -p vect-mcp --release`.
- Не править `NAMED_2PP_PAIRS` до задачи 4. Не править lua Goto leftover.
- `leftover_sf` и синтетика B2 (`add eax,1`, egg) остаются зелёными.
- LiveOut регистра — использование; не write-through каждого свёрнутого Assign (SF).
- Безымянный промах `high_gate` — ошибка. Имена снимать только когда функция зелёная. Why на оставшееся имя, не потолок числа.
- Ветка `after-b3` от текущего master. Коммит на задачу.
- Ворота: `fmt`, clippy workspace `-D warnings`, `cargo test -p vect-decomp`, `cargo test -p vect-db --release --test high_gate` (задачи 1–3 — focused + снятие имён; задача 3 — полный leftover 0).

Список сейчас (`high_gate.rs`, без `_`): lua-x64-O2 14 имён, lua-x64-Od 8, lua-x86-O2 `luaS_init`. Журнал писал 23 — считать факт `matches!`.

---

### Task 1: Piece / IntZExt пишет LiveOut

**Files:**
- Modify: `crates/vect-decomp/src/high.rs` (write-through свёрнутого Piece/ZExt в GPR LiveOut)
- Modify: `crates/vect-decomp/tests/high_eval_test.rs` или новый `high_leftover_test.rs`
- Modify: `crates/vect-db/tests/high_gate.rs` — снять имена, которые стали Same
- Modify: `docs/superpowers/journals/2026-09-15-leftover-high-journal.md` (создать)

**Interfaces:**
- Consumes: `build_high`, `eval_high`, `stmt` Assign, `ExprKind::{Op Piece, IntZExt, SubPiece}`
- Produces: свёрнутый `SubPiece(ZExt(x),0)` / `Piece` в слот LiveOut оставляет Assign (или eval пишет слот), 2′ зелёный. `leftover_sf` без лишней записи SF.

Синтетика: SSA, которая делает `movzx eax, cl; ret` или `mov al, 1` с live EAX — High не должен терять запись в EAX/RAX vs `run_ssa` на 8 состояниях.

- [ ] **Step 1: RED.** `piece_or_zext_to_eax_matches_ssa_on_eight_states` — High EAX ≠ SSA, пока нет write-through.

```rust
#[test]
fn movzx_eax_cl_ret_matches_ssa_eax_on_eight_states() {
    let ssa = build(64, |a| { a.movzx(eax, cl)?; a.ret() });
    let high = from_ssa(&ssa);
    for st in states().iter().take(8) {
        let (s, h, ms, mh) = run_pair(&ssa, &high, st);
        assert!(s.is_ok() && h.is_ok());
        assert_eq!(ms.read(EAX), mh.read(EAX), "{st:?}");
    }
}
```

Если `movzx` уже зелёный — взять `mov al, cl` / `Piece` ширины 1 в EAX и зафиксировать RED на том, что реально расходится (один dump `lua_pushnumber` Od: слот + `what`).

- [ ] **Step 2: Реализация write-through** только для Piece/ZExt/SubPiece в GPR LiveOut. Не все свёрнутые Assign.

- [ ] **Step 3:** `cargo test -p vect-decomp --test high_eval_test leftover_sf` зелёный. `high_gate` release: снять из `is_named_leftover` те `(bin,func)`, что стали Same. Журнал: сколько сняли.

- [ ] **Step 4: Коммит** `fix(decomp): high — Piece/ZExt LiveOut write-through`

---

### Task 2: xmm LiveOut и SP-temp

**Files:**
- Modify: `high.rs` / `high_eval.rs`
- Modify: `high_leftover_test.rs`
- Modify: `high_gate.rs`

**Interfaces:**
- xmm LiveOut: как GPR — свёрнутый Copy/φ в xmm слот оставляет Assign; eval пишет 16 байт слота.
- SP-temp: значение, живущее как temp от SP (не кадр Frame), свёрнутое в дерево адреса — запись в регистр-результат (lea-like) не теряется, если слот LiveOut.

Синтетика xmm: `movaps xmm0, xmm1; ret` (или `movsd`) — High XMM0 = SSA на 8 состояниях (`Varnode` xmm0 offset из `Abi`).

Синтетика SP-temp: `lea rax, [rsp+8]; ret` — RAX совпадает; `leftover_sf` зелёный.

- [ ] **Step 1: RED** два теста.
- [ ] **Step 2: GREEN** + снять имена `high_gate`.
- [ ] **Step 3: Коммит** `fix(decomp): high — xmm LiveOut и SP-temp write-through`

---

### Task 3: OutOfFuel / счётчик цикла + leftover 0

**Files:**
- Modify: `high.rs` / `high_eval.rs` (запись счётчика цикла, который SSA пишет каждый оборот)
- Modify: `high_gate.rs` — цель: `is_named_leftover` всегда false или пустой `matches!`
- Journal

Если цикл High не пишет φ-счётчик, `eval_high` крутит 5000 и `OutOfFuel`, SSA `Left`. Write-through LiveOut на latch (как B2 rcx increment). Не ставить FUEL выше 5000.

- [ ] **Step 1:** dump оставшихся имён (`what` OutOfFuel vs слот). RED синтетика: `xor ecx,ecx; L: inc ecx; cmp ecx, n; jl L; ret` — High ECX = SSA, оба `Left`.
- [ ] **Step 2: GREEN.** `cargo test -p vect-db --release --test high_gate -- --nocapture`: leftover **0**. Если имя осталось — why в комментарии у пары, не потолок.
- [ ] **Step 3: Коммит** `fix(decomp): high — цикл пишет счётчик; leftover 2′ unnamed 0`

---

### Task 4: пересчёт 14 named 2″

**Files:**
- Modify: `crates/vect-db/tests/structure_gate.rs` `NAMED_2PP_PAIRS` / `named_2pp_why`
- Не менять ядро structure, **пока** пересчёт не покажет, что имена всё ещё расходятся после High-фикса. Если расходятся — точечный фикс дерева (не та ветка / лишний store), why+иголка.

- [ ] **Step 1:** `cargo test -p vect-db --release --test structure_gate named_2pp` и полный 2″. Вычеркнуть имена, ставшие Same.
- [ ] **Step 2:** если unnamed 2″ > 0 или named не пуст — фикс `structure_build`/`eval` только на dump `what`. Предпочесть 0 named.
- [ ] **Step 3:** конструкторы/ловушки зелёные. Коммит `fix(decomp): structure — 2″ leftover after High write-through`

Не трогать lua Goto 104.

## Не в этом плане

B4 C, оракул 3, типы, G, Lua 5.5.1, Fastcall/.pdata.
