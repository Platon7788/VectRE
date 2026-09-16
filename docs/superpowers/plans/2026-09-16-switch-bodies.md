# Jump-table case bodies — oracle3 switch-* Od

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development. Steps use checkbox (`- [ ]`) syntax.

**Goal:** `Region::Switch` arms for MSVC jump-table are the **case bodies** (e.g. `return 10`), not dummy `Return dest` (ImageBase / slot address). `oracle3` on `switch-*-Od.exe` constructors = 0. Then UI.

**Spec authority:** `docs/superpowers/specs/2026-09-16-stage-g-deobf-design.md` §6 (CFG edges exist). Comment in `emit_table_arm` is **stale**: CFG now enters dests. High still emits `Return` for `BranchInd`; dest blocks exist as SSA/High copies of CFG succs.

**HEAD:** `master` `0f9a256`. Branch `stage-switch-bodies`. No worktree. remu64 not edited.

## Global Constraints

- leftover High 11 / named 2″ list length **not grown**. lua Goto 104 not zeroed.
- trap_opaque / flatten / vm oracle3 stays 0.
- 2′ / 2″ unnamed stay 0.
- Do not `cargo build -p vect-mcp --release`. No UI this branch.
- `SWITCH_B3_WHY` skip **removed only** for constructors that measure 3=0. Remaining skip stays named with a new why, not silent.
- Fastcall / `.pdata` / comments not this branch.

---

### Task 1: emit dest High blocks as jump-table arms

**Files:** `crates/vect-decomp/src/structure_build.rs` (`is_jump_table`, `emit_table_arm`, `emit_switch`); tests `structure_gold_test.rs` / `structure_eval_test.rs`; `crates/vect-db/tests/oracle3_gate.rs`.

**Behavior:**

`emit_table_arm(table, dest)`:

- If `dest` maps to a High `BlockId` via `block_at` **and** that block is not the dispatcher `table` → `arm(dest_block)` (same stop/join as cmp-switch arms). Do **not** seq the dispatcher `Return dest` leaf (that `Left`s the address).
- Else keep today's dummy `Return dest` (dest not in High).

`is_jump_table` may stay. Do not treat recovered flatten/vm High (no dispatcher Switch) specially — they never hit this path.

**TDD:**

- RED: High two-block: dispatcher `Return(Const(succ.start))`, succ returns 10. Structure Switch arm eval / C is **10**, not the dest address.
- GREEN: `oracle3_constructor("switch-x64-Od.exe", "dense")` and x86 Od = 0 if `cl`. Then `sparse`, `fall`, `ranges`, `chained` Od both arches. Drop `SWITCH_B3_WHY` for those that pass. O1/O2: measure; keep named skip if 3≠0.

- [ ] **Step 1: RED** dest-body eval / `dense` oracle3 (currently skip or 9/32).
- [ ] **Step 2: GREEN.** leftover High 11 / 2″ unnamed 0 / flatten vm oracle3 0.
- [ ] **Step 3: Commit** `fix(structure): jump-table switch arms are dest bodies`

**Gates:** fmt, clippy `-D warnings`, `cargo test -p vect-decomp`, `structure_gate` unnamed 0, `oracle3_gate` switch Od. leftover_sf.

---

### Task 2: leftover lists + journal

**Files:** `oracle3_gate.rs` `SWITCH_B3_WHY` / `named_oracle3_skip_3` / `oracle3_skip_3_is_named_not_silent`; journal.

If all Od constructors 3=0: skip only remaining O1/O2 if any, with why. If some Od still skip: named why dump-backed. `leftover_lists_are_copied_not_expanded` High 11 / NAMED_2PP length as in file (do not grow).

- [ ] **Step 1:** lists match measured skips.
- [ ] **Step 2: Commit** `test(oracle3): switch Od bodies; named leftover only if 3≠0`

**Gates:** `oracle3_gate` skip test; `cargo test -p vect-db --release --test oracle3_gate -- --test-threads=1`.

## Не в плане

E UI, H, egg MBA, overlay `(image_id, rva)`, trap_indirect callee bodies.
