# Стадия C — типы, PDB, ординалы, minidump

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** PDB и вывод типов в `emit_c` (`struct point` / `a0->x`); ординалы экспорта — затравки функций; minidump — read-only `Image` через rdex. GUI нет. remu64 не править.

**Spec:** `docs/superpowers/specs/2026-09-16-stage-c-types-design.md`

## Global Constraints

- salsa только в `vect-db`. `vect-types` без salsa. rayon нигде.
- Не копипаста remu/rdex. Minidump — вызов rdex API.
- Не `cargo build -p vect-mcp --release`. Не UI. Не G/H (вызов из dmp, hash-IAT).
- leftover High 11 / named 2″ 4 / switch 3 skip не «чинить» здесь, не расширять без why.
- Ветка `stage-c-types`. Коммит на задачу.
- Ворота: `fmt`, clippy `-D warnings`, focused tests, `cargo test -p vect-decomp`, `vect-db --release` на задачах с корпусом. oracle3 `manhattan` = 0 если `cl` есть.

---

### Task 1: Ординалы экспорта — в тип и в затравки

**Files:** `crates/vect-image/src/exports.rs`, `crates/vect-image/tests/*`, `discover` seeds (где `exports()` кормит функции).

**Interfaces:**
```rust
pub struct ExportedSymbol { pub name: String, pub addr: u64, pub ordinal: u16 }
```
`NumberOfFunctions` / AddressOfFunctions: слот без имени → `name: format!("ord_{ordinal}")` или пустое имя + ordinal. Форвардеры skip. x86 `discover_functions` сеет и безымянные ординалы.

- [x] **Step 1: RED** фикстура PE с экспортом только по ординалу → сейчас теряется; тест `an_ordinal_only_export_is_a_function_seed`.
- [x] **Step 2: GREEN.** Коммит: `feat(image): export ordinals are function seeds`

---

### Task 2: Minidump как Image; .sys = PE

**Files:** `crates/vect-image/src/minidump.rs` (или `open` sniff `MDMP`), tests. rdex path already.

**Interfaces:** `Image::open` / `open_bytes`: если сигнатура minidump — rdex loader, иначе PE. Секции, `bytes_at`, модули. Битый дамп → `ImageError`, не panic. `.sys`: тот же PE; тест `Image::open` на PE с subsystem native **или** комментарий+тест что native subsystem не отказ.

- [x] **Step 1: RED** `a_truncated_minidump_is_an_error_not_a_panic`; `a_minidump_fixture_yields_mapped_bytes` (фикстура rdex tests, не копировать 1000 строк — `rdex` public API).
- [x] **Step 2: GREEN.** Коммит: `feat(image): minidump as read-only Image via rdex`

---

### Task 3: `vect-types` + PDB TPI для `structs.c`

**Files:** new `crates/vect-types`, `vect-symbols` TPI helpers, workspace Cargo.toml (`pdb2` already).

**Interfaces:**
```rust
pub struct TypeStore { /* arena */ }
impl TypeStore {
    pub fn from_pdb(bytes: &[u8]) -> Result<Self, …>
    pub fn get(&self, id: TypeId) -> &Type
}
```
`structs-x64-Od.pdb`: тип `point` size 8, fields x@0 i32, y@4 i32.

- [x] **Step 1: RED** `point_from_structs_pdb_has_x_and_y`.
- [x] **Step 2: GREEN.** Коммит: `feat(types): PDB TPI structs for point/mixed/node`

---

### Task 4: Вывод типов по Load/Store без PDB

**Files:** `vect-decomp` or `vect-types` `infer(high) -> TypeStore`

Каждый `Load`/`Store` `base+const` размера n → поле `f{offset}` на struct параметра. Не ломать `leftover_sf`.

- [x] **Step 1: RED** синтетика `mov eax, [rcx]; ret` → Ptr to struct { f0: i32 }.
- [x] **Step 2: GREEN.** Коммит: `feat(decomp): infer struct fields from High loads`

---

### Task 5: `emit_c` с типами; oracle3 `manhattan`

**Files:** `c_print.rs`, `c_print_test.rs`, `oracle3_gate.rs` (structs)

С PDB: `struct point` + `a0->x`. Без PDB: `a0->f0` или смещение, но **компилируется**. `manhattan` 3=0 на `structs-x64-Od` (и x86 если ABI готов).

- [x] **Step 1: RED** gold C fragment for `point`.
- [x] **Step 2:** `emit_c(..., types: Option<&TypeStore>)`.
- [x] **Step 3:** oracle3. Коммит: `feat(decomp): emit_c prints struct fields; manhattan oracle3=0`

---

### Task 6: запрос `types`, MCP 27→28, decompile с PDB

**Files:** `decomp_query.rs`, MCP, `docs/mcp.md`, tests.

`types(f)` не цикличный. Нет PDB → inferred. `decompile` передаёт store в `emit_c`. Tools 28.

- [ ] **Step 1: RED** docs_test 28 + `manhattan` decompile contains `struct point`.
- [ ] **Step 2: GREEN.** Коммит: `feat(cli,mcp): types — запрос и инструмент; decompile с PDB`

## Не в плане

E UI, D, G, H (вызов из dmp), hash-IAT, Fastcall CFG, C++ RTTI.
