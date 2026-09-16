# Стадия D — vect-project, redb, rename, undo

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans.

**Spec:** `docs/superpowers/specs/2026-09-16-stage-d-project-design.md`

## Global Constraints

- salsa не в redb. Только входы. `redb` 4.2 workspace.
- Не UI. Не remu64 правки. Не `cargo build -p vect-mcp --release`.
- Ветка `stage-d-project`. Коммит на задачу.
- Ворота: fmt, clippy `-D warnings`, `cargo test -p vect-project`, focused MCP.

---

### Task 1: пустой проект create/open

**Files:** new `crates/vect-project`, workspace Cargo.toml.

```rust
pub struct Project { /* redb Database */ }
impl Project {
    pub fn create(path: &Path) -> Result<Self, Error>
    pub fn open(path: &Path) -> Result<Self, Error>
}
```

- [ ] RED `a_created_vectre_can_be_reopened`. Truncated file → Error not panic.
- [ ] GREEN. Коммит: `feat(project): redb create/open empty .vectre`

---

### Task 2: список образов

`add_image(path, pdb)`, persist, reopen. sha256 входа.

- [ ] RED `added_image_survives_reopen`.
- [ ] GREEN. Коммит: `feat(project): persist image paths and pdb sidecar`

---

### Task 3: rename overlay

`rename_function(addr, name)`, `name_of(addr) -> Option<&str>`. Reopen keeps name.

- [ ] RED `rename_survives_reopen`.
- [ ] GREEN. Коммит: `feat(project): function rename overlay`

---

### Task 4: undo

Append-only ops. `undo()` restores previous name. Crash-safe transaction.

- [ ] RED `undo_rename_restores_old_name`.
- [ ] GREEN. Коммит: `feat(project): undo via append-only op log`

---

### Task 5: CLI + MCP

`vectre project new|open|add`. MCP `project_open` / `project_save` → tools 30. `functions`/`decompile` используют overlay имён если проект открыт в workspace.

- [ ] RED docs_test 30.
- [ ] GREEN. Коммит: `feat(cli,mcp): project — redb, rename overlay, undo`

## Не в плане

E UI, G, H, хранение SSA, multiuser.
