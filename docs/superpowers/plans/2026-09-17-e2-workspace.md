# E2 — граф, xrefs, поиск, RVA overlay, импорт-вкладка

> **For agentic workers:** Use superpowers:subagent-driven-development.

**Spec:** `docs/superpowers/specs/2026-09-17-e2-workspace-design.md`
**HEAD:** `master` `19beab9`. Branch `stage-e2-workspace`. No worktree. remu64 not edited.

## Global

- salsa not on UI thread. leftover High 11 / named 2″ not touched.
- New queries = CLI + MCP mirror. `docs_test` tool count when MCP grows.
- Not eframe. egui 0.36.2 signatures from pinned source.
- Not `cargo build -p vect-mcp --release`.

---

### Task 1: overlay VA→RVA in CLI/MCP

**Files:** `vect-cli` `project_rename` / `load_overlay`; `vect-mcp` overlay; tests `project_cli_test.rs` `project_test.rs`.

If `addr >= image.base()` store `addr - base`, else store `addr`. Lookups by RVA. Pin: rename PDB VA of `sign`, `name_of(id, rva)` and `functions --project` show the name.

Commit: `fix(cli,mcp): overlay keys are RVA`

Gates: fmt, clippy `-D warnings`, `cargo test -p vect-cli --test project_cli_test`, `cargo test -p vect-mcp --test project_test`, `cargo test -p vect-project`.

---

### Task 2: CFG graph pane

Worker snapshot includes cfg blocks `{start,end,succs}`. UI draws layered boxes (Y = RPO, X = 0/1). Click block → `select_listing(start)`. Back-edges styled. Tests without window: snapshot has edges; `select_graph_block` sets listing highlight.

Commit: `feat(ui): CFG graph pane from cfg query`

Gates: `cargo test -p vect-ui`, clippy, fmt.

---

### Task 3: xrefs

CLI `vectre xrefs <image> <addr>` prints callers/callees from `call_graph`. MCP `xrefs`. UI panel: from/to of current function; click → `select_function`. No data xrefs (honest label).

Commit: `feat(cli,mcp,ui): code xrefs from call_graph`

Gates: focused CLI/MCP, `vect-ui` tests, `docs_test` if tool count 32.

---

### Task 4: search + hex table

Worker `Job::Search`. Modes name/string/insn/hex/pattern; comment = overlay names only. Hex pane `TableBuilder`. Results click → function or listing. CLI `vectre search`. MCP `search`.

Commit: `feat(cli,mcp,ui): search name/string/insn/hex/pattern`

Gates: `docs_test` 33 if both tools, `vect-ui`, clippy, fmt.

---

### Task 5: import click → sibling tab

Parse `mod!name` / `mod!OrdN` in C/listing click. If project image exports it — switch tab + select. Else message, not System32.

Commit: `feat(ui): import click opens project image tab`

Gates: `vect-ui` ViewState test two images.

## Не в плане

H, comments in redb, Sugiyama, scan all listings of the image per keystroke.
