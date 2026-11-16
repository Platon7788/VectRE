# VectRE

## Stack
Rust 2024 (edition 2024, toolchain: stable, MSRV 1.100 — the same as `../remu64`). Salsa 2026 for the
incremental DB, egui 0.36.2 (`winit` + `egui-wgpu`) for the shell, redb
for the `.vectre` project journal. Three binaries: `vect-ui` (GUI, one
instance per installation and user, `--new-instance` for a second window;
hosts MCP in the GUI — `vectre-gui` on 127.0.0.1:7392), `vectre` (CLI) and
`vectre-mcp` (standalone MCP server, 127.0.0.1:7391 or `--stdio`); both MCP
hosts share the tool code of `vect-mcp` ([docs/mcp.md](docs/mcp.md)). See
[README.md](README.md) for the
one-page overview and [docs/VectRE-Concept-v2.4.md](docs/VectRE-Concept-v2.4.md)
for the architecture.

## Work queue

The queue of stages and their order is
[docs/superpowers/plans/2026-09-27-sequence.md](docs/superpowers/plans/2026-09-27-sequence.md)
(details and numbers: [the checkpoint](docs/superpowers/plans/2026-09-26-checkpoint.md)).
Findings from outside reviews (for example [feeback_data.md](feeback_data.md),
the 2026-10-08 decompiler-quality audit) are mapped into that queue — the
decompiler items into CS, the MCP contract items into MCP-2 — and are worked
in queue order, not ahead of it. Evidence a gate needs lives in the
repository; Git-ignored folders (`openspec/`, `.superpowers/`, `.xflow/`) are
local scratch and never required to build, test or pass a gate.

## Build & test

- `cargo test -p <crate>` — target the crate you changed; workspace-wide
  runs are slow and mostly redundant with the specialised gates in
  `vect-db/tests/*_gate.rs`.
- `cargo clippy --workspace --all-targets -- -D warnings` and
  `cargo clippy --workspace --lib --bins -- -D warnings` — clean before
  pushing. The second is the shipped build: `--all-targets` unifies
  dev-dependency features (`vect-ui/test-harness`) into the libraries, so
  a warning of the plain build hides there.
- **Never** `cargo fmt --all` — it rewrites the sibling path-deps
  (`../remu64`, `../egui-custom-mods`) that are not rustfmt-clean under
  their own config. Use `cargo fmt --check` at workspace root, or
  `cargo fmt -p <crate>` for one crate.
- Docs of every member are clean in both variants (MCP-1: steps `doc` and
  `doc-private` of `cargo xtask check`):
  `RUSTDOCFLAGS=-Dwarnings cargo doc --no-deps --workspace` and the same
  with `--document-private-items` (`vect-ui` links private items on
  purpose; a link whose import went to a sibling file gets a
  `#[cfg(doc)] use`). A link from a public item to a private one, an
  unresolved link and a name that is both a function and a module/macro
  fail; write such a name as plain code (or a function as ``[`name()`]``).
- Gate suites (`corpus_gate`, `oracle_mode64/32`, `frame_gate`,
  `structure_gate`, `high_gate`, `oracle3_gate`, `mirror_test` in
  `vect-mcp`, `gui_mirror_test` in `vect-ui` for the GUI host, `hostile_gate`
  for hostile inputs: call-graph budgets, memory and time bounds) protect
  specific invariants — run the one that covers your change before opening
  a PR. MEM-1a rule: an L1 query (`signature`, `call_facts`, `local_facts`,
  `frame_refs`, `stack_purge`, censuses) never reads an L2 memo (`vir_*`,
  `frame`, `high`, …) — it builds Low/SSA/frame through
  `decomp_query::transient`.
- There is no cloud CI; builds are local. `cargo xtask check` = fmt
  check (members only), clippy (`--all-targets`, then the shipped
  `--lib --bins` as `clippy-shipped`), docs (`doc`, `doc-private`), the
  fast tests (with the file-size and hash guards) and `cargo deny` (if
  installed); `cargo xtask gates` = every heavy gate in release, after a
  warning if `../remu64` is behind or dirty (it never pulls). Both print
  a pass/fail table; step names narrow a run
  (`cargo xtask gates corpus_gate`). `cargo xtask measure` runs the
  `#[ignore]` measurement files (tables, no thresholds) in release.
  `cargo xtask outdated` lists direct deps (every workspace manifest) and
  transitive crates behind crates.io, with who declares / holds them and
  what catching up takes (`cargo update`, `manifest`, `pinned`, `held`).
  It works in place (not `cargo-outdated`, which copies the workspace and
  breaks on the sibling path deps): `cargo update --dry-run` refreshes the
  index cache, then `cargo metadata` + that cache; `--offline` skips the
  refresh. Transitive `held` rows are upstream's call — no forks or
  `[patch]`. Every `cargo test` step of `check`/`gates` selects
  `--workspace` (TGT-1): cargo resolves features per package selection, and
  a `-p` step rebuilt nearly the whole graph under new hashes. The `tests` step
  of `check` is a single `cargo test --workspace --lib --bins` with a
  `--test` for every test target except gates and measures (xtask computes
  the list from `tests/`, see `xtask/src/test_targets.rs`). A new file under
  `tests/` therefore runs in `check` on its own. A gate or measure must be
  named in `GATES`/`MEASURE` with a name that is unique in the workspace, and an
  xtask test enforces both rules.
  Before every step the disk guard (`xtask/src/disk.rs`) checks free
  space on the target volume: below `VECTRE_DISK_SOFT_GB` (25) it clears
  this repo's `target/*/incremental` and superseded `deps` units (never
  anything outside `target/`, never a profile another cargo is building),
  below `VECTRE_DISK_HARD_GB` (8) it stops the run. Whatever the free
  space, when this repo's `target/` is larger than `VECTRE_TARGET_CAP_GB`
  (40; `0` = no cap) it sweeps superseded `deps` units down to the cap.
  If the target is still above the cap, the guard removes the `incremental`
  dirs of the idle profiles. If it is still above after that, the guard
  refuses before the step and shows a per-profile breakdown (TGT-1; before,
  it only warned). The cap is mostly met by keeping the live set small:
  `[profile.test]` uses `debug = "line-tables-only"` for the whole graph
  (backtraces keep file:line; `cargo build`/`run` keep full debug info), and
  a full `check` is ~35 GB instead of 68.
  Superseded executable units younger than 6 h are retained with their
  companions (a Cargo build lock is released before queued tests run);
  older ones are swept like any other unit, so retention cannot hold the
  target above the cap for long.
  The `cargo xtask` alias lives in the
  tracked `.cargo/config.toml`; without it use `cargo run -p xtask --`.

## UI testing

- **Logic of the UI** — `App` without a window: `cargo test -p vect-ui`
  (`app/tests/*`: `ctx.run_ui` over `App::ui` with the real theme and
  fonts; `egui-test-rig` for clicks, keys, text hits; `harness.rs` /
  `GuiHarness` for a live pool, worker and MCP host).
- **What the owner sees — screenshots without a window:**
  `cargo xtask shots [--batch <name>] [<scene>...]` →
  `target/shots/<name>/<scene>.png` (name defaults to the git branch).
  `vect_ui::shots` (feature `test-harness`) runs a real `App` (default
  settings, MCP host off, a three-sample corpus project in
  `target/shots/<name>/.work`, removed after), paints `App::ui` with the
  window's own `run_frame`, theme, fonts (incl. the system fallbacks) and
  icons, renders it with `egui_wgpu` into a DX12 texture and writes PNG,
  1600 × 1000 at `pixels_per_point = 1`. No OS window at any step; never
  launch `vect-ui.exe` to look at the UI. GPU first, WARP when there is
  none; `VECTRE_SHOTS_SOFTWARE=1` forces WARP. The run sets `TMP`/`TEMP`
  to `target/tmp` and its own app dir.
- Scenes live in `crates/vect-ui/src/shots.rs` (`SCENES`, `Stage::scene`);
  App-side handles in `app/shots_api.rs`. A UI batch adds the scenes it
  changes and hands the owner the PNG paths (only the final state — no
  before/after runs).

## Layout
- `crates/` — 18 workspace members, one responsibility each
  (see the crate table in `docs/VectRE-Concept-v2.4.md`)
- `xtask/` — housekeeping tools (`check`, `gates`, `size`, `split-verify`,
  `compare-ghidra`, `compare-ida` — IDA as a witness against PDB/byte truth,
  [docs/ida.md](docs/ida.md), `functions-audit`, …)
- `docs/` — architecture, MCP reference, stage journals
- `corpus/` — MSVC-built test binaries + PDB truth for `corpus_gate`

## External dependencies (live path-deps, do not pin)
- `../remu64` — real emulator; source of truth for oracle gates
- `../egui-custom-mods` — reusable egui widgets (vtable / vtree / tabs /
  window / modal / listing / theme-kit). Feedback goes into
  `../egui-custom-mods/docs/VECTRE-FEEDBACK.md`; do **not** edit the
  crate itself from VectRE.
- `../useful-lib` — profiler core (`prof-core`, `prof-alloc`, `prof-shm`;
  panel `egui-prof` lives in `../egui-custom-mods`). Same rules: live
  path-dep, feedback into `VECTRE-FEEDBACK.md`, no edits from VectRE.
- `../xshm` (через `prof-shm`) с 1.1 собирает C-ядро xipc из
  `../../VsProjects/xhook/ipc` — `XIPC_SOURCE_DIR` в `.cargo/config.toml`
  (CMake + MSVC, сборка в OUT_DIR под target на D:). Не редактировать.

## Диски / Drives
Владелец, 2026-10-09: **на C: ничего не писать** — он системный и забит до
нуля, от этого падают компоновщик, временные папки харнесса и сама ОС. Всё
рабочее — на **D:** или **E:**:
- `TMP` / `TEMP` → `D:/GitHub/Rust_Projects/VectRE/target/tmp` (или каталог
  на E:) для каждой сборки, теста, компилятора C и IDA;
- release/gate-сборки — абсолютный `CARGO_TARGET_DIR` на D:/E: (не
  относительный: дочерний cargo в зеркалах его теряет);
- MSVC `cl`: `/Fo` и `/Fe` в каталог на D:/E:; IDA — свой `IDAUSR` на D:/E:;
- копии образцов, PDB, баз IDA, выгрузки проб — `D:\tmp\…` или `E:\tmp\…`,
  удалить в конце пачки;
- код берёт временный каталог только через `std::env::temp_dir()` (он читает
  `TMP`/`TEMP`), никогда не жёстко `C:\…`. Данные приложения (настройки,
  `locations.txt`, ключи агентов, крошки, журналы) — не временные файлы;
  путь к ним — только `vect_perf::app_dir::app_dir()` (`VECTRE_APP_DIR`,
  иначе папка exe, если в неё можно писать, иначе `%LOCALAPPDATA%\VectRE`;
  APPDIR, `docs/files.md`). Своего `current_exe().parent()` для файлов
  установки не заводить;
- **тест, запускающий наш бинарь** (`vectre`, `vectre-mcp`, `vect-ui`), даёт
  ребёнку свой `VECTRE_APP_DIR` — `vect_perf::app_dir::test_command(bin)` или
  `.env(APP_DIR_ENV, vect_perf::app_dir::for_tests())`; иначе ребёнок читает и
  **удаляет** крошки владельца (`…\VectRE\crumbs`) и печатает их в свой stderr.
Перед тяжёлой сборкой проверить свободное место на D:/E:; `target` ≤ 75 ГБ (владелец 2026-11-10, было 40)
(TGT-1: тесты — только таблицы строк; `check` ~35 ГБ, `check` + `gates` —
пик ~43 ГБ, страж снимает `incremental` `debug` перед поздними воротами).

**`D:\vt` — незаменимые данные владельца** (2026-10-19): корпус сигнатур
`D:\vt\vectre-sigcorpus`, `VECTRE-SIGPACK-V2.md`, `imports`, `work`, `attic`.
Никогда не удалять, не перемещать, не перезаписывать и не «чистить» —
ни командой, ни тестом, ни скриптом. Инструменты его только читают
(`vectre sigdb import` читает корпус, пишет в `<каталог артефактов>\sigdb`).
База `.vsig` пересобирается из корпуса за ~1 мин, корпус — нет. Копия —
`E:\backup\vt` (`robocopy D:\vt E:\backup\vt /MIR`), обновлять после
каждого пополнения корпуса; нужна и копия вне этой машины.

## Размер файлов / File size
Owner's standing rule (2026-10-02): **no `.rs` file over 1000 lines**,
target ≤ 700. Every line counts (docs, comments, blanks, tests). The xtask
test `size_guard::tests::no_rs_file_over_the_limit` (step `tests` of
`cargo xtask check`) walks every `.rs` under `crates/` and `xtask/`; files
that were already longer sit in the ratchet `xtask/size_allow.txt` at their
exact size until SPLIT splits them — a listed file may not grow by a single
line, a shrunk one lowers its cap (`cargo xtask size --tighten`), new
entries are never added. `cargo xtask size` prints the top 20 and warns
from 900. Plan and module map: `docs/superpowers/plans/2026-10-02-split.md`.

How to split (plan §1):
- **Split by topic, not by line count.** Each new file answers «what is
  here?» in one phrase. New code goes into the file of its topic, not at
  the end of the module root. A file nearing 900 is split in the same
  batch that grows it.
- **The root keeps its path; children go into the module's directory.**
  `foo.rs` stays `foo.rs`, its parts are `foo/<part>.rs` (no
  `git mv foo.rs foo/mod.rs`); an existing `mod.rs` gets its children
  next to it.
- **Data in the root, behaviour in children.** Structs with private
  fields and small state types stay in the root; `impl X { … }` blocks
  move to children (a type may have several inherent `impl`s). A moved
  method called from a sibling gets `pub(super)` — only where the
  compiler asks; public paths are kept by re-exports from the root.
- **Tests in a sibling `tests.rs`.** `#[cfg(test)] mod tests { … }` moves
  to `foo/tests.rs` (`#[cfg(test)] mod tests;` in the root, `use super::*;`
  in the file); over 700 lines — `foo/tests.rs` + `foo/tests/<topic>.rs`.
  An integration test `tests/foo.rs` becomes `tests/foo/main.rs` + topic
  files (the target name stays).
- **No `#[path]` inside a crate** — a plain `mod` in the module's
  directory. Allowed: a path leaving the crate (another crate's shared
  fixture) and shared helpers under `tests/`. The guard refuses new ones
  (`PATH_GRANDFATHERED` is empty since SPLIT-1).
- **A split is a pure move**: no logic changes, renames or «while I was
  here» fixes in the move commit (`use`, `mod`, visibility, `impl X {`
  headers and a one-line `//!` per new file are allowed; findings get
  their own commit after the move). Prove it with
  `cargo xtask split-verify --base <rev before the batch> --crate <path>`:
  `added`/`removed` must be empty, every visibility change is listed for
  review. Move commits go into `.git-blame-ignore-revs` (enable locally
  once: `git config blame.ignoreRevsFile .git-blame-ignore-revs`).
- Keep `include_str!`/`include_bytes!` constants in their file (paths are
  relative to it) and module paths that tests or `xtask` filter by
  (`app::cpu_cost`, `app::frame_cost`).

## Hash tables (HASH-1)
Samples are hostile. A map or set keyed by data from the image or the
user — addresses, RVAs, constants, stack offsets, `Varnode`, names,
strings, byte fingerprints, paths — is `vect_ir::ImageHashMap` /
`ImageHashSet` (`foldhash`, random per-process and per-table seed).
`FxHashMap` / `FxHashSet` are for dense ids our code hands out (`BlockId`,
`ValueId`, `VarId`, `ExprId`, indices). Iteration order of an
`ImageHashMap` changes from run to run: sort before anything visible (C,
listings, MCP, gate hashes, files). The xtask test
`hash_guard::no_fx_table_is_keyed_by_image_data` fails on an `Fx` table
whose key starts with `u64`, `i64`, `Varnode`, `String`, `&str`, `Hash`,
… ; a key that is really an internal counter gets `// fx-ok: <why>` on the
line or right above it.

## Profiling
F11 in the GUI opens the profiler window (recording while open);
`VECTRE_PROF=1` records from launch, `VECTRE_PROF_ALLOC=1` adds memory
accounting (leaks / churn), `vectre --prof run.prof <cmd>` profiles a CLI
run. New hot code: `let _prof = prof_core::profile_scope!("area::what");`
at query / job granularity; contended locks — `prof_core::sync`. Details and
overhead numbers: [docs/profiling.md](docs/profiling.md). How long a whole
analysis took (per image and phase, `perf v=1 key=value` with the build):
`<exe>/logs/perf.log` in the GUI, `vectre --perf <cmd>`, MCP `_meta["vectre/perf"]`
and the `perf` tool — [docs/perf-log.md](docs/perf-log.md).

## Conventions
Learned in this workspace — these came from real corrections, not guesses.
- Prefer verification over assumption when understanding architectural decisions — document the reasoning explicitly
- When a filter or utility function is needed at multiple call sites, prefer marking the values being filtered rather than adding another call site to the function
- In the derived rules, keep returning Bottom while any input is still Bottom to prevent loss of data during iteration (prevents IntAdd(Known, Bottom) from becoming Lost prematurely)
- Gate 3 must warm before patching; reexecuted_since counts all reader executions after the patch, so warmup must occur first or 'computed' masquerades as 'recomputed'
- Task 5 must call ImageSlot::patch from spawn_blocking — it is sync and blocks until snapshots release
- On Windows 11, notepad may import GetProcAddress from api-ms-win-core-libraryloader-l1-2-0.dll instead of KERNEL32.dll; do not hard-code KERNEL32.dll assumptions when analyzing notepad binaries
- Do not expand task scope by fixing pre-existing issues; leave them alone unless explicitly in scope
- Always document technical concerns explicitly (external system impacts, spec/code divergence, pre-existing issues) rather than concealing them

## This project has an xflow brain

These blocks may be injected above your prompt. They are not decoration:

- **`## Learned rules`** — standing instructions this workspace accumulated from actual corrections. Treat them as the user's own words unless the user says otherwise in this session.
- **`## Recalled memory`** — facts remembered from earlier sessions. They were true when written. If one names a file, symbol or flag, confirm it still exists before acting on it; **the code wins over the memory**, and a memory that turns out wrong is worth saying so.
- **`## Active change`** — the open contract for this workspace, if any. Work that change; do not start a parallel plan. It is an agreement, not a memory: the code is not true until the change is archived.

None of these blocks means the topic is settled — they are a head start, not a verdict.

If `## Learned rules` or `## Active change` already appeared above this turn, you already have the packet. If they did not: call `xflow_recall` once with the task you are about to start when that tool exists; otherwise run `xflow context`. If neither the tool nor the command returns a packet, work without the brain.

A task that spans several steps, or that another harness will continue, needs an open change: `xflow change new <id>`, write the markdown, tick `tasks.md` yourself. Do not run `xflow change archive` — ask the human.

`/xflow` shows the current brain state. `xflow doctor` checks this project's wiring and reports what is stale.

<!-- Regenerated by `xflow doctor --fix` while the stamp below matches this file.
Edit anything above and the file becomes yours — xflow stops touching it. -->
<!-- xflow-generated: f5f83b24c9c6cb0a -->
