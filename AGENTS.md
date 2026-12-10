# VectRE

## Stack
Rust 2024 (edition 2024, toolchain: stable, MSRV 1.100 — the same as `../remu64`). Salsa 2026 for the
incremental DB, egui 0.38 (`winit` + `egui-wgpu`) for the shell, redb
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
- Analysis cache products (CAS-1) carry a version
  (`crates/vect-db/src/cache/products.rs`); the gate `cache_versions` pins
  each product's digest over the corpus with its version in
  `xtask/cache_digests.txt`. A change that alters a product's answer bumps
  its version (a digest that moved without a version fails the gate), then
  re-records the pin with `VECTRE_CACHE_DIGESTS_RECORD=1 cargo test -p
  vect-db --release --test cache_versions`; the commit message says why.
- There is no cloud CI; builds are local. `cargo xtask check` = fmt
  check (members only), clippy (`--all-targets`, then the shipped
  `--lib --bins` as `clippy-shipped`), docs (`doc`, `doc-private`), the
  fast tests (with the file-size and hash guards), the doctests and
  `cargo deny` (if installed); `cargo xtask gates` = every heavy gate in release, after a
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
  (75; `0` = no cap) it sweeps superseded `deps` units down to the cap.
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
- `crates/` — 20 workspace members, one responsibility each
  (see the crate table in `docs/VectRE-Concept-v2.4.md`)
- `xtask/` — housekeeping tools (`check`, `gates`, `measure`, `shots`,
  `size`, `split-verify`, `outdated`, `fuzz`, `corpus`, `traps`, `c-diff`,
  `q0-source`, `compare-ghidra`, `compare-ida` — IDA as a witness against
  PDB/byte truth, [docs/ida.md](docs/ida.md), `functions-audit`)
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
  (CMake + MSVC, сборка в OUT_DIR под target). Не редактировать.

### Using remu64 / rdex (synced at remu64 `f4665470`, FACTS 54)
- **Only the versioned facade.** VectRE reads rdex through `rdex::facts` and
  pins `FACTS_VERSION` (`vect-image/src/lib.rs`); the test
  `vect-image/tests/rdex_facade_only.rs` refuses a path into the crate root. A symbol that is
  missing from the facade is a request to remu64
  (`docs/handoff/2026-09-23-remu64-requests.md`), not a deep import.
- **Guest function calls go through the `*_outcome` methods only**
  (`execute_function_with_return_outcome`, `execute_win32_function_with_outcome`,
  `execute_win64_variadic_function_with_outcome`, …).
  `FunctionCallOutcome::ReachedReturnAddress(v)` — the function returned;
  `StoppedEarly { rip }` — a clean stop before the return address: its
  registers and memory are diagnostics, **never a result or a fact**;
  `require_return()` when the caller needs the value or an error. Every
  `match` on an outcome keeps a `_` arm (the enum is `#[non_exhaustive]`).
- **A bare engine run** (`Engine::emu_start*`) proves a return only by
  `emu_start_with_reason(.., until, ..) == Ok(RunStop::Until)` — not by the
  final RIP. `InstructionLimit`, `Timeout`, a hook's `Stopped` and any future
  `RunStop` variant are early stops (oracle3, summary_oracle, `ret_dyn`).
- **EMU-2 (one function on chosen inputs)** runs only through
  `vect_image::emulate` (`run_image_with_limits`, `run_file_bytes_with_limits`)
  for the CLI, the GUI and MCP alike. All four limits of FACTS 42's
  `rdex::facts::Budget` (instructions, wall time, API calls, host bytes) go in
  with `EmulateOptions::with_budget` **before** `EmulationEnvironment::new`;
  `BudgetExhausted` arrives typed (`ProbeRefusal`, `EnvironmentCause`,
  `ProbeEnding`) and every `BudgetResource` has its own reason. The guest gets
  no host path, file provider or world. The other runs (oracle3,
  summary_oracle, `ret_dyn`, `sample_probe`) keep their own instruction limits.
- **Run report** (FACTS 53): `vect_image::emulate::report::build` reduces
  `Emulated::stats`, `HandlerEnd` and `last_measured()` into one `Report`
  (exact figures, measured timing, build stamp) that MCP `diagnostics`, the
  GUI and the CLI print row for row ([docs/emulate.md](docs/emulate.md)
  «Run report»). Every `ProbeEnding` keeps its own `Stop`; a new one shows as
  `unrecognised_ending`, never folded into another.
- **Neighbour exports** (FACTS 41): `mapped_data_directory`,
  `MAX_EXPORT_ENTRIES`, `MAX_EXPORT_NAME_LENGTH` from `rdex::facts`
  (`vect-image/src/snapshot/neighbour_names.rs`); a name that is not UTF-8
  keeps its module readable, the bounds on count and length stay.
- **x86 exception frames** (FACTS 38+): `rdex::facts::crt_helpers` /
  `CrtHelpers` for the SEH and C++ EH prolog/epilog helpers, and
  `x86_cxx_frame` for a function's C++ EH data. VectRE writes no second
  parser of `FuncInfo` or scope tables.
- **Opening a dump reads its module files from disk by default** (owner,
  2026-12-10: what ordinary analysis needs is on out of the box). The loader
  gets `DiskImageOptions::searching()` — the recorded drive-absolute path and
  local `_NT_SYMBOL_PATH` stores, never `any_recorded_path` (UNC stays
  refused) — and its readers (call stacks, `crash_summary`,
  `data_map_of_dump_module`, `census_of_dump`) follow `with_disk_images`.
  rdex accepts only the module itself (`TimeDateStamp`, `SizeOfImage`,
  `RSDS`). Offline is one switch, `vect_image::set_module_files(false)`:
  the GUI setting and `--no-module-files` of `vectre` and `vectre-mcp`. Never
  call `memory_with_disk_images` or `module_image_from_disk` directly: they
  bypass that switch.
- **An image's PDB is looked for the same way, and Windows modules' PDBs are
  downloaded** (owner, 2026-12-10). After the PDB next to the file, rdex
  `find_pdb` looks at the linker's recorded path, VectRE's store
  (`<artifacts>\symbols`) and `_NT_SYMBOL_PATH`'s local stores. Only for a
  file inside `%SystemRoot%` (`vect_symsrv::is_windows_module`) does VectRE
  then fetch the PDB from the Microsoft symbol server: a request names the
  PDB and its GUID, which for a sample would be a trace, so other images are
  never fetched without an explicit request. `vect-symsrv` is the only
  VectRE code that uses the network (system WinHTTP, no TLS crate). Bytes are
  checked by `validate_pdb` before they are stored or attached. The library
  default is off; `vectre`, `vectre-mcp` and the GUI turn it on unless
  offline (the same switch). `cargo xtask check` runs tests with
  `VECTRE_SYMBOL_SERVER=off` and without `_NT_SYMBOL_PATH`; a test of the
  download uses a local server, never the network.
- **A refused data access** leaves RIP on the instruction, and CALL, PUSHF
  and LEAVE leave RSP alone when their stack access is refused.
- **An executor** whose error `requires_discard()` is thrown away, not
  reused. Errors are read typed (`downcast_ref::<…>()`), never by their text.
- **Available, not used yet** (adopt with their own change, no adapters):
  `snapshot.call_source`, `Engine::with_saved_cpu_context`, `RunStop`
  beyond the oracles, `emu_start_checked_mxcsr`, `trace.write_to`,
  `visit_states`, published saved states, `win64_scalar_registers`,
  `read_return_struct_into`, `execute_win64_function_with_registers`,
  `RichEntry::kind` / `RichHeader::linker` (the toolset by the Rich header).
- **Deprecated upstream:** `ExecutionController::execute_guest` and
  `execute_with_hooks` — the `*_outcome` forms instead (VectRE calls neither).
- **One PDB identity rule:** `rdex::facts::PdbInfo::matches_pdb_identity`
  (`vect_db::validate_pdb`); `vect-symbols` only reads the fields.
- **Do not rely on yet:** performance against Unicorn; delivery of unmasked
  SIMD exceptions, AVX-512; the x86 search for clang-cl `/INCREMENTAL`. The
  VectRE requests that remu64 has not closed keep our workarounds:
  `sample_probe.rs`, `SizeOfImage` in `appendix.rs`, `exception_directory_at`,
  `NORETURN_IMPORTS`, `virtual_slot`.


## Docs travel with the push

Every push, to the private Gitea or a public release, carries documentation
that matches the code it pushes. Docs may trail the code by no more than the
push in flight.
- The code and its docs go in the same push. A new or changed CLI command or
  flag, MCP tool or field, GUI panel, check step or gate, file format, FACTS
  pin or remu64 behaviour we rely on updates its page (`docs/mcp.md`,
  `docs/emulate.md`, `docs/files.md`, `docs/ida.md`, …) and the matching
  section of this file.
- Version marks in docs, such as a remu64 sha, `FACTS_VERSION`, counts or the
  list of check steps, are refreshed when they move. The FACTS mark is
  enforced: `vect-image/tests/docs_facts_mark.rs` (step `tests` of
  `cargo xtask check`) fails when a page that names the current FACTS
  version differs from the pin, or loses its mark. A new page with such a
  mark joins its `MARKS` table.
- Before each push, read the diff against the remote branch
  (`git diff <remote>/<branch>...HEAD --stat`) and name the doc that covers
  each changed area. A stale passage found on the way is fixed in this push,
  not noted for later.
- The push report names the docs it updated, or says why none needed it.

## Build storage and private working data

- Use an absolute, writable `CARGO_TARGET_DIR` on a volume with enough space
  for release builds and gates. Set `TMP` and `TEMP` to a scratch directory
  there (for example, the checkout's `target/tmp`). Put MSVC and IDA
  scratch output on that volume too.
- Code obtains temporary paths through `std::env::temp_dir()`. Application
  state is not temporary: use `vect_perf::app_dir::app_dir()` and see
  [docs/files.md](docs/files.md). A test that launches a shipped binary
  must give it an isolated `VECTRE_APP_DIR` with
  `vect_perf::app_dir::test_command(bin)` or `for_tests()`.
- Check free space before a heavy build and keep the Cargo artifact cap.
  Do not clean user files, backups, private samples, or signature corpora.
  `vectre sigdb import` reads the input corpus and writes its derived index
  under the configured artifact directory; back up the source separately.
- Put personal paths, assistant settings and scratch notes in ignored
  local files, not here. See [contributor publication rules](docs/contributing.md).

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

## Paths written in a file
A path read from a project, a dump or a signature pack was chosen by whoever
made the file. Even `exists`, `metadata` or `canonicalize` on it can contact
their server, and Windows then offers the user's NTLM credentials. Before any
such call: `vect_perf::recorded_path` — `recorded_path` for a path,
`recorded_path_in` for a sample the user asked to open, `asked_path` for a path
an MCP agent named, `plain_file_name` for a name inside a known folder. It
allows what is known to be a plain local path and reads every name on the way
without following links: a plain path can lead to a server through one. In a UI
frame use `is_plain_text`, which touches no disk.
A file VectRE keeps or looks for beside one the user chose (`x.pdb`, `x.part`, a
wait marker, a database's manifest and segments) goes through `open_own` /
`read_own` / `is_own_file` / `is_own_dir`, or `create_new` for a new one: a link
there is refused, a local one too. Watch such a folder with
`vect_mcp::folder_watch`: plain `notify` follows a link that appears in it. rdex
refuses a dump folder with a link, or with a subfolder it cannot list (`PE0280`).
A path the user chose (dialog, command line, drag and drop) is opened anywhere.
That is a property of the path, kept for this user on this machine
(`vect_perf::chosen_paths`), never of the list or project it lies in. Show a
recorded path with `shown_path` and `destination`, after VectRE's own words.
Tests use a `\??\`-prefixed local path: Windows reads it as a local file and
the rule refuses it, so an access shows without a network.
The current folder may hold an attacker's DLL: every program starts with
`vect_perf::own_libraries_only()`, and its `build.rs` calls
`link_own_libraries_only()` (xtask `library_guard`).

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
analysis took (per image and phase): `<exe>/logs/perf.log` in the GUI, the
same as `perf v=5 key=value` lines in `perf-machine.log` beside it,
`vectre --perf <cmd>`, MCP `_meta["vectre/perf"]` and the `perf` tool — [docs/perf-log.md](docs/perf-log.md).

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
