# VectRE

**Static reverse-engineering environment for Windows PE / minidump binaries on
x86-64 and x86.** Rust 2024, incremental via Salsa, egui-native shell, live
Model-Context-Protocol server for AI-assisted RE.

VectRE reads a PE (`.exe` / `.dll` / `.sys`) or a Windows minidump, discovers
functions, lifts them to VIR (a Ghidra-p-code-inspired IR), rebuilds SSA and
high-level structure, prints an IDA-flavoured listing and, on demand, C-like
decompilation. Everything the UI sees is also available over MCP to a model —
same queries, same names, same overlay — so an agent and an operator work
against exactly the same project state.

Status: **v0.1.0, active development.** The workspace compiles clean and its
gate suites are green on Windows 11 with stable Rust (MSRV 1.100). See "Testing" for
the invariants each stage protects.

## Highlights

- **Discovery that matches PDB truth.** Corpus gate holds ≥ 99 % recall
  against per-object PDB procedures on 30+ MSVC-built binaries across
  every `/O1` / `/O2` / `/Od` and 32 / 64 bit flavour, including packed
  and traps corpora (loops, switch, structs, recursion, opaque VMs).
- **IDA-parity listing.** Signature header block, XREF /CALL callee /
  caller lines, navigable symbol tokens, per-address preserved comments,
  packed section highlights, address navigator with per-column status
  bar (Loading / Ready / Failed / Suspicious / Packed).
- **Listing edit recovery.** Interrupted listing and C-view drafts remain in a
  session queue until safely reapplied or explicitly discarded; copying preserves
  the queued original. Open
  cross-reference panels refresh after discovery and renames; worker failures
  offer an explicit retry. Rename editing is available for known function
  starts, while other symbol links remain navigable. Drafts, markers and
  bookmarks are session state; the exit confirmation warns about pending drafts.
- **Live project journal** on redb (`.vectre`): renames and comments are
  atomic append-only ops, `Ctrl+S` fires a full function-index snapshot,
  a file watcher re-reads the overlay when a peer writer (`vectre-mcp` in
  another process) changes it (`Ctrl+R` forces it). Undo is a single
  reverse-op away.
- **MCP in two hosts.** The read tools mirror `vect-db` queries verbatim
  (JSON and text one-to-one with the CLI), plus write tools for rename,
  comment, make-function and byte patch. Tasks stream progress for long
  calls (`ssa_census`, `census`) and are cancellable per client. The same
  tool code runs in the standalone `vectre-mcp` and inside the running GUI
  (`vectre-gui`): there the agent sees the user's tabs and project, reuses
  the GUI's analysis, its writes appear in the views at once, and `gui_*`
  tools show the user an address, a highlight or a message.
- **Oracle-verified lifter.** Every mnemonic VectRE emits is
  differentially checked against a real emulator (`remu64`) on both x86-64
  and x86 in the oracle-mode suites; a mismatch fails the build.
- **Honest C.** A native jump table gives exact CFG edges only with a
  certificate — one rule on x86 (absolute DWORDs) and x64 (DWORD RVAs): an
  unsigned guard, an immutable table, and nothing entering the guarded
  sequence but the guard's fall-through. x87 is lifted as eight double
  slots `ST0`..`ST7` (moves exact, arithmetic, compares and conversions as
  named intrinsics, `fld`/`fstp m80` refused; ST0 is the x86 float return,
  `st0`..`st7` in C). On x86 the C++ EH metadata of a function
  (read by rdex) is printed as `/* C++ EH: … */` comments and an
  `ExceptionFlow` diagnostic marks the answer partial — try/catch is not
  reconstructed, the C follows normal flow.
- **Neighbour names.** In a dump folder, a call into another module's export
  (directly or through a stub) carries the export's name in the listing,
  cross-references, graph and C, as in the CLI and MCP.
- **Run one function.** `vectre emulate`, the GUI's «Run function…» in the
  Functions list and MCP (`emulate`, or `emulate_request` for a run the
  user approves in the GUI) execute one function of a PE, or in a dump's
  own process (its modules, heaps, a thread's TEB, its SEH handlers), on
  chosen arguments in a bounded guest — [docs/emulate.md](docs/emulate.md).
- **File triage.** `vectre triage`, MCP `triage` and the GUI's «Окна ▾ → Файл»
  show the same rows: SHA-256, authentihash, imphash, Rich hash and entries,
  build date, subsystem, .NET, overlay, checksum, DVRT, mitigations and
  rdex's findings. The file is re-read and checked against the opened image;
  a dump or region is refused.
- **Dump threads and objects.** `vectre threads` and MCP `threads` list each
  thread's call stack (module+offset, function start, how each frame was
  found, why the walk ended) and where the process crashed — the GUI's Debug
  pane shows the same. `vectre objects`, MCP `objects` and the GUI's heap
  census count the live C++ objects of a dump by class (RTTI name, state,
  proof tier), with rdex's refusals by code. `vectre receivers` and MCP
  `receivers` list the live objects a virtual method can be called on, with
  the `this` to pass to `vectre emulate` in the dump's process.

## Requirements

- Windows 10 / 11 with a DirectX 12 compatible GPU for the GUI; the current
  shell selects the wgpu DX12 backend
- Rust **1.100+** (stable channel, MSRV 1.100 — `rust-version` in `Cargo.toml`,
  the same floor as `remu64`) with the 2024 edition (channel set in
  `rust-toolchain.toml`)
- On Windows, MSVC toolchain (`link.exe`) — needed for the shell; the
  `oracle3_gate` suite compiles with `cl.exe`, and under `cargo xtask gates`
  (strict mode, `VECTRE_GATES_STRICT`) a missing MSVC fails it
- Sibling checkouts of `remu64` (path-dep at `../remu64`),
  `egui-custom-mods` (path-dep at `../egui-custom-mods`) and `useful-lib`
  (the profiler core, `../useful-lib/prof-*`; `prof-shm` also needs
  `../xshm`). All are pulled live from their `main` branches; no
  revisions are pinned.
- xshm 1.1 builds its C core (xipc) from `<source-workspace>/xhook/ipc`
  (`XIPC_SOURCE_DIR`, set in `.cargo/config.toml` relative to the repo) —
  needs CMake and MSVC. For a prebuilt SDK, drop that line locally and set
  `XIPC_SDK_PREFIX` instead (exactly one of the two).

## Build

```pwsh
git clone https://github.com/Platon7788/VectRE.git
cd VectRE
# alongside VectRE, in the same parent directory:
git clone https://github.com/Platon7788/r-emu.git remu64
git clone https://github.com/Platon7788/egui-custom-mods.git
# plus useful-lib and xshm (and the xipc sources) — see Requirements

cargo build --release
```

Three binaries land in `target/release/`: the desktop shell `vect-ui.exe`,
the CLI `vectre.exe` and the standalone MCP server `vectre-mcp.exe`.

## Run

- **GUI**: `cargo run --release --bin vect-ui -- [FILE...]` (`vect-ui.exe`).
  Drop a PE / minidump onto the window (or `File → Open`) and pick either
  Autoanalyze (background snapshot pass) or a specific function to browse.
  One window per installation and user: launching `vect-ui.exe <file>` again
  opens the file as a tab in the running window and brings it to the front
  (the second process exits with 0, or with 2 and the reason if the running
  one did not take the files). `--new-instance` starts a separate window
  beside it (debugging); `vect-ui --help` lists the options.
  Settings, logs and agent keys live next to the program when its folder is
  writable (portable), else in `%LOCALAPPDATA%\VectRE`; Settings → Projects
  → «Где лежат файлы» shows the paths ([docs/files.md](docs/files.md)).
- **CLI**: `cargo run --release --bin vectre -- functions <path-to-exe>` —
  prints the discovered function map. `vectre --help` shows every
  subcommand. For a single bounded function run in a PE, see
  [CLI emulation](docs/emulate.md).
- **MCP inside the GUI** (`vectre-gui`): Settings → MCP → «MCP в GUI»
  (off by default) listens on `http://127.0.0.1:7392/mcp` with a token.
  «Копировать команду Claude Code» copies the connect command:

  ```
  claude mcp add --transport http --scope user vectre-gui http://127.0.0.1:7392/mcp --header "Authorization: Bearer <token>"
  ```

  «Копировать .mcp.json» gives a project file that reads the token from
  `VECTRE_GUI_TOKEN`. The agent's `images` lists the GUI tabs as `img1`, …;
  every call is a row in the console's «MCP» channel (`` ` ``) with timing
  and metrics. The host lives in the single GUI instance; a
  `--new-instance` window finds the port busy and says so in a toast.
- **Standalone MCP server**: `cargo run --release --bin vectre-mcp --
  --listen 127.0.0.1:7391` (HTTP, prints its token) or `vectre-mcp --stdio`
  for a client that spawns the process. It `open()`s a binary, walks
  `sections`, `functions`, `disasm`, `ssa`, `high`, `xrefs`, `strings`,
  `structure`, and writes via `rename`, `set_comment`, `make_function`,
  `patch`. Both hosts, their tool tables and differences:
  [docs/mcp.md](docs/mcp.md).

## Workspace layout

Twenty crates, each single-responsibility:

| Crate              | Role                                                                 |
| ------------------ | -------------------------------------------------------------------- |
| `vect-image`       | PE / minidump reader, page permissions, `.pdata` bounds              |
| `vect-disasm`      | iced-x86 wrapper, plausible-code and prologue heuristics             |
| `vect-lift`        | x86 / x86-64 → VIR lifter, oracle-mode-verified                      |
| `vect-ir`          | VIR data types: Op / OpCode / Varnode / Cfg                          |
| `vect-vir-interp`  | Reference interpreter used by the oracle harness                     |
| `vect-analysis`    | Discovery, CFG recovery, SSA build, oracles 1 / 2                    |
| `vect-decomp`      | High-level structure, C-print, frame reconstruction, signatures      |
| `vect-deobf`       | Stage-G MBA / opaque / unflatten / VM heuristics (in progress)       |
| `vect-symbols`     | PDB (`pdb2`) reader, demangling, name folding                        |
| `vect-types`       | Confidence / Rel / Diagnostic — shared type language                 |
| `vect-db`          | Salsa 2026 database, tracked queries (`functions`, `signature`, …)   |
| `vect-project`     | `.vectre` on redb: images, function index, rename / comment journal  |
| `vect-cas`         | Content-addressed cache of derived analysis: immutable VSEG segments |
| `vect-sig`         | Function-signature database `.vsig`: sigpack import, indexes, readers |
| `vect-print`       | Text printers used by both CLI and MCP so their outputs match        |
| `vect-cli`         | `vectre` CLI subcommands                                             |
| `vect-mcp`         | MCP tools for both hosts (`vectre-mcp`, GUI host), task manager      |
| `vect-perf`        | Timing report (LOG-1, `perf v=5`), app dir, memory governor, path rules |
| `vect-theme`       | Night Rider palette + font install (Noto + system CJK fallback)      |
| `vect-ui`          | egui shell: listing, graph, hub, MCP host, single instance           |

Plus `xtask/` — housekeeping tools: `check`, `gates`, `measure`, `shots`,
`size`, `split-verify`, `outdated`, `fuzz`, `corpus`, `compare-ghidra`,
`compare-ida`, `functions-audit`, … (`cargo xtask` with no step prints the list).

## Testing

There is no cloud CI; builds are local. Two commands run everything:

- `cargo xtask check` — `fmt --check` (members only), clippy
  (`--all-targets`, then the shipped `--lib --bins`), rustdoc with
  `-D warnings` (public and private items), every fast test of the
  workspace (with the file-size and hash guards), doctests and
  `cargo deny` if installed.
- `cargo xtask gates` — every heavy gate in release: `corpus_gate`
  (discovery recall against per-object PDB truth), `oracle_mode64` /
  `oracle_mode32` (lifter against `remu64`), `structure_gate`, `high_gate`,
  `frame_gate`, `signature_gate`, `c_honesty_gate`, `c_reliability_gate`,
  `oracle3_gate`, `cache_gate` / `cache_versions` (cache product versions
  pinned in `xtask/cache_digests.txt`), `hostile_gate`, `mirror_test` /
  `gui_mirror_test` (MCP output ≡ CLI output, GUI host ≡ standalone) and
  more. A step name narrows a run: `cargo xtask gates corpus_gate`.

For one crate, `cargo test -p <crate>` is enough while working.

Formatting check: `cargo fmt --check` (workspace only — **never**
`cargo fmt --all`, which rewrites the sibling path-dep sources).

Lint: `cargo clippy --workspace --all-targets -- -D warnings` and, for the
shipped build without dev-dependency features (`vect-ui/test-harness`),
`cargo clippy --workspace --lib --bins -- -D warnings`; `cargo xtask check`
runs both.

## Where the code has gaps

Honest edges, tracked in the change journals under
[docs/superpowers/journals/](docs/superpowers/journals/):

- **Discovery on packed / protected binaries** — `.aaz*` (Themida),
  `.vmp*` (VMProtect), `UPX*` sections are surfaced by the navigator
  (magenta `Packed` tint) but their contents need Stage G's VM /
  unflatten / opaque work before lifting produces useful output.
- **UNWIND_INFO scope handlers** — a handful of dangling data pointers
  on stripped binaries turn out to be SEH scope handlers we do not yet
  parse. Tracked as a follow-up to C6.
- **CJK / emoji fonts** ship as *system fallbacks*, not bundled — the
  shell reads Windows Segoe UI Symbol / Yu Gothic / MS YaHei at
  startup (macOS and Linux equivalents likewise). Where those files are
  missing, the affected glyphs render as boxes; a bundled subset is on
  the roadmap.

## Documentation

- [docs/VectRE-Concept-v2.4.md](docs/VectRE-Concept-v2.4.md) — architecture
  and stage roadmap
- [docs/mcp.md](docs/mcp.md) — MCP reference: standalone `vectre-mcp` and
  the GUI host
- [docs/files.md](docs/files.md) — where VectRE keeps its files: the app
  directory (portable: next to the program; `VECTRE_APP_DIR`; else
  `%LOCALAPPDATA%\VectRE`), `locations.txt`, the artifacts dir and the
  per-sample stores of tabs without a project
- [docs/emulate.md](docs/emulate.md) — running one PE function (CLI, GUI,
  MCP)
- [docs/perf-log.md](docs/perf-log.md) — analysis timing report
  (`perf.log`, `vectre --perf`, MCP `perf`)
- [docs/ida.md](docs/ida.md) — IDA as a witness (`cargo xtask compare-ida`)
- [docs/profiling.md](docs/profiling.md) — profiling: F11 profiler window
  (zones, locks, memory / leaks), `vectre --prof`, external `prof-viewer`
- [AGENTS.md](AGENTS.md) / [CLAUDE.md](CLAUDE.md) — how AI collaborators
  should work in this repo

## Licence

`UNLICENSED` — private development. Contact the author before redistribution.

## Credits

Author: Oleksandr (Platon).
Developed with Claude, Grok and Codex, used directly in the development.
Standing on the shoulders of `iced-x86`, `salsa`, `egui`, `redb`,
`petgraph`, `pdb2`, and the Noto fonts.
