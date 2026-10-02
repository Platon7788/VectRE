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
gate suites are green on Windows 11 / stable Rust 1.98+. See "Testing" for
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
- **Live project journal** on redb (`.vectre`): renames and comments are
  atomic append-only ops, `Ctrl+S` fires a full function-index snapshot,
  `Ctrl+R` re-reads the overlay if a peer writer (an MCP tool in another
  process) changed it. Undo is a single reverse-op away.
- **MCP server.** 22 read tools mirror `vect-db` queries verbatim (JSON
  and text one-to-one with the CLI), plus write tools for rename, comment,
  and byte patch. Tasks stream progress for long calls (`ssa_census`,
  `census`) and are cancellable per client.
- **Oracle-verified lifter.** Every mnemonic VectRE emits is
  differentially checked against a real emulator (`remu64`) on both x86-64
  and x86 in the oracle-mode suites; a mismatch fails the build.

## Requirements

- Windows 10 / 11, macOS or Linux with an OpenGL 3.3+ driver
- Rust **1.98+** with the 2024 edition (rust-toolchain pinned in
  `rust-toolchain.toml`)
- On Windows, MSVC toolchain (`link.exe`) — needed for the shell and for
  running the `oracle3_gate` suite that uses `cl.exe` when available
- Sibling checkouts of `remu64` (path-dep at `../remu64`),
  `egui-custom-mods` (path-dep at `../egui-custom-mods`) and `useful-lib`
  (the profiler core, `../useful-lib/prof-*`; `prof-shm` also needs
  `../xshm`). All are pulled live from their `main` branches; no
  revisions are pinned.

## Build

```pwsh
git clone https://github.com/Platon7788/VectRE.git
cd VectRE
# alongside VectRE, in the same parent directory:
git clone https://github.com/Platon7788/r-emu.git remu64
git clone https://github.com/Platon7788/egui-custom-mods.git

cargo build --release
```

The desktop shell lands at `target/release/vectre.exe`, the MCP server at
`target/release/vectre-mcp.exe`.

## Run

- **GUI**: `cargo run --release --bin vect-ui -- [FILE...]` (`vect-ui.exe`).
  Drop a PE / minidump onto the window (or `File → Open`) and pick either
  Autoanalyze (background snapshot pass) or a specific function to browse.
  One window per installation and user: launching `vect-ui.exe <file>` again
  opens the file as a tab in the running window and brings it to the front
  (the second process exits with 0, or with 2 and the reason if the running
  one did not take the files). `--new-instance` starts a separate window
  beside it (debugging); `vect-ui --help` lists the options.
- **CLI**: `cargo run --release --bin vectre -- functions <path-to-exe>` —
  prints the discovered function map. `vectre --help` shows every
  subcommand.
- **MCP server**: `cargo run --release --bin vectre-mcp -- serve --stdio`.
  Configure your client to spawn `vectre-mcp serve --stdio` and it can
  `open()` a binary, walk `sections`, `functions`, `disasm`, `ssa`,
  `high`, `xrefs`, `strings`, `structure`, and write via `rename`,
  `set_comment`, `patch`. See [docs/mcp.md](docs/mcp.md) for the full tool
  index.

## Workspace layout

Seventeen crates, each single-responsibility:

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
| `vect-print`       | Text printers used by both CLI and MCP so their outputs match        |
| `vect-cli`         | `vectre` CLI subcommands                                             |
| `vect-mcp`         | MCP server, read + write tools, task manager                         |
| `vect-perf`        | Analysis timing report (LOG-1): phase meter, human + `perf v=1` line |
| `vect-theme`       | Night Rider palette + font install (Noto + system CJK fallback)      |
| `vect-ui`          | egui shell: nav, listing, graph, hex, xrefs, project hub             |

Plus `xtask/` — housekeeping tools (`functions-audit`, `ghidra` export).

## Testing

Six gate suites protect the invariants each stage cares about:

- `cargo test -p vect-analysis --test oracle2_test` — lifter + emulator
  agreement on individual mnemonics
- `cargo test -p vect-lift --test oracle_mode64` /
  `--test oracle_mode32` — mode-mode agreement
- `cargo test -p vect-db --test corpus_gate` — discovery recall ≥ 99 %
  against per-object PDB truth
- `cargo test -p vect-db --test frame_gate` /
  `--test structure_gate` — frame and structure snapshots
- `cargo test -p vect-db --test high_gate` — high-IR shape snapshots
- `cargo test -p vect-mcp` — MCP mirror tests (`mcp` output ≡ CLI output)

Full workspace suite: `cargo test --workspace --exclude vect-db`
(excluded because it duplicates the specialised gates above); add
`vect-db --tests` for the specific gates.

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
- **MCP ↔ UI live sync** — a peer MCP writer's changes surface via
  explicit `Ctrl+R` / toolbar refresh, not a live file watcher. The
  file watcher is planned; the refresh is the reliable interim.

## Documentation

- [docs/VectRE-Concept-v2.4.md](docs/VectRE-Concept-v2.4.md) — architecture
  and stage roadmap
- [docs/mcp.md](docs/mcp.md) — MCP protocol reference
- [docs/profiling.md](docs/profiling.md) — profiling: F11 profiler window
  (zones, locks, memory / leaks), `vectre --prof`, external `prof-viewer`
- [AGENTS.md](AGENTS.md) / [CLAUDE.md](CLAUDE.md) — how AI collaborators
  should work in this repo

## Licence

`UNLICENSED` — private development. Contact the author before redistribution.

## Credits

Author: Oleksandr (Platon).
Built with the help of Claude (Opus 4.7 and 5) and Grok as pair-partners.
Standing on the shoulders of `iced-x86`, `salsa`, `egui`, `redb`,
`petgraph`, `pdb2`, and the Noto fonts.
