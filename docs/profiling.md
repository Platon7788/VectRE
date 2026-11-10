# Profiling VectRE

VectRE is profiled with the owner's stack (it replaced puffin on 2026-09-26):

| Piece | Where | Role |
|---|---|---|
| `prof-core` | `../useful-lib/prof-core` | zones, frames, `sync::{Mutex, Condvar}`, `.prof` files, analysis |
| `egui-prof` | `../egui-custom-mods/egui-prof` | the in-app panel (F11) |
| `prof-alloc` | `../useful-lib/prof-alloc` | `#[global_allocator]` wrapper: memory accounting, leaks, churn |
| `prof-shm` | `../useful-lib/prof-shm` | live stream to the external `prof-viewer` (Windows) |

All four are live path-deps, like `egui-custom-mods`: `useful-lib` must be
checked out next to `VectRE` and `egui-custom-mods`. Problems found while
using them go to `../egui-custom-mods/docs/VECTRE-FEEDBACK.md`.

For how long a whole analysis took — per image and phase (open, discovery,
autoanalyze, census), in the GUI log, the CLI (`--perf`) and the MCP answers —
see [perf-log.md](perf-log.md) (LOG-1): always on, a few system calls per
phase, one `perf v=5 key=value` line to compare builds. The profiler below is
for *where* the time goes.

## What it costs when nobody looks

The profiler is installed at start-up, switched off (EXT-1, 2026-09-27; it
used to wait for the first F11 because building it cost 200 ms of TSC
calibration — since prof-core answered PR-3 the clock calibrates in the
background). Building and installing it allocates no ring and starts no
thread: the history of the window (`LiveCollector`, its ingest and symbol
threads) still appears on the first F11. Whenever recording is off, a zone,
a profiled lock and the allocator hook each cost one relaxed load of a
flag; zone arguments are not evaluated. `vect-db` carries the same zones in
the CLI, the MCP server and the gates, where nothing is installed.

Measured for EXT-1 (release, i7-11700, a loaded machine): `build()` 45–67 µs
and `install` ~4 µs in a fresh process (7 runs); GUI launch → first frame
("canvas loaded"), 9 interleaved runs, lazy (master) against installed at
start-up: CPU median 359 → 344 ms, wall median 415 → 423 ms — the same
within the noise, so the lazy install was dropped.

Measured 2026-09-26 (release, i7-11700, a busy machine — medians of
interleaved runs; `before` = the tree with puffin, commit `2b4741c`):

| Path | Before | Now, not recording | Now, recording |
|---|---|---|---|
| GUI launch → first frame, CPU / wall (9 runs) | 484 / 807 ms | 500 / 689 ms | 688 / 928 ms (`VECTRE_PROF=1`; +200 ms were the TSC calibration, gone since PR-3; installed-at-start-up figures above) |
| Idle frame of the empty main screen, CPU (`idle_frame_cost_report`) | — | 72 µs | 413 µs with the window open; no frames at all while idle |
| `vectre census combase.dll`, CPU (9 runs) | 4.19 s | 4.23 s | 4.41 s (`--prof`, 15.8k zones, 0.22 MB file) |

Differences within a column are inside the noise of this machine (±15 %).
Zones sit at query / job granularity: ~10–30 k per heavy run. (The former
row "autoanalyze through `App`, ms/fn" is gone: that loop is paced by the
App's 20 ms polls and showed pacing, not CPU — PR-6, next section.)

### CPU cost on the UI path (PR-6)

`cargo xtask measure profiler_cpu_cost` (`crates/vect-ui/src/app/cpu_cost.rs`):
the real `App` without a window opens kernel32.dll, runs discovery and
autoanalyze to the end (2 631 functions), then makes 100 "clicks" — select
a function, wait for its full snapshot (decompilation) — on the first
functions of the list. Measured is **CPU, not wall time**: kernel + user
time of the pool threads `vect-ui-worker-*` (`GetThreadTimes`, threads
found by name) and of the whole process (`GetProcessTimes`: plus the
collector, the history ingest thread, the polling test thread). The
profiler is process-global, so each run is a separate process (the test
re-runs its own binary with `VECTRE_CPU_MODE=<mode>`); 5 runs per mode,
modes interleaved with a rotating order; median [min–max]. Windows counts
thread time in 15.6 ms ticks — the short phases differ by a few ticks.

Modes as the program sets them (`Profiling::install`): `off` — no
variables (nothing installed); `zones` — `VECTRE_PROF=1`; `alloc` — plus
`VECTRE_PROF_ALLOC=1` (every allocation, 16-frame stacks); `sampled` —
plus `VECTRE_PROF_ALLOC_SAMPLE=65536`.

Measured 2026-09-27 (release, i7-11700, other sessions busy on the machine),
after the decompiler fix below:

| CPU ms, median [min–max] | off | zones | alloc | sampled 64 KiB |
|---|---|---|---|---|
| 100 clicks, pool threads | 1 547 [1 469–3 000] | 1 609 [1 453–2 891] (+4 %) | 4 141 [4 094–7 781] (+168 %) | 2 156 [1 641–3 344] (+39 %) |
| 100 clicks, process | 1 562 [1 516–3 031] | 1 672 [1 531–3 000] (+7 %) | 9 141 [8 859–16 859] (+485 %) | 2 297 [1 781–3 594] (+47 %) |
| autoanalyze, pool threads | 344 [328–484] | 406 [344–578] | 469 [438–625] | 500 [312–703] |
| autoanalyze, process | 422 [391–547] | 516 [422–922] | 797 [734–1 031] | 656 [391–969] |
| open + discovery, process | 203 [203–344] | 234 [172–406] | 766 [547–1 109] | 297 [203–406] |

* **Off costs nothing measurable.** Zones on top of off are inside the
  spread (16 063 zones per run), and off is strictly less work than zones
  (the same flag load without the record); the allocator hook off is one
  load per allocation — ~3 M allocations in this workload. A build of the
  pre-profiler tree (`2b4741c`, puffin) was not repeated: the census CLI
  comparison above (4.19 s before, 4.23 s now) stands, and no gap that the
  zones mode does not show can hide in off.
* **Full memory accounting in the panel is expensive and its history
  lags.** Every allocation with a stack triples worker CPU; the history's
  ingest thread (`prof-ingest`) spends 5–9 s CPU on 200–270 MB of stream
  and at the moment of reading holds only 1.4–3.1 k of the run's 16 k
  zones (two of five runs also dropped ~2 k backlog blocks). Before the
  decompiler fix the same workload made ~30 M allocations (1.9 GB of
  stream): `prof-ingest` burned 58–65 s, dropped 45–52 k backlog blocks and
  producers lost 47–394 k events — the memory view of such a session is
  incomplete (it says so). For sessions in the panel use byte sampling:
  `VECTRE_PROF_ALLOC_SAMPLE=65536` costs +39 % worker CPU, loses nothing,
  and its live bytes match exact accounting (370 vs 372 MB here, 77.2 vs
  75.3 MiB on combase); for exact accounting — the headless
  `decompile_clicks_alloc` below. Requests to prof-core / prof-stack:
  `VECTRE-FEEDBACK.md`, 2026-09-27.
* **Found by this measurement:** before the fix the clicks cost 20 s CPU
  and the process held **7.2 GB** at the end — 28 printed C texts of up to
  220 MB each, kept by the snapshots. kernel32 `0x1800066c0` printed 3.3 GB
  of C: branches without a common continuation copied their tails until
  the structurer's operation budget ran out. Copies of already structured
  blocks now have their own budget (`dup_budget` in `structure_build.rs`:
  the function's statements + 2^17), past it a copy becomes a `goto` to
  the first one (`0d89d21`, `structure_dup_test`): that function prints
  88 MB, the clicks cost 1.5 s, the process ends at 390 MB.

## GUI (`vect-ui`)

- **F11** opens the *Profiler* window and starts recording; closing it stops
  recording and detaches the history from the profiler
  (`ProfPanel::set_visible`, PR-4): the history stays until the window is
  opened again (10 minutes at most), and with `VECTRE_PROF_SHM` a hidden
  window no longer records into it — only the external viewer does. The
  panel speaks the program's language (RU/EN, switched live; PR-5). The
  window repaints only when new data is published — no continuous repaint
  while idle, whether it is open or not.
- **Organisation** (PROF-1, 2026-10-10 — the same as egui-prof's
  `prof-demo`): the window hosts the guided investigation
  (`ProfPanel::show_guided`, variant C of egui-prof's UI proposal). On top,
  the *source* — live process `VectRE <version> · pid N · <backend> · <GPU>`,
  capture version, zones, completeness (losses), receiving / paused /
  detached, *Follow live*, *Clear* (with confirmation), *Save*, *Export*,
  *Baseline*. Then the *question* — time, memory, waits, compare — and the
  steps *scope → evidence → object → check*; every expert view (timeline,
  stats, call tree, flame, messages, insights, find zone, compare, locks,
  memory, stack / source) stays one click away in *Tools*. Above the panel
  VectRE keeps only what the program owns: *Memory accounting* and *Stacks*
  (our allocator), the `prof-viewer` state and the last save / load result.
  Right-click a zone → "Do not record" / "Record 1 of 10" silences a noisy
  call site live.
- **Program metrics live in the recording** (the former F12 HUD is gone —
  FPS, frame time and its histogram are the frame bar with the 60 fps
  budget; ui / tessellate / gpu are zones). Plot lanes: `memory.private`
  (private bytes, every 10 ms), `memory.ceiling`, `memory.pressure` (0
  normal … 3 trip) and `process.cpu` (% of the machine, every 250 ms) from
  the memory governor thread; `worker.queue` (jobs waiting for the pool);
  `mcp.wall` / `mcp.queued` per agent call. Messages: every log event of
  VectRE's crates (the console's targets — pressure changes, trips, agent
  calls with their time, warnings) is a timeline message; Warn and Error
  carry their call stack, and so do waits on `prof_core::sync` locks.
  Saved `.prof` files keep all of it, the baseline compares it.
- **Navigating the timeline** (egui-prof defaults since 2026-09-27, stages
  1–4; VectRE sets no `ProfConfig`, so these are what the window does):
  - *Live view*: the view follows the newest data (**● Live** in the
    toolbar); hovering the timeline or the frame bar **holds** it still;
    clicking a zone **detaches** it (the selected zone stays put) and a
    "To live +Δ" badge appears — click it, **● Live** or press **End** to
    follow again. **Stop recording** / **Resume recording** pause the
    collector (was "Pause").
  - *Wheel* zooms time at the cursor (Tracy-like); **Alt+wheel**, the
    scrollbar or dragging scroll the lanes; **Ctrl+wheel** / pinch zoom,
    **Shift+wheel** pans; drag pans and flings; zoom and jumps animate.
  - *Selection*: **Shift+drag** or dragging on the ruler selects a time
    range; **middle button** or **Ctrl+drag** zooms to a box; double-click on
    empty space zooms out ×4. On the frame bar: drag pans,
    **Shift+drag** selects frames, the handles at its top move the window's
    ends; bars stand by frame number from the left, scaled to 2× the budget
    (taller ones clipped with a mark).
  - *Keys* (while the timeline has focus or the pointer, and no text field
    takes the keyboard): **[** / **]** previous / next frame, **F** fit the
    selected zone or range, **Z** fit the whole recording, **Shift+Z** the
    previous window, **Home** the start, **End** live, **Esc** clear the
    selection, **M** drop a flag at the cursor, **F3** / **Shift+F3** next /
    previous search hit, **?** help. While the pointer is over the profiler
    window VectRE's own F3 (the graph window) stays off.
  - The ruler shows time since the recording started; zone labels carry
    their duration when it fits; plots and counters scale to the visible
    window.
- **Save** writes a `.prof` capture, **Export** a Chrome Trace JSON
  (Perfetto); both ask for a path and run on the panel's I/O thread
  (`ProfPanel::save_to` / `export_chrome_trace` / `load_baseline`, written
  via a temporary file + rename). VectRE has no source editor: "go to
  source" (stats / tree) copies `file:line`, "Open in IDE" (Stack / Source)
  copies `file:line[:column]` of the file found on disk — paste it into the
  IDE.
- **Compare with a baseline**: in the *Compare* view either take the current
  history as the baseline in one click (before / after inside one session),
  or load a saved `.prof` (also one recorded by `vectre --prof`).
- **Memory**: tick *Memory accounting* in the window (or start with
  `VECTRE_PROF_ALLOC`) — every allocation while recording goes into the
  *Memory* view: leaks grouped by call stack (`module+offset`), churn per
  frame, growth without return, pools; *Stacks* toggles call stacks
  (16 frames), named `function (file:line)` from the PDB by a background
  symbol thread (`ProfSymbols`). Recording every allocation with stacks
  triples worker CPU and the history lags behind (see the CPU table above);
  `VECTRE_PROF_ALLOC_SAMPLE=65536` costs +39 % and loses nothing. The
  record itself takes memory; off, the wrapper is one load per allocation.
  The panel's own frame is not accounted; the window is embedded in
  VectRE's only viewport (the host is one winit window, no egui
  multi-viewport), so egui's tessellation of the whole frame while the
  window is open is accounted to the separate pool `egui-frame`
  (egui-prof's frame-tail plugin) — filter it out under *Memory → Pools*.
- **Locks**: the worker queue, the slot map (`worker/slots.rs`) and the log
  ring are `prof_core::sync` locks — contention and long holds show in the
  *Locks* view and as a band on thread lanes.

What is instrumented: the UI frame (`ui`, `tessellate`, `gpu`, and inside
`ui`: `app::poll_worker`, `app::request_missing`, `app::section`,
`app::tool_windows`, `ui::listing`, `ui::cfg_graph`), every worker job by
kind (`job::snapshot`, `job::snapshot_light` — autoanalyze,
`job::listing_chunk`, `job::load_functions`, …), `worker::build_chunk`,
`worker::snapshot_of`, `worker::upkeep` (L2 eviction), and the heavy
`vect-db` queries: `db::open_path`, `db::build_database`, `db::functions`
(discovery), `db::noreturn_functions`, `db::cfg`, `db::vir_low`,
`db::vir_ssa_raw`, `db::vir_ssa`, `db::frame`, `db::signature`,
`db::caller_sites`, `db::high`, `db::structure`, `db::types`,
`db::decompile`, `db::listing_in`, `db::imports`, `db::strings`,
`db::search`, `db::evict_l2`. Per-function zones carry the entry address as
text. A zone measures an *execution* of a salsa query, not a memo hit.

### Environment variables (read at start-up)

| Variable | Effect |
|---|---|
| `VECTRE_PROF=1` | record from launch (window open): start-up, first open, discovery |
| `VECTRE_PROF_ALLOC=1` | memory accounting on from launch, 16-frame stacks; `nostack` — without stacks; `N` (2…62) — stack depth |
| `VECTRE_PROF_ALLOC_SAMPLE=<bytes>` | byte sampling (jemalloc-style) instead of every allocation |
| `VECTRE_PROF_SHM=1` | also stream to the external `prof-viewer` (Windows); records while the viewer is connected or the window is open |

External viewer: `cargo run --release -p prof-viewer` in
`../egui-custom-mods`, then start VectRE with `VECTRE_PROF_SHM=1`; the
session appears in the viewer's lobby (`PROF_SHM_LOBBY`, default
`prof.lobby`).

## CLI

`vectre --prof run.prof <command> …` records the whole run into a file
(background collector, lz4 segments). A write error (full disk, file
removed) fails the command with `--prof: writing <file>: …` instead of
leaving a silently broken profile, and a panicking command still closes
the file (index and footer) before the panic goes on:

```pwsh
vectre --prof census.prof census C:\Windows\System32\combase.dll
```

Read it with the panel (Compare → load) or with `prof` from
`../useful-lib/prof-cli` (`prof info`, `prof stats`, `prof hitches`,
`prof find`, `prof diff a.prof b.prof`, `prof check` with budgets).

## Headless measurements

- `cargo xtask measure profiler_cpu_cost` — the CPU table above
  (`VECTRE_CPU_SAMPLE=<image>`, `VECTRE_CPU_RUNS` (5), `VECTRE_CPU_CLICKS`
  (100)). One run by hand: `VECTRE_CPU_MODE=<mode>` on the test binary with
  `app::cpu_cost::profiler_cpu_cost_report --exact --ignored --nocapture`;
  with a memory mode `VECTRE_CPU_TOP_LIVE=1` also prints the largest live
  allocation groups with symbolized stacks.
- `cargo xtask measure decompile_clicks_alloc`
  (`crates/vect-db/tests/decompile_clicks_alloc.rs`, PR-1) — the
  `memory_gate` click scenario (combase, 200 clicks with the interactive
  working set and eviction after each, then the same 200 again, then `drop`
  of the database) with `prof-alloc` as the global allocator of **that test
  binary only**: every allocation with a 14-frame stack
  (`VECTRE_ALLOC_DEPTH`; the `prof-stack` arena of 2^21 addresses is full
  at 20+ frames on this run), `VECTRE_ALLOC_SAMPLE=<bytes>` for sampling.
  The stream goes to a `.prof` file (`Profiler::record_to_file`, ~390 MB;
  deleted after the report unless `VECTRE_ALLOC_PROF=<path>` keeps it — then
  open it in the panel's *Compare* view or with `prof`), is read back and
  reported: totals, churn per click, private bytes at the same points, live
  allocations after each pass and after `drop` — by zone and by allocation
  site (the first VectRE frame, symbolized from the PDB) — and churn by
  site.
- `VECTRE_AA_SAMPLE=<image> cargo test -p vect-ui --release --lib
  autoanalyze_memory -- --ignored --nocapture` — memory and pacing of
  autoanalyze through the real `App`; add `VECTRE_PROF=1` (and
  `VECTRE_PROF_ALLOC=…`) to see what the record holds at the end.

### Click growth under memory accounting (PR-1, input for BD-11b/d)

`decompile_clicks_alloc` on combase, 2026-09-27 (release, exact accounting,
no events or stacks lost): 25.1 M allocations (7.6 GiB) over 400 clicks,
2.6 M reallocs; **peak live 1.21 GiB** (the heaviest click allocates
8.7 M blocks / 3.7 GiB — the SCC fixpoint of `signature`, BD-11b); churn
per click 62.6 k allocations / 19.3 MiB on average.

| After | private bytes | live (accounted) |
|---|---|---|
| 200 clicks (9 291 functions touched) | +300 MB | 75.3 MiB in 538 k blocks |
| the same 200 again | +307 MB | 81.1 MiB in 545 k blocks |
| `drop` of the database | +101 MB | 62 KiB in 73 blocks |

So **~225 MB of the kept private bytes hold no live data** — heap pages
left committed after the 1.2 GiB peak (BD-11d); after `drop` the heap still
keeps ~100 MB committed with nothing in it. Nothing leaks: what outlives the
database is the `high_simplify` rule tables, `INFO_FACTORY` and salsa's
thread-local `FLATTEN_MAPS` (60 KiB, the fixpoint's scratch, reused per
thread).

Live after 200 clicks, by zone: `db::signature` 16.9 MiB (165 k blocks,
~1.9 KB per touched function), `db::cfg` 13.9 MiB (CFG of all 15.8 k
functions — the first `cfg` pays for `noreturn_functions`),
`db::vir_ssa_raw` 12.1, `db::caller_sites` 10.5, `db::vir_ssa` 8.4,
`db::high` 6.6, `db::vir_low` 3.3, `db::frame` 1.9, `db::structure`
1.3 MiB. By site: `CfgBuilder::add_block` 7.4 MiB and `CfgBuilder::build`
3.8 MiB (L1 CFG), `SsaFunc::try_compact` 3.9 MiB in 116 blocks and
`SsaFunc::block_mut` 3.3 MiB (SSA of the working set),
`decomp_query.rs:606` 3.5 MiB, `HighFunc::intern` 3.4 MiB in 52 blocks,
salsa memo headers of `cfg` / `direct_calls` / `frame` / `vir_low` /
`vir_ssa_raw` (1.8–3 MiB each, 32–47 k blocks),
`signature::caller_site_in` 2.3 MiB.

Churn over the session by site: `SsaFunc::new_value` 999 MiB (81 k blocks
— vector growth), `FuncIr::push` 826 MiB, `SsaFunc::block_mut` 699 MiB,
`dce::reaching_roots` 585 MiB (594 k blocks), `try_compact` 457 MiB,
`c_print::Printer::write` 327 MiB (3.8 k blocks — the printed C buffer
growing; 583 MiB before `0d89d21`), `recover_cfg_and_insns` 299 MiB,
`ssa_build::write_variable` 247 MiB.

## Adding a zone

```rust
let _prof = prof_core::profile_scope!("db::my_query", "{:#x}", entry); // text only while recording
let _prof = prof_core::profile_scope!("ui::my_panel", category = "ui");
```

Bind the guard (`let _ = …` ends the zone at once). Put zones at query or
job granularity — thousands per second are free, millions are not
(`min_zone_ns` / auto-mute exist for that, but a zone per instruction is the
wrong place). A lock that may be contended: `prof_core::sync::Mutex` /
`Condvar` instead of `std::sync` (same API; name it with
`Mutex::named("area.what", v)`).
