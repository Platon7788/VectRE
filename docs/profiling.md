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

## What it costs when nobody looks

Nothing is installed at start-up: the profiler is built on the first F11
(its TSC clock calibrates for up to 200 ms — a one-time pause) or at launch
when `VECTRE_PROF` / `VECTRE_PROF_SHM` ask for it. Until then, and
whenever recording is off, a zone, a profiled lock and the allocator hook
each cost one relaxed load of a flag; zone arguments are not evaluated; no
profiler thread exists. `vect-db` carries the same zones in the CLI, the MCP
server and the gates, where nothing is installed.

Measured 2026-09-26 (release, i7-11700, a busy machine — medians of
interleaved runs; `before` = the tree with puffin, commit `2b4741c`):

| Path | Before | Now, not recording | Now, recording |
|---|---|---|---|
| GUI launch → first frame, CPU / wall (9 runs) | 484 / 807 ms | 500 / 689 ms | 688 / 928 ms (`VECTRE_PROF=1`: +200 ms TSC calibration) |
| Idle frame of the empty main screen, CPU (`idle_frame_cost_report`) | — | 72 µs | 413 µs with the window open; no frames at all while idle |
| `vectre census combase.dll`, CPU (9 runs) | 4.19 s | 4.23 s | 4.41 s (`--prof`, 15.8k zones, 0.22 MB file) |
| Autoanalyze kernel32 through `App` (`autoanalyze_memory`, 3 runs) | 7.1–8.8 ms/fn | 7.4–11.7 ms/fn | zones 8.2–10.4 ms/fn (10.6k zones); + memory accounting with stacks 9.1–9.5 ms/fn, +205 MB for the record |

Differences within a column are inside the noise of this machine (±15 %);
the autoanalyze loop is paced by the App (20 ms polls), so it shows pacing
more than CPU. Zones sit at query / job granularity: ~10–30 k per heavy run.

## GUI (`vect-ui`)

- **F11** opens the *Profiler* window and starts recording; closing it stops
  recording (the history stays until the window is opened again, 10 minutes
  at most). The window repaints only when new data is published — no
  continuous repaint while idle, whether it is open or not.
- Views (tabs of the panel): timeline, flame graph, stats, call tree,
  messages, insights, find zone, compare, locks, memory. Right-click a zone
  → "Do not record" / "Record 1 of 10" silences a noisy call site live.
- Toolbar **Save** writes a `.prof` capture, **Export** a Chrome Trace JSON
  (Perfetto); both ask for a path. Double-click in stats / tree ("go to
  source") copies `file:line` to the clipboard.
- **Compare with a baseline**: in the *Compare* view either take the current
  history as the baseline in one click (before / after inside one session),
  or load a saved `.prof` (also one recorded by `vectre --prof`).
- **Memory**: tick *Memory accounting* in the window (or start with
  `VECTRE_PROF_ALLOC`) — every allocation while recording goes into the
  *Memory* view: leaks grouped by call stack (`module+offset`), churn per
  frame, growth without return, pools; *Stacks* toggles call stacks
  (16 frames). It slows the program while recording (~25 ns per allocation,
  ~140 ns with stacks) and the record itself takes memory; off, the
  wrapper is one load per allocation.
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
(background collector, lz4 segments):

```pwsh
vectre --prof census.prof census C:\Windows\System32\combase.dll
```

Read it with the panel (Compare → load) or with `prof` from
`../useful-lib/prof-cli` (`prof info`, `prof stats`, `prof hitches`,
`prof find`, `prof diff a.prof b.prof`, `prof check` with budgets).

## Headless measurements

- `VECTRE_AA_SAMPLE=<image> cargo test -p vect-ui --release --lib
  autoanalyze_memory -- --ignored --nocapture` — autoanalyze through the real
  `App`; add `VECTRE_PROF=1` (and `VECTRE_PROF_ALLOC=1`) to measure it while
  recording — the report ends with the recorded zone count, live blocks of
  the memory record and dropped events.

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
