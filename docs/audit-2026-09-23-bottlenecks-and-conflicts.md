# Deep audit 2026-09-23 — bottlenecks, blockers, conflicts, divergences

## Executive summary

VectRE's autoanalyze hot-path was largely reworked on 2026-09-22 (`1c65e0f`),
so the remaining perf debt is concentrated in per-chunk listing work and a
handful of per-frame UI recomputations. The biggest concrete issues today are
(a) `verify_sample_checksum` reading the whole sample from disk on the UI
thread on every tab activate, (b) two `functions_of(...).clone()` calls that
copy a 28k-entry `Vec<u64>` on every `Job::ListingChunk` / `Job::Xrefs`, and
(c) the sample probe hard-capping section lists at 32 — which then propagates
into the listing document and navigator, silently hiding sections on
packed / VMProtected binaries. Concurrency looks careful; the biggest
divergence risks are `Msg::Renamed { Err }` failing silently, and late
`Msg::Snapshot` messages for a closed-then-reopened same-file tab.

## Dimension 1 — Bottlenecks

### 🟠 D1-F1. `functions_of().clone()` on every `ListingChunk` / `Xrefs`

- **Where**: [worker.rs:1530](../crates/vect-ui/src/worker.rs#L1530),
  [worker.rs:1858](../crates/vect-ui/src/worker.rs#L1858)
- **What**: `let mut funcs = functions_of(&slot.db, slot.img).clone();
  funcs.sort_unstable();`
- **Why hot**: `functions_of` is a salsa `#[tracked(returns(ref))]` that already
  returns a sorted `Vec<u64>` (proof:
  [discovery.rs:158-160](../crates/vect-analysis/src/discovery.rs#L158)
  `out.sort_unstable()` before return). On a 28k-function image each clone is
  ~224 KB + a redundant `sort_unstable`. `build_chunk` fires per visible
  listing chunk during scrolling (`VISIBLE_REQUESTS = 16` per frame under the
  scroll wheel, see [listing_pane.rs:34-35](../crates/vect-ui/src/listing_pane.rs#L34));
  `xrefs_of` fires on every `X` click and again on every Xrefs Job.
- **Fix**: keep `funcs: &[u64] = functions_of(&slot.db, slot.img)`. Drop
  `.sort_unstable()`; add a `debug_assert!(funcs.windows(2).all(|w| w[0] < w[1]))`
  in the tracked query for regression cover. `Cost`: XS.
- **Risk of fix**: none — the two callers only need `partition_point` /
  `binary_search`, both work on `&[u64]`.

### 🟠 D1-F2. `funcs_set: BTreeSet<u64>` allocated per chunk build

- **Where**: [worker.rs:1576](../crates/vect-ui/src/worker.rs#L1576)
  (`let funcs_set: std::collections::BTreeSet<u64> = funcs.iter().copied().collect();`)
- **What**: A fresh `BTreeSet` of 28k entries is built inside every
  `build_chunk` invocation.
- **Why hot**: Same hot-path as D1-F1. `funcs` is already a sorted
  `Vec<u64>` — every `funcs_set.contains(x)` in the chunk builder can be a
  `funcs.binary_search(&x).is_ok()` at O(log n) without an allocation.
- **Fix**: delete the set, inline `funcs.binary_search(&x).is_ok()` at the
  three lookup sites in the same function. **Cost**: XS.
- **Risk of fix**: none.

### 🟠 D1-F3. `image_tabs` per-frame allocations

- **Where**: [app.rs:2903-2916](../crates/vect-ui/src/app.rs#L2903)
- **What**: Every UI frame, `image_tabs`:
  1. builds a fresh `HashMap<u64, (usize, usize)>` of busy tabs by scanning
     `self.autoanalyze_inflight` and `self.autoanalyze` for each open image;
  2. clones `self.view.images()` to a fresh `Vec<ImageTab>` (each `ImageTab`
     owns a `PathBuf` and `String` name);
  3. clones `self.analysis_unlocked: HashSet<u64>` in full.
- **Why hot**: `main → image_tabs` runs each paint frame; with many project
  tabs the clones become measurable, and with autoanalyze running the busy
  scan is O(images × inflight).
- **Fix**: pass `&self.view.images()` and `&self.analysis_unlocked` into
  `sample_tabs.sync` (needs a signature tweak on `SampleTabs::sync`). If the
  split-borrow with `sample_tabs` is truly unresolvable, at least cache the
  clone across frames until `view.snapshots_version()` moves. **Cost**: S.
- **Risk of fix**: low — needs a signature change on `sample_tabs.sync`;
  covered by existing UI tests.

### 🟠 D1-F4. `functions()` pane counts filtered rows in a per-frame O(N) scan

- **Where**: [app.rs:2457-2461](../crates/vect-ui/src/app.rs#L2457)
- **What**:
  `let shown = if filter.is_empty() { rows.len() } else { rows.iter().filter(|r| r.matches(&filter)).count() };`
- **Why hot**: Whenever a filter is active this runs each frame on the full
  `rows: Vec<FunctionRow>` (28k on the audited sample). Comment above admits
  "индекс виджета обновляется на кадр позже" — but the frame lag is the only
  reason the scan lives here. `matches` is `contains` + hex parse per row.
- **Fix**: after `tables.functions.set_filter(&filter)`, cache
  `(filter_version, shown_count)` in `ImageTables` and only recompute when the
  filter or `functions_version(image_id)` moves. **Cost**: XS.
- **Risk of fix**: none.

### 🟡 D1-F5. `banner_lines` rebuilt on every first-chunk request

- **Where**: [worker.rs:944-1032](../crates/vect-ui/src/worker.rs#L944)
- **What**: The B5 document banner (SHA-256 digest header, section table,
  diagnostics, dump-meta) is rebuilt every time `build_chunk` produces the
  first chunk — after any `doc.clear_chunks()` (rename or `Msg::Functions`
  finish) the whole banner reflows.
- **Why hot**: SHA-256 is cached via `slot.digest: Arc<OnceLock>`, but the
  banner's per-line `RichText`/`Line` allocations (30–100 lines including
  section table, hard-wrapped by `header_meta_wrapped`) are not. Not a
  first-order cost but predictable per-rename churn.
- **Fix**: cache banner on the slot as `Arc<OnceLock<Vec<Line>>>` or on the
  App as `HashMap<u64, Vec<Line>>` keyed on `(image_id, digest)`; invalidate
  only when the image or diagnostics list change (they never do inside a
  session). **Cost**: S.
- **Risk of fix**: low — pure cache.

### 🟢 D1-F6 (Note). Tile-tree equality check per frame is defensible

- **Where**: [app.rs:1941](../crates/vect-ui/src/app.rs#L1941)
  `if self.tiles == self.persisted_tiles { return; }`
- **Why**: `Tree<Pane>` PartialEq scans the tree, but user layouts are tiny
  (units of panes); short-circuits on the first difference. No fix; kept as a
  note so a future large-tree feature reconsiders it.

## Dimension 2 — Blockers

### 🔴 D2-B1. UI thread reads the full sample from disk on tab activate

- **Where**: [app.rs:1444](../crates/vect-ui/src/app.rs#L1444) →
  [app.rs:1460-1491](../crates/vect-ui/src/app.rs#L1460) (`verify_sample_checksum`)
- **What**: `std::fs::read(&img.path)` runs on the UI thread on every
  `activate_sample` call where the image has a stored hash. For a 300 MB
  `clmods.dll` (see [MEMORY.md remu64-handoff note]) that is hundreds of
  milliseconds to seconds of frozen UI **on every tab switch**.
- **Fix**: move to worker — add `Job::VerifySampleChecksum { image_id, path,
  expected }` and reply with `Msg::ChecksumVerified { image_id, matched, seen }`.
  Read + Sha256 stays on the pool. Show the toast from the message handler.
  **Cost**: S.
- **Risk of fix**: low — the current call is only used to display a warning
  toast; deferring it a few hundred ms costs nothing.

### 🔴 D2-B2. Sample probe hard-caps section list at 32

- **Where**: [sample_probe.rs:105](../crates/vect-ui/src/sample_probe.rs#L105)
  and [sample_probe.rs:144](../crates/vect-ui/src/sample_probe.rs#L144)
- **What**: `image.sections().iter().take(32)` in both `probe_minidump` and
  `probe_pe`. `sample_sections` is what App uses to (a) build the listing
  `ListingDoc` sections ([app.rs:2143-2161](../crates/vect-ui/src/app.rs#L2143))
  and (b) build the navigator's `NavSection`s
  ([app.rs:2794-2804](../crates/vect-ui/src/app.rs#L2794)). Any section past
  index 32 is invisible to both the navigator and the listing chunk
  requester.
- **Consequence**: on a VMProtect-packed DLL with `.vmp0….vmp7` + host
  sections (>32), the listing shows nothing for the higher-VA sections;
  chunks are never requested there; the navigator draws a strip that ends
  early.
- **Fix**: drop the `.take(32)` cap (or raise it to `u16::MAX`; sections
  cannot exceed 96 per PE spec anyway, and rdex already caps directory sizes).
  **Cost**: XS.
- **Risk of fix**: none — downstream consumers already scan the whole list.

### 🟠 D2-B3. `handle_msg` drops late-arriving replies but re-open of same
image lets late Msg::Snapshot leak in

- **Where**: [app.rs:2984-2998](../crates/vect-ui/src/app.rs#L2984)
- **What**: A closed tab drops late replies via `tab_open(image_id)`. But
  `image_id` is the file digest — closing and re-opening the same sample
  reuses the same id. In-flight `Job::Snapshot { light: true }` from the
  first session can complete after `Msg::Opened` of the second, and be
  accepted (the light-generation guard is 0 for autoanalyze and does not
  trip). Effect: (a) stale snapshot data is displayed until the second
  autoanalyze re-runs that rva; (b) `autoanalyze_job_returned` bumps `done`
  for a job that was never enqueued by the current run.
- **Fix**: bump a per-image `open_generation` on every `Msg::Opened` and
  carry it on `Job::Snapshot`; the worker or `handle_msg` drop replies whose
  generation is stale. Cheaper: use the existing `snapshot_gen` mechanism for
  light jobs too — carry the generation of the autoanalyze run and refuse to
  bump `done` on stale returns. **Cost**: S.
- **Risk of fix**: medium — needs care not to lose valid replies from an
  interleaved user click.

### 🟠 D2-B4. `snapshots` map grows without a bound on long sessions

- **Where**: [view.rs:381](../crates/vect-ui/src/view.rs#L381) and
  [view.rs:1061-1067](../crates/vect-ui/src/view.rs#L1061)
- **What**: Every completed snapshot is inserted into
  `snapshots: BTreeMap<(u64, u64), LoadState<FunctionSnapshot>>` and cleared
  only on `remove_image_tab`, `rename_function`, or `invalidate_all_snapshots`.
  A full autoanalyze on a 28k-function image leaves 28k `FunctionSnapshot`s
  in memory, each carrying listing text, decompile text, spans, hex rows,
  CFG. Nothing evicts them under memory pressure.
- **Fix**: add an LRU cap (say 4096) for `light` snapshots; keep `full`
  interactive snapshots pinned. Wire eviction into `set_snapshot`. **Cost**:
  M.
- **Risk of fix**: low if navigator statuses stay derived from a compact
  per-rva state (light/failed/suspicious mask) that is kept even after the
  full snapshot is dropped.

### 🟡 D2-B5. Autoanalyze pause / resume window

- **Where**: [app.rs:3486-3538](../crates/vect-ui/src/app.rs#L3486)
- **What**: `kick_autoanalyze_of` reads `state.paused` before pushing jobs.
  If the user pauses while jobs are already in flight (up to 8 per D1-F6
  workers) the pause is honored for **new** jobs; the in-flight ones return
  Msg::Snapshot, and `autoanalyze_job_returned` calls `kick_autoanalyze`
  which respects `paused` — so no new work is sent. Correct. But
  `report_autoanalyze_progress` continues to advance `done` from those
  in-flight completions, so the UI progress moves after pause. Cosmetic, but
  reads as "pause did nothing" for a beat.
- **Fix**: gate the progress bump on `state.paused == false`, or accept the
  behavior and document. **Cost**: XS. **Risk**: none.

### 🟢 D2-B6 (Note). Missing PDB / .pdata degrades gracefully

- Verified: `image.function_bounds()` (`.pdata`) returns `[]` on x86 or when
  the directory is missing; `functions()` (queries.rs:87) is defensive
  against that with `filter(|b| b.parent.is_none())`. PDB is optional
  everywhere — `sidecar_pdb` returns Option, `pdb_names` returns empty when
  absent, banner shows "PDB: not found" instead of failing. Nothing to fix.

## Dimension 3 — Concurrency conflicts

### 🟠 D3-C1. `Msg::Renamed { result: Err }` is silent to the user

- **Where**: [app.rs:3256-3260](../crates/vect-ui/src/app.rs#L3256)
- **What**: `Renamed { result: Err(err) }` only calls `tracing::warn!`. The
  in-memory rename is already applied by `apply_rename` before the write;
  the user sees the new name and has no signal that the disk write failed.
  The equivalent path for comments (`CommentSet`, line 3261) does show a
  toast — this is inconsistent.
- **Fix**: mirror `CommentSet`'s handler — push a warn toast, drop the
  in-memory rename or mark the tab dirty for retry. **Cost**: XS.
- **Risk of fix**: none.

### 🟡 D3-C2. `Job::Snapshot { light, generation: 0 }` cannot be superseded

- **Where**: [worker.rs:414-433](../crates/vect-ui/src/worker.rs#L414) and
  [worker.rs:492-516](../crates/vect-ui/src/worker.rs#L492)
- **What**: `JobInbox::push` purges older *full* snapshots when a new one
  arrives, but light autoanalyze jobs (generation 0) are never purged. On
  rapid tab switches during autoanalyze, background-light jobs of the
  previous tab keep running until each finishes. Not incorrect — background
  autoanalyze on a hidden tab is a feature — but there is no cheap way for
  the user to "stop autoanalyze immediately on close".
- **Fix**: on `Job::CloseImage`, in `JobInbox::push`, retain-filter light
  jobs of that image out of the queue (the running ones will still return,
  but never applied thanks to `tab_open` guard). **Cost**: S.
- **Risk of fix**: low.

### 🟡 D3-C3. `Msg::Snapshot` after `Msg::ImageClosed` (same session)

- Covered above (D2-B3). Rare in practice — user opens a file, closes it,
  re-opens the same file within seconds — but repro is trivial in tests.

### 🟢 D3-C4 (Note). `names_arc_cache` invalidation is race-free

- Verified: `names_arc` and `invalidate_names_arc` both take `&mut self`;
  `App` is `!Send`, single-threaded on the UI thread. A Job carrying an
  `Arc<BTreeMap<u64, String>>` sees a consistent snapshot even when the App
  cache is invalidated a moment later — the old `Arc` keeps the map alive
  for the worker.

### 🟢 D3-C5 (Note). Salsa `Database` clones share storage

- Verified via the docstring on `slot_of` ([worker.rs:389-397](../crates/vect-ui/src/worker.rs#L389)):
  "`Database` — salsa-хэндл (`Arc` внутри storage/pages), клонируется в
  микросекунды и даёт независимый снапшот". Concurrent workers holding
  clones read the same intern/storage state, but there is no in-process
  mutation path from UI (no UI-side `patch` caller — verified with rg,
  `vect_db::patch` only appears in `vect-mcp` and its tests). Cross-process
  MCP writes come back through `ReloadProjectOverlay`.

### 🟢 D3-C6 (Note). Message ordering into UI is serial

- `poll_worker` ([app.rs:2950](../crates/vect-ui/src/app.rs#L2950)) drains
  the mpsc receiver into a `Vec` and coalesces only Progress messages before
  applying. `Snapshot` and `ImageClosed` for the same `image_id` therefore
  arrive in the order the workers sent them; no reorder inside the queue.
  Concern is only cross-image or cross-session reuse (D3-C1 / D2-B3).

## Dimension 4 — State divergences

### 🟠 D4-D1. `set_comment` does not bump `functions_version` nor `snapshots_version`

- **Where**: [view.rs:589-604](../crates/vect-ui/src/view.rs#L589)
- **What**: A comment change updates `self.comments` but calls neither
  `touch_map` nor `touch_functions`. `patch_line_comment` on the listing doc
  bumps *its* version, so the listing widget redraws — but nothing else
  keyed on `snapshots_version` (e.g. `analyzed_cache`, `nav_cache`) knows
  the comment changed. That is intentional (comments do not affect
  analyzed-ness), so the divergence is defensible.
- **Note**: the Xref cache and other consumers do not read comments either.
  Verified via grep: no `snapshots_version` consumer reads comments.
  **Cost**: no fix needed; add a one-line comment explaining the design
  choice. **Cost**: XS.

### 🟠 D4-D2. `image_entry: HashMap<u64, Option<u64>>` can drift from `Opened::img.entry_point()`

- **Where**: [app.rs:232](../crates/vect-ui/src/app.rs#L232),
  [app.rs:3144](../crates/vect-ui/src/app.rs#L3144),
  [app.rs:3161](../crates/vect-ui/src/app.rs#L3161)
- **What**: `image_entry` is populated from both `Msg::Opened` (D3 slot open)
  and `Msg::Functions` (post-discovery). If a project reload triggers only a
  new `Msg::Opened` (e.g. worker reopens same image_id via `ReloadProjectOverlay`
  path) without a new `Msg::Functions`, `image_entry` reflects the freshly
  parsed entry from the worker while snapshots and function rows come from
  the cached `ViewState`. Today this is a theoretical drift — `Msg::Opened`
  always accompanies a first-open, but code auditors should not have to
  cross-check that.
- **Fix**: derive `entry` from `view.images()[i].entry_va()` (via
  `ImageTab`) instead of a parallel `HashMap`. **Cost**: S.
- **Risk of fix**: low — `ImageTab` already carries `base` and `bits`, add
  `entry: Option<u64>`.

### 🟠 D4-D3. `Msg::Renamed` failure diverges memory vs `.vectre`

- Same code path as D3-C1. In-memory `overlay` and `functions[i].name`
  reflect the new name; disk write failed, disk still has the old name. On
  next project open the old name reappears — silent regression for the
  user.

### 🟡 D4-D4. `functions_final: Arc<AtomicBool>` is set from the wrong side on the cache path

- **Where**: [worker.rs:696-705](../crates/vect-ui/src/worker.rs#L696) vs
  [worker.rs:2314](../crates/vect-ui/src/worker.rs#L2314)
- **What**: On the cache path (`try_load_function_index` returned Some), the
  code opens a fresh slot, calls
  `slot.functions_final.store(true, Ordering::Relaxed)` **before inserting**
  into `opened`. Every clone in the pool then sees `true`. On the non-cache
  path, `load_functions` inserts the slot via `on_slot_open`, then flips the
  bool at [worker.rs:2293](../crates/vect-ui/src/worker.rs#L2293) after
  discovery finishes. Both paths agree because `Arc<AtomicBool>` is shared —
  verified by construction ([worker.rs:2242](../crates/vect-ui/src/worker.rs#L2242)
  is the single `Arc::new` per open). No fix; defensible.

### 🟡 D4-D5. `LoadState::Ready(snap)` vs `Msg::Superseded`

- **Where**: [app.rs:3219-3225](../crates/vect-ui/src/app.rs#L3219)
- **What**: `Superseded` calls `clear_snapshot_if_loading` — which is a
  no-op when the slot is `Ready(light)` from an earlier autoanalyze pass.
  Correct: the user still has usable data to look at while the fresh full
  snapshot is re-requested. The comment at line 3308-3311 documents this
  intentional behavior ("Keep a displayable (light) listing on screen while
  the full decompile runs — wiping to Loading made map clicks feel like
  hangs").

### 🟢 D4-D6 (Note). ImageTab meta stays in sync

- `set_image_meta` (view.rs:661-684) updates both `ImageTab.bits/base` and
  every `FunctionRow.bits` for the image. Called on `Msg::Opened` and
  `Msg::Functions`. No drift with `Opened`'s DB metadata.

## Cross-cutting themes

1. **The autoanalyze audit fixed the fan-out clones; per-chunk build stayed
   untouched.** D1-F1 / D1-F2 are the same class of copy-waste as F1-F3, one
   layer down (per ListingChunk instead of per Snapshot). Same fix pattern:
   pass a shared reference / sorted slice, drop the redundant sort/set.
2. **Silent failure on the write side.** D3-C1 / D4-D3 show the app is happy
   to display an in-memory edit that failed to persist. `CommentSet` has the
   right pattern (toast on Err); `Renamed` should adopt it and probably
   `PersistFunctionIndex` should too (currently only logs
   [worker.rs:788-794](../crates/vect-ui/src/worker.rs#L788)).
3. **Hard-coded caps for "typical" cases** (32 sections in probe, 16
   sections in banner, 8 callers/callees in header) are cheap but produce
   surprising behavior on the exact packed-binary workloads VectRE is
   marketed for. Prefer either "show all with a scroll" (probe → doc) or
   "N + summary line" (banner).
4. **UI thread does I/O in one place** (D2-B1). Everything else is on the
   worker pool, so this one call stands out as an easy win.

## Recommended next 3 actions (by ROI)

1. **D2-B2 + D2-B1 together (XS + S).** Drop the `take(32)` in
   `sample_probe.rs` and move `verify_sample_checksum` onto the worker via a
   new `Job::VerifySampleChecksum`. Combined, this unblocks packed-DLL work
   and eliminates the visible freeze on tab activate. No behavior change for
   the happy path.
2. **D1-F1 + D1-F2 (XS + XS).** Replace both `functions_of().clone()` with
   `&[u64]` borrows and delete `funcs_set`. Autoanalyze `build_chunk`
   throughput improves without changing correctness; add a `debug_assert!`
   in the tracked query to document the invariant.
3. **D3-C1 / D4-D3 (XS).** Mirror the `CommentSet` toast pattern in
   `Msg::Renamed { Err }`. Users stop losing renames silently. Also review
   `Msg::FunctionIndexSaved` — success is announced but disk failure is
   only in logs.
