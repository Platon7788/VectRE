# Analysis timing report (LOG-1)

Every phase of analysing an image ends with a report of how long it took and
what it cost — in the GUI, the CLI and the MCP server alike. One type
(`vect_perf::PerfReport`, crate `crates/vect-perf`), three renderings:

- a **human line** in the program's language, e.g.
  `kernel32.dll: автоанализ — 2 631 функция за 41,2 с (63,9 фн/с), CPU пула 5 мин 12 с, пик памяти 1,1 ГБ`;
- a **block** — the same for a file: a separator with the time, the file and
  the phase, then one value per line ([example](#perflog));
- a **machine line** — `perf v=5 key=value …` with a fixed key set per phase,
  the version, commit and profile of the build, so runs of different builds
  can be grepped and compared.

## Phases and when they are reported

| Phase (`phase=`) | GUI | CLI | MCP |
|---|---|---|---|
| `open` — read + parse the file | every `LoadFunctions` (also the cached path) | every command that opens an image | `open` (the slot's own open) |
| `discovery` — find functions | walk + naming; from the project index: `cached=1` | commands that list functions (`functions`, `xrefs`, `search`, `census`, `ssa-census`, `decompile --project`) | the first tool call that makes the server compute the list (`functions`, `census`, `ssa_census`, `xrefs`, `callers`/`callees`, `search`, `decompile` with a project) |
| `autoanalyze` — light snapshot of every function | each run: when it drains or stops | — | — |
| `census`, `ssa_census` — whole-image walks | — | `census`, `ssa-census` | `census`, `ssa_census` (plain answers and task results) |
| `session` — summary of a tab | when an analysed tab closes or the app exits | — | — |

A phase is reported when it ends, whatever the end: `outcome=completed`,
`failed`, `cancelled` (request cancelled), `tab_closed` (tab closed or project
switched mid-phase), `app_exit`, `restarted` (a new autoanalyze run over a
running one).

## Where the reports go

- **GUI**: the console (the human line — target `vect_ui::perf`; the machine
  line — target `vect_perf`) and, always, two files in `logs` next to the
  executable (where the console autosave and `panic-*.log` live; the config
  `VectRE.app` is there too): `perf.log` for people, a block per report, and
  `perf-machine.log` for scripts, a machine line per report. Each rotates at
  1 MiB: the previous file is `perf.1.log` / `perf-machine.1.log`. Blocks and
  the human line are in the interface language.
- **CLI**: measured always, printed with `--perf`: after the command's output,
  to **stderr**, per report the English human line and the machine line;
  stdout is the same as without the flag (gates and the MCP mirror compare
  it). With `--perf` the image is hashed first (outside the phases) for
  `sha=`. Without the flag the machine line is in the journal:
  `RUST_LOG=vect_perf=info`.
- **MCP**: the journal (stderr, `info`), the answer's
  `_meta["vectre/perf"]` — an array of `{phase, image, outcome, human,
  machine}` on `open`, on the call that ran discovery and on
  `census` / `ssa_census` (task results too); text and structured content
  stay the mirror of `vectre`. The tool `perf` (`limit`, default 20, at most
  64) returns the last reports of the server process.

## perf.log

```text
══ 04.12.2026 14:31:58 ══ Запуск VectRE 0.1.0 ══════════════════════════
   Сборка           acfc9ca8, release

── 04.12.2026 14:32:15 ── Engine.dll ── Поиск функций ──────────────────
   Время            4,6 с
   Найдено          60 699 функций
     поиск прологов 29 747
     вызовы         19 411
     экспорты       11 541
   CPU потока       4,4 с
   Память (пик)     1,7 ГБ

```

Reports of several tabs mix, so each block names its file. The program's start
has a block of its own, written with the first report. Time of a walk leaves
out its pauses. Sources of the found functions go from the largest down; those
that found nothing are left out. No line is longer than 100 characters.

## Machine line

```
perf v=5 phase=<phase> image=<file name> sha=<16 hex|-> outcome=<outcome> wall_ms=<n> <phase keys…> ver=<version> build=<commit|unknown> profile=<release|debug>
```

Every key of a phase is always present, in this order; an unknown value is
`-`. A value with a space, `"`, `=` or `\` is quoted (`image="my file.exe"`).
Adding, renaming, reordering or removing a key is a new schema version; the
test `machine_keys_are_frozen` (`crates/vect-perf/src/tests.rs`) fails on an
accidental change.

| Key | Phases | Meaning |
|---|---|---|
| `v` | all | schema version (5; v=4 had no `src_crt` and `src_map` — F30c, v=3 had no `src_holes` — F24, v=2 had no `src_scan` — DUMP-SEED, v=1 had no `src_pdb` — INT-1) |
| `phase` | all | `open`, `discovery`, `autoanalyze`, `census`, `ssa_census`, `session` |
| `image` | all | file name of the image |
| `sha` | all | first 16 hex digits of the file's SHA-256 — GUI always, CLI with `--perf`, MCP `-` |
| `outcome` | all | see above |
| `wall_ms` | all | wall time of the phase (for a session: since the tab's first load) |
| `size` | open | file size, bytes |
| `kind` | open | `pe` / `dump` (`-`: not parsed) |
| `bits` | open | 32 / 64 |
| `sections` | open | sections of a PE, memory regions of a dump |
| `modules` | open | modules (a PE: 1) |
| `disk_modules` | open | dump modules whose image was read from disk (`MiniDumpNormal`) |
| `functions` | discovery, session | functions found |
| `cached` | discovery | 1 — the list came from the project's saved index, no discovery |
| `src_pdata` … `src_calls` | discovery | the found functions split by the source that named each start, in order of trust: `.pdata`, exports, entry, loader tables (TLS, CFG, SafeSEH, scope tables), user ("Make function"), a validated PDB (`src_pdb`, GUID/age match), CRT helper bodies rdex certified by behaviour (`src_crt`: stack and alloca probes, the /GS cookie check and its failure report — F30c), starts the rdex function map proves and our walk does not derive (`src_map`: the target of a direct jump thunk — a tail `jmp` on x86 without `.pdata` — and the language handler an `UNWIND_INFO` names), pointer-table slots, prologue starts in code no seed reaches (`src_scan`: an image whose entry the protector wiped, with no `.pdata` or exports); `src_holes` — strict prologues behind padding that the walk never reached, and what only they reach (`hole_prologue`, F24); `src_calls` — found by the walk. They sum to `functions`; `-` for cached / stopped |
| `paused_ms` | walks | time paused (the GUI's pause button) — not in `active_ms` / `fn_per_s` |
| `active_ms` | walks | `wall_ms − paused_ms` |
| `done` / `failed` / `cancelled` / `total` | walks | functions analysed, failed, not reached because the phase stopped, queued; `done + failed + cancelled = total` |
| `fn_per_s` | walks | `(done + failed) / active` — processed functions per second of active time |
| `cpu_ms` | open, discovery, walks | CPU (kernel + user) of `cpu_scope` over the phase |
| `cpu_scope` | open, discovery, walks | `thread` — the thread that ran the phase (GUI pool job, MCP blocking thread); `pool` — all GUI pool threads over the phase (two tabs autoanalysing at once share the pool: each sees the whole pool); `process` — the CLI process |
| `peak_private_mib` | all | peak private bytes of the process over the phase, MiB. Exact when the phase raised the process's lifetime peak (`PeakPagefileUsage`), otherwise the highest of 250 ms samples and the two boundaries |
| `open_ms`, `discovery_ms` | session | the tab's open and discovery (`-` if not done) |
| `aa_runs`, `aa_done`, `aa_active_ms`, `pool_cpu_ms` | session | autoanalyze runs of the tab: count, functions processed, active time, pool CPU |
| `ver`, `build`, `profile` | all | package version; short commit the binary was built from (`unknown` outside git — uncommitted edits are not visible); `release` / `debug` (`dist` is `release`) |

CPU and memory come from Win32 (`GetThreadTimes`, `GetProcessTimes`,
`K32GetProcessMemoryInfo`); elsewhere they are `-`. Windows counts CPU in
15.6 ms ticks.

## Comparing runs

```pwsh
# all autoanalyze runs of kernel32 in the GUI log
Select-String -Path logs\perf-machine.log, logs\perf-machine.1.log -Pattern '^perf v=5 phase=autoanalyze image=kernel32.dll '
# throughput per build
Select-String logs\perf-machine.log -Pattern 'phase=autoanalyze .*outcome=completed' |
  ForEach-Object { $k = @{}; $_.Line.Split(' ') | Where-Object { $_ -match '=' } |
    ForEach-Object { $a = $_.Split('=', 2); $k[$a[0]] = $a[1] }; "{0} {1} {2} fn/s" -f $k.build, $k.image, $k.fn_per_s }
```

```sh
# CLI: before / after on the same image
vectre --perf census C:/Windows/System32/kernel32.dll >/dev/null 2>>runs.log
grep '^perf v=5 phase=census' runs.log | tr ' ' '\n' | grep -E '^(build|wall_ms|cpu_ms|fn_per_s)='
```

Compare like with like: the same `image`/`sha`, `profile=release`,
`outcome=completed`, and for walks `fn_per_s` / `cpu_ms` rather than
`wall_ms` (the GUI's autoanalyze is paced by the App and shares the pool with
other tabs).

## Example

kernel32.dll through the real `App` without a window (the harness of
`profiler_cpu_cost`, `VECTRE_CPU_MODE=off VECTRE_CPU_CLICKS=0`, release,
commit `8d52105`, 2026-09-27; the session line comes from `App::shutdown`):

The console lines and the machine lines:

```text
kernel32.dll: открыт за 54 мс (PE, 64 бит, 817 КБ, 8 секций)
perf v=5 phase=open image=kernel32.dll sha=9708e1b96005da3e outcome=completed wall_ms=54 size=836152 kind=pe bits=64 sections=8 modules=1 disk_modules=0 cpu_ms=46 cpu_scope=thread peak_private_mib=7 ver=0.1.0 build=8d52105 profile=release
kernel32.dll: поиск функций — 2 631 функция за 232 мс (.pdata 1 479, экспорты 928, таблицы загрузчика 21, вызовы 203)
perf v=5 phase=discovery image=kernel32.dll sha=9708e1b96005da3e outcome=completed wall_ms=232 functions=2631 cached=0 src_pdata=1479 src_exports=928 src_entry=0 src_loader=21 src_user=0 src_pdb=0 src_crt=0 src_map=0 src_pointers=0 src_scan=0 src_holes=0 src_calls=203 cpu_ms=171 cpu_scope=thread peak_private_mib=13 ver=0.1.0 build=8d52105 profile=release
kernel32.dll: автоанализ — 2 631 функция за 2,5 с (1 046,4 фн/с), CPU пула 609 мс, пик памяти 21 МБ
perf v=5 phase=autoanalyze image=kernel32.dll sha=9708e1b96005da3e outcome=completed wall_ms=2514 paused_ms=0 active_ms=2514 done=2631 failed=0 cancelled=0 total=2631 fn_per_s=1046.4 cpu_ms=609 cpu_scope=pool peak_private_mib=21 ver=0.1.0 build=8d52105 profile=release
kernel32.dll: сеанс завершён (выход из программы) через 2,9 с — открытие 54 мс, поиск функций 232 мс (2 631 функция), автоанализ 2 631 функция за 2,5 с, CPU пула 609 мс, пик памяти 21 МБ
perf v=5 phase=session image=kernel32.dll sha=9708e1b96005da3e outcome=app_exit wall_ms=2915 open_ms=54 discovery_ms=232 functions=2631 aa_runs=1 aa_done=2631 aa_active_ms=2514 pool_cpu_ms=609 peak_private_mib=21 ver=0.1.0 build=8d52105 profile=release
```

The same run in English: `kernel32.dll: autoanalysis — 2,631 functions in
2.5 s (1,046.4 fn/s), pool CPU 609 ms, peak memory 21 MB`. The entry point of
kernel32 is also a `.pdata` start, hence `src_entry=0`.

## Cost

A phase costs a few system calls at each boundary (thread / pool CPU,
private bytes) plus one shared sampler thread that reads the process's
private bytes every 250 ms while any phase is open and sleeps otherwise.
Nothing runs per function or per job.

Measured 2026-09-27 (release, i7-11700, a machine loaded by other sessions):

- one phase boundary pair (`PhaseMeter::start` + `finish`): 1.7 µs for a
  thread, 4.9 µs for a pool of 8 threads
  (`cargo test -p vect-perf --release --features measure -- --ignored --nocapture phase_boundary_cost`);
- kernel32 through the `App` harness, profiler off, no clicks: the test binary
  of `1d743bd` (before LOG-1) against `8d52105`, 24 interleaved runs each,
  CPU ms, median [min–max]:

| Phase | before | after | Δ |
|---|---|---|---|
| open + discovery, pool threads | 344 [266–453] | 344 [266–406] | 0 % |
| open + discovery, process | 414 [344–547] | 422 [328–500] | +1.9 % |
| autoanalyze, pool threads | 492 [375–703] | 500 [375–688] | +1.6 % |
| autoanalyze, process | 617 [469–828] | 672 [438–875] | +8.9 % |
| autoanalyze, wall | 2 157 [1 952–14 968] | 2 160 [1 966–13 940] | +0.2 % |

The differences are inside the spread (Windows counts CPU in 15.6 ms ticks;
the first 9 pairs alone gave +27 % pool / +19 % process, the next 15 −3 % /
+5 %); what the report adds per phase is microseconds, per function nothing.
