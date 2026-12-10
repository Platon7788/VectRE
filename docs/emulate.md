# Run one PE function

## GUI

In the GUI, open a PE file, right-click a row in **Functions**, and choose
**Run function…**. The address belongs to that row even if a different function
was selected before the click. Choose the calling convention and instruction
limit and enter one argument per line; **More limits** sets the wall time
(ms), API calls and guest backing memory (bytes). **Run** starts one bounded
call of the loaded PE snapshot in the background. **Stop** requests
cancellation; the dialog waits for the actual outcome. The file and the
project are not changed. Dump and raw-region tabs cannot start this action;
the menu item is offered only in the Functions list, and only while no other
run is in progress.

When an agent proposes a run over MCP (`emulate_request`, GUI host), the
window shows a banner «<agent> requests execution of function <address>»
with **Review request…** and **Decline**. Review opens the same dialog and
shows the agent's arguments, ABI and limits; nothing runs until you press
**Run** there. Each proposal covers one run. A proposal whose tab was closed
or reloaded expires.

## MCP

The `emulate` tool runs a function of an open PE right away (`image`, `addr`,
`abi`, `args`, `budget`, in the formats below). No human approval is asked
for each run (owner decision 2026-12-10). The guest stays inside the
emulator: no network, no host files, no native execution. The agent picks
the budget. On `budget_exhausted` it reads in `diagnostics` which limit ran
out and repeats with a larger one, up to the host ceilings: 200 000 000
instructions, 120 000 ms, 100 000 API calls; guest backing stays at most
512 MiB (rdex `MAX_GUEST_COMMIT`). A PE32
call without `abi` runs as `stdcall` when the function pops its own
arguments (`ret N`), otherwise `cdecl`. `emulate_request` still exists for a
run the agent wants a person to see and approve in the GUI.

## CLI

```text
vectre emulate <file.exe> <hex-va> [--abi win64|cdecl|stdcall|fastcall|thiscall] [--arg 19] [--arg 0x17] [--steps 1000000]
```

Choose the function's virtual address, not a file offset. The default ABI is
Win64 for PE32+ and cdecl for PE32; select the correct ABI for your function.
Repeat `--arg` in declaration order. An argument can be an unsigned integer
(decimal or `0x` hex), `hex:0102`, `text:hello` (UTF-8 plus NUL),
`utf16:hello` (UTF-16LE plus NUL), or `out:4` (four zeroed guest bytes).
The combined buffers and explicit output space are limited to 64 KiB.

`returned` reports EAX or RAX, not a type inferred from the function, and
bounded hexadecimal previews of buffer arguments. `stopped` reports a run
that did not return, with no return register or result buffers.
Invalid input and setup refusals are errors. Lower `--steps` to set a tighter
instruction ceiling. Set tighter operation limits with `--wall-ms 1000`,
`--api-calls 64`, or `--host-payload-bytes 67108864`. The defaults are
1 000 000 instructions, 5 000 ms, 1 024 API calls and 512 MiB; a longer
run can ask for up to 200 000 000, 120 000 ms and 100 000; guest backing
stays at most 512 MiB (rdex `MAX_GUEST_COMMIT`). Host payload means
backing bytes for guest mappings, not total process memory. Limits outside
the supported range are refused, not silently clamped. It runs once,
without retry.

## Run report

Every run that started, returned or not, carries a run report. The GUI
shows it under the result, MCP puts it in the receipt as `diagnostics`,
and the CLI prints it after the first line. All three show the same rows,
grouped by section:

- **verdict**: why the run stopped (`stop.reason`) and where. Each of
  rdex's endings keeps its own reason, for example `exited`,
  `reached_address`, `written_code`, `stack_out_of_range`, `fast_fail`,
  `unbound_import_slot` and `shim_refused`. An ending this build does not
  know is `unrecognised_ending`, never a guess.
- **steps**: instructions in total, the guest's own, and API steps.
- **limits**: used of each limit of the call: instructions, data
  accesses, bytes written, the commit peak, the written-range list, and
  listed calls.
- **speed**: setup and run wall time, steps per second, decoder runs,
  slow fetches, and the environment's budget spent (setup included).
- **coverage**: distinct instruction addresses, how many lie in the
  image's code, and the most executed ones.
- **calls**: API calls counted exactly, even past the listing limit, by
  answer model. `calls.placeholder` counts calls answered without a model
  of the API; a result that depends on them is a guess. The first 256
  listed calls follow in order as `calls.call` rows: step, call site,
  `library!name`, the first four argument slots, the answer and what
  answered it (`calls.log_cut` counts listed calls past the 256).
- **writes**: written ranges and bytes, and bytes written into the
  image's code (self-modifying code). The first 64 ranges follow as
  `writes.range` rows: address, length, region (`heap`, `image`,
  `own_frame`, …), who wrote last (`guest` or `api`), `freed` or
  `rewritten`, and the longest ASCII or UTF-16LE string in the bytes
  (`ascii:"…"`, `utf16:"…"`, four characters or more) — a decryptor's
  output shows here (`writes.list_cut` counts listed ranges past the 64).
- **exceptions**: handler runs and how each ended.
- **registers**: the general registers where the run stopped. These are
  not a result; only `returned` has one.
- **stamp**: the VectRE version, the facts version, and the `../remu64`
  commit this build compiled against (`-dirty` with tracked edits at
  build time, `unknown` without a checkout).

Each row has a quality: `exact` (counted, the same for two runs of the
same call), `measured` (timed or engine-dependent), `truncated` (exact
for what was kept, but a limit cut part of it) or `unknown` (not known
for this run; never shown as zero). Names from the analysed binary
(imports, libraries, mnemonics) pass a filter: characters outside
letters, digits and `_.#@?$<>:~-` become `?`, names are cut at 96
characters, and an altered name ends with `~`. Strings found in written
memory keep printable ASCII and spaces, are cut at 240 characters, and
end with `~` when altered.

For `emulate_request`, `emulate_status`, and operator-enabled `emulate_once`,
see [MCP tools for one PE call](mcp.md#предложение-запуска-pe-функции).

This command opens only the selected PE and runs guest code in Remu.
The input path is explicitly chosen by the user; ordinary file links and
network share paths are handled by the host just for that input. Device
paths are refused. Guest I/O is not forwarded to the host. The file, project, and app directory
stay unchanged. The command does not open dumps, use file-provider or
raw-region options, or record a profile. It does not initialize arbitrary
application state before the selected function.
