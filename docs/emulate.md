# Run one PE function

## GUI

In the GUI, open a PE file, right-click a row in **Functions**, and choose
**Run function…**. The address belongs to that row even if a different function
was selected before the click. Choose the calling convention and instruction
limit and enter one argument per line; **More limits** sets the wall time
(ms), API calls and guest backing memory (bytes). **Run** starts one bounded
call of the loaded PE snapshot in the background. **Stop** requests
cancellation; the dialog waits for the actual outcome. The file and the
project are not changed. A minidump or dump-folder tab runs the function in
the dump's process (see [In a dump's process](#in-a-dumps-process)); a
raw-region tab cannot start this action. The menu item is offered only in
the Functions list, and only while no other run is in progress.

A finished run opens its own result window, apart from the form; several
results can stay open side by side (the oldest of more than six closes).
Its tabs:

- **Summary**: the outcome in words and counts (instructions, API calls,
  bytes changed in how many ranges), what was run (entry with its
  section or dump module, convention, arguments) and, in a dump, the
  thread, its TEB and the heap count; for a return, the value as hex,
  unsigned, signed, boolean and, when it points into the image or a dump
  module, where and the string there, then each argument buffer in a hex
  view; for a stop, where it stopped (`.text+0x30` or `Engine.dll+0x46f40`)
  with **Open in listing** and the next instructions with their bytes,
  the registers at the stop and what each holds, then **Why** (the
  diagnosis below, marked *fact* or *inference*) and **What to do** with
  buttons. A button never runs anything: it opens the form with the
  executed run's parameters and one change (thiscall with a 4 KiB object,
  a 4 KiB buffer in argument N, a ten times larger instruction or time
  limit). **Copy report** puts the request and every row on the
  clipboard.
- **API calls**, **Memory**, **Exceptions**, **Registers**: tables with
  filter, sort and copy; addresses are written as in the listing. A call
  that ran the dump's own code reads «dump's code» with its target.
  **Memory** puts every written range in one hex view under the table,
  16 bytes a row with real addresses and the gaps between ranges folded,
  each range highlighted (code's writes, API answers and exception
  delivery, freed memory in their own colours); bytes the report did not
  keep are `??`. Picking a row brings the hex to its range, and a click in
  the hex picks the row. **Registers** names what each value is: an unset
  marker, the stack pointer, a place in a section or dump module, the
  flags set. A double click on an address the image holds opens it in the
  listing.
- **All rows**: every report row as a tree by section, with labels in the
  interface language; the stable key is in the tooltip. **Hide zeros**
  drops zero counters from the tree, not from the report.

A run an agent proposed and you approved opens as «Agent's result»;
repeating it from its window is a new run of your own, not the same
approval.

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
out and repeats with a larger one, up to the host ceilings: 10 000 000
instructions, 120 000 ms, 100 000 API calls; guest backing stays at most
512 MiB (rdex `MAX_GUEST_COMMIT`). A PE32
call without `abi` runs as `stdcall` when the function pops its own
arguments (`ret N`), otherwise `cdecl`. `emulate_request` still exists for a
run the agent wants a person to see and approve in the GUI. For a dump,
`thread` names the thread whose TEB the guest sees; without it the first
thread with a proven TEB is taken; `stop_at_unmodelled: true` stops at an
import no model answers instead of running the dump's code there. The
`receivers` tool lists the live objects a virtual method can be called on,
with the `this` to pass.

## CLI

```text
vectre emulate <file.exe|dump.dmp|dump-folder> <hex-va> [--abi win64|cdecl|stdcall|fastcall|thiscall] [--arg 19] [--arg 0x17] [--steps 1000000] [--thread ID] [--stop-at-unmodelled]
vectre receivers <dump.dmp> <hex-va>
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
run can ask for up to 10 000 000, 120 000 ms and 100 000; guest backing
stays at most 512 MiB (rdex `MAX_GUEST_COMMIT`). Host payload means
backing bytes for guest mappings, not total process memory. Limits outside
the supported range are refused, not silently clamped. It runs once,
without retry.

### In a dump's process

A minidump or dump folder runs the function in the dump's process, not
alone: the guest sees the dump's modules and memory, the TEB of one of its
threads (`--thread`, MCP `thread`; by default the first thread whose TEB
rdex proves by its own self-pointer, `NtTib.Self`), and, for a minidump,
the heaps the heap walk proved, so `HeapFree` and the like answer for the
dump's own heap handles. The heaps are walked once per image. The
function's module image is read back out of the dump's memory, so a
protector's rewritten code is what runs. The call frame is still fresh: no
captured register is resumed. A pointer into the dump (an object on its
heap, a thread's ECX) is a plain word argument: `--arg 0x0050a1c0` with
`--abi thiscall` runs a method on a live object. The report names the
thread, its TEB and how rdex proved it (`process.thread`, `process.teb`,
`process.teb_proof`: `listed`, `wow64_sibling`, …), the module base and
the number of heaps (`process.module`, `process.heaps`). A dump with no
thread whose TEB is proven, an unknown thread, an address in no module
and a module without readable headers are refused by name
(`no_proven_thread`, `thread_refused`, `entry_outside_modules`,
`module_headers`); a raw region has no process (`no_process`).

An import no model answers runs the dump's own code: the target its import
slot held when the process was dumped. Such a call is `captured` in the
call log (`-> runs 0x…`) and in `calls.by_model`. The GUI checkbox «An
unmodelled import runs the dump's code», CLI `--stop-at-unmodelled` and MCP
`stop_at_unmodelled` turn it off, and the run stops there as a PE does. In
a 32-bit (WOW64) process the gate `ntdll!Wow64Transition` holds is the
system call gate: `NtRaiseException`, `NtContinue` and the process queries
rdex models run on, a fault or `int3` goes to the process's own
`KiUserExceptionDispatcher` as the kernel sends it (so the dump's SEH
handlers run as captured, and such runs have no `handler_loop`), and any
other service stops the run by its own name (`guest_environment`,
`stop.service`). `NtQueryInformationProcess(ProcessVmCounters)` is answered from the
dump's own counters (`ProcessVmCountersStream`) when the dump has them;
without them it stops by name with `stop.class` 3.

Which `this` to pass to a method: `vectre receivers dump.dmp <method>` (MCP
`receivers`) lists the objects of the dump's object census the method can
be called on, best first (live and complete objects, then by proof tier),
each with `this`, its class, state, location and the evidence: `vtable_slot`
(the object's vftable holds the method; the slot, and whether the slot
count came from `rtti` or `code_run`) or `stores_vptr` (the method's body
stores the object's vftable into `[this+offset]` at its entry, as an MSVC
constructor or destructor does; the storing instruction). Objects in a
custom allocator's pools (Unreal's FMalloc, arenas) are `private` and held
at `candidate`: the census cannot tell in-use from freed there. A method
with no such evidence is refused as `not_virtual_in_census`.

## Run report

Every run that started, returned or not, carries a run report. The GUI
shows it under the result, MCP puts it in the receipt as `diagnostics`,
and the CLI prints it after the first line. All three show the same rows,
grouped by section:

- **verdict**: why the run stopped (`stop.reason`) and where. Each of
  rdex's endings keeps its own reason, for example `exited`,
  `reached_address`, `written_code`, `stack_out_of_range`, `fast_fail`,
  `unbound_import_slot`, `shim_refused` and `handler_loop` (one exception
  went to one guest handler several times in a row, and the handler
  resumed into the same instruction: `stop.code`, `stop.handler`,
  `stop.repeats`). A system service no model answers is
  `guest_environment` with `stop.detail` `unbound_syscall`, the number
  (`stop.number`), the gate (`stop.gate`: `instruction` or
  `wow64_transition`) and the process's own name for it from its `ntdll`
  stub (`stop.service`, absent for a hooked stub); a query or set service
  (`NtQueryInformationProcess`, `NtQuerySystemInformation`, ...) also names
  the information class it was asked (`stop.class`). An ending this build does not
  know is `unrecognised_ending`, never a guess.
- **diagnosis**: what to change for the next run, when the stop allows a
  reading. `diagnosis.cause` is one of `unset_value`, `null_pointer`,
  `outside_image`, `not_captured`, `handler_loop`, `step_limit`,
  `wall_limit`, `exception`, `stack_out_of_range`; `diagnosis.summary` says it in one English
  sentence, and each `diagnosis.hint` is one change: `abi=thiscall`,
  `pass_pointer_argument=N`, `register_input=N`, `raise_steps=N`,
  `raise_wall_ms=N`, `process_context`, `check_convention`.
  An `unset_value` is an access through rdex's marker for a value the call
  did not set: every register and stack word the caller leaves empty holds
  `0x5EED_0000 | slot << 8` (both halves at x64), so `0x5eed010c` is the
  marker of ECX plus `0xc`. `diagnosis.slot` names it (`ecx`,
  `stack_word_1`, …), `diagnosis.argument` the argument the convention
  puts there, `diagnosis.via` the register the address came through, and
  `diagnosis.evidence` is `register_holds_marker` when that register still
  holds exactly its own marker, `inferred` otherwise. A read through an
  unset ECX under cdecl or stdcall suggests `abi=thiscall`: a C++ method
  without its object. An address outside the image that is no marker is
  code or data of another module of the process; a run of one PE does not
  have it (`process_context`). The same holds when the stop itself says
  nothing (an engine stop after SEH handlers looped) but the first access
  violation was outside the image: the function called into another
  module, and its own handler only hid that (`outside_image`, `fetch`);
  a `handler_loop` stop whose fault is outside the image reads the same
  way. Inside the image the loop itself is the cause (`handler_loop`).
  In a dump's process the neighbouring modules are present, so an
  address that is no marker and no null pointer is memory the dump did
  not capture (`not_captured`), and `process_context` never appears. When
  the process maps the plain markers' range, rdex moves every marker by
  `registers.sentinel_base` (a multiple of 16 MiB); the markers are read
  after that base is taken off.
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
  `own_frame`, `buffer`, …) with `section=` for the image and `buffer=`
  for a buffer argument, who wrote last (`guest`; `api`, a call's answer; `exception`, the record,
  context and dispatcher frame an exception's delivery lays on the stack), `freed` or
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
stay unchanged. A minidump (a file that starts with `MDMP`) or a dump
folder runs in its process (above). The command does not use file-provider
or raw-region options, or record a profile. It does not initialize arbitrary
application state before the selected function.
