# AppendStr, X_GetPeb, hde64s: first failing boundaries

Date: 2026-10-08. Continues [the live pipeline audit](2026-10-08-reborn-lu4-pipeline.md)
and [NxT work](2026-10-08-nxt-quality.md). Uncommitted changes on the preserved
dirty baseline. Do not discard earlier work or reuse old-binary PASS results.

Current remaining findings and owner/acceptance priorities are maintained in
[feeback_data.md](../../feeback_data.md). Read that queue before the older NxT
and live-audit handoffs. The subsequent documentation refresh rechecked all
784 frozen source/config identities and six binary identities without drift;
it did not rerun semantic gates or change production/test code.

## Reference and acceptance

Owner-provided reborn x86/lu4 x64 bytes, accepted PDBs, adjacent source/header,
independent formulas, Clang C11 O0/O2 and Unicorn x86/x64. VIR interpreters add
Low/SSA/High controls but share semantics and are not an independent CPU oracle.
Acceptance: zero disagreement on defined return/data effects, exact aggregate
sizes/offsets, address rewrites require identity proof, invalid evidence is bounded
and diagnosed. Syntax, warnings, refusal, emulation and full equivalence are
separate states. Budgets, semantic exceptions and copy/goto ceilings do not expand.

## Discrepancies and changes

| Witness | First failure | Implementation |
|---|---|---|
| AppendStr x64 `0x180009FC0` | High/lowered current cursor → initial argument in typed C | Original High supplies field-shape hints; lowered High supplies immutable, same-width address proofs. Entry definitions must precede every read. Mutation, phi, calls, truncation and mutable/overlapping homes cannot authorize substitution. Weak type evidence may cast the **current** base, retaining its address bits. |
| X_GetPeb x86 `0x1000A890`, x64 `0x18000A670` | Preserved FS/GS entry value → uninitialized C local | Explicit `__vect_fs_base()` / `__vect_gs_base()` providers for used, unassigned, non-phi, proven entry values. ABI constants checked against lifter slots. Providers describe the target environment, not recovered calls or binary xrefs. |
| hde64s / hde64_disasm x64 `0x180022BF0` | LF_UNION lost; anonymous identities merged; declarations reordered/unpacked | Union preserved through TPI/type arena/consumers. Kind-aware forwards; anonymous placeholders are not canonical names. Deterministic C tags/fields, dependency order, explicit gaps, packed byte layout and size/offset static assertions. Invalid layouts retain byte storage/raw offsets and diagnostics. |
| Signed fields / union members | Offset matched without access width; signed promotion before zero extension | Match offset and width; unsigned casts preserve load bits. Unsupported accesses retain raw memory. |
| x86 wide integer ABI | Eight-byte signature/High narrowed in C; EDX:EAX ABI absent | Explicit Refusal for confirmed wide integer returns and explicit wide stack integer arguments. An inferred eight-byte physical register slot is not itself a wide argument. Caller kind alone cannot confirm EDX:EAX width: that candidate remains Hypothesis. Full support remains open. |

Code: [alias proofs](../../crates/vect-decomp/src/infer.rs),
[environment](../../crates/vect-decomp/src/c_print/environment.rs),
[layout](../../crates/vect-decomp/src/c_print/type_layout.rs),
[TPI](../../crates/vect-symbols/src/tpi.rs),
[type arena](../../crates/vect-types/src/lib.rs),
[views](../../crates/vect-print/src/type_format.rs).

## Candidate review

Four generalized RED witnesses rejected optimistic copy/home address substitution.
That algorithm remains a structural hint, never a proof. Selected: conservative
identity plus current-base casts/raw-offset fallback. An 8192-copy chain,
rootless cycle and reverse chain exercise the iterative proof worklist. Optional
shape hints, entry reads and home proofs have bounded scans; exhausted evidence
falls back. Home proofs reject early reads, every partial/overlapping write,
unknown stores, calls, phi writes and entry backedges; adjacent stores are legal.
An entry-initialized home remains valid in a read-only loop. Nonentry copy
definitions require a stronger future dominance proof and retain current bases.

Quality regressions were also reviewed: `manhattan` keeps typed immutable-home
accesses, while `chain_sum` keeps `->value`/`->next` through casts of the moving
pointer. Removing unsafe parameter substitution must not silently remove all
typed memory views. Both are checked against source/original on x86 and x64,
including high pointer addresses for linked lists.

A global SSA zero-idiom pass passed local semantics but increased copied statements
on `db_setmetatable` and `luaB_setmetatable`. The strict ratchet rejected it; failed
gate/source receipts are preserved and `passes/mod.rs` restored. Final simplification
is in [C printing](../../crates/vect-decomp/src/c_print/identities.rs), preserving
SSA/CFG/structure. Only identical pure reads/casts qualify; memory reads, cycles and
over-budget proofs fall back. No copy/goto ceiling was increased.

Pure splits moved type printing, Local Types formatting and C liveness helpers
before behavioral changes. Exact helper-body preservation was checked separately;
file-size ratchets shrink and no new allowance is added.

## Verification and reproducibility

The final **serial** matrix contains **16,646 observable semantic comparisons,
zero disagreements**, and **320 successful compiler/linker commands**. Synthetic
raw/typed C and O0/O2 are separate variants. It includes:

- 25 synthetic x86/x64 functions: branches, moving pointers, homes, truncation,
  FS/GS and pure zero idioms at every supported integer width.
- Real AppendStr: 464 cases per architecture, each at O0/O2 (1,856 comparisons).
  Empty/random/high-byte strings, capacity/position boundaries, signed negative
  low words, NULL guards and upper-register garbage are controlled. The source
  helper has signed 32-bit cap/pos/return; agreement observes those defined bits,
  not a proof that every inferred formal prototype is correct.
- Both real X_GetPeb: 40 comparisons, including nonzero bases/high-bit results.
- Real manhattan: 528 comparisons, with bounded signed source arithmetic.
- Real chain_sum: 1,064 comparisons, 133 list cases, x86/x64 low/high addresses,
  empty lists, lengths up to 64 and O0/O2. LLVM PDB procedures independently
  confirm addresses/layout; the oracle uses the adjacent source sum formula.
- hde64s: **1,708** comparisons of **all 29 scalar leaves/union members** against
  the real header and independent byte offset/width formulas. Zero/FF/range,
  128 random buffers and all 296 individual bit positions. The x64 PDB's
  pointer-free declaration is compiled under both C ABIs; this does not certify
  an x86 hde PDB. Size37 and imm21/disp29/flags33 are asserted.

Layout value controls compare emitted loads with independent formulas; they
are not executions of the original hde64_disasm algorithm. Partial/invalid
fixtures are compiler/diagnostic controls, not counted as full equivalence.
**32 compiler invocations retain warnings** about undefined/dead locals: C-01
remains open despite selected observable equality.

Synthetic Low/SSA/High witnesses expanded from 352 to **800** state checks. A
second real-image runner adds **1,024** controlled states (256 for each real
AppendStr/X_GetPeb architecture), requiring successful Low=SSA and SSA/High
return/data/reference agreement. It disables lazy memory for SSA/High and never
counts SameError as PASS. These interpreters share semantics; the independent
Unicorn original/C check is still needed. Four real Lua PDBs (x86/x64 Od/O2)
cover union ingestion. Negative controls restore the stale
AppendStr cursor and corrupt an oracle result; both must be detected. Invalid
aggregate overlap/bounds/cycles/unknown fields/nonzero union offsets produce
diagnostics and raw access. x86 uses GDT descriptors and flat code/data/stack;
x64 uses segment bases. Nonzero FS/GS bases are covered. No native DLL/EXE loading.

Local receipts (Git-ignored): `openspec/changes/nxt-quality-20261008/artifacts/c-quality-closure-20261008/`.
See the [Git-visible reproduction runner](../../tools/probes/c-quality-20261008/README.md).
Keep failed receipts: initial test API/import/SmallVec errors, incorrect x86 GDT
setup, wide x86 return counterexample, rejected SSA candidate and gate failures.
Two overlapping Python runs are invalidated as final proof; only
`witness-final-serial.txt`/`witness-results.json` certify the final matrix. The
MSVC oracle now selects `/std:c11` for generated static assertions; both ABIs
must compile valid size/offset checks and reject a deliberately false size.
This was a harness standard mismatch, not a remu instruction failure.
C: initially full prevented Cargo cache bookkeeping; temporary files use D:.
PDB linking later exhausted D:, and xtask's hard disk guard stopped further
steps. Only recently generated PDBs identified by this run's test receipts were
removed (13.45 GiB, individual verified paths; source/inputs/executables kept).
Eight completed release-test PDBs were later removed by the same receipt/path
rule (another 1.72 GiB), keeping active executables and every input/source.
Remaining direct checks use jobs4/release debug0, with the same strict inputs,
overflow checks, semantic exceptions, budgets and ratchet ceilings.

The fresh complete CLI/MCP suite passed **183 tests**, with four intentional
ignores (measurements/older long-wall-clock control/no remaining trap refusal).
The independent owned-host real-sample check passed **50 exact CLI/MCP text
comparisons**, **20 structured-text comparisons** where the schema provides
text, and **50 full-payload/text repeats**. Host stopped; image/PDB, 784 source
files and both binaries were guarded. Protocol2025-06-18. `server_info.build`
still reports HEAD89c313c for this dirty tree: it is not a full source identity.
Binary SHA256 at parity:

- vectre.exe: `8f8623cc78efffa214a879110c4dc34a1fb36053e1277d4eb740c21f6430ac15`
- vectre-mcp.exe: `0eb099ed44b5d719c49558862db4d4f7021cae6c7309842b05d6c7da36cc6214`

Current DB query regressions:35 PASS; frame gate:1 PASS; MSVC C11 oracle:32
PASS/1 measurement ignored. Strict all-target/shipped lint and both rustdoc
variants pass; the subsequent example/oracle harness edits also pass scoped
strict lint. xtask's78 tests include hash/size guards; file-size allowances only
shrink (c_print1973→1487, vect-print lib1214→1047).
Structure gate:11 PASS/2 measurements ignored. The latest typed-base/hint changes
do not enter this gate's raw `emit_c(..., None)` path. High gate:1 PASS/2
measurements ignored. Lua ratchet: all286 keys retained,164 rows shrink,
zero goto/copied growth and total C text −100,963 bytes. Exception lists and
semantic budgets were not increased. `git diff --check` is clean outside the
writer's TSV snapshot; its empty sixth column intentionally ends with a tab
(all286 rows validated), with the unfiltered receipt retained.

Fresh out-of-SSA gate:1 PASS; signature gate:3 PASS/2 measurements ignored.
GUI-host gate on the frozen current sources: **5 PASS, 0 ignored**, including
corpus/project and system-image mirrors. The earlier GUI/CLI mismatch did not
reproduce with synchronized binaries; its original receipt is retained.

The final full-snippet syntax check adds an important separate result: **8/9
raw C files compile as C11**. Full hde64_disasm has two undeclared direct callee
names, `sub_180001636` and `sub_180023D00` (C-08 call/declaration context gap).
With separately recorded declaration-only, unknown-prototype dependencies, its
entire body parses and no type-name/layout syntax error remains. These injected
declarations are **not** source/PDB ABI evidence or callable implementations,
and the raw failure remains RED. The Git-visible syntax runner exits1 for it.
This does not invalidate the header/byte-layout witnesses or certify the full
decoder algorithm, its callees or C-01 undefined reads.

## Open work and limits

- C-01: dead SP/copy expressions and some incoming phi copies still read
  uninitialized C locals. Selected O0/O2 agreement does not make that C universally
  defined. Next: liveness/dominance and honest unresolved-input diagnostics.
- Field-shape binding remains a hypothesis, not nominal PDB parameter-type proof;
  AppendStr can still acquire an unrelated struct name. Addresses must stay correct.
- C-08: emitted nonleaf function snippets need an explicit callee declaration
  context. Full hde64_disasm currently references two undeclared direct callees.
  Next: function-type/call ABI provenance and checked translation-unit closure;
  do not guess prototypes merely to make a compiler green.
- Packed layout does not recover original alignment/by-value ABI. Bitfields,
  ambiguous names, complete call/return ABI, x87, overlapping stack storage and
  raw-memory C aliasing/alignment require separate controls.
- hde64s ingestion/declarations/nested memory views are checked. The entire large
  hde64_disasm algorithm/generated C is not proved for all opcodes.
- Native renderer, real WOW64/i686, hostile PDB resources, indirect/EH completeness,
  other ISAs/formats and whole-program reliability remain open.
- The earlier live GUI audit used the old build. New CLI/MCP and headless GUI
  results are separate. No user GUI restart, sibling source edit, commit or
  change archival was performed.

Also: PE/PDB/header/IR/CPU→C/DB/CLI/MCP/type views: tested slices served; invalid layout/confirmed wide x86 ABI: diagnosed or refused; native OS/render/full algorithm: unchecked | Frame change: conservative proofs/current-base views and checked byte layout: kept; global SSA zero folding: rejected by copy growth.
